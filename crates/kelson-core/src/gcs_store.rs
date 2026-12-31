use crate::error::{KelsonError, Result};
use crate::object_store::{
    ObjectMeta, ObjectStore, StoreStats, validate_bucket_name, validate_key, validate_prefix,
};
use futures_util::StreamExt;
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
    ReqwestConnector,
};
use object_store::gcp::{GoogleCloudStorage, GoogleCloudStorageBuilder};
use object_store::path::Path as ObjPath;
use object_store::{
    ClientOptions, Error as OsError, HeaderValue, ObjectStore as AsyncObjectStore, ObjectStoreExt,
    PutMode, PutOptions, PutPayload, UpdateVersion,
};
use std::fmt;
use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;
use tokio::sync::Semaphore;

const GCS_CMD_CHANNEL_CAP: usize = 1024;
const GCS_MAX_CONCURRENCY: usize = 64;

tokio::task_local! {
    static GCS_DELETE_IF_GENERATION_MATCH: Option<String>;
}

#[derive(Debug)]
struct GcsCondDeleteService {
    inner: HttpClient,
}

impl HttpService for GcsCondDeleteService {
    fn call<'life0, 'async_trait>(
        &'life0 self,
        mut req: HttpRequest,
    ) -> Pin<
        Box<
            dyn Future<Output = std::result::Result<HttpResponse, HttpError>> + Send + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        if req.method().as_str() == "DELETE"
            && let Ok(Some(gen_val)) = GCS_DELETE_IF_GENERATION_MATCH.try_with(Clone::clone)
        {
            match HeaderValue::from_str(&gen_val) {
                Ok(hv) => {
                    req.headers_mut().insert("x-goog-if-generation-match", hv);
                }
                Err(e) => {
                    return Box::pin(async move {
                        Err(HttpError::new(HttpErrorKind::InvalidRequest, e))
                    });
                }
            }
        }
        let inner = self.inner.clone();
        Box::pin(async move { inner.execute(req).await })
    }
}

#[derive(Debug, Default)]
struct GcsCondDeleteConnector;

impl HttpConnector for GcsCondDeleteConnector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let inner = ReqwestConnector::default().connect(options)?;
        Ok(HttpClient::new(GcsCondDeleteService { inner }))
    }
}

/// Configuration for [`GcsObjectStore`] supporting `gs://bucket/prefix` URIs, GCP ADC,
/// GCE/GKE metadata server credentials, `GOOGLE_APPLICATION_CREDENTIALS`, explicit service
/// account keys, and custom/emulator endpoints.
#[derive(Clone)]
pub struct GcsConfig {
    pub bucket: String,
    pub prefix: Option<String>,
    pub service_account_path: Option<String>,
    pub service_account_key: Option<String>,
    pub application_credentials_path: Option<String>,
    pub base_url: Option<String>,
    pub bearer_token: Option<String>,
    pub skip_signature: bool,
    pub allow_http: bool,
    /// Disable JSON API batch delete (`/batch/storage/v1`) and issue standard XML `DELETE`
    /// requests per object (compatible with real GCS XML API and local emulators).
    pub disable_bulk_delete: bool,
}

impl fmt::Debug for GcsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsConfig")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("service_account_path", &self.service_account_path)
            .field(
                "service_account_key",
                &self.service_account_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "application_credentials_path",
                &self.application_credentials_path,
            )
            .field("base_url", &self.base_url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("skip_signature", &self.skip_signature)
            .field("allow_http", &self.allow_http)
            .field("disable_bulk_delete", &self.disable_bulk_delete)
            .finish()
    }
}

impl GcsConfig {
    /// Creates a [`GcsConfig`] for `bucket` that resolves credentials via GCP ADC,
    /// `GOOGLE_APPLICATION_CREDENTIALS`, `GOOGLE_SERVICE_ACCOUNT*`, or the GCE/GKE metadata server.
    pub fn from_env(bucket: impl Into<String>) -> Self {
        let base_url = env_non_empty("STORAGE_EMULATOR_HOST")
            .map(|h| {
                if h.starts_with("http://") || h.starts_with("https://") {
                    h
                } else {
                    format!("http://{h}")
                }
            })
            .or_else(|| env_non_empty("GOOGLE_BASE_URL"));
        let allow_http = base_url
            .as_deref()
            .is_some_and(|u| u.starts_with("http://"));
        let service_account_path = env_non_empty("GOOGLE_SERVICE_ACCOUNT")
            .or_else(|| env_non_empty("GOOGLE_SERVICE_ACCOUNT_PATH"));
        let service_account_key = if service_account_path.is_none() {
            env_non_empty("GOOGLE_SERVICE_ACCOUNT_KEY")
        } else {
            None
        };
        Self {
            bucket: bucket.into(),
            prefix: None,
            service_account_path,
            service_account_key,
            application_credentials_path: env_non_empty("GOOGLE_APPLICATION_CREDENTIALS"),
            base_url,
            bearer_token: env_non_empty("GOOGLE_BEARER_TOKEN"),
            skip_signature: false,
            allow_http,
            disable_bulk_delete: true,
        }
    }

    /// Parses a `gs://<bucket>` or `gs://<bucket>/<prefix>` URI into a [`GcsConfig`].
    pub fn from_uri(uri: &str) -> Result<Self> {
        let (bucket, prefix) = parse_gcs_uri(uri)?;
        let mut cfg = Self::from_env(bucket);
        cfg.prefix = prefix;
        Ok(cfg)
    }
}

/// Parses `gs://<bucket>` or `gs://<bucket>/<prefix>` into `(bucket, Option<normalized_prefix>)`.
pub fn parse_gcs_uri(uri: &str) -> Result<(String, Option<String>)> {
    let trimmed = uri.trim();
    let rest = trimmed.strip_prefix("gs://").ok_or_else(|| {
        KelsonError::InvalidArgument(format!("GCS URI must start with gs://, got: {uri}"))
    })?;
    let (bucket_raw, prefix_raw) = match rest.split_once('/') {
        Some((b, p)) => (b, Some(p)),
        None => (rest, None),
    };
    let bucket = bucket_raw.trim();
    validate_bucket_name("GCS", bucket)?;
    let prefix = match prefix_raw {
        Some(raw) => {
            let p = raw.trim_matches('/');
            if p.is_empty() {
                None
            } else {
                validate_prefix(p)?;
                Some(p.to_string())
            }
        }
        None => None,
    };
    Ok((bucket.to_string(), prefix))
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn build_gcs(cfg: &GcsConfig) -> Result<GoogleCloudStorage> {
    let bucket = cfg.bucket.trim();
    validate_bucket_name("GCS", bucket)?;
    if let Some(ref p) = cfg.prefix
        && !p.is_empty()
    {
        validate_prefix(p)?;
    }

    // Build cleanly from `new()` (never `from_env()`) so ambient process env vars such as
    // `GOOGLE_SKIP_SIGNATURE=true` or `GOOGLE_SERVICE_ACCOUNT` cannot contaminate explicit configs.
    // Always disable bulk delete (`POST /batch/storage/v1`) regardless of `cfg.disable_bulk_delete`
    // so `GcsCondDeleteService`'s per-object `DELETE` `x-goog-if-generation-match` guard can never
    // be silently bypassed.
    let mut builder = GoogleCloudStorageBuilder::new()
        .with_bucket_name(bucket)
        .with_disable_bulk_delete(true)
        .with_skip_signature(cfg.skip_signature)
        .with_http_connector(GcsCondDeleteConnector);

    if let Some(ref base_url) = cfg.base_url {
        builder = builder.with_base_url(base_url);
    }
    if let Some(ref sa_path) = cfg.service_account_path {
        builder = builder.with_service_account_path(sa_path);
    }
    if let Some(ref sa_key) = cfg.service_account_key {
        builder = builder.with_service_account_key(sa_key);
    }
    if let Some(ref adc_path) = cfg.application_credentials_path {
        builder = builder.with_application_credentials(adc_path);
    }
    if let Some(ref token) = cfg.bearer_token {
        builder = builder.with_bearer_token(token);
    }

    let allow_http = cfg.allow_http
        || cfg
            .base_url
            .as_deref()
            .is_some_and(|u| u.starts_with("http://"));
    let client_opts = ClientOptions::new()
        .with_allow_http(allow_http)
        .with_connect_timeout(Duration::from_secs(10))
        .with_timeout(Duration::from_secs(30));
    builder = builder.with_client_options(client_opts);

    builder
        .build()
        .map_err(|e| KelsonError::Storage(format!("GCS builder failed: {e}")))
}

enum GcsCmd {
    Put {
        key: String,
        full_key: String,
        data: Vec<u8>,
        mode: PutMode,
        reply: mpsc::SyncSender<Result<ObjectMeta>>,
    },
    Get {
        key: String,
        full_key: String,
        reply: mpsc::SyncSender<Result<(Vec<u8>, ObjectMeta)>>,
    },
    GetRange {
        full_key: String,
        range: Range<u64>,
        reply: mpsc::SyncSender<Result<Vec<u8>>>,
    },
    GetRanges {
        full_key: String,
        ranges: Vec<Range<u64>>,
        reply: mpsc::SyncSender<Result<Vec<Vec<u8>>>>,
    },
    Delete {
        full_key: String,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    DeleteIfOlderThan {
        full_key: String,
        cutoff: chrono::DateTime<chrono::Utc>,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    ListPrefix {
        full_prefix: String,
        strip_prefix: String,
        reply: mpsc::SyncSender<Result<Vec<ObjectMeta>>>,
    },
    Exists {
        full_key: String,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    Head {
        key: String,
        full_key: String,
        reply: mpsc::SyncSender<Result<Option<ObjectMeta>>>,
    },
}

/// Google Cloud Storage `ObjectStore` powered by `object_store::gcp::GoogleCloudStorage` with
/// native conditional writes (`x-goog-if-generation-match`) and HTTP byte-range reads.
///
/// Requests are dispatched with bounded concurrency onto a dedicated 2-worker Tokio IO runtime
/// so sync callers never hit nested-runtime panics and concurrent reads/writes execute in parallel.
pub struct GcsObjectStore {
    tx: Mutex<mpsc::SyncSender<GcsCmd>>,
    bucket: String,
    prefix: String,
    gets: AtomicU64,
    puts: AtomicU64,
    deletes: AtomicU64,
    cas_conflicts: AtomicU64,
    bytes_written: AtomicU64,
}

impl fmt::Debug for GcsObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsObjectStore")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .finish()
    }
}

impl GcsObjectStore {
    pub fn connect(cfg: GcsConfig) -> Result<Self> {
        let gcs_raw = build_gcs(&cfg)?;
        let prefix = cfg
            .prefix
            .as_deref()
            .map(|p| p.trim_matches('/').to_string())
            .unwrap_or_default();
        tracing::info!(
            bucket = %cfg.bucket,
            prefix = %prefix,
            base_url = ?cfg.base_url,
            "connected GcsObjectStore"
        );
        let gcs: Arc<GoogleCloudStorage> = Arc::new(gcs_raw);

        let (tx, rx) = mpsc::sync_channel::<GcsCmd>(GCS_CMD_CHANNEL_CAP);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<()>>(1);
        thread::Builder::new()
            .name("kelson-gcs-io".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = init_tx.send(Err(KelsonError::Internal(format!(
                            "failed to build GCS IO runtime: {e}"
                        ))));
                        return;
                    }
                };
                let _ = init_tx.send(Ok(()));
                let sem = Arc::new(Semaphore::new(GCS_MAX_CONCURRENCY));
                while let Ok(cmd) = rx.recv() {
                    let Ok(permit) = rt.block_on(Arc::clone(&sem).acquire_owned()) else {
                        break;
                    };
                    let gcs = Arc::clone(&gcs);
                    rt.spawn(async move {
                        let _permit = permit;
                        match cmd {
                            GcsCmd::Put {
                                key,
                                full_key,
                                data,
                                mode,
                                reply,
                            } => {
                                let res = exec_put(&gcs, &key, &full_key, data, mode).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::Get {
                                key,
                                full_key,
                                reply,
                            } => {
                                let res = exec_get(&gcs, &key, &full_key).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::GetRange {
                                full_key,
                                range,
                                reply,
                            } => {
                                let res = exec_get_range(&gcs, &full_key, range).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::GetRanges {
                                full_key,
                                ranges,
                                reply,
                            } => {
                                let res = exec_get_ranges(&gcs, &full_key, &ranges).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::Delete { full_key, reply } => {
                                let res = exec_delete(&gcs, &full_key).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::DeleteIfOlderThan {
                                full_key,
                                cutoff,
                                reply,
                            } => {
                                let res = exec_delete_if_older_than(&gcs, &full_key, cutoff).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::ListPrefix {
                                full_prefix,
                                strip_prefix,
                                reply,
                            } => {
                                let res = exec_list(&gcs, &full_prefix, &strip_prefix).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::Exists { full_key, reply } => {
                                let res = exec_exists(&gcs, &full_key).await;
                                let _ = reply.send(res);
                            }
                            GcsCmd::Head {
                                key,
                                full_key,
                                reply,
                            } => {
                                let res = exec_head(&gcs, &key, &full_key).await;
                                let _ = reply.send(res);
                            }
                        }
                    });
                }
            })
            .map_err(|e| KelsonError::Internal(format!("failed to spawn GCS IO thread: {e}")))?;

        init_rx.recv().map_err(|_| {
            KelsonError::Internal("GCS IO runtime thread exited during init".to_string())
        })??;

        Ok(Self {
            tx: Mutex::new(tx),
            bucket: cfg.bucket,
            prefix,
            gets: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            deletes: AtomicU64::new(0),
            cas_conflicts: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
        })
    }

    pub fn connect_uri(uri: &str) -> Result<Self> {
        Self::connect(GcsConfig::from_uri(uri)?)
    }

    pub fn from_env(bucket: impl Into<String>) -> Result<Self> {
        Self::connect(GcsConfig::from_env(bucket))
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    fn scoped_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}/{key}", self.prefix)
        }
    }

    fn scoped_prefix(&self, prefix: &str) -> (String, String) {
        if self.prefix.is_empty() {
            (prefix.to_string(), String::new())
        } else if prefix.is_empty() {
            (format!("{}/", self.prefix), format!("{}/", self.prefix))
        } else {
            (
                format!("{}/{prefix}", self.prefix),
                format!("{}/", self.prefix),
            )
        }
    }

    fn call<T>(&self, make: impl FnOnce(mpsc::SyncSender<Result<T>>) -> GcsCmd) -> Result<T> {
        let (rtx, rrx) = mpsc::sync_channel(1);
        {
            let sender = self
                .tx
                .lock()
                .map_err(|_| KelsonError::Storage("GCS IO command mutex poisoned".to_string()))?;
            sender
                .send(make(rtx))
                .map_err(|_| KelsonError::Storage("GCS IO runtime terminated".to_string()))?;
        }
        rrx.recv()
            .map_err(|_| KelsonError::Storage("GCS IO reply dropped".to_string()))?
    }
}

/// GCS conditional updates (`PutMode::Update`) match on `x-goog-generation` (`version`),
/// so prefer `version` over `e_tag` when populating `ObjectMeta.etag`.
fn gcs_cas_token(version: Option<String>, e_tag: Option<String>) -> String {
    version.or(e_tag).unwrap_or_default()
}

async fn exec_put(
    gcs: &GoogleCloudStorage,
    key: &str,
    full_key: &str,
    data: Vec<u8>,
    mode: PutMode,
) -> Result<ObjectMeta> {
    let path = ObjPath::from(full_key);
    let size = data.len();
    let opts = PutOptions {
        mode,
        ..Default::default()
    };
    match gcs.put_opts(&path, PutPayload::from(data), opts).await {
        Ok(res) => Ok(ObjectMeta {
            key: key.to_string(),
            size,
            etag: gcs_cas_token(res.version, res.e_tag),
            created_at: chrono::Utc::now(),
        }),
        Err(OsError::AlreadyExists { path, .. }) => Err(KelsonError::AlreadyExists(path)),
        Err(OsError::Precondition { path, source }) => Err(KelsonError::Conflict(format!(
            "GCS precondition failed for {path}: {source}"
        ))),
        Err(e) => Err(KelsonError::Storage(format!(
            "GCS put({full_key}) failed: {e}"
        ))),
    }
}

async fn exec_get(
    gcs: &GoogleCloudStorage,
    key: &str,
    full_key: &str,
) -> Result<(Vec<u8>, ObjectMeta)> {
    let path = ObjPath::from(full_key);
    let res = match gcs.get(&path).await {
        Ok(r) => r,
        Err(OsError::NotFound { .. }) => {
            return Err(KelsonError::NotFound(format!("object {key}")));
        }
        Err(e) => {
            return Err(KelsonError::Storage(format!(
                "GCS get({full_key}) failed: {e}"
            )));
        }
    };
    let meta = ObjectMeta {
        key: key.to_string(),
        size: res.meta.size as usize,
        etag: gcs_cas_token(res.meta.version.clone(), res.meta.e_tag.clone()),
        created_at: res.meta.last_modified,
    };
    let bytes = res
        .bytes()
        .await
        .map_err(|e| KelsonError::Storage(format!("GCS read body({full_key}) failed: {e}")))?;
    Ok((bytes.to_vec(), meta))
}

async fn exec_get_range(
    gcs: &GoogleCloudStorage,
    full_key: &str,
    range: Range<u64>,
) -> Result<Vec<u8>> {
    let path = ObjPath::from(full_key);
    if range.start == range.end {
        return match gcs.head(&path).await {
            Ok(meta) => {
                if range.end > meta.size {
                    Err(KelsonError::InvalidArgument(format!(
                        "byte range {}..{} exceeds object {full_key} length {}",
                        range.start, range.end, meta.size
                    )))
                } else {
                    Ok(Vec::new())
                }
            }
            Err(OsError::NotFound { .. }) => {
                Err(KelsonError::NotFound(format!("object {full_key}")))
            }
            Err(e) => Err(KelsonError::Storage(format!(
                "GCS head({full_key}) failed: {e}"
            ))),
        };
    }
    match gcs.get_range(&path, range.clone()).await {
        Ok(bytes) => Ok(bytes.to_vec()),
        Err(OsError::NotFound { .. }) => Err(KelsonError::NotFound(format!("object {full_key}"))),
        Err(e) => Err(KelsonError::Storage(format!(
            "GCS get_range({full_key}, {}..{}) failed: {e}",
            range.start, range.end
        ))),
    }
}

async fn exec_get_ranges(
    gcs: &GoogleCloudStorage,
    full_key: &str,
    ranges: &[Range<u64>],
) -> Result<Vec<Vec<u8>>> {
    let path = ObjPath::from(full_key);
    if ranges.is_empty() {
        return match gcs.head(&path).await {
            Ok(_) => Ok(Vec::new()),
            Err(OsError::NotFound { .. }) => {
                Err(KelsonError::NotFound(format!("object {full_key}")))
            }
            Err(e) => Err(KelsonError::Storage(format!(
                "GCS head({full_key}) failed: {e}"
            ))),
        };
    }
    let mut non_empty_indices = Vec::with_capacity(ranges.len());
    let mut non_empty_ranges = Vec::with_capacity(ranges.len());
    for (idx, r) in ranges.iter().enumerate() {
        if r.start < r.end {
            non_empty_indices.push(idx);
            non_empty_ranges.push(r.clone());
        }
    }
    if non_empty_ranges.is_empty() {
        let meta = match gcs.head(&path).await {
            Ok(m) => m,
            Err(OsError::NotFound { .. }) => {
                return Err(KelsonError::NotFound(format!("object {full_key}")));
            }
            Err(e) => {
                return Err(KelsonError::Storage(format!(
                    "GCS head({full_key}) failed: {e}"
                )));
            }
        };
        for r in ranges {
            if r.end > meta.size {
                return Err(KelsonError::InvalidArgument(format!(
                    "byte range {}..{} exceeds object {full_key} length {}",
                    r.start, r.end, meta.size
                )));
            }
        }
        return Ok(vec![Vec::new(); ranges.len()]);
    }
    let fetched = match gcs.get_ranges(&path, &non_empty_ranges).await {
        Ok(v) => v,
        Err(OsError::NotFound { .. }) => {
            return Err(KelsonError::NotFound(format!("object {full_key}")));
        }
        Err(e) => {
            return Err(KelsonError::Storage(format!(
                "GCS get_ranges({full_key}) failed: {e}"
            )));
        }
    };
    let mut out = vec![Vec::new(); ranges.len()];
    for (idx, bytes) in non_empty_indices.into_iter().zip(fetched) {
        out[idx] = bytes.to_vec();
    }
    Ok(out)
}

async fn exec_delete(gcs: &GoogleCloudStorage, full_key: &str) -> Result<bool> {
    let path = ObjPath::from(full_key);
    match gcs.delete(&path).await {
        Ok(()) => Ok(true),
        Err(OsError::NotFound { .. }) => Ok(false),
        Err(e) => Err(KelsonError::Storage(format!(
            "GCS delete({full_key}) failed: {e}"
        ))),
    }
}

async fn exec_delete_if_older_than(
    gcs: &GoogleCloudStorage,
    full_key: &str,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> Result<bool> {
    let path = ObjPath::from(full_key);
    let meta = match gcs.head(&path).await {
        Ok(m) => m,
        Err(OsError::NotFound { .. }) => return Ok(false),
        Err(e) => {
            return Err(KelsonError::Storage(format!(
                "GCS head({full_key}) failed: {e}"
            )));
        }
    };
    if meta.last_modified >= cutoff {
        return Ok(false);
    }
    let generation = meta.version.filter(|v| !v.is_empty()).ok_or_else(|| {
        KelsonError::Storage(format!(
            "GCS head({full_key}) missing x-goog-generation required for atomic conditional delete"
        ))
    })?;
    match GCS_DELETE_IF_GENERATION_MATCH
        .scope(Some(generation), gcs.delete(&path))
        .await
    {
        Ok(()) => Ok(true),
        Err(OsError::NotFound { .. })
        | Err(OsError::Precondition { .. })
        | Err(OsError::AlreadyExists { .. }) => Ok(false),
        Err(e) => Err(KelsonError::Storage(format!(
            "GCS conditional delete({full_key}) failed: {e}"
        ))),
    }
}

async fn exec_list(
    gcs: &GoogleCloudStorage,
    full_prefix: &str,
    strip_prefix: &str,
) -> Result<Vec<ObjectMeta>> {
    let dir_prefix = if full_prefix.is_empty() {
        None
    } else if full_prefix.ends_with('/') {
        Some(ObjPath::from(full_prefix.trim_end_matches('/')))
    } else {
        full_prefix
            .rsplit_once('/')
            .map(|(dir, _)| ObjPath::from(dir))
    };
    let mut stream = gcs.list(dir_prefix.as_ref());
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        let meta =
            item.map_err(|e| KelsonError::Storage(format!("GCS list({full_prefix}) failed: {e}")))?;
        let full_key = meta.location.to_string();
        if full_key.starts_with(full_prefix) {
            let key = if strip_prefix.is_empty() {
                full_key
            } else {
                full_key
                    .strip_prefix(strip_prefix)
                    .unwrap_or(&full_key)
                    .to_string()
            };
            out.push(ObjectMeta {
                key,
                size: meta.size as usize,
                etag: gcs_cas_token(meta.version, meta.e_tag),
                created_at: meta.last_modified,
            });
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

async fn exec_exists(gcs: &GoogleCloudStorage, full_key: &str) -> Result<bool> {
    let path = ObjPath::from(full_key);
    match gcs.head(&path).await {
        Ok(_) => Ok(true),
        Err(OsError::NotFound { .. }) => Ok(false),
        Err(e) => Err(KelsonError::Storage(format!(
            "GCS head({full_key}) failed: {e}"
        ))),
    }
}

async fn exec_head(
    gcs: &GoogleCloudStorage,
    key: &str,
    full_key: &str,
) -> Result<Option<ObjectMeta>> {
    let path = ObjPath::from(full_key);
    match gcs.head(&path).await {
        Ok(meta) => Ok(Some(ObjectMeta {
            key: key.to_string(),
            size: meta.size as usize,
            etag: gcs_cas_token(meta.version, meta.e_tag),
            created_at: meta.last_modified,
        })),
        Err(OsError::NotFound { .. }) => Ok(None),
        Err(e) => Err(KelsonError::Storage(format!(
            "GCS head({full_key}) failed: {e}"
        ))),
    }
}

impl ObjectStore for GcsObjectStore {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        let len = data.len() as u64;
        let res = self.call(|reply| GcsCmd::Put {
            key: key.to_string(),
            full_key,
            data,
            mode: PutMode::Overwrite,
            reply,
        })?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.bytes_written.fetch_add(len, Ordering::Relaxed);
        Ok(res)
    }

    fn get(&self, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.call(|reply| GcsCmd::Get {
            key: key.to_string(),
            full_key,
            reply,
        })
    }

    fn get_range(&self, key: &str, range: Range<u64>) -> Result<Vec<u8>> {
        validate_key(key)?;
        if range.start > range.end {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid byte range {}..{} for {key}",
                range.start, range.end
            )));
        }
        let full_key = self.scoped_key(key);
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.call(|reply| GcsCmd::GetRange {
            full_key,
            range,
            reply,
        })
    }

    fn get_ranges(&self, key: &str, ranges: &[Range<u64>]) -> Result<Vec<Vec<u8>>> {
        validate_key(key)?;
        for r in ranges {
            if r.start > r.end {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid byte range {}..{} for {key}",
                    r.start, r.end
                )));
            }
        }
        let full_key = self.scoped_key(key);
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.call(|reply| GcsCmd::GetRanges {
            full_key,
            ranges: ranges.to_vec(),
            reply,
        })
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        let len = data.len() as u64;
        let res = self.call(|reply| GcsCmd::Put {
            key: key.to_string(),
            full_key,
            data,
            mode: PutMode::Create,
            reply,
        });
        match res {
            Ok(meta) => {
                self.puts.fetch_add(1, Ordering::Relaxed);
                self.bytes_written.fetch_add(len, Ordering::Relaxed);
                Ok(meta)
            }
            Err(e @ KelsonError::AlreadyExists(_)) | Err(e @ KelsonError::Conflict(_)) => {
                self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    fn put_if_match(&self, key: &str, expected_etag: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        let len = data.len() as u64;
        let res = self.call(|reply| GcsCmd::Put {
            key: key.to_string(),
            full_key,
            data,
            mode: PutMode::Update(UpdateVersion {
                e_tag: Some(expected_etag.to_string()),
                version: Some(expected_etag.to_string()),
            }),
            reply,
        });
        match res {
            Ok(meta) => {
                self.puts.fetch_add(1, Ordering::Relaxed);
                self.bytes_written.fetch_add(len, Ordering::Relaxed);
                Ok(meta)
            }
            Err(e @ KelsonError::Conflict(_)) => {
                self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    fn delete(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        let removed = self.call(|reply| GcsCmd::Delete { full_key, reply })?;
        if removed {
            self.deletes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        validate_prefix(prefix)?;
        let (full_prefix, strip_prefix) = self.scoped_prefix(prefix);
        self.call(|reply| GcsCmd::ListPrefix {
            full_prefix,
            strip_prefix,
            reply,
        })
    }

    fn exists(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        self.call(|reply| GcsCmd::Exists { full_key, reply })
    }

    fn touch_if_stale(&self, key: &str, max_age: Duration) -> Result<bool> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        let Some(meta) = self.call(|reply| GcsCmd::Head {
            key: key.to_string(),
            full_key,
            reply,
        })?
        else {
            return Ok(false);
        };
        if max_age.is_zero() {
            return Ok(false);
        }
        let max_age_chrono = chrono::Duration::from_std(max_age).unwrap_or(chrono::Duration::MAX);
        Ok(chrono::Utc::now().signed_duration_since(meta.created_at) < max_age_chrono)
    }

    fn delete_if_older_than(
        &self,
        key: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool> {
        validate_key(key)?;
        let full_key = self.scoped_key(key);
        let removed = self.call(|reply| GcsCmd::DeleteIfOlderThan {
            full_key,
            cutoff,
            reply,
        })?;
        if removed {
            self.deletes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }

    fn stats(&self) -> StoreStats {
        StoreStats {
            gets: self.gets.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            deletes: self.deletes.load(Ordering::Relaxed),
            cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
            total_bytes_stored: self.bytes_written.load(Ordering::Relaxed),
        }
    }

    fn reset_stats(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
        self.deletes.store(0, Ordering::Relaxed);
        self.cas_conflicts.store(0, Ordering::Relaxed);
        self.bytes_written.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read as IoRead, Write as IoWrite};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parse_gcs_uri_supports_bucket_and_prefix_and_rejects_invalid() {
        assert_eq!(
            parse_gcs_uri("gs://kelson-prod").unwrap(),
            ("kelson-prod".to_string(), None)
        );
        assert_eq!(
            parse_gcs_uri("gs://kelson-prod/").unwrap(),
            ("kelson-prod".to_string(), None)
        );
        assert_eq!(
            parse_gcs_uri("gs://kelson-prod/v2/tenant-a/").unwrap(),
            ("kelson-prod".to_string(), Some("v2/tenant-a".to_string()))
        );
        assert!(parse_gcs_uri("s3://kelson-prod").is_err());
        assert!(parse_gcs_uri("gs://").is_err());
        assert!(parse_gcs_uri("gs://bucket/../escape").is_err());
        assert!(parse_gcs_uri("gs://bad?query=1").is_err());
        assert!(parse_gcs_uri("gs://bad#frag").is_err());
        assert!(parse_gcs_uri("gs://user@evil.com").is_err());
    }

    #[test]
    fn gcs_config_debug_redacts_secrets() {
        let mut cfg = GcsConfig::from_env("my-bucket");
        cfg.service_account_key = Some("{\"private_key\":\"SUPER_SECRET\"}".to_string());
        cfg.bearer_token = Some("ya29.secret-token".to_string());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SUPER_SECRET"));
        assert!(!dbg.contains("ya29.secret-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn gcs_object_store_end_to_end_against_mock_xml_server() {
        // Minimal mock GCS XML API server supporting PUT (with x-goog-if-generation-match),
        // GET (full + Range), HEAD, and conditional DELETE (x-goog-if-generation-match).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let saw_cond_delete_hdr = Arc::new(AtomicBool::new(false));
        let saw_cond_srv = Arc::clone(&saw_cond_delete_hdr);
        let inject_race_on_key = Arc::new(Mutex::new(Option::<String>::None));
        let inject_race_srv = Arc::clone(&inject_race_on_key);

        let server = thread::spawn(move || {
            let mut objects: HashMap<String, (Vec<u8>, u64)> = HashMap::new();
            let mut next_gen = 100u64;
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break None,
                        Ok(n) => {
                            raw.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos + 4);
                            }
                        }
                        Err(_) => break None,
                    }
                };
                let Some(hdr_end) = header_end else {
                    continue;
                };
                let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                let mut lines = hdr_text.lines();
                let req_line = lines.next().unwrap_or("");
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let target = parts[1];
                let mut headers: HashMap<String, String> = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let content_len: usize = headers
                    .get("content-length")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                while raw.len() < hdr_end + content_len {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    }
                }
                let body = raw[hdr_end..hdr_end + content_len].to_vec();
                let path_only = target.split('?').next().unwrap_or(target);
                let key = percent_decode(path_only.trim_start_matches('/'));

                let resp = match method {
                    "PUT" => {
                        let existing_gen = objects.get(&key).map(|(_, g)| *g);
                        let cond_ok = match headers.get("x-goog-if-generation-match") {
                            None => true,
                            Some(v) if v == "0" => existing_gen.is_none(),
                            Some(v) => {
                                existing_gen.map(|g| g.to_string()).as_deref() == Some(v.as_str())
                            }
                        };
                        if !cond_ok {
                            b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        } else {
                            next_gen += 1;
                            let gen_id = next_gen;
                            objects.insert(key.clone(), (body, gen_id));
                            format!(
                                "HTTP/1.1 200 OK\r\nETag: \"etag-{gen_id}\"\r\nx-goog-generation: {gen_id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                            .into_bytes()
                        }
                    }
                    "GET" | "HEAD" => match objects.get(&key).cloned() {
                        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                        Some((data, gen_id)) => {
                            // Simulate a concurrent resurrection immediately after HEAD if configured.
                            if method == "HEAD"
                                && inject_race_srv
                                    .lock()
                                    .unwrap()
                                    .as_deref()
                                    .is_some_and(|suffix| key.ends_with(suffix))
                            {
                                *inject_race_srv.lock().unwrap() = None;
                                next_gen += 1;
                                objects.insert(key.clone(), (data.clone(), next_gen));
                            }
                            if let Some(range_hdr) = headers.get("range")
                                && let Some(spec) = range_hdr.strip_prefix("bytes=")
                                && let Some((s, e)) = spec.split_once('-')
                                && let (Ok(start), Ok(end_incl)) = (s.parse::<usize>(), e.parse::<usize>())
                            {
                                let end = (end_incl + 1).min(data.len());
                                let slice = &data[start..end];
                                let mut r = format!(
                                    "HTTP/1.1 206 Partial Content\r\nETag: \"etag-{gen_id}\"\r\nx-goog-generation: {gen_id}\r\nLast-Modified: Tue, 29 Dec 2026 23:00:00 GMT\r\nContent-Range: bytes {start}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    end - 1,
                                    data.len(),
                                    slice.len()
                                )
                                .into_bytes();
                                if method == "GET" {
                                    r.extend_from_slice(slice);
                                }
                                r
                            } else {
                                let mut r = format!(
                                    "HTTP/1.1 200 OK\r\nETag: \"etag-{gen_id}\"\r\nx-goog-generation: {gen_id}\r\nLast-Modified: Tue, 29 Dec 2026 23:00:00 GMT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                )
                                .into_bytes();
                                if method == "GET" {
                                    r.extend_from_slice(&data);
                                }
                                r
                            }
                        }
                    },
                    "DELETE" => {
                        let existing_gen = objects.get(&key).map(|(_, g)| *g);
                        if let Some(cond_gen) = headers.get("x-goog-if-generation-match") {
                            saw_cond_srv.store(true, Ordering::Release);
                            if existing_gen.map(|g| g.to_string()).as_deref()
                                != Some(cond_gen.as_str())
                            {
                                b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                objects.remove(&key);
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        } else if objects.remove(&key).is_some() {
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        }
                    }
                    _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec(),
                };
                let _ = stream.write_all(&resp);
            }
        });

        let mut cfg = GcsConfig::from_uri("gs://kelson-test-bkt/pref").unwrap();
        cfg.base_url = Some(format!("http://{addr}"));
        cfg.skip_signature = true;
        cfg.allow_http = true;
        cfg.application_credentials_path = None;
        cfg.service_account_path = None;
        cfg.service_account_key = None;
        cfg.bearer_token = None;
        let store = GcsObjectStore::connect(cfg).unwrap();

        // 1. put_if_absent succeeds once, then conflicts.
        let m1 = store
            .put_if_absent("h/vol-1", b"head-v1-payload".to_vec())
            .unwrap();
        assert!(!m1.etag.is_empty());
        assert!(matches!(
            store.put_if_absent("h/vol-1", b"dup".to_vec()),
            Err(KelsonError::AlreadyExists(_))
        ));

        // 2. put_if_match succeeds with matching generation, rejects stale generation.
        let m2 = store
            .put_if_match("h/vol-1", &m1.etag, b"head-v2-payload".to_vec())
            .unwrap();
        assert_ne!(m1.etag, m2.etag);
        assert!(matches!(
            store.put_if_match("h/vol-1", &m1.etag, b"stale".to_vec()),
            Err(KelsonError::Conflict(_))
        ));

        // 3. get + native HTTP Range GET (`get_range` / `get_ranges`).
        let payload: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        store.put("seg/abcd", payload.clone()).unwrap();
        let (got, _) = store.get("seg/abcd").unwrap();
        assert_eq!(got, payload);
        assert_eq!(
            store.get_range("seg/abcd", 64..128).unwrap(),
            payload[64..128]
        );
        let multi = store.get_ranges("seg/abcd", &[10..30, 300..340]).unwrap();
        assert_eq!(multi[0], payload[10..30]);
        assert_eq!(multi[1], payload[300..340]);
        assert!(store.exists("seg/abcd").unwrap());
        assert!(store.delete("seg/abcd").unwrap());
        assert!(!store.exists("seg/abcd").unwrap());

        // 4. Conditional delete_if_older_than sends x-goog-if-generation-match and aborts cleanly
        // if a concurrent writer resurrects the object between HEAD and DELETE.
        store.put("p/race-blob", b"resurrected".to_vec()).unwrap();
        *inject_race_on_key.lock().unwrap() = Some("p/race-blob".to_string());
        let future_cutoff = chrono::Utc::now() + chrono::Duration::days(365);
        assert!(
            !store
                .delete_if_older_than("p/race-blob", future_cutoff)
                .unwrap(),
            "concurrent generation bump must prevent conditional delete"
        );
        assert!(saw_cond_delete_hdr.load(Ordering::Acquire));
        assert!(
            store.exists("p/race-blob").unwrap(),
            "resurrected object must remain intact after 412 precondition failed"
        );
        // Without concurrent bump, conditional delete removes the old object.
        assert!(
            store
                .delete_if_older_than("p/race-blob", future_cutoff)
                .unwrap()
        );
        assert!(!store.exists("p/race-blob").unwrap());

        stop.store(true, Ordering::Release);
        let _ = server.join();
    }

    #[test]
    fn build_gcs_does_not_inherit_ambient_skip_signature_or_service_account_env() {
        // An explicit config with skip_signature=false and invalid/explicit bearer token
        // must build via GoogleCloudStorageBuilder::new() without failing on ambient env vars,
        // and must reject injection bucket names directly in build_gcs.
        let bad_cfg = GcsConfig {
            bucket: "evil@host?x=1".to_string(),
            prefix: None,
            service_account_path: None,
            service_account_key: None,
            application_credentials_path: None,
            base_url: Some("http://127.0.0.1:1".to_string()),
            bearer_token: Some("tok".to_string()),
            skip_signature: false,
            allow_http: true,
            disable_bulk_delete: true,
        };
        assert!(matches!(
            build_gcs(&bad_cfg),
            Err(KelsonError::InvalidArgument(_))
        ));

        // Explicit bearer token + skip_signature=false builds cleanly and preserves Authorization.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let saw_auth = Arc::new(AtomicBool::new(false));
        let saw_auth_srv = Arc::clone(&saw_auth);
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                if req.contains("authorization: bearer explicit-tok") {
                    saw_auth_srv.store(true, Ordering::Release);
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let cfg = GcsConfig {
            bucket: "kelson-auth-test".to_string(),
            prefix: None,
            service_account_path: None,
            service_account_key: None,
            application_credentials_path: None,
            base_url: Some(format!("http://{addr}")),
            bearer_token: Some("explicit-tok".to_string()),
            skip_signature: false,
            allow_http: true,
            disable_bulk_delete: true,
        };
        let store = GcsObjectStore::connect(cfg).unwrap();
        assert!(!store.exists("p/missing").unwrap());
        srv.join().unwrap();
        assert!(
            saw_auth.load(Ordering::Acquire),
            "explicit skip_signature=false must send Authorization header"
        );
    }

    #[test]
    fn gcs_conditional_delete_ignores_disable_bulk_delete_false() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let saw_batch_post = Arc::new(AtomicBool::new(false));
        let saw_batch_post_srv = Arc::clone(&saw_batch_post);
        let saw_gen_match = Arc::new(AtomicBool::new(false));
        let saw_gen_match_srv = Arc::clone(&saw_gen_match);

        let srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = text.lines().next().unwrap_or("");
                let resp = if first_line.starts_with("HEAD ") {
                    b"HTTP/1.1 200 OK\r\nETag: \"e1\"\r\nx-goog-generation: 42\r\nLast-Modified: Tue, 29 Dec 2026 23:00:00 GMT\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
                        .to_vec()
                } else if first_line.starts_with("POST ") {
                    saw_batch_post_srv.store(true, Ordering::Release);
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                } else if first_line.starts_with("DELETE ") {
                    let lower = text.to_ascii_lowercase();
                    if lower.contains("x-goog-if-generation-match: 42") {
                        saw_gen_match_srv.store(true, Ordering::Release);
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    } else {
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                } else {
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = stream.write_all(&resp);
            }
        });

        let cfg = GcsConfig {
            bucket: "kelson-cond-del".to_string(),
            prefix: None,
            service_account_path: None,
            service_account_key: None,
            application_credentials_path: None,
            base_url: Some(format!("http://{addr}")),
            bearer_token: None,
            skip_signature: true,
            allow_http: true,
            disable_bulk_delete: false, // Must be overridden to true internally!
        };
        let store = GcsObjectStore::connect(cfg).unwrap();
        let future_cutoff = chrono::Utc::now() + chrono::Duration::days(365);
        assert!(
            store
                .delete_if_older_than("p/test-blob", future_cutoff)
                .unwrap()
        );
        assert!(
            !saw_batch_post.load(Ordering::Acquire),
            "bulk delete POST must remain disabled even when cfg.disable_bulk_delete=false"
        );
        assert!(
            saw_gen_match.load(Ordering::Acquire),
            "per-object DELETE must carry x-goog-if-generation-match"
        );

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }
}
