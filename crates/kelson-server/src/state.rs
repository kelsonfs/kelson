use crate::auth::SingleKeyAuthProvider;
use crate::extensions::{AppExtensions, AuthPrincipal, AuthProvider, QuotaEnforcer, UsageEvent};
use crate::lease::{InUseGuard, WarmLeaseManager};
use crate::pty::PtySessionRegistry;
use chrono::Utc;
use kelson_api_types::{
    AuditVerifyResponse, BlockGcSummaryDto, GcSweepResponse, ManualAttachmentDto,
};
use kelson_block::{BlockConfig, BlockVolumeEngine};
use kelson_compute::{
    CommitAttachmentResult, ComputeBackend, DockerSandboxBackend, FirecrackerComputeBackend,
    FirecrackerRuntimeConfig, LocalSandboxBackend, RouterComputeBackend,
    prune_workspace_scratch_dir,
};
use kelson_core::{
    Actor, AttachmentId, BranchName, CacheConfig, CachedObjectStore, ComputeSpec, GcsConfig,
    GcsObjectStore, KelsonError, LocalFsObjectStore, ObjectStore, Result, S3Config, S3ObjectStore,
    SessionId, SubtreeClass, SubtreePolicy, VersionId, WorkspaceId,
};
use kelson_fs::{BranchRef, PostgresHeadStore, WorkspaceStore};
use kelson_tx::TxStore;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

const MAX_METRIC_SAMPLES: usize = 2048;
const MAX_WATCH_HISTORY: usize = 2048;
const MAX_WATCH_EVICTED_KEYS: usize = 4096;
const MAX_PREVIEW_SESSIONS_GLOBAL: usize = 1024;
const MAX_PREVIEW_SESSIONS_PER_OWNER: usize = 32;
const MAX_PREVIEW_EXCHANGE_TOKENS_GLOBAL: usize = 1024;
const MAX_PREVIEW_EXCHANGE_TOKENS_PER_OWNER: usize = 32;
const MAX_PTY_TICKETS_GLOBAL: usize = 1024;
const MAX_PTY_TICKETS_PER_OWNER: usize = 32;
pub const DEFAULT_MANUAL_ATTACH_TTL_SEC: u64 = 3600;
pub const PREVIEW_SESSION_TTL: Duration = Duration::from_secs(30 * 60);
pub const PREVIEW_EXCHANGE_TTL: Duration = Duration::from_secs(60);
pub const PTY_TICKET_TTL: Duration = Duration::from_secs(60);

/// Returns a stable tenant/principal partition key so one tenant cannot evict or starve
/// another tenant's sessions, tickets, PTYs, or background process slots.
pub fn owner_partition_key(principal: &AuthPrincipal) -> String {
    principal
        .scope_owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&principal.subject)
        .to_string()
}

fn evict_for_owner_capacity<V>(
    map: &mut HashMap<String, V>,
    owner: &str,
    per_owner_cap: usize,
    global_cap: usize,
    get_owner: impl Fn(&V) -> &str,
    get_expiry: impl Fn(&V) -> Instant,
) {
    let owner_count = map.values().filter(|v| get_owner(v) == owner).count();
    if owner_count >= per_owner_cap {
        if let Some(oldest) = map
            .iter()
            .filter(|(_, v)| get_owner(v) == owner)
            .min_by_key(|(_, v)| get_expiry(v))
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        return;
    }
    if map.len() >= global_cap {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for v in map.values() {
            *counts.entry(get_owner(v)).or_insert(0) += 1;
        }
        let victim_owner = counts
            .into_iter()
            .max_by_key(|(o, cnt)| (*cnt, *o == owner))
            .map(|(o, _)| o.to_string());
        if let Some(vo) = victim_owner
            && let Some(oldest) = map
                .iter()
                .filter(|(_, v)| get_owner(v) == vo)
                .min_by_key(|(_, v)| get_expiry(v))
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchEvent {
    pub workspace_id: String,
    pub branch: String,
    pub head: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

pub struct PreviewSessionEntry {
    pub proc_id: String,
    pub port: u16,
    pub owner: String,
    pub scope_owner: Option<String>,
    pub expires_at: Instant,
}

pub struct PreviewExchangeEntry {
    pub proc_id: String,
    pub workspace_id: WorkspaceId,
    pub port: u16,
    pub owner: String,
    pub scope_owner: Option<String>,
    pub expires_at: Instant,
}

pub struct PtyTicketEntry {
    pub workspace_id: Option<WorkspaceId>,
    pub branch: Option<BranchName>,
    pub principal: AuthPrincipal,
    pub owner: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyTicketError {
    InvalidOrExpired,
    ScopeMismatch(String),
}

pub struct ActivePtyEntry {
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub cancel: CancellationToken,
}

pub struct ActivePtyGuard {
    id: String,
    map: Arc<Mutex<HashMap<String, ActivePtyEntry>>>,
}

impl Drop for ActivePtyGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.map.lock() {
            m.remove(&self.id);
        }
    }
}

#[derive(Clone, Default)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub pg_url: Option<String>,
    pub pg_pool_size: Option<usize>,
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: Option<String>,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    pub s3_session_token: Option<String>,
    pub s3_cache_dir: Option<PathBuf>,
    pub s3_cache_mb: Option<usize>,
    pub warm_lease_ms: Option<u64>,
    pub compute_backend: Option<String>,
    pub docker_image: Option<String>,
    pub fc_bin: Option<PathBuf>,
    pub fc_kernel: Option<PathBuf>,
    pub fc_rootfs: Option<PathBuf>,
    pub ublkd_bin: Option<PathBuf>,
    pub fc_slots: Option<usize>,
    pub fc_vcpu_count: Option<u32>,
    pub fc_mem_mib: Option<u32>,
    pub fc_vol_size_mb: Option<u64>,
    pub fc_work_dir: Option<PathBuf>,
    pub fc_prefetch_bytes: Option<usize>,
    pub fc_max_dirty_bytes: Option<u64>,
    pub fc_jailer_bin: Option<PathBuf>,
    pub fc_jailer_uid: Option<u32>,
    pub fc_jailer_gid: Option<u32>,
    pub fc_jailer_chroot_base: Option<PathBuf>,
    pub egress_idle_timeout_sec: Option<u64>,
    pub egress_max_tunnel_sec: Option<u64>,
    pub api_key: Option<String>,
    pub allow_insecure_no_auth: bool,
    pub manual_attach_ttl_sec: Option<u64>,
    pub preview_domain: Option<String>,
    pub trusted_proxies: Vec<String>,
}

impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |opt: &Option<String>| opt.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("AppConfig")
            .field("data_dir", &self.data_dir)
            .field("pg_url", &redact(&self.pg_url))
            .field("pg_pool_size", &self.pg_pool_size)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_bucket", &self.s3_bucket)
            .field("s3_region", &self.s3_region)
            .field("s3_access_key", &redact(&self.s3_access_key))
            .field("s3_secret_key", &redact(&self.s3_secret_key))
            .field("s3_session_token", &redact(&self.s3_session_token))
            .field("s3_cache_dir", &self.s3_cache_dir)
            .field("s3_cache_mb", &self.s3_cache_mb)
            .field("warm_lease_ms", &self.warm_lease_ms)
            .field("compute_backend", &self.compute_backend)
            .field("docker_image", &self.docker_image)
            .field("fc_bin", &self.fc_bin)
            .field("fc_kernel", &self.fc_kernel)
            .field("fc_rootfs", &self.fc_rootfs)
            .field("ublkd_bin", &self.ublkd_bin)
            .field("fc_slots", &self.fc_slots)
            .field("fc_vcpu_count", &self.fc_vcpu_count)
            .field("fc_mem_mib", &self.fc_mem_mib)
            .field("fc_vol_size_mb", &self.fc_vol_size_mb)
            .field("fc_work_dir", &self.fc_work_dir)
            .field("fc_prefetch_bytes", &self.fc_prefetch_bytes)
            .field("fc_max_dirty_bytes", &self.fc_max_dirty_bytes)
            .field("fc_jailer_bin", &self.fc_jailer_bin)
            .field("fc_jailer_uid", &self.fc_jailer_uid)
            .field("fc_jailer_gid", &self.fc_jailer_gid)
            .field("fc_jailer_chroot_base", &self.fc_jailer_chroot_base)
            .field("egress_idle_timeout_sec", &self.egress_idle_timeout_sec)
            .field("egress_max_tunnel_sec", &self.egress_max_tunnel_sec)
            .field("api_key", &redact(&self.api_key))
            .field("allow_insecure_no_auth", &self.allow_insecure_no_auth)
            .field("manual_attach_ttl_sec", &self.manual_attach_ttl_sec)
            .field("preview_domain", &self.preview_domain)
            .field("trusted_proxies", &self.trusted_proxies)
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct SloMetrics {
    offline_ops: AtomicU64,
    compute_execs: AtomicU64,
    warm_lease_hits: AtomicU64,
    warm_lease_misses: AtomicU64,
    warm_lease_evictions: AtomicU64,
    http_requests: AtomicU64,
    http_errors_4xx: AtomicU64,
    http_errors_5xx: AtomicU64,
    auth_failures: AtomicU64,
    rate_limited: AtomicU64,
    workspace_writes: AtomicU64,
    workspace_commits: AtomicU64,
    gc_runs: AtomicU64,
    gc_bytes_reclaimed: AtomicU64,
    attach_samples_ms: Mutex<VecDeque<f64>>,
    handoff_h1_samples_ms: Mutex<VecDeque<f64>>,
    handoff_h2_samples_ms: Mutex<VecDeque<f64>>,
}

#[derive(Debug, Serialize)]
pub struct SloSnapshot {
    pub offline_ops: u64,
    pub compute_execs: u64,
    pub read_without_vm_ratio: f64,
    pub attach_p50_ms: f64,
    pub attach_p99_ms: f64,
    pub handoff_h1_p50_ms: f64,
    pub handoff_h2_p50_ms: f64,
    pub warm_lease_hits: u64,
    pub warm_lease_misses: u64,
    pub warm_lease_evictions: u64,
    pub active_warm_leases: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtendedMetricsSnapshot {
    pub http_requests: u64,
    pub http_errors_4xx: u64,
    pub http_errors_5xx: u64,
    pub auth_failures: u64,
    pub rate_limited: u64,
    pub workspace_writes: u64,
    pub workspace_commits: u64,
    pub gc_runs: u64,
    pub gc_bytes_reclaimed: u64,
}

fn push_sample(q: &mut VecDeque<f64>, val: f64) {
    if q.len() >= MAX_METRIC_SAMPLES {
        q.pop_front();
    }
    q.push_back(val);
}

fn percentile(samples: &[f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted[idx]
}

impl SloMetrics {
    pub fn record_offline_op(&self) {
        self.offline_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_compute_exec(&self) {
        self.compute_execs.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_warm_lease_hit(&self) {
        self.warm_lease_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_warm_lease_miss(&self) {
        self.warm_lease_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_warm_lease_eviction(&self) {
        self.warm_lease_evictions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_http_request(&self, status: u16) {
        self.http_requests.fetch_add(1, Ordering::Relaxed);
        if (400..500).contains(&status) {
            self.http_errors_4xx.fetch_add(1, Ordering::Relaxed);
        } else if status >= 500 {
            self.http_errors_5xx.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_workspace_write(&self) {
        self.workspace_writes.fetch_add(1, Ordering::Relaxed);
        self.workspace_commits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_workspace_commit(&self) {
        self.workspace_commits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_gc_run(&self, bytes_reclaimed: u64) {
        self.gc_runs.fetch_add(1, Ordering::Relaxed);
        self.gc_bytes_reclaimed
            .fetch_add(bytes_reclaimed, Ordering::Relaxed);
    }

    pub fn record_attach(&self, ms: f64) {
        if let Ok(mut v) = self.attach_samples_ms.lock() {
            push_sample(&mut v, ms);
        }
    }

    pub fn record_handoff(&self, h1_ms: f64, h2_ms: f64) {
        if let Ok(mut v) = self.handoff_h1_samples_ms.lock() {
            push_sample(&mut v, h1_ms);
        }
        if let Ok(mut v) = self.handoff_h2_samples_ms.lock() {
            push_sample(&mut v, h2_ms);
        }
    }

    pub fn extended_snapshot(&self) -> ExtendedMetricsSnapshot {
        ExtendedMetricsSnapshot {
            http_requests: self.http_requests.load(Ordering::Relaxed),
            http_errors_4xx: self.http_errors_4xx.load(Ordering::Relaxed),
            http_errors_5xx: self.http_errors_5xx.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            workspace_writes: self.workspace_writes.load(Ordering::Relaxed),
            workspace_commits: self.workspace_commits.load(Ordering::Relaxed),
            gc_runs: self.gc_runs.load(Ordering::Relaxed),
            gc_bytes_reclaimed: self.gc_bytes_reclaimed.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot(&self, active_warm_leases: usize) -> SloSnapshot {
        let offline = self.offline_ops.load(Ordering::Relaxed);
        let compute = self.compute_execs.load(Ordering::Relaxed);
        let total = offline + compute;
        let ratio = if total == 0 {
            1.0
        } else {
            offline as f64 / total as f64
        };
        let attach: Vec<f64> = self
            .attach_samples_ms
            .lock()
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default();
        let h1: Vec<f64> = self
            .handoff_h1_samples_ms
            .lock()
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default();
        let h2: Vec<f64> = self
            .handoff_h2_samples_ms
            .lock()
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default();

        SloSnapshot {
            offline_ops: offline,
            compute_execs: compute,
            read_without_vm_ratio: ratio,
            attach_p50_ms: percentile(&attach, 0.50),
            attach_p99_ms: percentile(&attach, 0.99),
            handoff_h1_p50_ms: percentile(&h1, 0.50),
            handoff_h2_p50_ms: percentile(&h2, 0.50),
            warm_lease_hits: self.warm_lease_hits.load(Ordering::Relaxed),
            warm_lease_misses: self.warm_lease_misses.load(Ordering::Relaxed),
            warm_lease_evictions: self.warm_lease_evictions.load(Ordering::Relaxed),
            active_warm_leases,
        }
    }
}

pub struct ManualAttachmentGuard {
    pub guard: InUseGuard,
    pub workspace_id: WorkspaceId,
    pub branch: BranchName,
    pub owner: Option<String>,
    pub spec: Option<ComputeSpec>,
    pub last_used: Instant,
    pub ttl: Duration,
}

#[derive(Clone)]
pub struct AppState {
    pub data_dir: PathBuf,
    pub api_key: Option<String>,
    pub auth_provider: Arc<dyn AuthProvider>,
    pub quota_enforcer: Option<Arc<dyn QuotaEnforcer>>,
    pub preview_domain: Option<String>,
    pub trusted_proxies: Vec<String>,
    pub manual_attach_ttl: Duration,
    pub bound_port: Arc<AtomicU16>,
    pub object_store: Arc<dyn ObjectStore>,
    pub object_store_kind: &'static str,
    pub s3_cache: Option<Arc<CachedObjectStore>>,
    pub ws_store: WorkspaceStore,
    pub block_engine: BlockVolumeEngine,
    pub tx_store: Arc<TxStore>,
    pub compute: Arc<dyn ComputeBackend>,
    pub leases: Arc<WarmLeaseManager>,
    pub processes: Arc<crate::process::ProcessManager>,
    pub manual_guards: Arc<Mutex<HashMap<AttachmentId, ManualAttachmentGuard>>>,
    pub preview_sessions: Arc<Mutex<HashMap<String, PreviewSessionEntry>>>,
    pub preview_exchange_tokens: Arc<Mutex<HashMap<String, PreviewExchangeEntry>>>,
    pub pty_tickets: Arc<Mutex<HashMap<String, PtyTicketEntry>>>,
    pub active_ptys: Arc<Mutex<HashMap<String, ActivePtyEntry>>>,
    pub pty_sessions: Arc<PtySessionRegistry>,
    pub watch_tx: broadcast::Sender<WatchEvent>,
    pub watch_history: Arc<Mutex<VecDeque<WatchEvent>>>,
    pub watch_evicted_max_gen: Arc<Mutex<HashMap<(String, String), u64>>>,
    pub watch_evicted_overflow: Arc<AtomicBool>,
    pub bg_cancel: CancellationToken,
    pub metrics: Arc<SloMetrics>,
    pub receipts: Arc<crate::receipt::ReceiptStore>,
    pub extra_prometheus_metrics: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

struct OpenedStores {
    object_store: Arc<dyn ObjectStore>,
    object_store_kind: &'static str,
    s3_cache: Option<Arc<CachedObjectStore>>,
    ws_store: WorkspaceStore,
    block_engine: BlockVolumeEngine,
    tx_store: Arc<TxStore>,
}

impl AppState {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_config(AppConfig {
            data_dir: data_dir.as_ref().to_path_buf(),
            ..Default::default()
        })
    }

    fn open_stores(
        cfg: &AppConfig,
        tx_store_override: Option<Arc<TxStore>>,
    ) -> Result<OpenedStores> {
        std::fs::create_dir_all(&cfg.data_dir)?;
        let s3_endpoint = cfg.s3_endpoint.clone().filter(|s| !s.trim().is_empty());
        let s3_bucket = cfg.s3_bucket.clone().filter(|s| !s.trim().is_empty());
        let gcs_uri = s3_bucket
            .as_deref()
            .filter(|s| s.trim().starts_with("gs://"))
            .map(str::to_string)
            .or_else(|| {
                s3_endpoint
                    .as_deref()
                    .filter(|s| s.trim().starts_with("gs://"))
                    .map(str::to_string)
            })
            .or_else(|| {
                std::env::var("KELSON_STORE_URI")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| v.starts_with("gs://"))
            })
            .or_else(|| {
                std::env::var("KELSON_GCS_BUCKET")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        if v.starts_with("gs://") {
                            v
                        } else {
                            format!("gs://{v}")
                        }
                    })
            });

        let (object_store, object_store_kind, s3_cache): (
            Arc<dyn ObjectStore>,
            &'static str,
            Option<Arc<CachedObjectStore>>,
        ) = if let Some(uri) = gcs_uri {
            let mut gcs_cfg = GcsConfig::from_uri(&uri)?;
            if let Some(ep) = s3_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
            {
                gcs_cfg.base_url = Some(ep.to_string());
                gcs_cfg.allow_http = ep.starts_with("http://");
            }
            let gcs: Arc<dyn ObjectStore> = Arc::new(GcsObjectStore::connect(gcs_cfg)?);
            let cache_mb = cfg.s3_cache_mb.unwrap_or(64);
            if cache_mb > 0 {
                let disk_dir = cfg
                    .s3_cache_dir
                    .clone()
                    .unwrap_or_else(|| cfg.data_dir.join("gcs-cache"));
                let cached = Arc::new(CachedObjectStore::new(
                    gcs,
                    CacheConfig {
                        disk_dir: Some(disk_dir),
                        max_mem_bytes: cache_mb * 1024 * 1024,
                        max_disk_bytes: 512 * 1024 * 1024,
                    },
                )?);
                (cached.clone(), "gcs", Some(cached))
            } else {
                (gcs, "gcs", None)
            }
        } else if s3_endpoint.is_some() || s3_bucket.is_some() {
            let bucket = s3_bucket.unwrap_or_else(|| "kelson-dev".to_string());
            let region = cfg
                .s3_region
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_default();
            let mut opts =
                S3Config::from_env_or_imds(s3_endpoint.unwrap_or_default(), bucket, region);
            opts.access_key = cfg.s3_access_key.clone().filter(|s| !s.trim().is_empty());
            opts.secret_key = cfg.s3_secret_key.clone().filter(|s| !s.trim().is_empty());
            opts.session_token = cfg
                .s3_session_token
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("KELSON_S3_SESSION_TOKEN")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                });
            let s3 = Arc::new(
                S3ObjectStore::connect_with_options(opts).map_err(|e| match e {
                    KelsonError::Storage(msg) if msg.contains("no S3 credentials found") => {
                        KelsonError::InvalidArgument(msg)
                    }
                    other => other,
                })?,
            );
            let cache_mb = cfg.s3_cache_mb.unwrap_or(64);
            if cache_mb > 0 {
                let disk_dir = cfg
                    .s3_cache_dir
                    .clone()
                    .unwrap_or_else(|| cfg.data_dir.join("s3-cache"));
                let cached = Arc::new(CachedObjectStore::new(
                    s3,
                    CacheConfig {
                        disk_dir: Some(disk_dir),
                        max_mem_bytes: cache_mb * 1024 * 1024,
                        max_disk_bytes: 512 * 1024 * 1024,
                    },
                )?);
                (cached.clone(), "s3", Some(cached))
            } else {
                (s3, "s3", None)
            }
        } else {
            (
                Arc::new(LocalFsObjectStore::open(cfg.data_dir.join("objects"))?),
                "local_fs",
                None,
            )
        };

        let pg_url = cfg.pg_url.clone().filter(|s| !s.trim().is_empty());
        let ws_store = if let Some(ref url) = pg_url {
            let pg_heads = PostgresHeadStore::connect(url.clone(), cfg.pg_pool_size.unwrap_or(8))?;
            WorkspaceStore::with_head_store(Arc::clone(&object_store), Arc::new(pg_heads))
        } else {
            WorkspaceStore::new(Arc::clone(&object_store))
        };

        let block_engine =
            BlockVolumeEngine::new(Arc::clone(&object_store), BlockConfig::default());
        let tx_store = match tx_store_override {
            Some(tx) => tx,
            None => Arc::new(TxStore::open(cfg.data_dir.join("tx.db"))?),
        };
        Ok(OpenedStores {
            object_store,
            object_store_kind,
            s3_cache,
            ws_store,
            block_engine,
            tx_store,
        })
    }

    fn assemble(
        cfg: &AppConfig,
        stores: OpenedStores,
        compute: Arc<dyn ComputeBackend>,
        warm_lease_ms: u64,
        max_leases: usize,
        ext: AppExtensions,
    ) -> Result<Self> {
        for sink in &ext.audit_sinks {
            stores.tx_store.add_audit_sink(Arc::clone(sink));
        }
        if let Some(ref hook) = ext.egress_hook {
            compute.set_egress_hook(Some(Arc::clone(hook)));
        }
        let has_custom_auth_provider = ext.auth_provider.is_some();
        let auth_provider: Arc<dyn AuthProvider> = ext
            .auth_provider
            .unwrap_or_else(|| Arc::new(SingleKeyAuthProvider::new(cfg.api_key.clone())));
        let metrics = Arc::new(SloMetrics::default());
        let m_ev = Arc::clone(&metrics);
        let leases = Arc::new(WarmLeaseManager::new(
            Arc::clone(&compute),
            Duration::from_millis(warm_lease_ms),
            max_leases,
            Some(Arc::new(move || m_ev.record_warm_lease_eviction())),
        ));
        let (watch_tx, _) = broadcast::channel(1024);
        let manual_attach_ttl = Duration::from_secs(
            cfg.manual_attach_ttl_sec
                .unwrap_or(DEFAULT_MANUAL_ATTACH_TTL_SEC),
        );
        let receipts = Arc::new(crate::receipt::ReceiptStore::open(&cfg.data_dir)?);
        Ok(Self {
            data_dir: cfg.data_dir.clone(),
            api_key: if has_custom_auth_provider {
                None
            } else {
                cfg.api_key.clone().filter(|s| !s.is_empty())
            },
            auth_provider,
            quota_enforcer: ext.quota_enforcer,
            preview_domain: cfg
                .preview_domain
                .clone()
                .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
            trusted_proxies: cfg
                .trusted_proxies
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            manual_attach_ttl,
            bound_port: Arc::new(AtomicU16::new(0)),
            object_store: stores.object_store,
            object_store_kind: stores.object_store_kind,
            s3_cache: stores.s3_cache,
            ws_store: stores.ws_store,
            block_engine: stores.block_engine,
            tx_store: stores.tx_store,
            compute,
            leases,
            processes: Arc::new(crate::process::ProcessManager::try_new()?),
            manual_guards: Arc::new(Mutex::new(HashMap::new())),
            preview_sessions: Arc::new(Mutex::new(HashMap::new())),
            preview_exchange_tokens: Arc::new(Mutex::new(HashMap::new())),
            pty_tickets: Arc::new(Mutex::new(HashMap::new())),
            active_ptys: Arc::new(Mutex::new(HashMap::new())),
            pty_sessions: Arc::new(PtySessionRegistry::new()),
            watch_tx,
            watch_history: Arc::new(Mutex::new(VecDeque::new())),
            watch_evicted_max_gen: Arc::new(Mutex::new(HashMap::new())),
            watch_evicted_overflow: Arc::new(AtomicBool::new(false)),
            bg_cancel: CancellationToken::new(),
            metrics,
            receipts,
            extra_prometheus_metrics: ext.extra_prometheus_metrics,
        })
    }

    pub fn auth_enabled(&self) -> bool {
        self.auth_provider.auth_enabled()
    }

    pub fn tx_store_backend(&self) -> &'static str {
        self.tx_store.backend_name()
    }

    pub fn set_bound_port(&self, port: u16) {
        self.bound_port.store(port, Ordering::Relaxed);
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port.load(Ordering::Relaxed)
    }

    pub fn active_manual_attachments_count(&self) -> usize {
        self.manual_guards.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn active_ptys_count(&self) -> usize {
        let ephemeral = self.active_ptys.lock().map(|m| m.len()).unwrap_or(0);
        ephemeral.saturating_add(self.pty_sessions.active_count())
    }

    /// Best-effort non-panicking audit log helper for HTTP, MCP, and background tasks.
    pub fn record_audit_best_effort(
        &self,
        event_type: &str,
        actor: Actor,
        session_id: Option<&SessionId>,
        workspace_id: Option<&WorkspaceId>,
        payload: serde_json::Value,
    ) {
        let tx = Arc::clone(&self.tx_store);
        let et = event_type.to_string();
        let sid = session_id.cloned();
        let ws = workspace_id.cloned();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                if let Err(e) =
                    tx.append_audit_event(&et, actor, sid.as_ref(), ws.as_ref(), payload)
                {
                    tracing::warn!(event_type = %et, error = %e, "failed to append audit event");
                }
            });
        } else if let Err(e) = tx.append_audit_event(&et, actor, sid.as_ref(), ws.as_ref(), payload)
        {
            tracing::warn!(event_type = %et, error = %e, "failed to append audit event");
        }
    }

    /// Verifies the full append-only BLAKE3 audit hash chain and returns a structured report.
    pub fn verify_audit_report(&self) -> AuditVerifyResponse {
        match self.tx_store.verify_audit_chain() {
            Ok(count) => {
                let last_hash = self
                    .tx_store
                    .list_audit_page(None, None, 1)
                    .ok()
                    .and_then(|mut rows| rows.pop())
                    .map(|r| r.entry_hash);
                AuditVerifyResponse {
                    valid: true,
                    count,
                    last_hash,
                    error: None,
                }
            }
            Err(e) => AuditVerifyResponse {
                valid: false,
                count: 0,
                last_hash: None,
                error: Some(e.to_string()),
            },
        }
    }

    /// Runs workspace object GC and (when block volume objects exist) block volume GC synchronously
    /// using `kelson_fs`'s default safety grace period (`DEFAULT_GC_GRACE_PERIOD`).
    pub fn run_gc_sync(&self) -> Result<GcSweepResponse> {
        self.run_gc_sync_with_grace(kelson_fs::DEFAULT_GC_GRACE_PERIOD)
    }

    /// Runs workspace object GC and block volume GC synchronously with an explicit object age
    /// `grace` window (use `Duration::ZERO` only when no concurrent writers exist, e.g. in tests).
    pub fn run_gc_sync_with_grace(&self, grace: Duration) -> Result<GcSweepResponse> {
        let fs_rep = self.ws_store.gc_sweep_with_grace(grace)?;
        let has_block_objects = !self.object_store.list_prefix("h/")?.is_empty()
            || !self.object_store.list_prefix("m/")?.is_empty()
            || !self.object_store.list_prefix("bp/")?.is_empty();
        let block_gc = if has_block_objects {
            let block_grace =
                chrono::Duration::from_std(grace).unwrap_or_else(|_| chrono::Duration::minutes(5));
            let b_rep = self.block_engine.gc_sweep(&[], block_grace, Utc::now())?;
            Some(BlockGcSummaryDto {
                live_packs_kept: b_rep.live_packs_kept,
                grace_period_kept: b_rep.grace_period_kept,
                deleted_packs: b_rep.deleted_packs,
                deleted_manifests: b_rep.deleted_manifests,
                reclaimed_bytes: b_rep.reclaimed_bytes,
            })
        } else {
            None
        };
        let total_reclaimed = fs_rep
            .bytes_reclaimed
            .saturating_add(block_gc.as_ref().map(|b| b.reclaimed_bytes).unwrap_or(0));
        self.metrics.record_gc_run(total_reclaimed);
        Ok(GcSweepResponse {
            commits_kept: fs_rep.commits_kept,
            trees_deleted: fs_rep.trees_deleted,
            blobs_deleted: fs_rep.blobs_deleted,
            bytes_reclaimed: total_reclaimed,
            block_gc,
        })
    }

    /// Runs storage GC off Tokio worker threads and appends an audit event.
    pub async fn run_gc(&self, actor: Actor, subject: &str) -> Result<GcSweepResponse> {
        let state = self.clone();
        let report = tokio::task::spawn_blocking(move || state.run_gc_sync())
            .await
            .map_err(|e| KelsonError::Internal(format!("gc task join failed: {e}")))??;
        self.record_audit_best_effort(
            "admin.gc",
            actor,
            None,
            None,
            serde_json::json!({
                "subject": subject,
                "commits_kept": report.commits_kept,
                "trees_deleted": report.trees_deleted,
                "blobs_deleted": report.blobs_deleted,
                "bytes_reclaimed": report.bytes_reclaimed,
                "block_gc": report.block_gc,
            }),
        );
        Ok(report)
    }

    /// Computes sorted relative file paths that changed between two commits in a workspace.
    pub fn changed_files_between(
        &self,
        ws: &WorkspaceId,
        pre_commit: &VersionId,
        post_commit: &VersionId,
    ) -> Vec<String> {
        if pre_commit == post_commit {
            return Vec::new();
        }
        let Ok(pre_tree) = self.ws_store.load_tree_at(ws, pre_commit) else {
            return Vec::new();
        };
        let Ok(post_tree) = self.ws_store.load_tree_at(ws, post_commit) else {
            return Vec::new();
        };
        let mut changed = Vec::new();
        for (path, post_entry) in &post_tree.files {
            match pre_tree.files.get(path) {
                Some(pre_entry) if pre_entry == post_entry => {}
                _ => changed.push(path.clone()),
            }
        }
        for path in pre_tree.files.keys() {
            if !post_tree.files.contains_key(path) {
                changed.push(path.clone());
            }
        }
        changed.sort();
        changed.dedup();
        changed
    }

    /// Signs and stores a verifiable Ed25519+BLAKE3 execution receipt in `self.receipts`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_exec_receipt(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        pre_commit: &VersionId,
        post_commit: &VersionId,
        command_blake3: String,
        exit_code: i32,
        changed_files: Vec<String>,
        egress_audit_root: Option<String>,
        egress_blocked_count: u64,
    ) -> Result<crate::receipt::SignedExecutionReceipt> {
        let receipt = crate::receipt::ExecutionReceiptV1 {
            receipt_id: crate::receipt::ExecutionReceiptV1::generate_receipt_id(),
            schema_version: crate::receipt::RECEIPT_SCHEMA_VERSION.to_string(),
            timestamp_utc: Utc::now().to_rfc3339(),
            workspace_id: ws.0.clone(),
            branch: branch.0.clone(),
            pre_commit_id: pre_commit.0.clone(),
            post_commit_id: post_commit.0.clone(),
            pre_volume_manifest: None,
            post_volume_manifest: None,
            command_blake3,
            exit_code,
            changed_files,
            egress_audit_root,
            egress_blocked_count,
            backend: self.compute.backend_name().to_string(),
        };
        self.receipts.issue_and_store(receipt)
    }

    pub fn has_quota_enforcer(&self) -> bool {
        self.quota_enforcer.is_some()
    }

    pub fn check_rate_limit(&self, subject: &str, client_ip: &str) -> std::result::Result<(), u64> {
        match self.quota_enforcer {
            Some(ref enforcer) => enforcer.check_rate_limit(subject, client_ip),
            None => Ok(()),
        }
    }

    pub fn check_workspace_count_quota(&self) -> Result<()> {
        self.check_workspace_count_quota_for("anonymous")
    }

    pub fn check_workspace_count_quota_for(&self, subject: &str) -> Result<()> {
        let Some(ref enforcer) = self.quota_enforcer else {
            return Ok(());
        };
        let count = self.ws_store.list_workspaces()?.len();
        enforcer
            .check_workspace_create_for(subject, count)
            .map_err(|msg| {
                let formatted = if msg.contains("quota_exceeded") {
                    msg
                } else {
                    format!("quota_exceeded: {msg}")
                };
                KelsonError::InvalidArgument(formatted)
            })
    }

    pub fn check_workspace_count_quota_for_additional(&self, additional: usize) -> Result<()> {
        self.check_workspace_count_quota_for_additional_subject("anonymous", additional)
    }

    pub fn check_workspace_count_quota_for_additional_subject(
        &self,
        subject: &str,
        additional: usize,
    ) -> Result<()> {
        if additional == 0 {
            return Ok(());
        }
        let Some(ref enforcer) = self.quota_enforcer else {
            return Ok(());
        };
        let count = self.ws_store.list_workspaces()?.len();
        let projected_index = count.saturating_add(additional.saturating_sub(1));
        enforcer
            .check_workspace_create_for(subject, projected_index)
            .map_err(|msg| {
                let formatted = if msg.contains("quota_exceeded") {
                    msg
                } else {
                    format!("quota_exceeded: {msg}")
                };
                KelsonError::InvalidArgument(formatted)
            })
    }

    pub fn check_workspace_bytes_projected(&self, ws_id: &str, projected_bytes: u64) -> Result<()> {
        self.check_workspace_bytes_projected_for("anonymous", ws_id, projected_bytes)
    }

    pub fn check_workspace_bytes_projected_for(
        &self,
        subject: &str,
        ws_id: &str,
        projected_bytes: u64,
    ) -> Result<()> {
        let Some(ref enforcer) = self.quota_enforcer else {
            return Ok(());
        };
        enforcer
            .check_workspace_bytes_for(subject, ws_id, projected_bytes)
            .map_err(|msg| {
                let formatted = if msg.contains("quota_exceeded") {
                    msg
                } else {
                    format!("quota_exceeded: {msg}")
                };
                KelsonError::InvalidArgument(formatted)
            })
    }

    pub fn check_workspace_bytes_quota(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        additional_bytes: u64,
    ) -> Result<()> {
        self.check_workspace_bytes_quota_for("anonymous", ws, branch, additional_bytes)
    }

    pub fn check_workspace_bytes_quota_for(
        &self,
        subject: &str,
        ws: &WorkspaceId,
        branch: &BranchName,
        additional_bytes: u64,
    ) -> Result<()> {
        if self.quota_enforcer.is_none() {
            return Ok(());
        }
        let head = self.ws_store.head(ws, branch)?;
        let tree = self.ws_store.load_tree_at(ws, &head)?;
        let current_bytes: u64 = tree.files.values().map(|e| e.size).sum();
        let projected = current_bytes.saturating_add(additional_bytes);
        self.check_workspace_bytes_projected_for(subject, ws.as_str(), projected)
    }

    pub fn check_concurrent_vms_quota(&self, subject: &str) -> Result<()> {
        let Some(ref enforcer) = self.quota_enforcer else {
            return Ok(());
        };
        let current_active = self.leases.active_count();
        enforcer
            .check_concurrent_vms_for(subject, current_active)
            .map_err(|msg| {
                let formatted = if msg.contains("concurrent_vm_limit_exceeded") {
                    msg
                } else {
                    format!("concurrent_vm_limit_exceeded: {msg}")
                };
                KelsonError::InvalidArgument(formatted)
            })
    }

    /// Atomically verifies concurrent VM quota and reserves an active compute slot under the
    /// lease pool lock so parallel attach/exec/process/PTY requests cannot TOCTOU-race past caps.
    pub async fn prepare_cold_attach_checked(
        &self,
        subject: &str,
        target: Option<(&WorkspaceId, &BranchName)>,
    ) -> Result<InUseGuard> {
        let enforcer = self.quota_enforcer.clone();
        let sub = subject.to_string();
        self.leases
            .prepare_for_cold_attach_checked(target, move |current_active| {
                if let Some(ref e) = enforcer {
                    e.check_concurrent_vms_for(&sub, current_active)
                } else {
                    Ok(())
                }
            })
            .await
    }

    /// Pre-checks projected workspace byte quota (scanning local workdir when available) and
    /// verifies the committed tree size atomically (rolling back the branch head on violation).
    pub async fn commit_staged_checked(
        &self,
        subject: &str,
        ws: &WorkspaceId,
        branch: &BranchName,
        att_id: &AttachmentId,
        message: &str,
    ) -> Result<CommitAttachmentResult> {
        let prev_head = self
            .precheck_staged_commit_quota(subject, ws, branch, att_id)
            .await?;
        let cr = self.compute.commit_staged(att_id, message).await?;
        self.verify_committed_tree_quota_or_rollback(subject, ws, branch, &cr, prev_head)
            .await?;
        Ok(cr)
    }

    /// Quota-enforcing wrapper around `compute.commit_staged_if_dirty`.
    pub async fn commit_staged_if_dirty_checked(
        &self,
        subject: &str,
        ws: &WorkspaceId,
        branch: &BranchName,
        att_id: &AttachmentId,
        message: &str,
    ) -> Result<Option<CommitAttachmentResult>> {
        let prev_head = self
            .precheck_staged_commit_quota(subject, ws, branch, att_id)
            .await?;
        let Some(cr) = self.compute.commit_staged_if_dirty(att_id, message).await? else {
            return Ok(None);
        };
        self.verify_committed_tree_quota_or_rollback(subject, ws, branch, &cr, prev_head)
            .await?;
        Ok(Some(cr))
    }

    async fn precheck_staged_commit_quota(
        &self,
        subject: &str,
        ws: &WorkspaceId,
        branch: &BranchName,
        att_id: &AttachmentId,
    ) -> Result<Option<VersionId>> {
        if !self.has_quota_enforcer() {
            return Ok(None);
        }
        let workdir_opt = self.compute.workdir_path(att_id);
        let state_bg = self.clone();
        let ws_bg = ws.clone();
        let br_bg = branch.clone();
        let subject_bg = subject.to_string();
        tokio::task::spawn_blocking(move || -> Result<Option<VersionId>> {
            let prev_head = state_bg.ws_store.head(&ws_bg, &br_bg).ok();
            if let Some(workdir) = workdir_opt {
                let policy = state_bg
                    .ws_store
                    .get_subtree_policy(&ws_bg)
                    .unwrap_or_default();
                let projected = compute_workdir_state_bytes(&workdir, &policy);
                state_bg.check_workspace_bytes_projected_for(
                    &subject_bg,
                    ws_bg.as_str(),
                    projected,
                )?;
            }
            Ok(prev_head)
        })
        .await
        .map_err(|e| KelsonError::Internal(format!("staged quota precheck join failed: {e}")))?
    }

    async fn verify_committed_tree_quota_or_rollback(
        &self,
        subject: &str,
        ws: &WorkspaceId,
        branch: &BranchName,
        cr: &CommitAttachmentResult,
        prev_head: Option<VersionId>,
    ) -> Result<()> {
        if !self.has_quota_enforcer() {
            return Ok(());
        }
        let state_bg = self.clone();
        let ws_bg = ws.clone();
        let br_bg = branch.clone();
        let subject_bg = subject.to_string();
        let tree_hash = cr.commit.tree_hash.clone();
        let committed_id = cr.commit.id.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let tree = state_bg.ws_store.load_tree(&tree_hash)?;
            let committed_bytes: u64 = tree.files.values().map(|e| e.size).sum();
            if let Err(err) = state_bg.check_workspace_bytes_projected_for(
                &subject_bg,
                ws_bg.as_str(),
                committed_bytes,
            ) {
                if let Some(ref prev) = prev_head {
                    let _ = state_bg.ws_store.rollback_branch(
                        &ws_bg,
                        &br_bg,
                        prev,
                        Some(&committed_id),
                    );
                }
                return Err(err);
            }
            Ok(())
        })
        .await
        .map_err(|e| KelsonError::Internal(format!("staged quota verify join failed: {e}")))?
    }

    pub fn record_usage(&self, event: UsageEvent) {
        if let Some(ref enforcer) = self.quota_enforcer {
            enforcer.record_usage(event);
        }
    }

    pub fn notify_workspace_mutated_bytes(
        &self,
        subject: &str,
        ws: &WorkspaceId,
        current_bytes: u64,
    ) {
        if let Some(ref enforcer) = self.quota_enforcer {
            enforcer.on_workspace_mutated(subject, ws.as_str(), current_bytes);
        }
    }

    pub fn notify_workspace_mutated(&self, subject: &str, ws: &WorkspaceId, head: &VersionId) {
        let Some(ref enforcer) = self.quota_enforcer else {
            return;
        };
        let current_bytes = self
            .ws_store
            .load_tree_at(ws, head)
            .map(|tree| tree.files.values().map(|e| e.size).sum())
            .unwrap_or(0);
        enforcer.on_workspace_mutated(subject, ws.as_str(), current_bytes);
    }

    pub fn notify_workspace_deleted(&self, ws: &WorkspaceId) {
        if let Some(ref enforcer) = self.quota_enforcer {
            enforcer.on_workspace_deleted(ws.as_str());
        }
    }

    pub fn authorize_workspace(
        &self,
        principal: &AuthPrincipal,
        workspace_id: &str,
        required_role: crate::extensions::AuthRole,
    ) -> bool {
        self.auth_provider
            .authorize_workspace(principal, workspace_id, required_role)
    }

    pub fn filter_visible_workspaces(
        &self,
        principal: &AuthPrincipal,
        workspace_ids: Vec<String>,
    ) -> Vec<String> {
        self.auth_provider
            .filter_visible_workspaces(principal, workspace_ids)
    }

    pub fn issue_pty_ticket(&self) -> String {
        self.issue_pty_ticket_scoped(None, None, AuthPrincipal::admin().with_subject("api-key"))
    }

    pub fn issue_pty_ticket_scoped(
        &self,
        workspace_id: Option<WorkspaceId>,
        branch: Option<BranchName>,
        principal: AuthPrincipal,
    ) -> String {
        let now = Instant::now();
        let owner = owner_partition_key(&principal);
        let ticket = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        if let Ok(mut map) = self.pty_tickets.lock() {
            map.retain(|_, entry| entry.expires_at > now);
            evict_for_owner_capacity(
                &mut map,
                &owner,
                MAX_PTY_TICKETS_PER_OWNER,
                MAX_PTY_TICKETS_GLOBAL,
                |e| e.owner.as_str(),
                |e| e.expires_at,
            );
            map.insert(
                ticket.clone(),
                PtyTicketEntry {
                    workspace_id,
                    branch,
                    principal,
                    owner,
                    expires_at: now + PTY_TICKET_TTL,
                },
            );
        }
        ticket
    }

    pub fn consume_pty_ticket(&self, ticket: &str) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.pty_tickets.lock() else {
            return false;
        };
        map.retain(|_, entry| entry.expires_at > now);
        map.remove(ticket)
            .is_some_and(|entry| entry.expires_at > now)
    }

    pub fn consume_pty_ticket_scoped(
        &self,
        ticket: &str,
        workspace_id: &WorkspaceId,
        branch: &BranchName,
    ) -> std::result::Result<AuthPrincipal, PtyTicketError> {
        self.consume_pty_ticket_scoped_with_scope(ticket, workspace_id, branch)
            .map(|(p, _, _)| p)
    }

    pub fn consume_pty_ticket_scoped_with_scope(
        &self,
        ticket: &str,
        workspace_id: &WorkspaceId,
        branch: &BranchName,
    ) -> std::result::Result<(AuthPrincipal, Option<WorkspaceId>, Option<BranchName>), PtyTicketError>
    {
        let now = Instant::now();
        let Ok(mut map) = self.pty_tickets.lock() else {
            return Err(PtyTicketError::InvalidOrExpired);
        };
        map.retain(|_, entry| entry.expires_at > now);
        let Some(entry) = map.remove(ticket) else {
            return Err(PtyTicketError::InvalidOrExpired);
        };
        if entry.expires_at <= now {
            return Err(PtyTicketError::InvalidOrExpired);
        }
        if let Some(ref scoped_ws) = entry.workspace_id
            && scoped_ws != workspace_id
        {
            return Err(PtyTicketError::ScopeMismatch(format!(
                "PTY ticket is scoped to workspace '{scoped_ws}', not '{workspace_id}'"
            )));
        }
        if let Some(ref scoped_br) = entry.branch
            && scoped_br != branch
        {
            return Err(PtyTicketError::ScopeMismatch(format!(
                "PTY ticket is scoped to branch '{scoped_br}', not '{branch}'"
            )));
        }
        Ok((entry.principal, entry.workspace_id, entry.branch))
    }

    pub fn issue_preview_session(&self, proc_id: &str, port: u16) -> String {
        self.issue_preview_session_scoped(proc_id, port, "anonymous", None)
    }

    pub fn issue_preview_session_for(&self, proc_id: &str, port: u16, owner: &str) -> String {
        self.issue_preview_session_scoped(proc_id, port, owner, None)
    }

    pub fn issue_preview_session_scoped(
        &self,
        proc_id: &str,
        port: u16,
        owner: &str,
        scope_owner: Option<String>,
    ) -> String {
        let now = Instant::now();
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        if let Ok(mut map) = self.preview_sessions.lock() {
            map.retain(|_, e| e.expires_at > now);
            evict_for_owner_capacity(
                &mut map,
                owner,
                MAX_PREVIEW_SESSIONS_PER_OWNER,
                MAX_PREVIEW_SESSIONS_GLOBAL,
                |e| e.owner.as_str(),
                |e| e.expires_at,
            );
            map.insert(
                token.clone(),
                PreviewSessionEntry {
                    proc_id: proc_id.to_string(),
                    port,
                    owner: owner.to_string(),
                    scope_owner,
                    expires_at: now + PREVIEW_SESSION_TTL,
                },
            );
        }
        token
    }

    pub fn validate_preview_session(&self, token: &str, proc_id: &str, port: u16) -> bool {
        self.validate_preview_session_scoped(token, proc_id, port)
            .is_some()
    }

    /// Validates a preview session cookie for `(proc_id, port)` and returns the issuing
    /// principal's `scope_owner` (`Some(scope_owner)`) when valid.
    pub fn validate_preview_session_scoped(
        &self,
        token: &str,
        proc_id: &str,
        port: u16,
    ) -> Option<Option<String>> {
        let now = Instant::now();
        let Ok(mut map) = self.preview_sessions.lock() else {
            return None;
        };
        map.retain(|_, e| e.expires_at > now);
        map.get(token)
            .filter(|e| e.expires_at > now && e.proc_id == proc_id && e.port == port)
            .map(|e| e.scope_owner.clone())
    }

    pub fn validate_preview_session_for_workspace(
        &self,
        token: &str,
        ws_id: &str,
        port: u16,
    ) -> bool {
        self.validate_preview_session_for_workspace_scoped(token, ws_id, port)
            .is_some()
    }

    /// Validates a preview session cookie for `(ws_id, port)` and returns the issuing
    /// principal's `scope_owner` (`Some(scope_owner)`) when valid.
    pub fn validate_preview_session_for_workspace_scoped(
        &self,
        token: &str,
        ws_id: &str,
        port: u16,
    ) -> Option<Option<String>> {
        let now = Instant::now();
        let entry = {
            let Ok(mut map) = self.preview_sessions.lock() else {
                return None;
            };
            map.retain(|_, e| e.expires_at > now);
            map.get(token)
                .filter(|e| e.expires_at > now && e.port == port)
                .map(|e| (e.proc_id.clone(), e.scope_owner.clone()))
        };
        let (pid, scope_owner) = entry?;
        let matches = self.processes.get(&pid).is_some_and(|p| {
            p.is_running() && p.workspace_id.as_str() == ws_id && p.is_port_exposed(port)
        });
        matches.then_some(scope_owner)
    }

    pub fn issue_preview_exchange_token(
        &self,
        proc_id: &str,
        workspace_id: &WorkspaceId,
        port: u16,
    ) -> String {
        self.issue_preview_exchange_token_scoped(proc_id, workspace_id, port, "anonymous", None)
    }

    pub fn issue_preview_exchange_token_for(
        &self,
        proc_id: &str,
        workspace_id: &WorkspaceId,
        port: u16,
        owner: &str,
    ) -> String {
        self.issue_preview_exchange_token_scoped(proc_id, workspace_id, port, owner, None)
    }

    pub fn issue_preview_exchange_token_scoped(
        &self,
        proc_id: &str,
        workspace_id: &WorkspaceId,
        port: u16,
        owner: &str,
        scope_owner: Option<String>,
    ) -> String {
        let now = Instant::now();
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        if let Ok(mut map) = self.preview_exchange_tokens.lock() {
            map.retain(|_, e| e.expires_at > now);
            evict_for_owner_capacity(
                &mut map,
                owner,
                MAX_PREVIEW_EXCHANGE_TOKENS_PER_OWNER,
                MAX_PREVIEW_EXCHANGE_TOKENS_GLOBAL,
                |e| e.owner.as_str(),
                |e| e.expires_at,
            );
            map.insert(
                token.clone(),
                PreviewExchangeEntry {
                    proc_id: proc_id.to_string(),
                    workspace_id: workspace_id.clone(),
                    port,
                    owner: owner.to_string(),
                    scope_owner,
                    expires_at: now + PREVIEW_EXCHANGE_TTL,
                },
            );
        }
        token
    }

    pub fn consume_preview_exchange_token(
        &self,
        token: &str,
        workspace_id: &WorkspaceId,
        port: u16,
    ) -> Option<String> {
        self.consume_preview_exchange_token_scoped(token, workspace_id, port)
            .map(|(proc_id, _, _)| proc_id)
    }

    pub fn consume_preview_exchange_token_with_owner(
        &self,
        token: &str,
        workspace_id: &WorkspaceId,
        port: u16,
    ) -> Option<(String, String)> {
        self.consume_preview_exchange_token_scoped(token, workspace_id, port)
            .map(|(proc_id, owner, _)| (proc_id, owner))
    }

    pub fn consume_preview_exchange_token_scoped(
        &self,
        token: &str,
        workspace_id: &WorkspaceId,
        port: u16,
    ) -> Option<(String, String, Option<String>)> {
        let now = Instant::now();
        let Ok(mut map) = self.preview_exchange_tokens.lock() else {
            return None;
        };
        map.retain(|_, e| e.expires_at > now);
        // Only consume the token if it matches the target subdomain `(workspace_id, port)`
        // (or reject without leaking). Always remove once validated so it is single-use.
        let matches = map.get(token).is_some_and(|e| {
            e.expires_at > now && e.workspace_id == *workspace_id && e.port == port
        });
        if !matches {
            return None;
        }
        map.remove(token)
            .map(|e| (e.proc_id, e.owner, e.scope_owner))
    }

    pub fn revoke_preview_sessions_for_proc(&self, proc_id: &str) {
        if let Ok(mut map) = self.preview_sessions.lock() {
            map.retain(|_, e| e.proc_id != proc_id);
        }
        if let Ok(mut map) = self.preview_exchange_tokens.lock() {
            map.retain(|_, e| e.proc_id != proc_id);
        }
    }

    pub fn register_manual_guard(
        &self,
        att_id: AttachmentId,
        workspace_id: WorkspaceId,
        branch: BranchName,
        owner: Option<String>,
        guard: InUseGuard,
    ) {
        self.register_manual_guard_with_spec(att_id, workspace_id, branch, owner, guard, None);
    }

    pub fn register_manual_guard_with_spec(
        &self,
        att_id: AttachmentId,
        workspace_id: WorkspaceId,
        branch: BranchName,
        owner: Option<String>,
        guard: InUseGuard,
        spec: Option<ComputeSpec>,
    ) {
        // Drop any replaced guard OUTSIDE the `manual_guards` lock so `InUseGuard::drop`
        // never acquires `leases.state` while `manual_guards` is locked.
        let replaced = self.manual_guards.lock().ok().and_then(|mut guards| {
            guards.insert(
                att_id,
                ManualAttachmentGuard {
                    guard,
                    workspace_id,
                    branch,
                    owner,
                    spec,
                    last_used: Instant::now(),
                    ttl: self.manual_attach_ttl,
                },
            )
        });
        drop(replaced);
    }

    pub fn touch_manual_guard(&self, att_id: &AttachmentId) {
        if let Ok(mut guards) = self.manual_guards.lock()
            && let Some(entry) = guards.get_mut(att_id)
        {
            entry.last_used = Instant::now();
        }
    }

    pub fn manual_guard_workspace(&self, att_id: &AttachmentId) -> Option<WorkspaceId> {
        self.manual_guards
            .lock()
            .ok()
            .and_then(|m| m.get(att_id).map(|g| g.workspace_id.clone()))
    }

    pub fn manual_guard_target(
        &self,
        att_id: &AttachmentId,
    ) -> Option<(WorkspaceId, BranchName, Option<ComputeSpec>)> {
        self.manual_guards.lock().ok().and_then(|m| {
            m.get(att_id)
                .map(|g| (g.workspace_id.clone(), g.branch.clone(), g.spec.clone()))
        })
    }

    pub fn remove_manual_guard(&self, att_id: &AttachmentId) -> Option<ManualAttachmentGuard> {
        self.manual_guards
            .lock()
            .ok()
            .and_then(|mut m| m.remove(att_id))
    }

    pub fn list_manual_attachments(&self) -> Vec<ManualAttachmentDto> {
        let now = Instant::now();
        let mut out: Vec<ManualAttachmentDto> = self
            .manual_guards
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(att_id, g)| {
                        let idle = now.duration_since(g.last_used);
                        let idle_ms = idle.as_millis() as u64;
                        let ttl_ms = g.ttl.as_millis() as u64;
                        let remaining_ttl_ms = ttl_ms.saturating_sub(idle_ms);
                        ManualAttachmentDto {
                            attachment_id: att_id.0.clone(),
                            workspace_id: g.workspace_id.0.clone(),
                            branch: g.branch.0.clone(),
                            owner: g.owner.clone(),
                            idle_ms,
                            ttl_ms,
                            remaining_ttl_ms,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.attachment_id.cmp(&b.attachment_id));
        out
    }

    pub async fn reap_expired_manual_guards(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<(AttachmentId, ManualAttachmentGuard)> = self
            .manual_guards
            .lock()
            .map(|mut m| {
                let ids: Vec<AttachmentId> = m
                    .iter()
                    .filter(|(_, g)| !g.ttl.is_zero() && now.duration_since(g.last_used) >= g.ttl)
                    .map(|(id, _)| id.clone())
                    .collect();
                ids.into_iter()
                    .filter_map(|id| m.remove(&id).map(|g| (id, g)))
                    .collect()
            })
            .unwrap_or_default();
        let count = expired.len();
        for (att_id, entry) in expired {
            tracing::info!(
                attachment_id = %att_id,
                workspace_id = %entry.workspace_id,
                "reaping idle manual compute attachment"
            );
            let _ = self.compute.release(&att_id).await;
            drop(entry.guard);
        }
        count
    }

    /// Starts all background server maintenance tasks (warm lease reaper, manual attachment
    /// idle-TTL reaper, and persistent PTY session grace-TTL reaper).
    pub fn start_background_tasks(&self) {
        self.leases.start_reaper();
        self.pty_sessions.start_reaper();

        if !self.manual_attach_ttl.is_zero() {
            let state = self.clone();
            let cancel = self.bg_cancel.clone();
            tokio::spawn(async move {
                let period = state
                    .manual_attach_ttl
                    .min(Duration::from_secs(15))
                    .max(Duration::from_millis(200));
                let mut interval = tokio::time::interval(period);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = interval.tick() => {
                            let _ = state.reap_expired_manual_guards().await;
                        }
                    }
                }
            });
        }
    }

    pub fn register_pty(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
    ) -> (ActivePtyGuard, CancellationToken) {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let cancel = CancellationToken::new();
        if let Ok(mut map) = self.active_ptys.lock() {
            map.insert(
                id.clone(),
                ActivePtyEntry {
                    workspace_id: ws.clone(),
                    branch: branch.clone(),
                    cancel: cancel.clone(),
                },
            );
        }
        (
            ActivePtyGuard {
                id,
                map: Arc::clone(&self.active_ptys),
            },
            cancel,
        )
    }

    pub fn cancel_ptys_for_target(&self, ws: &WorkspaceId, branch: Option<&BranchName>) {
        if let Ok(map) = self.active_ptys.lock() {
            for entry in map.values() {
                if entry.workspace_id == *ws && branch.is_none_or(|b| entry.branch == *b) {
                    entry.cancel.cancel();
                }
            }
        }
        self.pty_sessions.cancel_for_target(ws, branch);
    }

    fn record_watch_event(&self, ev: WatchEvent) {
        let evicted = if let Ok(mut hist) = self.watch_history.lock() {
            let ev_out = if hist.len() >= MAX_WATCH_HISTORY {
                hist.pop_front()
            } else {
                None
            };
            hist.push_back(ev.clone());
            ev_out
        } else {
            None
        };
        if let Some(evicted_ev) = evicted
            && let Ok(mut evicted_map) = self.watch_evicted_max_gen.lock()
        {
            let key = (evicted_ev.workspace_id, evicted_ev.branch);
            if let Some(existing) = evicted_map.get_mut(&key) {
                *existing = (*existing).max(evicted_ev.generation);
            } else if evicted_map.len() < MAX_WATCH_EVICTED_KEYS {
                evicted_map.insert(key, evicted_ev.generation);
            } else {
                self.watch_evicted_overflow.store(true, Ordering::Relaxed);
            }
        }
        let _ = self.watch_tx.send(ev);
    }

    pub fn notify_branch_changed(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        head: &VersionId,
        generation: u64,
        invalidate_lease: bool,
    ) {
        if invalidate_lease {
            self.leases
                .invalidate_nonblocking(ws, branch, Some(head.clone()));
        }
        self.record_watch_event(WatchEvent {
            workspace_id: ws.0.clone(),
            branch: branch.0.clone(),
            head: head.0.clone(),
            generation,
            deleted: false,
        });
    }

    pub fn notify_branch_deleted(&self, ws: &WorkspaceId, branch: &BranchName, generation: u64) {
        self.record_watch_event(WatchEvent {
            workspace_id: ws.0.clone(),
            branch: branch.0.clone(),
            head: String::new(),
            generation,
            deleted: true,
        });
    }

    pub fn missed_watch_events(
        &self,
        ws: &WorkspaceId,
        branch: &BranchName,
        since_generation: u64,
    ) -> (Vec<WatchEvent>, bool) {
        let Ok(hist) = self.watch_history.lock() else {
            return (Vec::new(), false);
        };
        let evicted_gap = self.watch_evicted_max_gen.lock().ok().is_some_and(|m| {
            m.get(&(ws.0.clone(), branch.0.clone()))
                .is_some_and(|&max_ev| max_ev > since_generation)
        }) || self.watch_evicted_overflow.load(Ordering::Relaxed);

        let mut earliest_for_branch: Option<u64> = None;
        let mut events = Vec::new();
        for ev in hist.iter() {
            if ev.workspace_id == ws.0 && ev.branch == branch.0 {
                if earliest_for_branch.is_none() {
                    earliest_for_branch = Some(ev.generation);
                }
                if ev.generation > since_generation {
                    events.push(ev.clone());
                }
            }
        }
        let retained_gap = earliest_for_branch
            .is_some_and(|first_gen| first_gen > since_generation.saturating_add(1));
        (events, evicted_gap || retained_gap)
    }

    pub fn prune_workspace_scratch(&self, ws: &WorkspaceId) {
        let scratch_root = self.data_dir.join("scratch");
        if scratch_root.is_dir() {
            let _ = prune_workspace_scratch_dir(&scratch_root, ws);
        }
    }

    pub fn delete_workspace_scratch(&self, ws: &WorkspaceId, branches: &[BranchRef]) {
        let scratch_root = self.data_dir.join("scratch");
        if !scratch_root.is_dir() {
            return;
        }
        let ws_key = VersionId::from_bytes(format!("ws:{}", ws.as_str()).as_bytes());
        let ws_bucket = scratch_root.join(format!("ws-{}", &ws_key.0[..32]));
        for b in branches {
            let key =
                VersionId::from_bytes(format!("{}:{}", ws.as_str(), b.branch.as_str()).as_bytes());
            let nested_dir = ws_bucket.join(&key.0[..32]);
            if nested_dir.exists() {
                let _ = std::fs::remove_dir_all(nested_dir);
            }
            let legacy_dir = scratch_root.join(&key.0[..32]);
            if legacy_dir.exists() {
                let _ = std::fs::remove_dir_all(legacy_dir);
            }
        }
    }

    pub async fn release_manual_guards_for_target(
        &self,
        ws: &WorkspaceId,
        branch: Option<&BranchName>,
    ) {
        let matched: Vec<(AttachmentId, ManualAttachmentGuard)> = self
            .manual_guards
            .lock()
            .map(|mut m| {
                let ids: Vec<AttachmentId> = m
                    .iter()
                    .filter(|(_, e)| e.workspace_id == *ws && branch.is_none_or(|b| e.branch == *b))
                    .map(|(id, _)| id.clone())
                    .collect();
                ids.into_iter()
                    .filter_map(|id| m.remove(&id).map(|e| (id, e)))
                    .collect()
            })
            .unwrap_or_default();
        for (att_id, entry) in matched {
            let _ = self.compute.release(&att_id).await;
            drop(entry.guard);
        }
    }

    pub async fn shutdown(&self) {
        self.bg_cancel.cancel();
        if let Ok(map) = self.active_ptys.lock() {
            for entry in map.values() {
                entry.cancel.cancel();
            }
        }
        self.pty_sessions.shutdown_all().await;
        self.processes.shutdown_all(&self.compute).await;
        let manual: Vec<(AttachmentId, ManualAttachmentGuard)> = self
            .manual_guards
            .lock()
            .map(|mut m| m.drain().collect())
            .unwrap_or_default();
        for (att_id, entry) in manual {
            let _ = self.compute.release(&att_id).await;
            drop(entry.guard);
        }
        self.leases.shutdown_all().await;
    }

    pub fn open_with_config(cfg: AppConfig) -> Result<Self> {
        Self::open_with_extensions(cfg, AppExtensions::default())
    }

    fn build_docker_backend(
        cfg: &AppConfig,
        stores: &OpenedStores,
        scratch_root: PathBuf,
        run_root: PathBuf,
        checkpoint_root: PathBuf,
        ext: &AppExtensions,
    ) -> Arc<dyn ComputeBackend> {
        let mut docker = DockerSandboxBackend::new(
            stores.ws_store.clone(),
            Arc::clone(&stores.tx_store),
            cfg.docker_image
                .clone()
                .unwrap_or_else(|| "alpine:3.21".to_string()),
        )
        .with_scratch_root(scratch_root, run_root)
        .with_checkpoint_root(checkpoint_root)
        .with_egress_timeouts(
            cfg.egress_idle_timeout_sec.map(Duration::from_secs),
            cfg.egress_max_tunnel_sec.map(Duration::from_secs),
        );
        if let Some(ref hook) = ext.egress_hook {
            docker = docker.with_egress_hook(Arc::clone(hook));
        }
        Arc::new(docker)
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_wrap_gpu_router(
        backend_name: &str,
        cpu: Arc<dyn ComputeBackend>,
        cfg: &AppConfig,
        stores: &OpenedStores,
        scratch_root: PathBuf,
        run_root: PathBuf,
        checkpoint_root: PathBuf,
        ext: &AppExtensions,
    ) -> Arc<dyn ComputeBackend> {
        if !should_enable_gpu_router(backend_name) {
            return cpu;
        }
        let gpu =
            Self::build_docker_backend(cfg, stores, scratch_root, run_root, checkpoint_root, ext);
        Arc::new(RouterComputeBackend::new(cpu, Some(gpu)))
    }

    pub fn open_with_extensions(cfg: AppConfig, ext: AppExtensions) -> Result<Self> {
        let stores = Self::open_stores(&cfg, ext.tx_store_override.clone())?;
        let scratch_root = cfg.data_dir.join("scratch");
        let run_root = cfg.data_dir.join("run");
        let checkpoint_root = cfg.data_dir.join("checkpoints");
        let backend_name = cfg.compute_backend.as_deref().unwrap_or("local");
        let compute: Arc<dyn ComputeBackend> = match backend_name {
            "local" => {
                let cpu: Arc<dyn ComputeBackend> = Arc::new(
                    LocalSandboxBackend::new(stores.ws_store.clone(), Arc::clone(&stores.tx_store))
                        .with_scratch_root(scratch_root.clone(), run_root.clone())
                        .with_checkpoint_root(checkpoint_root.clone()),
                );
                Self::maybe_wrap_gpu_router(
                    backend_name,
                    cpu,
                    &cfg,
                    &stores,
                    scratch_root,
                    run_root,
                    checkpoint_root,
                    &ext,
                )
            }
            "docker" => Self::build_docker_backend(
                &cfg,
                &stores,
                scratch_root,
                run_root,
                checkpoint_root,
                &ext,
            ),
            other => {
                return Err(KelsonError::InvalidArgument(format!(
                    "backend '{other}' requires AppState::open_with_config_async (valid: local, docker, firecracker-ublk)"
                )));
            }
        };
        Self::assemble(
            &cfg,
            stores,
            compute,
            cfg.warm_lease_ms.unwrap_or(0),
            16,
            ext,
        )
    }

    pub async fn open_with_config_async(cfg: AppConfig) -> Result<Self> {
        Self::open_with_extensions_async(cfg, AppExtensions::default()).await
    }

    pub async fn open_with_extensions_async(cfg: AppConfig, ext: AppExtensions) -> Result<Self> {
        let stores = Self::open_stores(&cfg, ext.tx_store_override.clone())?;
        let scratch_root = cfg.data_dir.join("scratch");
        let run_root = cfg.data_dir.join("run");
        let checkpoint_root = cfg.data_dir.join("checkpoints");
        let backend_name = cfg.compute_backend.as_deref().unwrap_or("local");
        let mut max_leases = 16usize;
        let compute: Arc<dyn ComputeBackend> = match backend_name {
            "local" => {
                let cpu: Arc<dyn ComputeBackend> = Arc::new(
                    LocalSandboxBackend::new(stores.ws_store.clone(), Arc::clone(&stores.tx_store))
                        .with_scratch_root(scratch_root.clone(), run_root.clone())
                        .with_checkpoint_root(checkpoint_root.clone()),
                );
                Self::maybe_wrap_gpu_router(
                    backend_name,
                    cpu,
                    &cfg,
                    &stores,
                    scratch_root,
                    run_root,
                    checkpoint_root,
                    &ext,
                )
            }
            "docker" => Self::build_docker_backend(
                &cfg,
                &stores,
                scratch_root,
                run_root,
                checkpoint_root,
                &ext,
            ),
            "firecracker-ublk" => {
                let defaults = FirecrackerRuntimeConfig::default();
                let slots = cfg.fc_slots.unwrap_or(defaults.slots).max(1);
                max_leases = slots;
                let fc_cfg = FirecrackerRuntimeConfig {
                    firecracker_bin: cfg.fc_bin.clone().unwrap_or(defaults.firecracker_bin),
                    ublkd_bin: cfg.ublkd_bin.clone().unwrap_or(defaults.ublkd_bin),
                    kernel_path: cfg.fc_kernel.clone().unwrap_or(defaults.kernel_path),
                    rootfs_path: cfg.fc_rootfs.clone().unwrap_or(defaults.rootfs_path),
                    work_dir: cfg
                        .fc_work_dir
                        .clone()
                        .unwrap_or_else(|| cfg.data_dir.join("fc-runtime")),
                    slots,
                    vcpu_count: cfg.fc_vcpu_count.unwrap_or(defaults.vcpu_count).max(1),
                    mem_size_mib: cfg.fc_mem_mib.unwrap_or(defaults.mem_size_mib).max(128),
                    vol_size_bytes: cfg
                        .fc_vol_size_mb
                        .map(|mb| mb.max(16) * 1024 * 1024)
                        .unwrap_or(defaults.vol_size_bytes),
                    prefetch_bytes: cfg.fc_prefetch_bytes.unwrap_or(defaults.prefetch_bytes),
                    max_dirty_bytes: cfg
                        .fc_max_dirty_bytes
                        .or_else(|| {
                            std::env::var("KELSON_FC_MAX_DIRTY_BYTES")
                                .ok()
                                .and_then(|s| s.parse().ok())
                        })
                        .or(defaults.max_dirty_bytes),
                    slot_acquire_timeout_ms: defaults.slot_acquire_timeout_ms,
                    jailer_bin: cfg
                        .fc_jailer_bin
                        .clone()
                        .or_else(|| {
                            std::env::var("KELSON_FC_JAILER_BIN")
                                .ok()
                                .filter(|s| !s.trim().is_empty())
                                .map(PathBuf::from)
                        })
                        .or(defaults.jailer_bin),
                    jailer_uid: cfg
                        .fc_jailer_uid
                        .or_else(|| {
                            std::env::var("KELSON_FC_JAILER_UID")
                                .ok()
                                .and_then(|s| s.parse().ok())
                        })
                        .or(defaults.jailer_uid),
                    jailer_gid: cfg
                        .fc_jailer_gid
                        .or_else(|| {
                            std::env::var("KELSON_FC_JAILER_GID")
                                .ok()
                                .and_then(|s| s.parse().ok())
                        })
                        .or(defaults.jailer_gid),
                    jailer_chroot_base: cfg
                        .fc_jailer_chroot_base
                        .clone()
                        .or_else(|| {
                            std::env::var("KELSON_FC_JAILER_CHROOT_BASE")
                                .ok()
                                .filter(|s| !s.trim().is_empty())
                                .map(PathBuf::from)
                        })
                        .or(defaults.jailer_chroot_base),
                    egress_idle_timeout_sec: cfg
                        .egress_idle_timeout_sec
                        .or_else(|| {
                            std::env::var("KELSON_EGRESS_IDLE_TIMEOUT_SEC")
                                .ok()
                                .and_then(|s| s.parse().ok())
                        })
                        .or(defaults.egress_idle_timeout_sec),
                    egress_max_tunnel_sec: cfg
                        .egress_max_tunnel_sec
                        .or_else(|| {
                            std::env::var("KELSON_EGRESS_MAX_TUNNEL_SEC")
                                .ok()
                                .and_then(|s| s.parse().ok())
                        })
                        .or(defaults.egress_max_tunnel_sec),
                };
                let mut fc = FirecrackerComputeBackend::start(
                    stores.ws_store.clone(),
                    Arc::clone(&stores.tx_store),
                    fc_cfg,
                )
                .await?;
                if let Some(ref hook) = ext.egress_hook {
                    fc = fc.with_egress_hook(Arc::clone(hook));
                }
                let cpu: Arc<dyn ComputeBackend> = Arc::new(fc);
                Self::maybe_wrap_gpu_router(
                    backend_name,
                    cpu,
                    &cfg,
                    &stores,
                    scratch_root,
                    run_root,
                    checkpoint_root,
                    &ext,
                )
            }
            other => {
                return Err(KelsonError::InvalidArgument(format!(
                    "unknown compute backend '{other}' (valid: local, docker, firecracker-ublk)"
                )));
            }
        };
        Self::assemble(
            &cfg,
            stores,
            compute,
            cfg.warm_lease_ms.unwrap_or(0),
            max_leases,
            ext,
        )
    }
}

fn should_enable_gpu_router(primary_backend: &str) -> bool {
    // Single DockerSandboxBackend already handles both CPU and GPU via GpuDevicePool.
    if primary_backend == "docker" {
        return false;
    }
    if let Ok(val) = std::env::var("KELSON_GPU_BACKEND") {
        let lower = val.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "off" | "disabled" | "false" | "0") {
            return false;
        }
        if lower == "docker" {
            return true;
        }
    }
    let has_env_devices = std::env::var("KELSON_GPU_DEVICES")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    has_env_devices
        || Path::new("/var/run/cdi/nvidia.yaml").exists()
        || Path::new("/etc/cdi/nvidia.yaml").exists()
}

fn compute_workdir_state_bytes(workdir: &Path, policy: &SubtreePolicy) -> u64 {
    const MAX_DEPTH: usize = 64;
    const MAX_ENTRIES: usize = 200_000;

    fn walk(
        dir: &Path,
        rel_prefix: &str,
        policy: &SubtreePolicy,
        depth: usize,
        entries: &mut usize,
        total: &mut u64,
    ) {
        if depth > MAX_DEPTH || *entries >= MAX_ENTRIES {
            return;
        }
        let Ok(read_dir) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in read_dir.flatten() {
            *entries = entries.saturating_add(1);
            if *entries > MAX_ENTRIES {
                return;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            if policy.classify(&rel) == SubtreeClass::ScratchBlock {
                continue;
            }
            let path = entry.path();
            if ft.is_symlink() {
                if let Ok(target) = std::fs::read_link(&path) {
                    *total = total.saturating_add(target.as_os_str().len() as u64);
                }
            } else if ft.is_dir() {
                walk(&path, &rel, policy, depth + 1, entries, total);
            } else if ft.is_file()
                && let Ok(md) = std::fs::symlink_metadata(&path)
            {
                *total = total.saturating_add(md.len());
            }
        }
    }

    let mut entries = 0usize;
    let mut total = 0u64;
    walk(workdir, "", policy, 0, &mut entries, &mut total);
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::AuthRole;

    #[test]
    fn missed_watch_events_detects_eviction_gap_even_when_other_workspace_is_at_front() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws_a = WorkspaceId::new("ws-a");
        let ws_b = WorkspaceId::new("ws-b");
        let main = BranchName::main_branch();

        // Emit gens 1..=3 on ws_a.
        for g in 1..=3 {
            state.notify_branch_changed(&ws_a, &main, &VersionId::new(format!("a-{g}")), g, false);
        }
        // Flood ws_b with MAX_WATCH_HISTORY events so ws_a's events are evicted and ws_b sits at hist.front().
        for g in 1..=(MAX_WATCH_HISTORY as u64) {
            state.notify_branch_changed(&ws_b, &main, &VersionId::new(format!("b-{g}")), g, false);
        }

        // Client watching ws_a since gen 1 MUST observe gap=true despite ws_b sitting at hist.front().
        let (events, gap) = state.missed_watch_events(&ws_a, &main, 1);
        assert!(events.is_empty());
        assert!(gap, "evicted ws_a events must trigger gap=true");

        // Even after ws_a emits gen 4 (now retained after ws_b), gen 2..3 were evicted -> gap=true.
        state.notify_branch_changed(&ws_a, &main, &VersionId::new("a-4"), 4, false);
        let (events_after, gap_after) = state.missed_watch_events(&ws_a, &main, 1);
        assert_eq!(events_after.len(), 1);
        assert_eq!(events_after[0].generation, 4);
        assert!(gap_after, "missed gens 2..3 must still trigger gap=true");

        // Catching up from gen 3 only missed gen 4 which is present -> gap=false.
        let (events_caught_up, gap_caught_up) = state.missed_watch_events(&ws_a, &main, 3);
        assert_eq!(events_caught_up.len(), 1);
        assert_eq!(events_caught_up[0].generation, 4);
        assert!(!gap_caught_up);
    }

    #[test]
    fn preview_exchange_token_is_single_use_and_scoped_to_workspace_and_port() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws_a = WorkspaceId::new("ws-a");
        let ws_b = WorkspaceId::new("ws-b");

        let tok = state.issue_preview_exchange_token("proc_1", &ws_a, 3000);
        // Wrong workspace or port rejected without consuming token.
        assert!(
            state
                .consume_preview_exchange_token(&tok, &ws_b, 3000)
                .is_none()
        );
        assert!(
            state
                .consume_preview_exchange_token(&tok, &ws_a, 3001)
                .is_none()
        );
        // Exact match succeeds once.
        assert_eq!(
            state
                .consume_preview_exchange_token(&tok, &ws_a, 3000)
                .as_deref(),
            Some("proc_1")
        );
        // Replay rejected.
        assert!(
            state
                .consume_preview_exchange_token(&tok, &ws_a, 3000)
                .is_none()
        );
    }

    #[test]
    fn ticket_and_preview_maps_are_partitioned_per_owner() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws_victim = WorkspaceId::new("ws-victim");
        let ws_spam = WorkspaceId::new("ws-spam");
        let main = BranchName::main_branch();

        let victim_principal =
            AuthPrincipal::new("victim-user", AuthRole::Writer, None).with_scope_owner("tenant-b");
        let spam_principal =
            AuthPrincipal::new("spam-user", AuthRole::Writer, None).with_scope_owner("tenant-a");

        // Victim issues 1 PTY ticket, 1 preview session, and 1 preview exchange token.
        let victim_ticket = state.issue_pty_ticket_scoped(
            Some(ws_victim.clone()),
            Some(main.clone()),
            victim_principal,
        );
        let victim_sess = state.issue_preview_session_for("proc_victim", 3000, "tenant-b");
        let victim_ex =
            state.issue_preview_exchange_token_for("proc_victim", &ws_victim, 3000, "tenant-b");

        // Noisy tenant spams 200 entries across all three maps.
        for i in 0..200 {
            let _ = state.issue_pty_ticket_scoped(
                Some(ws_spam.clone()),
                Some(main.clone()),
                spam_principal.clone(),
            );
            let _ = state.issue_preview_session_for(&format!("proc_spam_{i}"), 8000, "tenant-a");
            let _ = state.issue_preview_exchange_token_for(
                &format!("proc_spam_{i}"),
                &ws_spam,
                8000,
                "tenant-a",
            );
        }

        // Victim's ticket, preview session, and exchange token MUST all survive intact!
        assert!(
            state
                .consume_pty_ticket_scoped(&victim_ticket, &ws_victim, &main)
                .is_ok(),
            "noisy tenant must never evict another tenant's PTY ticket"
        );
        assert!(
            state.validate_preview_session(&victim_sess, "proc_victim", 3000),
            "noisy tenant must never evict another tenant's preview session"
        );
        assert!(
            state
                .consume_preview_exchange_token_with_owner(&victim_ex, &ws_victim, 3000)
                .is_some(),
            "noisy tenant must never evict another tenant's preview exchange token"
        );
    }

    #[test]
    fn preview_session_and_exchange_tokens_preserve_scope_owner() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open(dir.path()).unwrap();
        let ws = WorkspaceId::new("ws-preview-scope");

        let sess_tok = state.issue_preview_session_scoped(
            "proc_1",
            3000,
            "tenant-alpha",
            Some("tenant-alpha".to_string()),
        );
        assert_eq!(
            state.validate_preview_session_scoped(&sess_tok, "proc_1", 3000),
            Some(Some("tenant-alpha".to_string()))
        );
        assert_eq!(
            state.validate_preview_session_scoped(&sess_tok, "proc_1", 3001),
            None
        );

        let ex_tok = state.issue_preview_exchange_token_scoped(
            "proc_1",
            &ws,
            3000,
            "tenant-alpha",
            Some("tenant-alpha".to_string()),
        );
        assert_eq!(
            state.consume_preview_exchange_token_scoped(&ex_tok, &ws, 3000),
            Some((
                "proc_1".to_string(),
                "tenant-alpha".to_string(),
                Some("tenant-alpha".to_string())
            ))
        );
    }

    #[test]
    fn open_stores_wires_gcs_uri_into_gcs_object_store() {
        let dir = tempfile::tempdir().unwrap();
        // Valid gs:// URI with local HTTP endpoint override must instantiate GcsObjectStore ("gcs").
        let state = AppState::open_with_config(AppConfig {
            data_dir: dir.path().to_path_buf(),
            s3_bucket: Some("gs://kelson-test-bucket/subprefix".to_string()),
            s3_endpoint: Some("http://127.0.0.1:4443".to_string()),
            s3_cache_mb: Some(4),
            ..Default::default()
        })
        .expect("gs:// URI should open GcsObjectStore cleanly");
        assert_eq!(state.object_store_kind, "gcs");
        assert!(state.s3_cache.is_some());

        // Malformed gs:// URI must fail cleanly with InvalidArgument.
        let bad = AppState::open_with_config(AppConfig {
            data_dir: dir.path().to_path_buf(),
            s3_bucket: Some("gs://".to_string()),
            ..Default::default()
        });
        assert!(
            matches!(bad, Err(KelsonError::InvalidArgument(_))),
            "empty gs:// bucket URI must return InvalidArgument"
        );
    }
}
