use crate::error::{KelsonError, Result};
use crate::object_store::{
    ObjectMeta, ObjectStore, StoreStats, validate_bucket_name, validate_key, validate_prefix,
    validate_region,
};
use futures_util::StreamExt;
use object_store::aws::{
    AmazonS3, AmazonS3Builder, AwsAuthorizer, AwsCredential, S3ConditionalPut,
};
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
    ReqwestConnector,
};
use object_store::path::Path as ObjPath;
use object_store::{
    ClientOptions, Error as OsError, HeaderValue, ObjectStore as AsyncObjectStore, ObjectStoreExt,
    PutMode, PutOptions, PutPayload, UpdateVersion,
};
use std::fmt;
use std::future::Future;
use std::io::{Read as IoRead, Write as IoWrite};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const S3_CMD_CHANNEL_CAP: usize = 1024;
const S3_MAX_CONCURRENCY: usize = 64;
const DEFAULT_IMDS_ENDPOINT: &str = "http://169.254.169.254";
const IMDS_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const IMDS_MAX_RESPONSE_BYTES: usize = 8 * 1024;

#[derive(Clone)]
struct S3CondDeleteContext {
    etag: String,
    last_modified_http: String,
    credential: Arc<AwsCredential>,
}

tokio::task_local! {
    static S3_COND_DELETE: Option<S3CondDeleteContext>;
}

#[derive(Debug)]
struct S3CondDeleteService {
    inner: HttpClient,
    region: String,
}

impl HttpService for S3CondDeleteService {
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
            && let Ok(Some(ctx)) = S3_COND_DELETE.try_with(Clone::clone)
        {
            match (
                HeaderValue::from_str(&ctx.etag),
                HeaderValue::from_str(&ctx.last_modified_http),
            ) {
                (Ok(etag_hv), Ok(lm_hv)) => {
                    // Strip prior SigV4 auth headers, attach both conditional headers, and
                    // re-sign via SigV4 so both `if-match` and `x-amz-if-match-last-modified-time`
                    // are cryptographically bound in `SignedHeaders` and `Signature`.
                    let headers = req.headers_mut();
                    headers.remove("authorization");
                    headers.remove("x-amz-date");
                    headers.remove("x-amz-content-sha256");
                    headers.remove("x-amz-security-token");
                    headers.insert("if-match", etag_hv);
                    headers.insert("x-amz-if-match-last-modified-time", lm_hv);
                    let authorizer = AwsAuthorizer::new(&ctx.credential, "s3", &self.region);
                    if let Err(e) = authorizer.try_authorize(&mut req, None) {
                        return Box::pin(async move {
                            Err(HttpError::new(HttpErrorKind::InvalidRequest, e))
                        });
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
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

#[derive(Debug)]
struct S3CondDeleteConnector {
    region: String,
}

impl HttpConnector for S3CondDeleteConnector {
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let inner = ReqwestConnector::default().connect(options)?;
        Ok(HttpClient::new(S3CondDeleteService {
            inner,
            region: self.region.clone(),
        }))
    }
}

#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub allow_http: bool,
    pub virtual_hosted_style: bool,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]")
            .field("allow_http", &self.allow_http)
            .field("virtual_hosted_style", &self.virtual_hosted_style)
            .finish()
    }
}

impl S3Config {
    pub fn local_rustfs(endpoint: impl Into<String>, bucket: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: "us-east-1".to_string(),
            access_key: "kelsonadmin".to_string(),
            secret_key: "kelsonsecret123".to_string(),
            allow_http: true,
            virtual_hosted_style: false,
        }
    }

    /// Converts this config into [`S3Options`]. Empty `access_key`/`secret_key` fields become
    /// `None` so the IAM / env / container / IMDSv2 credential chain is used automatically.
    pub fn into_options(self) -> S3Options {
        S3Options::from(self)
    }

    /// Converts this config into [`S3Options`] with an explicit STS `session_token`.
    pub fn with_session_token(self, token: impl Into<String>) -> S3Options {
        let mut opts = S3Options::from(self);
        opts.session_token = non_empty_owned(token.into());
        opts
    }

    /// Builds [`S3Options`] configured to resolve credentials from the standard AWS chain
    /// (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`, EKS IRSA,
    /// `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` / Pod Identity, or EC2 IMDSv2).
    pub fn from_env_or_imds(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
    ) -> S3Options {
        let ep = non_empty_owned(endpoint.into());
        let reg = non_empty_owned(region.into());
        S3Options::from_env_or_imds(ep, bucket, reg)
    }
}

/// Extended S3 connection options supporting optional explicit static keys, temporary STS
/// `session_token`, optional custom `endpoint`, and the standard AWS IAM / env / container /
/// EC2 IMDSv2 credential chain.
#[derive(Clone)]
pub struct S3Options {
    pub endpoint: Option<String>,
    pub bucket: String,
    pub region: String,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    pub session_token: Option<String>,
    pub allow_http: bool,
    pub virtual_hosted_style: bool,
    /// Optional EC2 IMDSv2 base URL override (defaults to `AWS_EC2_METADATA_SERVICE_ENDPOINT`
    /// or `http://169.254.169.254`).
    pub metadata_endpoint: Option<String>,
}

impl fmt::Debug for S3Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Options")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_http", &self.allow_http)
            .field("virtual_hosted_style", &self.virtual_hosted_style)
            .field("metadata_endpoint", &self.metadata_endpoint)
            .finish()
    }
}

impl From<S3Config> for S3Options {
    fn from(cfg: S3Config) -> Self {
        Self {
            endpoint: non_empty_owned(cfg.endpoint),
            bucket: cfg.bucket,
            region: cfg.region,
            access_key: non_empty_owned(cfg.access_key),
            secret_key: non_empty_owned(cfg.secret_key),
            session_token: None,
            allow_http: cfg.allow_http,
            virtual_hosted_style: cfg.virtual_hosted_style,
            metadata_endpoint: None,
        }
    }
}

impl S3Options {
    /// Constructs [`S3Options`] that resolves credentials from environment variables, container
    /// task roles, EKS IRSA / Pod Identity, or EC2 IMDSv2 when explicit keys are omitted.
    pub fn from_env_or_imds(
        endpoint: Option<String>,
        bucket: impl Into<String>,
        region: Option<String>,
    ) -> Self {
        let resolved_endpoint = endpoint
            .and_then(non_empty_owned)
            .or_else(|| env_non_empty("AWS_ENDPOINT_URL"));
        let allow_http = resolved_endpoint
            .as_deref()
            .is_some_and(|e| e.starts_with("http://"));
        let resolved_region = region
            .and_then(non_empty_owned)
            .or_else(|| env_non_empty("AWS_REGION"))
            .or_else(|| env_non_empty("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| "us-east-1".to_string());
        Self {
            endpoint: resolved_endpoint,
            bucket: bucket.into(),
            region: resolved_region,
            access_key: None,
            secret_key: None,
            session_token: None,
            allow_http,
            virtual_hosted_style: false,
            metadata_endpoint: env_non_empty("AWS_EC2_METADATA_SERVICE_ENDPOINT"),
        }
    }
}

fn non_empty_owned(s: String) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn non_empty_ref(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().and_then(non_empty_owned)
}

fn flag_true(val: Option<String>) -> bool {
    val.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn is_aws_s3_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.starts_with('[') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        None => authority,
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    const AWS_SUFFIXES: &[&str] = &[
        "amazonaws.com",
        "amazonaws.com.cn",
        "amazonaws.eu",
        "c2s.ic.gov",
        "sc2s.sgov.gov",
        "cloud.adc-e.uk",
        "csp.hci.ic.gov",
    ];
    AWS_SUFFIXES.iter().any(|suffix| {
        host == *suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
    })
}

fn parse_imds_base_url(
    base_url: &str,
) -> std::result::Result<(String, SocketAddr, String), String> {
    let stripped = base_url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported IMDS URL scheme: {base_url}"))?;
    let (host_port, raw_path) = match stripped.split_once('/') {
        Some((hp, rest)) => (hp, rest),
        None => (stripped, ""),
    };
    if host_port.is_empty()
        || host_port.contains('@')
        || host_port.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(format!("invalid host in IMDS URL: {base_url}"));
    }
    if raw_path.contains(['?', '#']) || raw_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid path in IMDS URL: {base_url}"));
    }
    let path_prefix = {
        let p = raw_path.trim_end_matches('/');
        if p.is_empty() {
            String::new()
        } else {
            format!("/{p}")
        }
    };
    let addr_str = if host_port.starts_with('[') {
        if host_port.ends_with(']') {
            format!("{host_port}:80")
        } else {
            host_port.to_string()
        }
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr_str}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {addr_str}"))?;
    Ok((host_port.to_string(), addr, path_prefix))
}

enum ChunkDecode {
    Complete(Vec<u8>),
    Incomplete,
    Invalid(String),
}

fn decode_chunked_body(data: &[u8]) -> ChunkDecode {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return ChunkDecode::Incomplete;
        };
        let Ok(line_str) = std::str::from_utf8(&data[pos..pos + line_rel]) else {
            return ChunkDecode::Invalid("non-UTF-8 chunk size".to_string());
        };
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
            return ChunkDecode::Invalid(format!("invalid chunk size {size_hex:?}"));
        };
        pos += line_rel + 2;
        if chunk_size == 0 {
            if data[pos..].starts_with(b"\r\n") || data[pos..].windows(4).any(|w| w == b"\r\n\r\n")
            {
                return ChunkDecode::Complete(out);
            }
            return ChunkDecode::Incomplete;
        }
        let Some(chunk_end) = pos.checked_add(chunk_size) else {
            return ChunkDecode::Invalid("chunk size overflow".to_string());
        };
        if out.len().saturating_add(chunk_size) > IMDS_MAX_RESPONSE_BYTES {
            return ChunkDecode::Invalid(format!(
                "chunked body exceeded {IMDS_MAX_RESPONSE_BYTES}-byte limit"
            ));
        }
        let Some(after_crlf) = chunk_end.checked_add(2) else {
            return ChunkDecode::Invalid("chunk end overflow".to_string());
        };
        if data.len() < after_crlf {
            return ChunkDecode::Incomplete;
        }
        if &data[chunk_end..after_crlf] != b"\r\n" {
            return ChunkDecode::Invalid("missing CRLF after chunk data".to_string());
        }
        out.extend_from_slice(&data[pos..chunk_end]);
        pos = after_crlf;
    }
}

fn parse_imds_headers(
    hdr_bytes: &[u8],
    label: &str,
) -> std::result::Result<(u16, Option<usize>, bool), String> {
    let hdr_str = std::str::from_utf8(hdr_bytes)
        .map_err(|e| format!("{label}: non-UTF-8 HTTP response headers: {e}"))?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let status_code_str = status_parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("{label}: unexpected status line: {status_line:?}"));
    }
    let status_code: u16 = status_code_str
        .parse()
        .map_err(|_| format!("{label}: invalid HTTP status line: {status_line:?}"))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trim = val.trim();
            if name_lower == "content-length" {
                let parsed = val_trim
                    .parse::<usize>()
                    .map_err(|_| format!("{label}: invalid Content-Length {val_trim:?}"))?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(format!("{label}: conflicting Content-Length headers"));
                }
                content_length = Some(parsed);
            } else if name_lower == "transfer-encoding"
                && val_trim
                    .split(',')
                    .any(|enc| enc.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        }
    }
    Ok((status_code, content_length, is_chunked))
}

fn imds_http_request(
    addr: SocketAddr,
    request_bytes: &[u8],
    deadline: Instant,
    label: &str,
) -> std::result::Result<(u16, Vec<u8>), String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(format!("{label}: timed out"));
    }
    let mut stream = TcpStream::connect_timeout(&addr, remaining)
        .map_err(|e| format!("{label}: connect {addr}: {e}"))?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(format!("{label}: timed out after connect"));
    }
    let _ = stream.set_write_timeout(Some(remaining));
    stream
        .write_all(request_bytes)
        .map_err(|e| format!("{label}: write request: {e}"))?;

    let mut raw = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let mut parsed_meta: Option<(usize, u16, Option<usize>, bool)> = None;

    loop {
        if let Some((hdr_end, _, content_len, is_chunked)) = parsed_meta {
            if is_chunked {
                match decode_chunked_body(&raw[hdr_end..]) {
                    ChunkDecode::Complete(_) => break,
                    ChunkDecode::Invalid(msg) => return Err(format!("{label}: {msg}")),
                    ChunkDecode::Incomplete => {}
                }
            } else if let Some(cl) = content_len
                && raw.len() >= hdr_end + cl
            {
                break;
            }
        }

        if raw.len() > IMDS_MAX_RESPONSE_BYTES {
            return Err(format!(
                "{label}: response exceeded {IMDS_MAX_RESPONSE_BYTES}-byte limit"
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("{label}: read timed out"));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let max_to_read = (IMDS_MAX_RESPONSE_BYTES + 1)
            .saturating_sub(raw.len())
            .min(tmp.len());
        match stream.read(&mut tmp[..max_to_read]) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if parsed_meta.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr_end = pos + 4;
                    let (status, cl, is_chunked) = parse_imds_headers(&raw[..hdr_end], label)?;
                    if !is_chunked
                        && let Some(len) = cl
                        && hdr_end
                            .checked_add(len)
                            .is_none_or(|total| total > IMDS_MAX_RESPONSE_BYTES)
                    {
                        return Err(format!(
                            "{label}: response Content-Length exceeds {IMDS_MAX_RESPONSE_BYTES}-byte limit"
                        ));
                    }
                    parsed_meta = Some((hdr_end, status, cl, is_chunked));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("{label}: read response: {e}")),
        }
    }

    let Some((hdr_end, status_code, content_len, is_chunked)) = parsed_meta else {
        return Err(format!("{label}: incomplete HTTP response headers"));
    };

    let body_bytes = if is_chunked {
        match decode_chunked_body(&raw[hdr_end..]) {
            ChunkDecode::Complete(b) => b,
            ChunkDecode::Incomplete => {
                return Err(format!("{label}: truncated chunked HTTP response"));
            }
            ChunkDecode::Invalid(msg) => return Err(format!("{label}: {msg}")),
        }
    } else if let Some(cl) = content_len {
        if raw.len() < hdr_end + cl {
            return Err(format!(
                "{label}: truncated HTTP response body (expected {cl} bytes, got {})",
                raw.len() - hdr_end
            ));
        }
        raw[hdr_end..hdr_end + cl].to_vec()
    } else {
        if raw.len() > IMDS_MAX_RESPONSE_BYTES {
            return Err(format!(
                "{label}: response exceeded {IMDS_MAX_RESPONSE_BYTES}-byte limit"
            ));
        }
        raw[hdr_end..].to_vec()
    };

    Ok((status_code, body_bytes))
}

fn probe_imdsv2(base_url: &str, timeout: Duration) -> std::result::Result<(), String> {
    let (host_port, addr, path_prefix) = parse_imds_base_url(base_url)?;
    let deadline = Instant::now() + timeout;

    // 1. Obtain a short-lived IMDSv2 session token.
    let token_req = format!(
        "PUT {path_prefix}/latest/api/token HTTP/1.1\r\nHost: {host_port}\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (token_status, token_bytes) =
        imds_http_request(addr, token_req.as_bytes(), deadline, "IMDSv2 token")?;
    if token_status != 200 {
        return Err(format!(
            "unexpected IMDSv2 token HTTP status: {token_status}"
        ));
    }
    let token_body = std::str::from_utf8(&token_bytes)
        .map_err(|e| format!("IMDSv2 token is not valid UTF-8: {e}"))?;
    let token = token_body.trim();
    if token.is_empty() {
        return Err("IMDSv2 returned empty session token".to_string());
    }
    if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("IMDSv2 returned token containing CR/LF or control characters".to_string());
    }

    // 2. Verify an IAM instance profile / role is actually attached (EC2 hosts without an IAM
    //    role still return HTTP 200 for `/latest/api/token`, but return HTTP 404 here).
    let role_req = format!(
        "GET {path_prefix}/latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: {host_port}\r\nX-aws-ec2-metadata-token: {token}\r\nConnection: close\r\n\r\n"
    );
    let (role_status, role_bytes) =
        imds_http_request(addr, role_req.as_bytes(), deadline, "IMDSv2 IAM role")?;
    if role_status != 200 {
        return Err(format!(
            "IMDSv2 IAM security-credentials returned HTTP {role_status} (no IAM role attached)"
        ));
    }
    let role_body = std::str::from_utf8(&role_bytes)
        .map_err(|e| format!("IMDSv2 IAM role response is not valid UTF-8: {e}"))?;
    if role_body.trim().is_empty() {
        return Err("IMDSv2 IAM security-credentials returned empty role name".to_string());
    }
    Ok(())
}

fn build_amazon_s3(opts: &S3Options) -> Result<(AmazonS3, &'static str)> {
    build_amazon_s3_with_env(opts, env_non_empty)
}

fn build_amazon_s3_with_env(
    opts: &S3Options,
    get_env: impl Fn(&str) -> Option<String>,
) -> Result<(AmazonS3, &'static str)> {
    let bucket = opts.bucket.trim();
    validate_bucket_name("S3", bucket)?;
    let region = non_empty_ref(Some(opts.region.as_str()))
        .or_else(|| get_env("AWS_REGION"))
        .or_else(|| get_env("AWS_DEFAULT_REGION"))
        .unwrap_or_else(|| "us-east-1".to_string());
    validate_region(&region)?;
    let endpoint = non_empty_ref(opts.endpoint.as_deref());
    let explicit_ak = non_empty_ref(opts.access_key.as_deref());
    let explicit_sk = non_empty_ref(opts.secret_key.as_deref());
    let explicit_tok = non_empty_ref(opts.session_token.as_deref());

    let (mut builder, auth_source) = match (explicit_ak, explicit_sk) {
        (Some(ak), Some(sk)) => {
            let mut b = AmazonS3Builder::new()
                .with_access_key_id(ak)
                .with_secret_access_key(sk);
            if let Some(tok) = explicit_tok {
                b = b.with_token(tok);
            }
            (b, "static")
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(KelsonError::InvalidArgument(
                "both S3 access_key and secret_key must be provided together (or omit both to use IAM/env/IMDS)".to_string(),
            ));
        }
        (None, None) => {
            let env_ak = get_env("AWS_ACCESS_KEY_ID");
            let env_sk = get_env("AWS_SECRET_ACCESS_KEY");
            match (env_ak, env_sk) {
                (Some(ak), Some(sk)) => {
                    let mut b = AmazonS3Builder::new()
                        .with_access_key_id(ak)
                        .with_secret_access_key(sk);
                    if let Some(tok) = explicit_tok.or_else(|| get_env("AWS_SESSION_TOKEN")) {
                        b = b.with_token(tok);
                    }
                    (b, "env")
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(KelsonError::InvalidArgument(
                        "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set when using env credentials".to_string(),
                    ));
                }
                (None, None) => {
                    if let (Some(token_file), Some(role_arn)) = (
                        get_env("AWS_WEB_IDENTITY_TOKEN_FILE"),
                        get_env("AWS_ROLE_ARN"),
                    ) {
                        let b = AmazonS3Builder::new()
                            .with_config(
                                object_store::aws::AmazonS3ConfigKey::WebIdentityTokenFile,
                                token_file,
                            )
                            .with_config(object_store::aws::AmazonS3ConfigKey::RoleArn, role_arn);
                        (b, "web_identity")
                    } else if let Some(rel_uri) = get_env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
                    {
                        let b = AmazonS3Builder::new().with_config(
                            object_store::aws::AmazonS3ConfigKey::ContainerCredentialsRelativeUri,
                            rel_uri,
                        );
                        (b, "ecs_container")
                    } else if let (Some(full_uri), Some(auth_file)) = (
                        get_env("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
                        get_env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"),
                    ) {
                        let b = AmazonS3Builder::new()
                            .with_config(
                                object_store::aws::AmazonS3ConfigKey::ContainerCredentialsFullUri,
                                full_uri,
                            )
                            .with_config(
                                object_store::aws::AmazonS3ConfigKey::ContainerAuthorizationTokenFile,
                                auth_file,
                            );
                        (b, "eks_pod_identity")
                    } else {
                        if flag_true(get_env("AWS_EC2_METADATA_DISABLED")) {
                            return Err(KelsonError::InvalidArgument(
                                "no S3 credentials found: explicit keys and AWS_* credential env vars are unset and AWS_EC2_METADATA_DISABLED is enabled".to_string(),
                            ));
                        }
                        let explicit_imds = non_empty_ref(opts.metadata_endpoint.as_deref())
                            .or_else(|| get_env("AWS_EC2_METADATA_SERVICE_ENDPOINT"));
                        if explicit_imds.is_none()
                            && let Some(ref ep) = endpoint
                            && !is_aws_s3_endpoint(ep)
                        {
                            return Err(KelsonError::InvalidArgument(format!(
                                "no S3 credentials found for custom S3 endpoint '{ep}': set explicit access_key/secret_key or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (EC2 IMDSv2 fallback only applies to AWS S3 endpoints unless AWS_EC2_METADATA_SERVICE_ENDPOINT is explicitly configured)"
                            )));
                        }
                        let raw_imds_url =
                            explicit_imds.unwrap_or_else(|| DEFAULT_IMDS_ENDPOINT.to_string());
                        let imds_url = raw_imds_url.trim_end_matches('/').to_string();
                        if let Err(reason) = probe_imdsv2(&imds_url, IMDS_PROBE_TIMEOUT) {
                            return Err(KelsonError::Storage(format!(
                                "no S3 credentials found: set explicit keys, AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, or run with EC2 IMDSv2 ({imds_url}: {reason})"
                            )));
                        }
                        (
                            AmazonS3Builder::new().with_metadata_endpoint(&imds_url),
                            "imdsv2",
                        )
                    }
                }
            }
        }
    };

    let client_opts = ClientOptions::new()
        .with_allow_http(opts.allow_http)
        .with_connect_timeout(Duration::from_secs(10))
        .with_timeout(Duration::from_secs(30));

    if let Some(ref ep) = endpoint {
        builder = builder.with_endpoint(ep);
    }
    let s3 = builder
        .with_bucket_name(bucket)
        .with_region(&region)
        .with_allow_http(opts.allow_http)
        .with_virtual_hosted_style_request(opts.virtual_hosted_style)
        .with_conditional_put(S3ConditionalPut::ETagMatch)
        .with_disable_bulk_delete(true)
        .with_http_connector(S3CondDeleteConnector {
            region: region.clone(),
        })
        .with_client_options(client_opts)
        .build()
        .map_err(|e| KelsonError::Storage(format!("S3 builder failed: {e}")))?;
    Ok((s3, auth_source))
}

enum S3Cmd {
    Put {
        key: String,
        data: Vec<u8>,
        mode: PutMode,
        reply: mpsc::SyncSender<Result<ObjectMeta>>,
    },
    Get {
        key: String,
        reply: mpsc::SyncSender<Result<(Vec<u8>, ObjectMeta)>>,
    },
    GetRange {
        key: String,
        range: std::ops::Range<u64>,
        reply: mpsc::SyncSender<Result<Vec<u8>>>,
    },
    GetRanges {
        key: String,
        ranges: Vec<std::ops::Range<u64>>,
        reply: mpsc::SyncSender<Result<Vec<Vec<u8>>>>,
    },
    Delete {
        key: String,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    DeleteIfOlderThan {
        key: String,
        cutoff: chrono::DateTime<chrono::Utc>,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    ListPrefix {
        prefix: String,
        reply: mpsc::SyncSender<Result<Vec<ObjectMeta>>>,
    },
    Exists {
        key: String,
        reply: mpsc::SyncSender<Result<bool>>,
    },
    Head {
        key: String,
        reply: mpsc::SyncSender<Result<Option<ObjectMeta>>>,
    },
}

/// S3-compatible `ObjectStore` (AWS S3 / RustFS / MinIO) powered by
/// `object_store::aws::AmazonS3` with native conditional-write CAS (`If-None-Match: *` and
/// `If-Match: <etag>`).
///
/// Requests are dispatched with bounded concurrency onto a dedicated 2-worker Tokio IO runtime
/// so sync callers never hit nested-runtime panics and concurrent forks/reads execute in parallel.
pub struct S3ObjectStore {
    tx: Mutex<mpsc::SyncSender<S3Cmd>>,
    gets: AtomicU64,
    puts: AtomicU64,
    deletes: AtomicU64,
    cas_conflicts: AtomicU64,
    bytes_written: AtomicU64,
}

impl fmt::Debug for S3ObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ObjectStore").finish()
    }
}

impl S3ObjectStore {
    pub fn connect(cfg: S3Config) -> Result<Self> {
        Self::connect_with_options(S3Options::from(cfg))
    }

    pub fn connect_with_options(opts: S3Options) -> Result<Self> {
        let (s3_raw, auth_source) = build_amazon_s3(&opts)?;
        tracing::info!(
            bucket = %opts.bucket,
            region = %opts.region,
            endpoint = ?opts.endpoint,
            auth_source,
            "connected S3ObjectStore"
        );
        let s3: Arc<AmazonS3> = Arc::new(s3_raw);

        let (tx, rx) = mpsc::sync_channel::<S3Cmd>(S3_CMD_CHANNEL_CAP);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<()>>(1);
        thread::Builder::new()
            .name("kelson-s3-io".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = init_tx.send(Err(KelsonError::Internal(format!(
                            "failed to build S3 IO runtime: {e}"
                        ))));
                        return;
                    }
                };
                let _ = init_tx.send(Ok(()));
                let sem = Arc::new(Semaphore::new(S3_MAX_CONCURRENCY));
                while let Ok(cmd) = rx.recv() {
                    let Ok(permit) = rt.block_on(Arc::clone(&sem).acquire_owned()) else {
                        break;
                    };
                    let s3 = Arc::clone(&s3);
                    rt.spawn(async move {
                        let _permit = permit;
                        match cmd {
                            S3Cmd::Put {
                                key,
                                data,
                                mode,
                                reply,
                            } => {
                                let res = exec_put(&s3, &key, data, mode).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::Get { key, reply } => {
                                let res = exec_get(&s3, &key).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::GetRange { key, range, reply } => {
                                let res = exec_get_range(&s3, &key, range).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::GetRanges { key, ranges, reply } => {
                                let res = exec_get_ranges(&s3, &key, &ranges).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::Delete { key, reply } => {
                                let res = exec_delete(&s3, &key).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::DeleteIfOlderThan { key, cutoff, reply } => {
                                let res = exec_delete_if_older_than(&s3, &key, cutoff).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::ListPrefix { prefix, reply } => {
                                let res = exec_list(&s3, &prefix).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::Exists { key, reply } => {
                                let res = exec_exists(&s3, &key).await;
                                let _ = reply.send(res);
                            }
                            S3Cmd::Head { key, reply } => {
                                let res = exec_head(&s3, &key).await;
                                let _ = reply.send(res);
                            }
                        }
                    });
                }
            })
            .map_err(|e| KelsonError::Internal(format!("failed to spawn S3 IO thread: {e}")))?;

        init_rx.recv().map_err(|_| {
            KelsonError::Internal("S3 IO runtime thread exited during init".to_string())
        })??;

        Ok(Self {
            tx: Mutex::new(tx),
            gets: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            deletes: AtomicU64::new(0),
            cas_conflicts: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
        })
    }

    fn call<T>(&self, make: impl FnOnce(mpsc::SyncSender<Result<T>>) -> S3Cmd) -> Result<T> {
        let (rtx, rrx) = mpsc::sync_channel(1);
        {
            let sender = self
                .tx
                .lock()
                .map_err(|_| KelsonError::Storage("S3 IO command mutex poisoned".to_string()))?;
            sender
                .send(make(rtx))
                .map_err(|_| KelsonError::Storage("S3 IO runtime terminated".to_string()))?;
        }
        rrx.recv()
            .map_err(|_| KelsonError::Storage("S3 IO reply dropped".to_string()))?
    }
}

async fn exec_put(s3: &AmazonS3, key: &str, data: Vec<u8>, mode: PutMode) -> Result<ObjectMeta> {
    let path = ObjPath::from(key);
    let size = data.len();
    let opts = PutOptions {
        mode,
        ..Default::default()
    };
    match s3.put_opts(&path, PutPayload::from(data), opts).await {
        Ok(res) => Ok(ObjectMeta {
            key: key.to_string(),
            size,
            etag: res.e_tag.unwrap_or_default(),
            created_at: chrono::Utc::now(),
        }),
        Err(OsError::AlreadyExists { path, .. }) => Err(KelsonError::AlreadyExists(path)),
        Err(OsError::Precondition { path, source }) => Err(KelsonError::Conflict(format!(
            "S3 precondition failed for {path}: {source}"
        ))),
        Err(e) => Err(KelsonError::Storage(format!("S3 put({key}) failed: {e}"))),
    }
}

async fn exec_get(s3: &AmazonS3, key: &str) -> Result<(Vec<u8>, ObjectMeta)> {
    let path = ObjPath::from(key);
    let res = match s3.get(&path).await {
        Ok(r) => r,
        Err(OsError::NotFound { .. }) => {
            return Err(KelsonError::NotFound(format!("object {key}")));
        }
        Err(e) => return Err(KelsonError::Storage(format!("S3 get({key}) failed: {e}"))),
    };
    let meta = ObjectMeta {
        key: key.to_string(),
        size: res.meta.size as usize,
        etag: res.meta.e_tag.clone().unwrap_or_default(),
        created_at: res.meta.last_modified,
    };
    let bytes = res
        .bytes()
        .await
        .map_err(|e| KelsonError::Storage(format!("S3 read body({key}) failed: {e}")))?;
    Ok((bytes.to_vec(), meta))
}

async fn exec_get_range(s3: &AmazonS3, key: &str, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
    let path = ObjPath::from(key);
    if range.start == range.end {
        return match s3.head(&path).await {
            Ok(meta) => {
                if range.end > meta.size {
                    Err(KelsonError::InvalidArgument(format!(
                        "byte range {}..{} exceeds object {key} length {}",
                        range.start, range.end, meta.size
                    )))
                } else {
                    Ok(Vec::new())
                }
            }
            Err(OsError::NotFound { .. }) => Err(KelsonError::NotFound(format!("object {key}"))),
            Err(e) => Err(KelsonError::Storage(format!("S3 head({key}) failed: {e}"))),
        };
    }
    match s3.get_range(&path, range.clone()).await {
        Ok(bytes) => Ok(bytes.to_vec()),
        Err(OsError::NotFound { .. }) => Err(KelsonError::NotFound(format!("object {key}"))),
        Err(e) => Err(KelsonError::Storage(format!(
            "S3 get_range({key}, {}..{}) failed: {e}",
            range.start, range.end
        ))),
    }
}

async fn exec_get_ranges(
    s3: &AmazonS3,
    key: &str,
    ranges: &[std::ops::Range<u64>],
) -> Result<Vec<Vec<u8>>> {
    let path = ObjPath::from(key);
    if ranges.is_empty() {
        return match s3.head(&path).await {
            Ok(_) => Ok(Vec::new()),
            Err(OsError::NotFound { .. }) => Err(KelsonError::NotFound(format!("object {key}"))),
            Err(e) => Err(KelsonError::Storage(format!("S3 head({key}) failed: {e}"))),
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
        let meta = match s3.head(&path).await {
            Ok(m) => m,
            Err(OsError::NotFound { .. }) => {
                return Err(KelsonError::NotFound(format!("object {key}")));
            }
            Err(e) => return Err(KelsonError::Storage(format!("S3 head({key}) failed: {e}"))),
        };
        for r in ranges {
            if r.end > meta.size {
                return Err(KelsonError::InvalidArgument(format!(
                    "byte range {}..{} exceeds object {key} length {}",
                    r.start, r.end, meta.size
                )));
            }
        }
        return Ok(vec![Vec::new(); ranges.len()]);
    }
    let fetched = match s3.get_ranges(&path, &non_empty_ranges).await {
        Ok(v) => v,
        Err(OsError::NotFound { .. }) => {
            return Err(KelsonError::NotFound(format!("object {key}")));
        }
        Err(e) => {
            return Err(KelsonError::Storage(format!(
                "S3 get_ranges({key}) failed: {e}"
            )));
        }
    };
    let mut out = vec![Vec::new(); ranges.len()];
    for (idx, bytes) in non_empty_indices.into_iter().zip(fetched) {
        out[idx] = bytes.to_vec();
    }
    Ok(out)
}

async fn exec_delete(s3: &AmazonS3, key: &str) -> Result<bool> {
    let path = ObjPath::from(key);
    match s3.delete(&path).await {
        Ok(()) => Ok(true),
        Err(OsError::NotFound { .. }) => Ok(false),
        Err(e) => Err(KelsonError::Storage(format!(
            "S3 delete({key}) failed: {e}"
        ))),
    }
}

async fn exec_delete_if_older_than(
    s3: &AmazonS3,
    key: &str,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> Result<bool> {
    let path = ObjPath::from(key);
    let meta = match s3.head(&path).await {
        Ok(m) => m,
        Err(OsError::NotFound { .. }) => return Ok(false),
        Err(e) => {
            return Err(KelsonError::Storage(format!("S3 head({key}) failed: {e}")));
        }
    };
    if meta.last_modified == chrono::DateTime::<chrono::Utc>::UNIX_EPOCH {
        return Err(KelsonError::Storage(format!(
            "S3 head({key}) missing Last-Modified required for conditional delete"
        )));
    }
    if meta.last_modified >= cutoff {
        return Ok(false);
    }
    let etag = meta.e_tag.filter(|v| !v.is_empty()).ok_or_else(|| {
        KelsonError::Storage(format!(
            "S3 head({key}) missing ETag required for conditional delete"
        ))
    })?;
    let last_modified_http = meta
        .last_modified
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let credential = s3.credentials().get_credential().await.map_err(|e| {
        KelsonError::Storage(format!(
            "S3 credential lookup for conditional delete({key}) failed: {e}"
        ))
    })?;
    let cond_ctx = S3CondDeleteContext {
        etag,
        last_modified_http,
        credential,
    };
    match S3_COND_DELETE.scope(Some(cond_ctx), s3.delete(&path)).await {
        Ok(()) => Ok(true),
        Err(OsError::NotFound { .. })
        | Err(OsError::Precondition { .. })
        | Err(OsError::AlreadyExists { .. }) => Ok(false),
        Err(e) => Err(KelsonError::Storage(format!(
            "S3 conditional delete({key}) failed: {e}"
        ))),
    }
}

async fn exec_list(s3: &AmazonS3, prefix: &str) -> Result<Vec<ObjectMeta>> {
    // List at directory boundary so partial segment prefixes (e.g. `bp/a`) match properly.
    let dir_prefix = if prefix.is_empty() {
        None
    } else if prefix.ends_with('/') {
        Some(ObjPath::from(prefix.trim_end_matches('/')))
    } else {
        prefix.rsplit_once('/').map(|(dir, _)| ObjPath::from(dir))
    };
    let mut stream = s3.list(dir_prefix.as_ref());
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        let meta =
            item.map_err(|e| KelsonError::Storage(format!("S3 list({prefix}) failed: {e}")))?;
        let key = meta.location.to_string();
        if key.starts_with(prefix) {
            out.push(ObjectMeta {
                key,
                size: meta.size as usize,
                etag: meta.e_tag.unwrap_or_default(),
                created_at: meta.last_modified,
            });
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

async fn exec_exists(s3: &AmazonS3, key: &str) -> Result<bool> {
    let path = ObjPath::from(key);
    match s3.head(&path).await {
        Ok(_) => Ok(true),
        Err(OsError::NotFound { .. }) => Ok(false),
        Err(e) => Err(KelsonError::Storage(format!("S3 head({key}) failed: {e}"))),
    }
}

async fn exec_head(s3: &AmazonS3, key: &str) -> Result<Option<ObjectMeta>> {
    let path = ObjPath::from(key);
    match s3.head(&path).await {
        Ok(meta) => Ok(Some(ObjectMeta {
            key: key.to_string(),
            size: meta.size as usize,
            etag: meta.e_tag.unwrap_or_default(),
            created_at: meta.last_modified,
        })),
        Err(OsError::NotFound { .. }) => Ok(None),
        Err(e) => Err(KelsonError::Storage(format!("S3 head({key}) failed: {e}"))),
    }
}

impl ObjectStore for S3ObjectStore {
    fn put(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let len = data.len() as u64;
        let res = self.call(|reply| S3Cmd::Put {
            key: key.to_string(),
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
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.call(|reply| S3Cmd::Get {
            key: key.to_string(),
            reply,
        })
    }

    fn get_range(&self, key: &str, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
        validate_key(key)?;
        if range.start > range.end {
            return Err(KelsonError::InvalidArgument(format!(
                "invalid byte range {}..{} for {key}",
                range.start, range.end
            )));
        }
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.call(|reply| S3Cmd::GetRange {
            key: key.to_string(),
            range,
            reply,
        })
    }

    fn get_ranges(&self, key: &str, ranges: &[std::ops::Range<u64>]) -> Result<Vec<Vec<u8>>> {
        validate_key(key)?;
        for r in ranges {
            if r.start > r.end {
                return Err(KelsonError::InvalidArgument(format!(
                    "invalid byte range {}..{} for {key}",
                    r.start, r.end
                )));
            }
        }
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.call(|reply| S3Cmd::GetRanges {
            key: key.to_string(),
            ranges: ranges.to_vec(),
            reply,
        })
    }

    fn put_if_absent(&self, key: &str, data: Vec<u8>) -> Result<ObjectMeta> {
        validate_key(key)?;
        let len = data.len() as u64;
        let res = self.call(|reply| S3Cmd::Put {
            key: key.to_string(),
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
        let len = data.len() as u64;
        let res = self.call(|reply| S3Cmd::Put {
            key: key.to_string(),
            data,
            mode: PutMode::Update(UpdateVersion {
                e_tag: Some(expected_etag.to_string()),
                version: None,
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
        let removed = self.call(|reply| S3Cmd::Delete {
            key: key.to_string(),
            reply,
        })?;
        if removed {
            self.deletes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        validate_prefix(prefix)?;
        self.call(|reply| S3Cmd::ListPrefix {
            prefix: prefix.to_string(),
            reply,
        })
    }

    fn exists(&self, key: &str) -> Result<bool> {
        validate_key(key)?;
        self.call(|reply| S3Cmd::Exists {
            key: key.to_string(),
            reply,
        })
    }

    fn touch_if_stale(&self, key: &str, max_age: Duration) -> Result<bool> {
        validate_key(key)?;
        let Some(meta) = self.call(|reply| S3Cmd::Head {
            key: key.to_string(),
            reply,
        })?
        else {
            return Ok(false);
        };
        if max_age.is_zero() {
            // S3 has no in-place mtime touch; tell caller to rewrite via `put`.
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
        let removed = self.call(|reply| S3Cmd::DeleteIfOlderThan {
            key: key.to_string(),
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
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;

    fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key: &str| map.get(key).cloned().and_then(non_empty_owned)
    }

    #[test]
    fn s3_options_debug_redacts_secret_and_session_token() {
        let opts = S3Config::local_rustfs("http://127.0.0.1:9000", "bkt")
            .with_session_token("sts-tok-secret-999");
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("kelsonsecret123"));
        assert!(!dbg.contains("sts-tok-secret-999"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn s3_credential_chain_supports_static_env_ecs_and_rejects_partial_or_missing() {
        // 1) Explicit static + session_token
        let opts_static = S3Options {
            endpoint: Some("http://127.0.0.1:9000".to_string()),
            bucket: "kelson-test".to_string(),
            region: "us-east-1".to_string(),
            access_key: Some("AKIASTATIC".to_string()),
            secret_key: Some("SECRETSTATIC".to_string()),
            session_token: Some("TOKENSTATIC".to_string()),
            allow_http: true,
            virtual_hosted_style: false,
            metadata_endpoint: None,
        };
        let (_, src) = build_amazon_s3_with_env(&opts_static, env_from(&[])).unwrap();
        assert_eq!(src, "static");

        // 1b) Invalid bucket/region rejected before URL construction
        let mut bad_bucket = opts_static.clone();
        bad_bucket.bucket = "bkt@evil.com?x=1".to_string();
        assert!(matches!(
            build_amazon_s3_with_env(&bad_bucket, env_from(&[])),
            Err(KelsonError::InvalidArgument(_))
        ));
        let mut bad_region = opts_static.clone();
        bad_region.region = "us-east-1#evil".to_string();
        assert!(matches!(
            build_amazon_s3_with_env(&bad_region, env_from(&[])),
            Err(KelsonError::InvalidArgument(_))
        ));

        // 2) Partial explicit key fails cleanly
        let mut partial = opts_static.clone();
        partial.secret_key = None;
        assert!(matches!(
            build_amazon_s3_with_env(&partial, env_from(&[])),
            Err(KelsonError::InvalidArgument(_))
        ));

        // 3) Env credentials (AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY + AWS_SESSION_TOKEN)
        let opts_ambient = S3Config::from_env_or_imds("http://127.0.0.1:9000", "kelson-test", "");
        let (_, src) = build_amazon_s3_with_env(
            &opts_ambient,
            env_from(&[
                ("AWS_ACCESS_KEY_ID", "AKIAENV"),
                ("AWS_SECRET_ACCESS_KEY", "SECRETENV"),
                ("AWS_SESSION_TOKEN", "TOKENV"),
                ("AWS_REGION", "eu-west-1"),
            ]),
        )
        .unwrap();
        assert_eq!(src, "env");

        // 4) ECS container credentials via AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
        let (_, src) = build_amazon_s3_with_env(
            &opts_ambient,
            env_from(&[(
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
                "/v2/credentials/abc",
            )]),
        )
        .unwrap();
        assert_eq!(src, "ecs_container");

        // 5) Missing credentials + IMDS disabled returns clean InvalidArgument error
        let err = build_amazon_s3_with_env(
            &opts_ambient,
            env_from(&[("AWS_EC2_METADATA_DISABLED", "true")]),
        )
        .unwrap_err();
        assert!(matches!(err, KelsonError::InvalidArgument(_)));

        // 5b) AWS_EC2_METADATA_DISABLED is respected case-insensitively ("TRUE", "1") even without custom endpoint
        let opts_aws_default =
            S3Options::from_env_or_imds(None, "kelson-test", Some("us-east-1".into()));
        for val in ["TRUE", "1", "True"] {
            let err = build_amazon_s3_with_env(
                &opts_aws_default,
                env_from(&[("AWS_EC2_METADATA_DISABLED", val)]),
            )
            .unwrap_err();
            assert!(
                matches!(err, KelsonError::InvalidArgument(_)),
                "AWS_EC2_METADATA_DISABLED={val} must return InvalidArgument"
            );
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> (String, HashMap<String, String>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut raw = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&tmp[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        let mut lines = text.split("\r\n");
        let req_line = lines.next().unwrap_or("").to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (req_line, headers)
    }

    fn spawn_mock_imds(
        token_resp: Vec<u8>,
        role_resp: Option<Vec<u8>>,
        expected_token: Option<String>,
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicU64>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests_seen = Arc::new(AtomicU64::new(0));
        let req_count_srv = Arc::clone(&requests_seen);
        let token_matched = Arc::new(AtomicBool::new(false));
        let token_matched_srv = Arc::clone(&token_matched);

        let handle = thread::spawn(move || {
            let expected_conns = if role_resp.is_some() { 2 } else { 1 };
            let _ = listener.set_nonblocking(false);
            for _ in 0..expected_conns {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                req_count_srv.fetch_add(1, Ordering::SeqCst);
                let (req_line, headers) = read_http_request(&mut stream);
                if req_line.starts_with("PUT /latest/api/token ") {
                    let _ = stream.write_all(&token_resp);
                } else if req_line.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
                    if let Some(ref exp) = expected_token
                        && headers.get("x-aws-ec2-metadata-token").map(String::as_str)
                            == Some(exp.as_str())
                    {
                        token_matched_srv.store(true, Ordering::SeqCst);
                    }
                    if let Some(ref resp) = role_resp {
                        let _ = stream.write_all(resp);
                    }
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });
        (addr, requests_seen, token_matched, handle)
    }

    #[test]
    fn s3_credential_chain_imdsv2_probe_succeeds_on_mock_and_fails_cleanly_when_unreachable() {
        let token_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nmocktoken".to_vec();
        let role_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nkelson-node-role\n"
                .to_vec();
        let (addr, reqs, token_matched, server) =
            spawn_mock_imds(token_resp, Some(role_resp), Some("mocktoken".to_string()));

        let mut opts = S3Options::from_env_or_imds(None, "kelson-imds", Some("us-east-1".into()));
        opts.metadata_endpoint = Some(format!("http://{addr}"));
        let (_, src) = build_amazon_s3_with_env(&opts, env_from(&[])).unwrap();
        assert_eq!(src, "imdsv2");
        server.join().unwrap();
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        assert!(token_matched.load(Ordering::SeqCst));

        // Bind-and-drop ephemeral port so connection is refused immediately.
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let mut opts_fail =
            S3Options::from_env_or_imds(None, "kelson-imds", Some("us-east-1".into()));
        opts_fail.metadata_endpoint = Some(format!("http://{dead_addr}"));
        let err = build_amazon_s3_with_env(&opts_fail, env_from(&[])).unwrap_err();
        assert!(matches!(err, KelsonError::Storage(_)));
        assert!(err.to_string().contains("no S3 credentials found"));
    }

    #[test]
    fn probe_imdsv2_requires_attached_iam_role_and_valid_token() {
        // 1) EC2 host with IMDSv2 enabled (200 on /latest/api/token) but NO IAM role attached
        //    (404 on /latest/meta-data/iam/security-credentials/) -> MUST fail!
        let (addr, reqs, token_matched, server) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ntok-no-role".to_vec(),
            Some(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
                    .to_vec(),
            ),
            Some("tok-no-role".to_string()),
        );
        let err = probe_imdsv2(&format!("http://{addr}"), Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        assert!(token_matched.load(Ordering::SeqCst));
        assert!(err.contains("404"), "expected 404 error, got: {err}");

        // 1b) Verify build_amazon_s3_with_env also rejects EC2-without-role cleanly.
        let (addr_b, _, _, server_b) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntok-ci-ec2"
                .to_vec(),
            Some(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            ),
            Some("tok-ci-ec2".to_string()),
        );
        let mut opts_no_role =
            S3Options::from_env_or_imds(None, "kelson-imds", Some("us-east-1".into()));
        opts_no_role.metadata_endpoint = Some(format!("http://{addr_b}"));
        let build_err = build_amazon_s3_with_env(&opts_no_role, env_from(&[])).unwrap_err();
        server_b.join().unwrap();
        assert!(matches!(build_err, KelsonError::Storage(_)));
        assert!(build_err.to_string().contains("no S3 credentials found"));

        // 2) 200 on /latest/api/token + 200 with whitespace-only body on security-credentials -> MUST fail!
        let (addr, reqs, token_matched, server) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntok-spaces"
                .to_vec(),
            Some(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n \t\r\n \n"
                    .to_vec(),
            ),
            Some("tok-spaces".to_string()),
        );
        let err = probe_imdsv2(&format!("http://{addr}"), Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        assert!(token_matched.load(Ordering::SeqCst));
        assert!(
            err.contains("empty role"),
            "expected empty role error, got: {err}"
        );

        // 3) 200 on /latest/api/token + 200 with "kelson-node-role\n" -> MUST succeed and pass token header!
        //    Also exercises split TCP writes and Transfer-Encoding: chunked.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let split_addr = listener.local_addr().unwrap();
        let saw_exact_token = Arc::new(AtomicBool::new(false));
        let saw_exact_srv = Arc::clone(&saw_exact_token);
        let split_server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (req_line, headers) = read_http_request(&mut stream);
                if req_line.starts_with("PUT /latest/api/token ") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(5));
                    let _ = stream.write_all(b"e\r\ntok-issued-123\r\n0\r\n\r\n");
                } else if req_line.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
                    if headers.get("x-aws-ec2-metadata-token").map(String::as_str)
                        == Some("tok-issued-123")
                    {
                        saw_exact_srv.store(true, Ordering::SeqCst);
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(5));
                    let _ = stream.write_all(b"kelson-node-role\n");
                }
            }
        });
        probe_imdsv2(&format!("http://{split_addr}"), Duration::from_secs(2)).unwrap();
        split_server.join().unwrap();
        assert!(saw_exact_token.load(Ordering::SeqCst));

        // 4) Token containing embedded CR/LF MUST be rejected before sending the second request.
        let (addr, reqs, _, server) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\nbad\r\nX-Injected: 1"
                .to_vec(),
            None,
            None,
        );
        let err = probe_imdsv2(&format!("http://{addr}"), Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert_eq!(reqs.load(Ordering::SeqCst), 1);
        assert!(
            err.contains("CR/LF"),
            "expected CR/LF rejection error, got: {err}"
        );

        // 5) Whitespace-only token MUST be rejected before sending the second request.
        let (addr, reqs, _, server) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n \r\n ".to_vec(),
            None,
            None,
        );
        let err = probe_imdsv2(&format!("http://{addr}"), Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert_eq!(reqs.load(Ordering::SeqCst), 1);
        assert!(
            err.contains("empty session token"),
            "expected empty token error, got: {err}"
        );

        // 6) Oversized IMDS response (> 8 KiB) MUST fail bounded read cleanly.
        let huge_body = vec![b'A'; IMDS_MAX_RESPONSE_BYTES + 256];
        let mut huge_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            huge_body.len()
        )
        .into_bytes();
        huge_resp.extend_from_slice(&huge_body);
        let (addr, reqs, _, server) = spawn_mock_imds(huge_resp, None, None);
        let err = probe_imdsv2(&format!("http://{addr}"), Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert_eq!(reqs.load(Ordering::SeqCst), 1);
        assert!(
            err.contains("limit"),
            "expected bounded size limit error, got: {err}"
        );
    }

    #[test]
    fn s3_custom_endpoint_skips_implicit_imds_but_preserves_aws_and_explicit_imds() {
        // Legitimate AWS endpoints (regional, VPC PrivateLink, GovCloud, China, FQDN trailing dot)
        for ep in [
            "https://s3.us-east-1.amazonaws.com",
            "https://bucket.vpce-0123456789abcdef0-abcd1234.s3.us-east-1.vpce.amazonaws.com",
            "https://s3.cn-north-1.amazonaws.com.cn",
            "https://s3-fips.us-gov-west-1.amazonaws.com:443/",
            "https://s3.us-east-1.amazonaws.com.",
        ] {
            assert!(is_aws_s3_endpoint(ep), "expected AWS S3 endpoint: {ep}");
        }
        // Custom / loopback / spoofed endpoints MUST NOT match AWS S3 endpoints
        for ep in [
            "http://127.0.0.1:19000",
            "http://localhost:9000",
            "http://[::1]:9000",
            "https://minio.internal:9000",
            "https://acct.r2.cloudflarestorage.com",
            "https://evil-amazonaws.com",
            "https://s3.amazonaws.com@evil.com",
            "https://evil.com/s3.amazonaws.com",
            "ftp://s3.amazonaws.com",
        ] {
            assert!(
                !is_aws_s3_endpoint(ep),
                "expected non-AWS custom endpoint: {ep}"
            );
        }

        // Custom loopback endpoint with no explicit keys and no explicit metadata_endpoint must fail
        // immediately with InvalidArgument (never falls back to host EC2 IMDSv2).
        let opts_local = S3Options {
            endpoint: Some("http://127.0.0.1:19000".to_string()),
            bucket: "kelson-dev".to_string(),
            region: "us-east-1".to_string(),
            access_key: None,
            secret_key: None,
            session_token: None,
            allow_http: true,
            virtual_hosted_style: false,
            metadata_endpoint: None,
        };
        let err = build_amazon_s3_with_env(&opts_local, env_from(&[])).unwrap_err();
        assert!(matches!(err, KelsonError::InvalidArgument(_)));
        assert!(err.to_string().contains("custom S3 endpoint"));

        // Legitimate AWS VPC endpoint with IMDSv2 still resolves via IMDSv2.
        let (addr_vpc, _, _, server_vpc) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nvpctok1".to_vec(),
            Some(
                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nkelson-node-role\n"
                    .to_vec(),
            ),
            Some("vpctok1".to_string()),
        );
        let mut opts_vpc = S3Options::from_env_or_imds(
            Some("https://bucket.vpce-0123-abcd.s3.us-east-1.vpce.amazonaws.com".to_string()),
            "kelson-vpc",
            Some("us-east-1".to_string()),
        );
        opts_vpc.metadata_endpoint = Some(format!("http://{addr_vpc}"));
        let (_, src) = build_amazon_s3_with_env(&opts_vpc, env_from(&[])).unwrap();
        server_vpc.join().unwrap();
        assert_eq!(src, "imdsv2");

        // Explicit AWS_EC2_METADATA_SERVICE_ENDPOINT opt-in also works with custom endpoints.
        let (addr_optin, _, _, server_optin) = spawn_mock_imds(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\noptintok".to_vec(),
            Some(
                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nkelson-node-role\n"
                    .to_vec(),
            ),
            Some("optintok".to_string()),
        );
        let imds_env_val = format!("http://{addr_optin}");
        let (_, src) = build_amazon_s3_with_env(
            &opts_local,
            env_from(&[("AWS_EC2_METADATA_SERVICE_ENDPOINT", &imds_env_val)]),
        )
        .unwrap();
        server_optin.join().unwrap();
        assert_eq!(src, "imdsv2");
    }

    #[test]
    fn s3_delete_if_older_than_sends_if_match_and_preserves_concurrent_update() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let saw_if_match = Arc::new(AtomicBool::new(false));
        let saw_if_match_srv = Arc::clone(&saw_if_match);
        let inject_race = Arc::new(AtomicBool::new(true));
        let inject_race_srv = Arc::clone(&inject_race);

        let server = thread::spawn(move || {
            let mut objects: HashMap<String, (Vec<u8>, String)> = HashMap::new();
            let mut seq = 0u64;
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
                let key = parts[1].split('?').next().unwrap_or(parts[1]).to_string();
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

                let resp = match method {
                    "PUT" => {
                        seq += 1;
                        let etag = format!("\"etag-{seq}\"");
                        objects.insert(key, (body, etag.clone()));
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes()
                    }
                    "HEAD" => match objects.get(&key).cloned() {
                        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                        Some((data, etag)) => {
                            if inject_race_srv.swap(false, Ordering::AcqRel) {
                                seq += 1;
                                let new_etag = format!("\"etag-{seq}\"");
                                objects.insert(key, (data.clone(), new_etag));
                            }
                            format!(
                                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nLast-Modified: Tue, 29 Dec 2026 23:00:00 GMT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            )
                            .into_bytes()
                        }
                    },
                    "DELETE" => match headers.get("if-match") {
                        Some(expected) => {
                            saw_if_match_srv.store(true, Ordering::Release);
                            if objects.get(&key).map(|(_, e)| e.as_str()) == Some(expected.as_str())
                            {
                                objects.remove(&key);
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                        None => {
                            objects.remove(&key);
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        }
                    },
                    _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec(),
                };
                let _ = stream.write_all(&resp);
            }
        });

        let opts = S3Config::local_rustfs(format!("http://{addr}"), "kelson-test");
        let store = S3ObjectStore::connect(opts).unwrap();
        store.put("p/blob", b"payload".to_vec()).unwrap();
        let future_cutoff = chrono::Utc::now() + chrono::Duration::days(365);

        // First delete_if_older_than hits simulated concurrent ETag bump -> 412 -> returns false.
        assert!(!store.delete_if_older_than("p/blob", future_cutoff).unwrap());
        assert!(saw_if_match.load(Ordering::Acquire));
        assert!(store.exists("p/blob").unwrap());

        // Second attempt matches current ETag -> deletes cleanly.
        assert!(store.delete_if_older_than("p/blob", future_cutoff).unwrap());
        assert!(!store.exists("p/blob").unwrap());

        stop.store(true, Ordering::Release);
        let _ = server.join();
    }

    #[test]
    fn s3_delete_if_older_than_protects_identical_etag_resurrection_and_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let saw_signed_lm = Arc::new(AtomicBool::new(false));
        let saw_signed_lm_srv = Arc::clone(&saw_signed_lm);
        let saw_unsigned_delete = Arc::new(AtomicBool::new(false));
        let saw_unsigned_delete_srv = Arc::clone(&saw_unsigned_delete);
        let inject_identical_etag_race = Arc::new(AtomicBool::new(true));
        let inject_race_srv = Arc::clone(&inject_identical_etag_race);
        let reject_cond_as_501 = Arc::new(AtomicBool::new(false));
        let reject_501_srv = Arc::clone(&reject_cond_as_501);

        let server = thread::spawn(move || {
            // Map key -> (bytes, deterministic_content_etag, last_modified_http)
            let mut objects: HashMap<String, (Vec<u8>, String, String)> = HashMap::new();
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
                let key = parts[1].split('?').next().unwrap_or(parts[1]).to_string();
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

                let resp = match method {
                    "PUT" => {
                        // Content-deterministic ETag (like real S3 MD5(bytes)): re-PUT of identical
                        // bytes keeps the EXACT same ETag while Last-Modified advances!
                        let digest = blake3::hash(&body).to_hex().to_string();
                        let etag = format!("\"{}\"", &digest[..32]);
                        let lm = "Tue, 29 Dec 2026 23:00:00 GMT".to_string();
                        objects.insert(key, (body, etag.clone(), lm));
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes()
                    }
                    "HEAD" => match objects.get(&key).cloned() {
                        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                        Some((data, etag, lm)) => {
                            if inject_race_srv.swap(false, Ordering::AcqRel) {
                                // Simulate concurrent writer resurrecting IDENTICAL bytes:
                                // ETag stays 100% IDENTICAL, only Last-Modified advances!
                                let newer_lm = "Tue, 29 Dec 2026 23:00:10 GMT".to_string();
                                objects.insert(key, (data.clone(), etag.clone(), newer_lm));
                            }
                            format!(
                                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nLast-Modified: {lm}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            )
                            .into_bytes()
                        }
                    },
                    "DELETE" => {
                        let if_match = headers.get("if-match");
                        let if_lm = headers.get("x-amz-if-match-last-modified-time");
                        let auth = headers.get("authorization").map(String::as_str).unwrap_or("");
                        let signed_headers_ok = auth.starts_with("AWS4-HMAC-SHA256 ")
                            && auth
                                .split("SignedHeaders=")
                                .nth(1)
                                .and_then(|rest| rest.split(',').next())
                                .is_some_and(|sh| {
                                    let cols: Vec<&str> = sh.split(';').collect();
                                    cols.contains(&"if-match")
                                        && cols.contains(&"x-amz-if-match-last-modified-time")
                                        && cols.contains(&"host")
                                        && cols.contains(&"x-amz-date")
                                        && cols.contains(&"x-amz-content-sha256")
                                });
                        if if_match.is_none() || if_lm.is_none() || !signed_headers_ok {
                            saw_unsigned_delete_srv.store(true, Ordering::Release);
                            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        } else if reject_501_srv.load(Ordering::Acquire) {
                            // Provider does not support conditional Last-Modified delete.
                            b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        } else {
                            saw_signed_lm_srv.store(true, Ordering::Release);
                            let matches = objects.get(&key).is_some_and(|(_, cur_etag, cur_lm)| {
                                Some(cur_etag.as_str()) == if_match.map(String::as_str)
                                    && Some(cur_lm.as_str()) == if_lm.map(String::as_str)
                            });
                            if matches {
                                objects.remove(&key);
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                    }
                    _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec(),
                };
                let _ = stream.write_all(&resp);
            }
        });

        let opts = S3Config::local_rustfs(format!("http://{addr}"), "kelson-test");
        let store = S3ObjectStore::connect(opts).unwrap();
        store
            .put("p/same-etag-blob", b"deterministic-bytes".to_vec())
            .unwrap();
        let future_cutoff = chrono::Utc::now() + chrono::Duration::days(365);

        // 1. Concurrent identical-ETag resurrection advances Last-Modified:
        //    SigV4-signed x-amz-if-match-last-modified-time returns 412 -> returns false & preserves blob!
        assert!(
            !store
                .delete_if_older_than("p/same-etag-blob", future_cutoff)
                .unwrap()
        );
        assert!(saw_signed_lm.load(Ordering::Acquire));
        assert!(!saw_unsigned_delete.load(Ordering::Acquire));
        assert!(
            store.exists("p/same-etag-blob").unwrap(),
            "identical-ETag resurrected blob with newer Last-Modified must survive GC delete"
        );

        // 2. If the provider rejects x-amz-if-match-last-modified-time with 501 Not Implemented,
        //    delete_if_older_than must fail closed (Err) without deleting or retrying unguarded!
        reject_cond_as_501.store(true, Ordering::Release);
        let err = store
            .delete_if_older_than("p/same-etag-blob", future_cutoff)
            .unwrap_err();
        assert!(matches!(err, KelsonError::Storage(_)));
        assert!(!saw_unsigned_delete.load(Ordering::Acquire));
        assert!(
            store.exists("p/same-etag-blob").unwrap(),
            "unsupported conditional delete must fail closed and preserve object"
        );

        // 3. When supported and no concurrent update occurs, both ETag & Last-Modified match -> deletes!
        reject_cond_as_501.store(false, Ordering::Release);
        assert!(
            store
                .delete_if_older_than("p/same-etag-blob", future_cutoff)
                .unwrap()
        );
        assert!(!store.exists("p/same-etag-blob").unwrap());

        stop.store(true, Ordering::Release);
        let _ = server.join();
    }
}
