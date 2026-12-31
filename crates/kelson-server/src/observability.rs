//! Structured tracing initialization (`pretty` | `json`), request-ID & access-logging
//! middleware, and Prometheus exposition rendering.

use crate::state::AppState;
use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, header},
    middleware::Next,
    response::Response,
};
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone, Debug)]
pub struct RequestId(pub String);

/// Shared slot populated by auth middleware so outer access logging records the resolved subject.
#[derive(Clone, Default)]
pub struct SubjectSlot(pub Arc<Mutex<Option<String>>>);

impl SubjectSlot {
    pub fn set(&self, subject: impl Into<String>) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(subject.into());
        }
    }

    pub fn get(&self) -> String {
        self.0
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "anonymous".to_string())
    }
}

/// Initializes `tracing-subscriber` in `"pretty"` (default) or `"json"` structured log mode.
///
/// Uses `try_init()` so repeated calls in tests are safe no-ops.
pub fn init_tracing(log_format: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,kelson_server=info"));
    if log_format.trim().eq_ignore_ascii_case("json") {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_current_span(true)
            .with_span_list(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_ansi(std::io::stderr().is_terminal())
            .try_init();
    }
}

fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub async fn request_id_and_logging_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let req_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_request_id)
        .unwrap_or_else(|| format!("req_{}", uuid::Uuid::now_v7().simple()));

    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let subject_slot = SubjectSlot::default();
    req.extensions_mut().insert(RequestId(req_id.clone()));
    req.extensions_mut().insert(subject_slot.clone());

    let started = Instant::now();
    let mut resp = next.run(req).await;
    let status = resp.status();
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let subject = subject_slot.get();

    state.metrics.record_http_request(status.as_u16());

    if let Ok(hv) = HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert("x-request-id", hv);
    }

    tracing::info!(
        request_id = %req_id,
        method = %method,
        path = %path,
        status = status.as_u16(),
        latency_ms = latency_ms,
        subject = %subject,
        "http_request"
    );

    resp
}

pub fn wants_prometheus(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|accept| {
            let lower = accept.to_ascii_lowercase();
            lower.contains("text/plain") || lower.contains("application/openmetrics-text")
        })
}

pub fn render_prometheus(state: &AppState) -> String {
    let active_warm = state.leases.active_count();
    let snap = state.metrics.snapshot(active_warm);
    let ext = state.metrics.extended_snapshot();
    let store_stats = state.object_store.stats();
    let cache_stats = state.s3_cache.as_ref().map(|c| c.cache_stats());
    let active_manual = state.active_manual_attachments_count();
    let active_ptys = state.active_ptys_count();
    let active_procs = state.processes.running_count();

    let mut out = String::with_capacity(4096);

    let _ = writeln!(
        out,
        "# HELP kelson_http_requests_total Total HTTP requests handled.\n\
         # TYPE kelson_http_requests_total counter\n\
         kelson_http_requests_total {}\n\
         # HELP kelson_http_errors_total Total HTTP 4xx and 5xx error responses.\n\
         # TYPE kelson_http_errors_total counter\n\
         kelson_http_errors_total {}\n\
         # HELP kelson_http_errors_4xx_total Total HTTP 4xx responses.\n\
         # TYPE kelson_http_errors_4xx_total counter\n\
         kelson_http_errors_4xx_total {}\n\
         # HELP kelson_http_errors_5xx_total Total HTTP 5xx responses.\n\
         # TYPE kelson_http_errors_5xx_total counter\n\
         kelson_http_errors_5xx_total {}\n\
         # HELP kelson_http_auth_failures_total Total HTTP 401/403 authentication and authorization rejections.\n\
         # TYPE kelson_http_auth_failures_total counter\n\
         kelson_http_auth_failures_total {}\n\
         # HELP kelson_http_rate_limited_total Total HTTP 429 rate-limited responses.\n\
         # TYPE kelson_http_rate_limited_total counter\n\
         kelson_http_rate_limited_total {}",
        ext.http_requests,
        ext.http_errors_4xx + ext.http_errors_5xx,
        ext.http_errors_4xx,
        ext.http_errors_5xx,
        ext.auth_failures,
        ext.rate_limited,
    );

    let _ = writeln!(
        out,
        "# HELP kelson_offline_ops_total Total zero-VM workspace filesystem operations.\n\
         # TYPE kelson_offline_ops_total counter\n\
         kelson_offline_ops_total {}\n\
         # HELP kelson_workspace_writes_total Total workspace write/mutation operations.\n\
         # TYPE kelson_workspace_writes_total counter\n\
         kelson_workspace_writes_total {}\n\
         # HELP kelson_workspace_commits_total Total workspace commits recorded.\n\
         # TYPE kelson_workspace_commits_total counter\n\
         kelson_workspace_commits_total {}\n\
         # HELP kelson_compute_execs_total Total compute exec invocations.\n\
         # TYPE kelson_compute_execs_total counter\n\
         kelson_compute_execs_total {}\n\
         # HELP kelson_read_without_vm_ratio Fraction of workspace operations satisfied without booting compute.\n\
         # TYPE kelson_read_without_vm_ratio gauge\n\
         kelson_read_without_vm_ratio {:.6}",
        snap.offline_ops,
        ext.workspace_writes,
        ext.workspace_commits,
        snap.compute_execs,
        snap.read_without_vm_ratio,
    );

    let _ = writeln!(
        out,
        "# HELP kelson_compute_attach_p50_ms Compute attach p50 latency in milliseconds.\n\
         # TYPE kelson_compute_attach_p50_ms gauge\n\
         kelson_compute_attach_p50_ms {:.3}\n\
         # HELP kelson_compute_attach_p99_ms Compute attach p99 latency in milliseconds.\n\
         # TYPE kelson_compute_attach_p99_ms gauge\n\
         kelson_compute_attach_p99_ms {:.3}\n\
         # HELP kelson_handoff_h1_p50_ms Compute handoff H1 p50 latency in milliseconds.\n\
         # TYPE kelson_handoff_h1_p50_ms gauge\n\
         kelson_handoff_h1_p50_ms {:.3}\n\
         # HELP kelson_handoff_h2_p50_ms Compute handoff H2 p50 latency in milliseconds.\n\
         # TYPE kelson_handoff_h2_p50_ms gauge\n\
         kelson_handoff_h2_p50_ms {:.3}",
        snap.attach_p50_ms, snap.attach_p99_ms, snap.handoff_h1_p50_ms, snap.handoff_h2_p50_ms,
    );

    let _ = writeln!(
        out,
        "# HELP kelson_warm_lease_hits_total Warm compute lease cache hits.\n\
         # TYPE kelson_warm_lease_hits_total counter\n\
         kelson_warm_lease_hits_total {}\n\
         # HELP kelson_warm_lease_misses_total Warm compute lease cache misses.\n\
         # TYPE kelson_warm_lease_misses_total counter\n\
         kelson_warm_lease_misses_total {}\n\
         # HELP kelson_warm_lease_evictions_total Warm compute lease evictions.\n\
         # TYPE kelson_warm_lease_evictions_total counter\n\
         kelson_warm_lease_evictions_total {}\n\
         # HELP kelson_active_warm_leases Currently active warm compute leases.\n\
         # TYPE kelson_active_warm_leases gauge\n\
         kelson_active_warm_leases {}\n\
         # HELP kelson_active_manual_attachments Currently active manual compute attachments.\n\
         # TYPE kelson_active_manual_attachments gauge\n\
         kelson_active_manual_attachments {}\n\
         # HELP kelson_active_ptys Currently active interactive PTY sessions.\n\
         # TYPE kelson_active_ptys gauge\n\
         kelson_active_ptys {}\n\
         # HELP kelson_active_processes Currently running background processes.\n\
         # TYPE kelson_active_processes gauge\n\
         kelson_active_processes {}",
        snap.warm_lease_hits,
        snap.warm_lease_misses,
        snap.warm_lease_evictions,
        snap.active_warm_leases,
        active_manual,
        active_ptys,
        active_procs,
    );

    let _ = writeln!(
        out,
        "# HELP kelson_gc_runs_total Total storage garbage collection sweeps.\n\
         # TYPE kelson_gc_runs_total counter\n\
         kelson_gc_runs_total {}\n\
         # HELP kelson_gc_bytes_reclaimed_total Total bytes reclaimed by storage GC.\n\
         # TYPE kelson_gc_bytes_reclaimed_total counter\n\
         kelson_gc_bytes_reclaimed_total {}\n\
         # HELP kelson_object_store_gets_total Total object store GET operations.\n\
         # TYPE kelson_object_store_gets_total counter\n\
         kelson_object_store_gets_total {}\n\
         # HELP kelson_object_store_puts_total Total object store PUT operations.\n\
         # TYPE kelson_object_store_puts_total counter\n\
         kelson_object_store_puts_total {}\n\
         # HELP kelson_object_store_deletes_total Total object store DELETE operations.\n\
         # TYPE kelson_object_store_deletes_total counter\n\
         kelson_object_store_deletes_total {}\n\
         # HELP kelson_object_store_cas_conflicts_total Total object store CAS conflicts.\n\
         # TYPE kelson_object_store_cas_conflicts_total counter\n\
         kelson_object_store_cas_conflicts_total {}\n\
         # HELP kelson_object_store_bytes_stored Total bytes stored in object store.\n\
         # TYPE kelson_object_store_bytes_stored gauge\n\
         kelson_object_store_bytes_stored {}",
        ext.gc_runs,
        ext.gc_bytes_reclaimed,
        store_stats.gets,
        store_stats.puts,
        store_stats.deletes,
        store_stats.cas_conflicts,
        store_stats.total_bytes_stored,
    );

    let (cache_hits, cache_misses) = match cache_stats {
        Some(cs) => (cs.ram_hits + cs.disk_hits + cs.exists_hits, cs.misses),
        None => (0, 0),
    };
    let _ = writeln!(
        out,
        "# HELP kelson_cache_hits_total Total S3 object cache hits (RAM + disk + exists).\n\
         # TYPE kelson_cache_hits_total counter\n\
         kelson_cache_hits_total {}\n\
         # HELP kelson_cache_misses_total Total S3 object cache misses.\n\
         # TYPE kelson_cache_misses_total counter\n\
         kelson_cache_misses_total {}",
        cache_hits, cache_misses,
    );

    if let Some(ref extra_fn) = state.extra_prometheus_metrics {
        let extra = extra_fn();
        if !extra.is_empty() {
            out.push_str(&extra);
            if !extra.ends_with('\n') {
                out.push('\n');
            }
        }
    }

    out
}

/// Renders Prometheus exposition metrics (including any `extra_prometheus_metrics` extension
/// callback) on a Tokio blocking thread so synchronous external metric collectors never stall
/// async worker threads.
pub async fn render_prometheus_async(state: AppState) -> String {
    tokio::task::spawn_blocking(move || render_prometheus(&state))
        .await
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::AppExtensions;
    use crate::state::AppConfig;

    #[test]
    fn accepts_prometheus_content_negotiation() {
        let mut h = HeaderMap::new();
        assert!(!wants_prometheus(&h));
        h.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(!wants_prometheus(&h));
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static("text/plain; version=0.0.4"),
        );
        assert!(wants_prometheus(&h));
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/openmetrics-text; version=1.0.0"),
        );
        assert!(wants_prometheus(&h));
    }

    #[test]
    fn renders_valid_prometheus_exposition() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::open_with_extensions(
            AppConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            AppExtensions {
                extra_prometheus_metrics: Some(Arc::new(|| {
                    "# TYPE custom_extension_gauge gauge\ncustom_extension_gauge 42".to_string()
                })),
                ..Default::default()
            },
        )
        .unwrap();
        state.metrics.record_http_request(200);
        state.metrics.record_http_request(500);
        state.metrics.record_workspace_write();
        state.metrics.record_gc_run(1024);
        let text = render_prometheus(&state);
        assert!(text.contains("kelson_http_requests_total 2"));
        assert!(text.contains("kelson_http_errors_5xx_total 1"));
        assert!(text.contains("kelson_workspace_writes_total 1"));
        assert!(text.contains("kelson_gc_runs_total 1"));
        assert!(text.contains("kelson_gc_bytes_reclaimed_total 1024"));
        assert!(text.contains("kelson_cache_hits_total 0"));
        assert!(text.contains("custom_extension_gauge 42\n"));
    }
}
