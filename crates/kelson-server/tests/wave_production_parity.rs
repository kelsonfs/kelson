//! Comprehensive OSS single-node parity + extension-hook integration test suite.
//!
//! Covers:
//! 1. Single-key auth (`--api-key`) AND pluggable `AppExtensions` (`AuthProvider` with
//!    RBAC/workspace scoping/custom 401 challenge/hot-reload, `QuotaEnforcer` with
//!    per-IP rate limiting behind `trusted_proxies`, workspace count/byte quotas,
//!    `UsageEvent` capture, `AuditSink` fan-out, and `EgressRequestHook` wiring).
//! 2. Auto-LCA merge (`base` omitted), local single-node GC (`state.run_gc_sync()`),
//!    audit hash-chain verification & cursor pagination with `event_type` filtering, and
//!    Prometheus exposition (`/metrics/prometheus` + content-negotiated `/metrics`).
//! 3. Native Git Smart HTTP end-to-end (`git clone`/`git push`, UTF-8 filenames,
//!    read-only rejection, and percent-encoded path RBAC enforcement via `AuthProvider`).
//! 4. Preview Proxy WebSocket upgrade (bidirectional text & binary frames) and
//!    interactive PTY parity (workspace-scoped tickets, `SIGINT` signal frame, and
//!    `?session_id=...&persist=1` scrollback replay on reconnect).
//! 5. CLI subprocess DX parity (`kelson` binary: `~/` expansion, `init` `.gitignore`,
//!    `push`/`diff`/`pull` roundtrip with `--dry-run`, local `gc`, `audit verify`, and
//!    `setup firecracker --json`).
//! 6. Live Docker E2E parity (`#[ignore]`): Docker PTY, background processes, and
//!    `EgressAllowlist` `--internal` network isolation + clean teardown.

use axum::http::{HeaderMap, HeaderValue};
use futures_util::{SinkExt, StreamExt};
use kelson_compute::{EgressHttpRequest, EgressRequestHook};
use kelson_core::{BranchName, ComputeSpec, NetworkMode, Provenance, WorkspaceId};
use kelson_server::auth::{extract_basic_credentials, extract_bearer_token};
use kelson_server::extensions::{
    AppExtensions, AuthDecision, AuthPrincipal, AuthProvider, AuthRole, QuotaEnforcer, UsageEvent,
};
use kelson_server::http::router_with_shutdown;
use kelson_server::state::{AppConfig, AppState};
use kelson_tx::{AuditRecord, AuditSink};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
use tokio_util::sync::CancellationToken;

struct TestServer {
    base: String,
    addr: SocketAddr,
    state: AppState,
    ct: CancellationToken,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.ct.cancel();
    }
}

async fn spawn_server(cfg: AppConfig) -> TestServer {
    spawn_server_with_extensions(cfg, AppExtensions::default()).await
}

async fn spawn_server_with_extensions(cfg: AppConfig, ext: AppExtensions) -> TestServer {
    let state = AppState::open_with_extensions_async(cfg, ext)
        .await
        .expect("open AppState");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    state.set_bound_port(addr.port());
    let ct = CancellationToken::new();
    let app = router_with_shutdown(state.clone(), ct.clone());
    let ct_srv = ct.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { ct_srv.cancelled().await })
        .await;
    });
    TestServer {
        base: format!("http://{addr}"),
        addr,
        state,
        ct,
    }
}

struct DynamicMapAuthProvider {
    tokens: RwLock<HashMap<String, AuthPrincipal>>,
    challenge: Option<String>,
}

impl DynamicMapAuthProvider {
    fn new(entries: Vec<(&str, AuthPrincipal)>, challenge: Option<String>) -> Self {
        Self {
            tokens: RwLock::new(
                entries
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
            ),
            challenge,
        }
    }

    fn replace_tokens(&self, entries: Vec<(&str, AuthPrincipal)>) {
        let mut guard = self.tokens.write().unwrap();
        *guard = entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
    }

    fn lookup(&self, tok: &str) -> Option<AuthPrincipal> {
        self.tokens.read().unwrap().get(tok).cloned()
    }
}

impl AuthProvider for DynamicMapAuthProvider {
    fn auth_enabled(&self) -> bool {
        true
    }

    fn authenticate_http(
        &self,
        _method: &str,
        path: &str,
        headers: &HeaderMap,
        _peer_ip: Option<IpAddr>,
    ) -> AuthDecision {
        if let Some(tok) = extract_bearer_token(headers)
            && let Some(p) = self.lookup(tok)
        {
            return AuthDecision::Allowed(p);
        }
        if path.starts_with("/git/")
            && let Some((u, p)) = extract_basic_credentials(headers)
        {
            if let Some(pr) = self.lookup(&p) {
                return AuthDecision::Allowed(pr);
            }
            if let Some(pr) = self.lookup(&u) {
                return AuthDecision::Allowed(pr);
            }
        }
        AuthDecision::Unauthorized {
            message: "missing or invalid token".to_string(),
            www_authenticate: self.challenge.clone(),
        }
    }
}

struct TestQuotaEnforcer {
    ws_limit: Option<usize>,
    byte_limit: Option<u64>,
    per_key_req_limit: Option<usize>,
    counts: Mutex<HashMap<String, usize>>,
    usage: Mutex<Vec<UsageEvent>>,
}

impl TestQuotaEnforcer {
    fn new(
        ws_limit: Option<usize>,
        byte_limit: Option<u64>,
        per_key_req_limit: Option<usize>,
    ) -> Self {
        Self {
            ws_limit,
            byte_limit,
            per_key_req_limit,
            counts: Mutex::new(HashMap::new()),
            usage: Mutex::new(Vec::new()),
        }
    }

    fn usage_events(&self) -> Vec<UsageEvent> {
        self.usage.lock().unwrap().clone()
    }
}

impl QuotaEnforcer for TestQuotaEnforcer {
    fn check_rate_limit(&self, subject: &str, client_ip: &str) -> std::result::Result<(), u64> {
        let Some(limit) = self.per_key_req_limit else {
            return Ok(());
        };
        let key = if subject == "anonymous" || subject.is_empty() {
            format!("ip:{client_ip}")
        } else {
            format!("sub:{subject}")
        };
        let mut map = self.counts.lock().unwrap();
        let count = map.entry(key).or_insert(0);
        if *count >= limit {
            return Err(3);
        }
        *count += 1;
        Ok(())
    }

    fn check_workspace_create(&self, current_count: usize) -> std::result::Result<(), String> {
        if let Some(limit) = self.ws_limit
            && current_count >= limit
        {
            return Err(format!(
                "quota_exceeded: workspace limit reached ({current_count} >= {limit})"
            ));
        }
        Ok(())
    }

    fn check_workspace_bytes(
        &self,
        ws_id: &str,
        projected_bytes: u64,
    ) -> std::result::Result<(), String> {
        if let Some(limit) = self.byte_limit
            && projected_bytes > limit
        {
            return Err(format!(
                "quota_exceeded: workspace {ws_id} size ({projected_bytes}) exceeds {limit}"
            ));
        }
        Ok(())
    }

    fn record_usage(&self, event: UsageEvent) {
        self.usage.lock().unwrap().push(event);
    }
}

struct RecordingAuditSink {
    actions: Mutex<Vec<String>>,
}

impl RecordingAuditSink {
    fn new() -> Self {
        Self {
            actions: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.actions.lock().unwrap().clone()
    }
}

impl AuditSink for RecordingAuditSink {
    fn on_audit_record(&self, record: &AuditRecord) {
        self.actions.lock().unwrap().push(record.action.clone());
    }
}

struct HeaderTaggingEgressHook {
    calls: Mutex<Vec<(Option<String>, String)>>,
}

impl HeaderTaggingEgressHook {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl EgressRequestHook for HeaderTaggingEgressHook {
    fn on_http_request(
        &self,
        context: Option<&str>,
        req: &mut EgressHttpRequest,
    ) -> kelson_core::Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push((context.map(str::to_string), req.target_host.clone()));
        req.headers
            .push(("X-Kelson-Hook".to_string(), "wired".to_string()));
        Ok(())
    }
}

fn percent_encode_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn isolated_kelson_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kelson"));
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("KELSON_HOME", home.join(".kelson"))
        .env_remove("KELSON_DATA_DIR")
        .env_remove("KELSON_URL")
        .env_remove("KELSON_API_KEY")
        .env_remove("KELSON_PG_URL")
        .env_remove("KELSON_S3_ENDPOINT")
        .env_remove("KELSON_S3_BUCKET")
        .env_remove("KELSON_S3_REGION")
        .env_remove("KELSON_S3_ACCESS_KEY")
        .env_remove("KELSON_S3_SECRET_KEY")
        .env_remove("KELSON_S3_SESSION_TOKEN");
    cmd
}

#[tokio::test]
async fn single_key_auth_and_extension_hooks_end_to_end() {
    let client = reqwest::Client::new();

    // 0. OSS single-key authentication (`--api-key` -> admin; missing/wrong -> 401 Bearer realm="kelson")
    let oss_dir = tempfile::tempdir().unwrap();
    let oss_srv = spawn_server(AppConfig {
        data_dir: oss_dir.path().join("data"),
        api_key: Some("oss-single-key".to_string()),
        ..Default::default()
    })
    .await;

    let unauth_oss = client
        .get(format!("{}/workspaces", oss_srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_oss.status(), 401);
    assert_eq!(
        unauth_oss
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"kelson\"")
    );
    let health_unauth: Value = client
        .get(format!("{}/health", oss_srv.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_unauth["auth_enabled"], true);
    assert!(health_unauth["compute_backend"].is_null());

    let health_authed: Value = client
        .get(format!("{}/health", oss_srv.base))
        .bearer_auth("oss-single-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_authed["compute_backend"], "local");
    drop(oss_srv);

    // 1. Extension hooks end-to-end: AuthProvider + QuotaEnforcer + AuditSink + EgressRequestHook
    let dir = tempfile::tempdir().unwrap();
    let auth_provider = Arc::new(DynamicMapAuthProvider::new(
        vec![
            (
                "tok-reader-a",
                AuthPrincipal::new("reader-a", AuthRole::Reader, Some(vec!["ws-a".to_string()])),
            ),
            (
                "tok-writer-a",
                AuthPrincipal::new("writer-a", AuthRole::Writer, Some(vec!["ws-a".to_string()])),
            ),
            (
                "tok-admin",
                AuthPrincipal::admin().with_subject("super-admin"),
            ),
        ],
        Some("Bearer realm=\"kelson-ext\", scope=\"workspace\"".to_string()),
    ));
    let quota = Arc::new(TestQuotaEnforcer::new(Some(2), Some(256), None));
    let audit_sink = Arc::new(RecordingAuditSink::new());
    let egress_hook = Arc::new(HeaderTaggingEgressHook::new());

    let srv = spawn_server_with_extensions(
        AppConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        },
        AppExtensions {
            auth_provider: Some(Arc::clone(&auth_provider) as Arc<dyn AuthProvider>),
            quota_enforcer: Some(Arc::clone(&quota) as Arc<dyn QuotaEnforcer>),
            egress_hook: Some(Arc::clone(&egress_hook) as Arc<dyn EgressRequestHook>),
            audit_sinks: vec![Arc::clone(&audit_sink) as Arc<dyn AuditSink>],
            ..Default::default()
        },
    )
    .await;

    // Verify EgressRequestHook trait executes cleanly
    let mut sample_req = EgressHttpRequest {
        method: "GET".to_string(),
        target_host: "api.example.test".to_string(),
        target_port: 80,
        request_target: "/v1/ping".to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        upgrade_tls: false,
    };
    egress_hook
        .on_http_request(Some("att-1"), &mut sample_req)
        .unwrap();
    assert!(
        sample_req
            .headers
            .iter()
            .any(|(k, v)| k == "X-Kelson-Hook" && v == "wired")
    );

    // 2. Unauthenticated request returns 401 carrying custom AuthProvider WWW-Authenticate challenge
    let unauth = client
        .get(format!("{}/workspaces", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(
        unauth
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"kelson-ext\", scope=\"workspace\"")
    );

    // 3. Admin creates ws-a and ws-b (filling workspace quota=2) and seeds ws-a
    for ws in ["ws-a", "ws-b"] {
        client
            .post(format!("{}/workspaces", srv.base))
            .bearer_auth("tok-admin")
            .json(&json!({"workspace_id": ws}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    client
        .put(format!("{}/workspaces/ws-a/file", srv.base))
        .bearer_auth("tok-admin")
        .json(&json!({"path": "hello.txt", "content": "hello world\n"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 4. Reader scoped to ["ws-a"]
    let reader_list: Value = client
        .get(format!("{}/workspaces", srv.base))
        .bearer_auth("tok-reader-a")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let reader_ws_ids: Vec<&str> = reader_list["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["workspace_id"].as_str())
        .collect();
    assert_eq!(reader_ws_ids, vec!["ws-a"]);

    assert_eq!(
        client
            .get(format!("{}/workspaces/ws-a/file?path=hello.txt", srv.base))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!(
                "{}/workspaces/ws-a/fs/read?path=hello.txt",
                srv.base
            ))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "hello world\n"
    );
    assert_eq!(
        client
            .post(format!("{}/workspaces/ws-a/grep", srv.base))
            .bearer_auth("tok-reader-a")
            .json(&json!({"pattern": "hello"}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Reader denied on ws-b and mutating/admin endpoints
    assert_eq!(
        client
            .get(format!("{}/workspaces/ws-b/file?path=hello.txt", srv.base))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .put(format!("{}/workspaces/ws-a/file", srv.base))
            .bearer_auth("tok-reader-a")
            .json(&json!({"path": "no.txt", "content": "denied"}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{}/compute/run", srv.base))
            .bearer_auth("tok-reader-a")
            .json(&json!({"workspace_id": "ws-a", "cmd": "echo no"}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(format!("{}/workspaces/ws-a", srv.base))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("{}/audit/verify", srv.base))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 5. Writer scoped to ["ws-a"]
    assert_eq!(
        client
            .put(format!("{}/workspaces/ws-a/file", srv.base))
            .bearer_auth("tok-writer-a")
            .json(&json!({"path": "writer.txt", "content": "ok\n"}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!("{}/compute/run", srv.base))
            .bearer_auth("tok-writer-a")
            .json(&json!({"workspace_id": "ws-a", "cmd": "echo writer-ok"}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .put(format!("{}/workspaces/ws-b/file", srv.base))
            .bearer_auth("tok-writer-a")
            .json(&json!({"path": "denied.txt", "content": "no"}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("{}/audit/verify", srv.base))
            .bearer_auth("tok-writer-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(format!("{}/workspaces/ws-a", srv.base))
            .bearer_auth("tok-writer-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 6. Quotas return 403 quota_exceeded and usage events are captured
    let over_ws = client
        .post(format!("{}/workspaces", srv.base))
        .bearer_auth("tok-admin")
        .json(&json!({"workspace_id": "ws-c"}))
        .send()
        .await
        .unwrap();
    assert_eq!(over_ws.status(), 403);
    let over_ws_body: Value = over_ws.json().await.unwrap();
    assert_eq!(over_ws_body["code"], "quota_exceeded");

    let over_bytes = client
        .put(format!("{}/workspaces/ws-a/file", srv.base))
        .bearer_auth("tok-writer-a")
        .json(&json!({"path": "huge.bin", "content": "x".repeat(512)}))
        .send()
        .await
        .unwrap();
    assert_eq!(over_bytes.status(), 403);
    let over_bytes_body: Value = over_bytes.json().await.unwrap();
    assert_eq!(over_bytes_body["code"], "quota_exceeded");

    let usage = quota.usage_events();
    assert!(
        usage
            .iter()
            .any(|e| e.subject == "writer-a" && e.kind == "workspace.write" && e.bytes == 3),
        "expected writer-a workspace.write usage event, got {usage:?}"
    );
    assert!(
        usage
            .iter()
            .any(|e| e.subject == "writer-a" && e.kind == "compute.exec"),
        "expected writer-a compute.exec usage event, got {usage:?}"
    );

    // 7. Admin allowed audit/verify & workspace delete; AuditSink received live records
    assert_eq!(
        client
            .get(format!("{}/audit/verify", srv.base))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .delete(format!("{}/workspaces/ws-b", srv.base))
            .bearer_auth("tok-admin")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    let sink_actions = audit_sink.snapshot();
    assert!(
        sink_actions.iter().any(|a| a == "workspace.write"),
        "expected AuditSink to receive workspace.write, got {sink_actions:?}"
    );
    assert!(
        sink_actions.iter().any(|a| a == "auth.forbidden"),
        "expected AuditSink to receive auth.forbidden, got {sink_actions:?}"
    );

    // 8. Dynamic credential rotation inside AuthProvider takes effect immediately
    auth_provider.replace_tokens(vec![
        (
            "tok-reader-v2",
            AuthPrincipal::new(
                "reader-v2",
                AuthRole::Reader,
                Some(vec!["ws-a".to_string()]),
            ),
        ),
        (
            "tok-admin",
            AuthPrincipal::admin().with_subject("super-admin"),
        ),
    ]);
    assert_eq!(
        client
            .get(format!("{}/workspaces/ws-a/file?path=hello.txt", srv.base))
            .bearer_auth("tok-reader-v2")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{}/workspaces/ws-a/file?path=hello.txt", srv.base))
            .bearer_auth("tok-reader-a")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test]
async fn per_ip_rate_limiting_behind_trusted_proxies_defeats_spoofed_xff() {
    let dir = tempfile::tempdir().unwrap();
    let quota = Arc::new(TestQuotaEnforcer::new(None, None, Some(2)));
    // Unauthenticated local server exercises `ip:<effective_client_ip>` via QuotaEnforcer.
    let srv = spawn_server_with_extensions(
        AppConfig {
            data_dir: dir.path().join("data"),
            trusted_proxies: vec!["127.0.0.1".to_string()],
            ..Default::default()
        },
        AppExtensions {
            quota_enforcer: Some(quota),
            ..Default::default()
        },
    )
    .await;
    let client = reqwest::Client::new();

    for spoofed_left in ["1.1.1.1", "2.2.2.2"] {
        let resp = client
            .get(format!("{}/workspaces", srv.base))
            .header("x-forwarded-for", format!("{spoofed_left}, 203.0.113.42"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    // Spoofing a new leftmost IP MUST NOT bypass throttling for real client 203.0.113.42.
    let limited = client
        .get(format!("{}/workspaces", srv.base))
        .header("x-forwarded-for", "9.9.9.9, 203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 429);
    let retry_after: u64 = limited
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .expect("missing Retry-After header on 429")
        .to_str()
        .unwrap()
        .parse()
        .expect("Retry-After must be integer seconds");
    assert_eq!(retry_after, 3);

    // Distinct rightmost untrusted client IP gets its own fresh bucket.
    let other_client = client
        .get(format!("{}/workspaces", srv.base))
        .header("x-forwarded-for", "9.9.9.9, 198.51.100.7")
        .send()
        .await
        .unwrap();
    assert_eq!(other_client.status(), 200);
}

#[tokio::test]
async fn auto_lca_merge_local_gc_audit_verify_pagination_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let srv = spawn_server(AppConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    })
    .await;
    let client = reqwest::Client::new();

    for ws in ["ws-live", "ws-drop"] {
        client
            .post(format!("{}/workspaces", srv.base))
            .json(&json!({"workspace_id": ws}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // Seed common ancestor on ws-live, fork feat, diverge both branches.
    client
        .put(format!("{}/workspaces/ws-live/file", srv.base))
        .json(&json!({"path": "base.txt", "content": "ancestor\n"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .post(format!("{}/workspaces/ws-live/fork", srv.base))
        .json(&json!({"new_branch": "feat"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .put(format!("{}/workspaces/ws-live/file", srv.base))
        .json(&json!({"branch": "main", "path": "main-only.txt", "content": "from-main\n"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .put(format!("{}/workspaces/ws-live/file", srv.base))
        .json(&json!({"branch": "feat", "path": "feat-only.txt", "content": "from-feat\n"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Merge with `base` omitted -> auto-LCA resolves common ancestor cleanly.
    let merge_resp: Value = client
        .post(format!("{}/workspaces/ws-live/merge", srv.base))
        .json(&json!({"ours": "main", "theirs": "feat"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(merge_resp["clean"], true);
    assert!(merge_resp["conflicts"].as_array().unwrap().is_empty());

    // Create orphan blobs via both a deleted branch and a deleted workspace.
    client
        .post(format!("{}/workspaces/ws-live/fork", srv.base))
        .json(&json!({"new_branch": "temp-orphan"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .put(format!("{}/workspaces/ws-live/file", srv.base))
        .json(&json!({
            "branch": "temp-orphan",
            "path": "branch-garbage.txt",
            "content": "branch-orphan-payload-1234567890"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .delete(format!(
            "{}/workspaces/ws-live/branches/temp-orphan",
            srv.base
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    client
        .put(format!("{}/workspaces/ws-drop/file", srv.base))
        .json(&json!({
            "path": "ws-garbage.txt",
            "content": "workspace-orphan-payload-0987654321"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .delete(format!("{}/workspaces/ws-drop", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Run local single-node GC with zero grace (no concurrent writers in this test) and confirm reclaimed counts > 0.
    let gc = srv
        .state
        .run_gc_sync_with_grace(std::time::Duration::ZERO)
        .unwrap();
    assert!(gc.blobs_deleted > 0, "gc={gc:?}");
    assert!(gc.trees_deleted > 0, "gc={gc:?}");
    assert!(gc.bytes_reclaimed > 0, "gc={gc:?}");

    // Confirm remaining live workspace files are 100% intact after GC.
    for (path, expected) in [
        ("base.txt", "ancestor\n"),
        ("main-only.txt", "from-main\n"),
        ("feat-only.txt", "from-feat\n"),
    ] {
        let content = client
            .get(format!(
                "{}/workspaces/ws-live/fs/read?path={path}",
                srv.base
            ))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(content, expected, "live file {path} corrupted after GC");
    }

    // Wait briefly for best-effort audit writer tasks to flush.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Audit hash-chain verification.
    let verify: Value = client
        .get(format!("{}/audit/verify", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify["valid"], true);
    assert!(verify["count"].as_u64().unwrap() > 3, "verify={verify}");
    assert!(verify["last_hash"].as_str().is_some_and(|h| !h.is_empty()));

    // Paginate GET /audit?limit=3 via next_before_seq.
    let page1: Value = client
        .get(format!("{}/audit?limit=3", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let p1_records = page1["records"].as_array().unwrap();
    assert_eq!(p1_records.len(), 3);
    let cursor = page1["next_before_seq"]
        .as_i64()
        .expect("missing next_before_seq");

    let page2: Value = client
        .get(format!("{}/audit?limit=3&before_seq={cursor}", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let p2_records = page2["records"].as_array().unwrap();
    assert!(!p2_records.is_empty());
    assert!(
        p2_records
            .iter()
            .all(|r| r["seq"].as_i64().unwrap() < cursor),
        "page2 must contain strictly older seq values than {cursor}"
    );

    // Filter by event_type.
    let write_events: Value = client
        .get(format!("{}/audit?event_type=workspace.write", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let write_records = write_events["records"].as_array().unwrap();
    assert!(!write_records.is_empty());
    assert!(
        write_records
            .iter()
            .all(|r| r["action"].as_str() == Some("workspace.write"))
    );

    // Prometheus exposition endpoint.
    let prom_resp = client
        .get(format!("{}/metrics/prometheus", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let prom_ct = prom_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        prom_ct.starts_with("text/plain"),
        "expected text/plain content-type, got: {prom_ct}"
    );
    let prom_body = prom_resp.text().await.unwrap();
    assert!(prom_body.contains("# TYPE kelson_http_requests_total counter"));
    assert!(prom_body.contains("kelson_gc_runs_total 1"));

    // Content-negotiated /metrics: JSON by default, Prometheus when Accept: text/plain.
    let metrics_json_resp = client
        .get(format!("{}/metrics", srv.base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let json_ct = metrics_json_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        json_ct.contains("application/json"),
        "expected JSON by default, got: {json_ct}"
    );
    let metrics_json: Value = metrics_json_resp.json().await.unwrap();
    assert!(metrics_json["offline_ops"].as_u64().is_some());

    let metrics_text_resp = client
        .get(format!("{}/metrics", srv.base))
        .header(reqwest::header::ACCEPT, "text/plain")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let text_ct = metrics_text_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        text_ct.starts_with("text/plain"),
        "expected text/plain when Accept: text/plain, got: {text_ct}"
    );
    let metrics_text = metrics_text_resp.text().await.unwrap();
    assert!(metrics_text.contains("kelson_offline_ops_total "));
}

#[tokio::test]
async fn git_smart_http_clone_push_utf8_and_rbac_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let auth_provider = Arc::new(DynamicMapAuthProvider::new(
        vec![
            (
                "git-reader",
                AuthPrincipal::new("ci-ro", AuthRole::Reader, Some(vec!["ws-git".to_string()])),
            ),
            (
                "git-writer",
                AuthPrincipal::new("dev-rw", AuthRole::Writer, Some(vec!["ws-git".to_string()])),
            ),
            (
                "other-writer",
                AuthPrincipal::new(
                    "other-rw",
                    AuthRole::Writer,
                    Some(vec!["other-ws".to_string()]),
                ),
            ),
            ("git-admin", AuthPrincipal::admin().with_subject("admin")),
        ],
        None,
    ));
    let srv = spawn_server_with_extensions(
        AppConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        },
        AppExtensions {
            auth_provider: Some(auth_provider),
            ..Default::default()
        },
    )
    .await;
    let client = reqwest::Client::new();

    for ws in ["ws-git", "other-ws"] {
        client
            .post(format!("{}/workspaces", srv.base))
            .bearer_auth("git-admin")
            .json(&json!({"workspace_id": ws}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    let utf8_initial_path = "docs/café-résumé.txt";
    client
        .put(format!("{}/workspaces/ws-git/file", srv.base))
        .bearer_auth("git-writer")
        .json(&json!({"path": "README.md", "content": "# Kelson Git Parity\n"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .put(format!("{}/workspaces/ws-git/file", srv.base))
        .bearer_auth("git-writer")
        .json(&json!({"path": utf8_initial_path, "content": "bonjour café\n"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 1. git clone with reader token succeeds (including UTF-8 path).
    let clone_dir = dir.path().join("cloned-repo");
    let ro_url = format!("http://kelson:git-reader@{}/git/ws-git.git", srv.addr);
    let clone_out = tokio::process::Command::new("git")
        .args(["clone", &ro_url])
        .arg(&clone_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .await
        .expect("run git clone");
    assert!(
        clone_out.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(clone_dir.join("README.md")).unwrap(),
        "# Kelson Git Parity\n"
    );
    assert_eq!(
        std::fs::read_to_string(clone_dir.join(utf8_initial_path)).unwrap(),
        "bonjour café\n"
    );

    // 2. Percent-encoded `/git/ws%2dgit.git/info/refs` denied (403) to other-ws token.
    assert_eq!(
        client
            .get(format!(
                "{}/git/ws%2dgit.git/info/refs?service=git-upload-pack",
                srv.base
            ))
            .bearer_auth("other-writer")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!(
                "{}/git/ws%2dgit.git/info/refs?service=git-receive-pack",
                srv.base
            ))
            .bearer_auth("git-reader")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 3. Commit new ASCII + UTF-8 files; push with reader token fails.
    let utf8_pushed_path = "notes/naïve-über.txt";
    std::fs::create_dir_all(clone_dir.join("notes")).unwrap();
    std::fs::write(clone_dir.join("pushed.txt"), "hello from smart http\n").unwrap();
    std::fs::write(clone_dir.join(utf8_pushed_path), "über naïve payload\n").unwrap();

    for args in [
        vec!["config", "user.name", "Kelson Test"],
        vec!["config", "user.email", "test@kelson.local"],
        vec!["add", "pushed.txt", utf8_pushed_path],
        vec!["commit", "-m", "add ascii and utf8 files"],
    ] {
        let out = tokio::process::Command::new("git")
            .current_dir(&clone_dir)
            .args(&args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let ro_push = tokio::process::Command::new("git")
        .current_dir(&clone_dir)
        .args(["push", &ro_url, "main"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .await
        .unwrap();
    assert!(!ro_push.status.success(), "reader push must be rejected");

    // 4. Push with writer token succeeds and files are immediately readable via /fs/read.
    let rw_url = format!("http://kelson:git-writer@{}/git/ws-git.git", srv.addr);
    let rw_push = tokio::process::Command::new("git")
        .current_dir(&clone_dir)
        .args(["push", &rw_url, "main"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .await
        .unwrap();
    assert!(
        rw_push.status.success(),
        "writer push failed: {}",
        String::from_utf8_lossy(&rw_push.stderr)
    );

    let pushed_ascii = client
        .get(format!(
            "{}/workspaces/ws-git/fs/read?path=pushed.txt",
            srv.base
        ))
        .bearer_auth("git-reader")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(pushed_ascii, "hello from smart http\n");

    let encoded_utf8 = percent_encode_path(utf8_pushed_path);
    let pushed_utf8 = client
        .get(format!(
            "{}/workspaces/ws-git/fs/read?path={encoded_utf8}",
            srv.base
        ))
        .bearer_auth("git-reader")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(pushed_utf8, "über naïve payload\n");
}

#[tokio::test]
async fn preview_proxy_websocket_bidirectional_text_and_binary() {
    let dir = tempfile::tempdir().unwrap();
    let srv = spawn_server(AppConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    })
    .await;
    let client = reqwest::Client::new();

    client
        .post(format!("{}/workspaces", srv.base))
        .json(&json!({"workspace_id": "ws-prev"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // RFC 6455 WebSocket echo server supporting text (0x1), binary (0x2), ping (0x9), and close (0x8).
    let py_srv = r#"import base64, hashlib, socket, struct, sys
port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(4)

def recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def send_frame(sock, opcode, payload):
    hdr = bytes([0x80 | opcode])
    ln = len(payload)
    if ln < 126:
        hdr += bytes([ln])
    elif ln < 65536:
        hdr += bytes([126]) + struct.pack("!H", ln)
    else:
        hdr += bytes([127]) + struct.pack("!Q", ln)
    sock.sendall(hdr + payload)

while True:
    c, _ = srv.accept()
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = c.recv(4096)
        if not chunk:
            break
        req += chunk
    headers = {}
    for line in req.decode("utf-8", "replace").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if headers.get("upgrade", "").lower() == "websocket":
        key = headers["sec-websocket-key"]
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        c.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
        while True:
            b = recvn(c, 2)
            if not b:
                break
            opcode = b[0] & 0x0f
            masked = (b[1] & 0x80) != 0
            ln = b[1] & 0x7f
            if ln == 126:
                ext = recvn(c, 2)
                if not ext:
                    break
                ln = struct.unpack("!H", ext)[0]
            elif ln == 127:
                ext = recvn(c, 8)
                if not ext:
                    break
                ln = struct.unpack("!Q", ext)[0]
            mask = recvn(c, 4) if masked else b""
            payload = recvn(c, ln) if ln else b""
            if payload is None:
                break
            if masked:
                payload = bytes(x ^ mask[i % 4] for i, x in enumerate(payload))
            if opcode == 0x8:
                send_frame(c, 0x8, b"")
                break
            elif opcode == 0x9:
                send_frame(c, 0xA, payload)
            elif opcode in (0x1, 0x2):
                send_frame(c, opcode, payload)
    else:
        body = b"ws-preview-ok"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    c.close()
"#;
    client
        .put(format!("{}/workspaces/ws-prev/file", srv.base))
        .json(&json!({"path": "ws_echo.py", "content": py_srv}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let proc_info: Value = client
        .post(format!("{}/compute/processes", srv.base))
        .json(&json!({
            "workspace_id": "ws-prev",
            "command": format!("python3 ws_echo.py {port}"),
            "expose_ports": [port],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let proc_id = proc_info["proc_id"].as_str().unwrap().to_string();

    // Wait for the managed process to start listening on `port`.
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(r) = client
            .get(format!("{}/workspaces/ws-prev/preview/{port}/", srv.base))
            .send()
            .await
            && r.status().is_success()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "preview upstream did not become ready");

    // Connect WebSocket through `/workspaces/ws-prev/preview/{port}/ws`.
    let ws_url = format!("ws://{}/workspaces/ws-prev/preview/{port}/ws", srv.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url.into_client_request().unwrap())
        .await
        .expect("connect preview websocket");

    // Bidirectional text frame echo.
    ws.send(WsMessage::Text("hello-preview-ws-v2".into()))
        .await
        .unwrap();
    let text_reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(text_reply.to_text().unwrap(), "hello-preview-ws-v2");

    // Bidirectional binary frame echo (arbitrary non-UTF-8 payload).
    let bin_payload: Vec<u8> = vec![0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42];
    ws.send(WsMessage::Binary(bin_payload.clone().into()))
        .await
        .unwrap();
    let bin_reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match bin_reply {
        WsMessage::Binary(bytes) => assert_eq!(bytes.as_ref(), bin_payload.as_slice()),
        other => panic!("expected binary echo frame, got {other:?}"),
    }

    let _ = ws.close(None).await;
    client
        .delete(format!(
            "{}/compute/processes/{proc_id}?commit=false",
            srv.base
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
}

#[tokio::test]
async fn pty_ticket_workspace_scoping_signal_and_scrollback_replay() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "pty-parity-secret";
    let srv = spawn_server(AppConfig {
        data_dir: dir.path().join("data"),
        api_key: Some(secret.to_string()),
        ..Default::default()
    })
    .await;
    let client = reqwest::Client::new();

    for ws in ["ws-pty-a", "ws-pty-b"] {
        client
            .post(format!("{}/workspaces", srv.base))
            .bearer_auth(secret)
            .json(&json!({"workspace_id": ws}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // Ticket scoped to ws-pty-a MUST be rejected (403) on ws-pty-b.
    let scoped_ticket: Value = client
        .post(format!("{}/compute/pty/ticket", srv.base))
        .bearer_auth(secret)
        .json(&json!({"workspace_id": "ws-pty-a", "branch": "main"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let wrong_ws_url = format!(
        "ws://{}/compute/pty?workspace_id=ws-pty-b&branch=main",
        srv.addr
    );
    let mut wrong_req = wrong_ws_url.into_client_request().unwrap();
    wrong_req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!(
            "kelson-pty, {}",
            scoped_ticket["subprotocol"].as_str().unwrap()
        ))
        .unwrap(),
    );
    match tokio_tungstenite::connect_async(wrong_req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(
                resp.status(),
                403,
                "expected 403 for cross-workspace ticket"
            );
        }
        other => panic!("expected HTTP 403 rejection, got {other:?}"),
    }

    // Connect persistent session on ws-pty-a.
    let t1: Value = client
        .post(format!("{}/compute/pty/ticket", srv.base))
        .bearer_auth(secret)
        .json(&json!({"workspace_id": "ws-pty-a", "branch": "main"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_url = format!(
        "ws://{}/compute/pty?workspace_id=ws-pty-a&branch=main&session_id=sess-parity-1&persist=1&cols=80&rows=24",
        srv.addr
    );
    let mut req1 = ws_url.clone().into_client_request().unwrap();
    req1.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!(
            "kelson-pty, {}",
            t1["subprotocol"].as_str().unwrap()
        ))
        .unwrap(),
    );
    let (mut ws1, _) = tokio_tungstenite::connect_async(req1)
        .await
        .expect("connect PTY ws1");
    let ready1: Value =
        serde_json::from_str(ws1.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ready1["type"], "ready");
    assert_eq!(ready1["reattached"], false);
    assert_eq!(ready1["persist"], true);

    // Emit a marker into scrollback.
    ws1.send(WsMessage::Text(
        json!({"type": "input", "data": "echo SCROLLBACK_MARKER_777\n"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let mut seen_marker = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(WsMessage::Binary(b)))) =
            tokio::time::timeout(Duration::from_millis(400), ws1.next()).await
            && String::from_utf8_lossy(&b).contains("SCROLLBACK_MARKER_777")
        {
            seen_marker = true;
            break;
        }
    }
    assert!(seen_marker, "did not observe SCROLLBACK_MARKER_777");

    // Verify {"type":"signal","sig":"SIGINT"} interrupts a sleeping foreground command.
    ws1.send(WsMessage::Text(
        json!({"type": "input", "data": "sleep 30 && echo NEVER_$((1000+234))\n"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    ws1.send(WsMessage::Text(
        json!({"type": "signal", "sig": "SIGINT"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    ws1.send(WsMessage::Text(
        json!({"type": "input", "data": "echo AFTER_SIGINT_OK\n"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let mut after_buf = String::new();
    let sig_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < sig_deadline {
        if let Ok(Some(Ok(WsMessage::Binary(b)))) =
            tokio::time::timeout(Duration::from_millis(400), ws1.next()).await
        {
            after_buf.push_str(&String::from_utf8_lossy(&b));
            if after_buf.contains("AFTER_SIGINT_OK") {
                break;
            }
        }
    }
    assert!(
        after_buf.contains("AFTER_SIGINT_OK"),
        "SIGINT did not restore prompt promptly; captured: {after_buf:?}"
    );
    assert!(
        !after_buf.contains("NEVER_1234"),
        "sleep 30 was not interrupted by SIGINT; captured: {after_buf:?}"
    );

    // Disconnect without closing, then reconnect to verify scrollback replay.
    drop(ws1);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let t2: Value = client
        .post(format!("{}/compute/pty/ticket", srv.base))
        .bearer_auth(secret)
        .json(&json!({"workspace_id": "ws-pty-a", "branch": "main"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut req2 = ws_url.into_client_request().unwrap();
    req2.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!(
            "kelson-pty, {}",
            t2["subprotocol"].as_str().unwrap()
        ))
        .unwrap(),
    );
    let (mut ws2, _) = tokio_tungstenite::connect_async(req2)
        .await
        .expect("reconnect PTY ws2");
    let ready2: Value =
        serde_json::from_str(ws2.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ready2["type"], "ready");
    assert_eq!(ready2["reattached"], true);

    let replay_msg = tokio::time::timeout(Duration::from_secs(2), ws2.next())
        .await
        .expect("timeout waiting for scrollback replay")
        .unwrap()
        .unwrap();
    let replay_text = match replay_msg {
        WsMessage::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
        other => panic!("expected binary scrollback replay frame, got {other:?}"),
    };
    assert!(
        replay_text.contains("SCROLLBACK_MARKER_777"),
        "replayed scrollback missing marker: {replay_text:?}"
    );

    ws2.send(WsMessage::Text(json!({"type": "close"}).to_string().into()))
        .await
        .unwrap();
}

#[test]
fn cli_dx_tilde_gitignore_sync_gc_audit_and_setup_firecracker() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let project = root.path().join("proj");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(project.join("build")).unwrap();

    // 1. Tilde expansion: `--data-dir ~/my-kelson` expands into `$HOME/my-kelson` (never `./~`).
    let create_out = isolated_kelson_cmd(&home, &project)
        .args([
            "--data-dir",
            "~/my-kelson",
            "ws",
            "create",
            "--id",
            "tilde-check",
        ])
        .output()
        .expect("run kelson ws create");
    assert!(
        create_out.status.success(),
        "ws create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    assert!(
        home.join("my-kelson").is_dir(),
        "expected ~/my-kelson under HOME"
    );
    assert!(
        !project.join("~").exists(),
        "literal ./~ directory must never be created"
    );

    // 2. `kelson init` respects .gitignore and prints skip summary.
    std::fs::write(project.join(".gitignore"), "ignored.log\nbuild/\n").unwrap();
    std::fs::write(project.join("keep.txt"), "keep-v1\n").unwrap();
    std::fs::write(project.join("ignored.log"), "secret-log\n").unwrap();
    std::fs::write(project.join("build/out.js"), "console.log(1)\n").unwrap();

    let init_out = isolated_kelson_cmd(&home, &project)
        .args(["--data-dir", "~/my-kelson", "init", "--ws", "cli-proj"])
        .output()
        .expect("run kelson init");
    assert!(
        init_out.status.success(),
        "kelson init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(
        init_stdout.to_ascii_lowercase().contains("skip")
            || init_stdout.to_ascii_lowercase().contains("ignor"),
        "expected gitignore skip summary in init stdout: {init_stdout}"
    );
    assert!(project.join(".kelson.json").is_file());

    // Confirm ignored files are absent from workspace while keep.txt was imported.
    let ws_ls = isolated_kelson_cmd(&home, &project)
        .args(["ws", "list", "--ws", "cli-proj"])
        .output()
        .unwrap();
    assert!(
        ws_ls.status.success(),
        "ws list failed: {}",
        String::from_utf8_lossy(&ws_ls.stderr)
    );
    let ws_ls_stdout = String::from_utf8_lossy(&ws_ls.stdout);
    assert!(ws_ls_stdout.contains("keep.txt"), "list={ws_ls_stdout}");
    assert!(!ws_ls_stdout.contains("ignored.log"), "list={ws_ls_stdout}");
    assert!(
        !ws_ls_stdout.contains("build/out.js"),
        "list={ws_ls_stdout}"
    );

    // 3. `kelson diff`, `kelson push --dry-run`, `kelson push`, `kelson pull --dry-run`, `kelson pull`.
    std::fs::write(project.join("keep.txt"), "keep-v2\n").unwrap();
    std::fs::write(project.join("added.txt"), "added-content\n").unwrap();

    let diff_out = isolated_kelson_cmd(&home, &project)
        .args(["diff"])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_stdout.contains("keep.txt"), "diff={diff_stdout}");
    assert!(diff_stdout.contains("added.txt"), "diff={diff_stdout}");

    let push_dry = isolated_kelson_cmd(&home, &project)
        .args(["push", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        push_dry.status.success(),
        "push --dry-run failed: {}",
        String::from_utf8_lossy(&push_dry.stderr)
    );
    let ws_ls_after_dry = isolated_kelson_cmd(&home, &project)
        .args(["ws", "list", "--ws", "cli-proj"])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&ws_ls_after_dry.stdout).contains("added.txt"),
        "push --dry-run must not mutate workspace"
    );

    let push_out = isolated_kelson_cmd(&home, &project)
        .args(["push", "--msg", "sync update"])
        .output()
        .unwrap();
    assert!(
        push_out.status.success(),
        "push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );

    // Remove local file and verify pull --dry-run leaves disk untouched, then pull restores it.
    std::fs::remove_file(project.join("added.txt")).unwrap();
    std::fs::write(project.join("keep.txt"), "local-stale\n").unwrap();

    let pull_dry = isolated_kelson_cmd(&home, &project)
        .args(["pull", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        pull_dry.status.success(),
        "pull --dry-run failed: {}",
        String::from_utf8_lossy(&pull_dry.stderr)
    );
    assert!(
        !project.join("added.txt").exists(),
        "pull --dry-run must not write files"
    );

    let pull_out = isolated_kelson_cmd(&home, &project)
        .args(["pull"])
        .output()
        .unwrap();
    assert!(
        pull_out.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.join("added.txt")).unwrap(),
        "added-content\n"
    );
    assert_eq!(
        std::fs::read_to_string(project.join("keep.txt")).unwrap(),
        "keep-v2\n"
    );

    // 4. `kelson gc --json`
    let gc_out = isolated_kelson_cmd(&home, &project)
        .args(["gc", "--json"])
        .output()
        .unwrap();
    assert!(
        gc_out.status.success(),
        "gc failed: {}",
        String::from_utf8_lossy(&gc_out.stderr)
    );
    let gc_json: Value = serde_json::from_slice(&gc_out.stdout).expect("valid gc JSON");
    assert!(gc_json.get("commits_kept").is_some());
    assert!(gc_json.get("bytes_reclaimed").is_some());

    // 5. `kelson audit verify --json` (exit 0)
    let audit_out = isolated_kelson_cmd(&home, &project)
        .args(["audit", "verify", "--json"])
        .output()
        .unwrap();
    assert!(
        audit_out.status.success(),
        "audit verify failed: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit_json: Value =
        serde_json::from_slice(&audit_out.stdout).expect("valid audit verify JSON");
    assert_eq!(audit_json["valid"], true);

    // 6. `kelson setup firecracker --json` (valid JSON checklist)
    let setup_out = isolated_kelson_cmd(&home, &project)
        .args(["setup", "firecracker", "--json"])
        .output()
        .unwrap();
    assert!(
        setup_out.status.success(),
        "setup firecracker failed: {}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let setup_json: Value =
        serde_json::from_slice(&setup_out.stdout).expect("valid setup firecracker JSON");
    assert!(setup_json.get("ready").is_some());
    assert!(
        setup_json["checks"]
            .as_array()
            .is_some_and(|c| !c.is_empty())
    );
    assert!(setup_json["run_command"].as_str().is_some());
}

#[tokio::test]
#[ignore = "requires live Docker daemon with alpine:3.21"]
async fn live_docker_pty_process_and_egress_parity() {
    let dir = tempfile::tempdir().unwrap();
    let srv = spawn_server(AppConfig {
        data_dir: dir.path().join("data"),
        compute_backend: Some("docker".to_string()),
        docker_image: Some("alpine:3.21".to_string()),
        ..Default::default()
    })
    .await;
    let client = reqwest::Client::new();

    // Create workspace via API.
    client
        .post(format!("{}/workspaces", srv.base))
        .json(&json!({"workspace_id": "ws-docker-e2e"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 1. Docker interactive PTY (`docker exec -i -t`).
    let ticket: Value = client
        .post(format!("{}/compute/pty/ticket", srv.base))
        .json(&json!({"workspace_id": "ws-docker-e2e", "branch": "main"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_url = format!(
        "ws://{}/compute/pty?workspace_id=ws-docker-e2e&branch=main&cols=80&rows=24",
        srv.addr
    );
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!(
            "kelson-pty, {}",
            ticket["subprotocol"].as_str().unwrap()
        ))
        .unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req)
        .await
        .expect("connect Docker PTY");
    let ready: Value =
        serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ready["type"], "ready");

    ws.send(WsMessage::Text(
        json!({"type": "input", "data": "echo DOCKER_PTY_OK_123\n"})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let mut pty_out = String::new();
    let pty_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < pty_deadline {
        if let Ok(Some(Ok(WsMessage::Binary(b)))) =
            tokio::time::timeout(Duration::from_millis(500), ws.next()).await
        {
            pty_out.push_str(&String::from_utf8_lossy(&b));
            if pty_out.contains("DOCKER_PTY_OK_123") {
                break;
            }
        }
    }
    assert!(
        pty_out.contains("DOCKER_PTY_OK_123"),
        "Docker PTY did not echo marker; got: {pty_out:?}"
    );
    ws.send(WsMessage::Text(json!({"type": "close"}).to_string().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 2. Docker background process: start -> logs -> stop.
    let proc_info: Value = client
        .post(format!("{}/compute/processes", srv.base))
        .json(&json!({
            "workspace_id": "ws-docker-e2e",
            "command": "sh -c 'echo DOCKER_PROC_OK_456; sleep 20'"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let proc_id = proc_info["proc_id"].as_str().unwrap().to_string();

    let mut seen_proc_log = false;
    for _ in 0..30 {
        let logs: Value = client
            .get(format!("{}/compute/processes/{proc_id}/logs", srv.base))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        if logs["entries"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .any(|e| {
                e["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("DOCKER_PROC_OK_456")
            })
        {
            seen_proc_log = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        seen_proc_log,
        "did not observe DOCKER_PROC_OK_456 in process logs"
    );

    let stop_resp: Value = client
        .delete(format!(
            "{}/compute/processes/{proc_id}?commit=false",
            srv.base
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stop_resp["proc_id"], proc_id);

    // 3. EgressAllowlist container + --internal network isolation and clean teardown.
    let egress_ws = WorkspaceId::new("ws-docker-egress");
    srv.state
        .ws_store
        .create_workspace(Some(egress_ws.clone()))
        .unwrap();
    let mut tx = srv
        .state
        .ws_store
        .begin(&egress_ws, &BranchName::main_branch(), Provenance::system())
        .unwrap();
    tx.write("seed.txt", b"egress test\n", false).unwrap();
    tx.commit("seed").unwrap();

    let spec = ComputeSpec {
        vcpu: 1,
        memory_mib: 128,
        network: NetworkMode::EgressAllowlist,
        allowed_hosts: vec!["example.com".to_string()],
        max_duration_sec: 120,
        ..Default::default()
    };
    let att = srv
        .state
        .compute
        .attach(&egress_ws, &BranchName::main_branch(), spec, false)
        .await
        .expect("attach EgressAllowlist Docker container");
    let container_name = srv
        .state
        .compute
        .container_ref(&att.attachment_id)
        .expect("expected Docker container_ref");
    let net_name = container_name.replace("kelson-sbx-", "kelson-net-");

    // Verify direct outbound TCP fails inside --internal network even without proxy vars.
    let bypass = srv
        .state
        .compute
        .exec(
            &att.attachment_id,
            "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy && nc -z -w 2 1.1.1.1 80",
        )
        .await
        .unwrap();
    assert_ne!(
        bypass.exit_code, 0,
        "direct outbound connection must fail inside --internal network"
    );

    srv.state
        .compute
        .release(&att.attachment_id)
        .await
        .expect("release EgressAllowlist Docker container");

    srv.state.shutdown().await;

    // Confirm zero leftover container or network from the EgressAllowlist attachment.
    let ps_out = Command::new("docker")
        .args(["ps", "-a", "--format", "{{.Names}}"])
        .output()
        .expect("docker ps -a");
    let ps_names = String::from_utf8_lossy(&ps_out.stdout);
    assert!(
        !ps_names.lines().any(|l| l == container_name),
        "container {container_name} leaked in docker ps -a: {ps_names}"
    );
    assert!(
        !ps_names.lines().any(|l| l.starts_with("kelson-sbx-")),
        "unexpected leftover kelson-sbx container(s): {ps_names}"
    );

    let net_out = Command::new("docker")
        .args(["network", "ls", "--format", "{{.Name}}"])
        .output()
        .expect("docker network ls");
    let net_names = String::from_utf8_lossy(&net_out.stdout);
    assert!(
        !net_names.lines().any(|l| l == net_name),
        "network {net_name} leaked in docker network ls: {net_names}"
    );
    assert!(
        !net_names.lines().any(|l| l.starts_with("kelson-net-")),
        "unexpected leftover kelson-net network(s): {net_names}"
    );
}
