use axum::{
    extract::Request,
    middleware::{self, Next},
    response::Response,
};
use kelson_server::{
    extensions::{
        AppExtensions, AuthDecision, AuthPrincipal, AuthProvider, AuthRole, QuotaEnforcer,
    },
    http,
    state::{AppConfig, AppState},
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn kelson_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kelson"))
}

fn strip_kelson_env(cmd: &mut Command) {
    for (k, _) in std::env::vars() {
        if k.starts_with("KELSON_")
            || matches!(
                k.as_str(),
                "CLAUDE_CONFIG_DIR"
                    | "CODEX_HOME"
                    | "GROK_HOME"
                    | "ANTIGRAVITY_HOME"
                    | "CLINE_MCP_SETTINGS_PATH"
            )
        {
            cmd.env_remove(k);
        }
    }
}

fn parse_mcp_body(content_type: &str, body: &str) -> Value {
    if content_type.contains("text/event-stream") {
        let mut last = None;
        for line in body.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                let trimmed = rest.trim();
                if !trimmed.is_empty()
                    && let Ok(v) = serde_json::from_str::<Value>(trimmed)
                {
                    last = Some(v);
                }
            }
        }
        last.unwrap_or_else(|| panic!("no JSON data line in SSE body: {body}"))
    } else {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON body ({e}): {body}"))
    }
}

struct TenantPrefixAuthProvider {
    auth_calls: AtomicUsize,
}

impl TenantPrefixAuthProvider {
    fn new() -> Self {
        Self {
            auth_calls: AtomicUsize::new(0),
        }
    }
}

impl AuthProvider for TenantPrefixAuthProvider {
    fn auth_enabled(&self) -> bool {
        true
    }

    fn authenticate_http(
        &self,
        _method: &str,
        _path: &str,
        headers: &axum::http::HeaderMap,
        _peer_ip: Option<IpAddr>,
    ) -> AuthDecision {
        self.auth_calls.fetch_add(1, Ordering::SeqCst);
        let Some(token) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
        else {
            return AuthDecision::Unauthorized {
                message: "missing bearer".to_string(),
                www_authenticate: Some("Bearer realm=\"kelson\"".to_string()),
            };
        };
        match token {
            "tok-admin" => {
                AuthDecision::Allowed(AuthPrincipal::admin().with_subject("cluster-admin"))
            }
            "tok-tenant-a" => AuthDecision::Allowed(AuthPrincipal {
                subject: "user-a".to_string(),
                role: AuthRole::Admin,
                allowed_workspaces: None, // Wildcard within tenant-a!
                scope_owner: Some("ta-".to_string()),
                metadata: Default::default(),
            }),
            "tok-tenant-b" => AuthDecision::Allowed(AuthPrincipal {
                subject: "user-b".to_string(),
                role: AuthRole::Admin,
                allowed_workspaces: None, // Wildcard within tenant-b!
                scope_owner: Some("tb-".to_string()),
                metadata: Default::default(),
            }),
            _ => AuthDecision::Unauthorized {
                message: "invalid token".to_string(),
                www_authenticate: None,
            },
        }
    }

    fn authorize_workspace(
        &self,
        principal: &AuthPrincipal,
        workspace_id: &str,
        required_role: AuthRole,
    ) -> bool {
        if !principal.allows_role(required_role) {
            return false;
        }
        match principal.scope_owner.as_deref() {
            Some(prefix) => workspace_id.starts_with(prefix),
            None => principal.allows_workspace(workspace_id),
        }
    }
}

#[tokio::test]
async fn custom_auth_provider_workspace_seam_and_pre_verified_principal_across_http_and_mcp() {
    let dir = tempfile::tempdir().unwrap();
    let provider = Arc::new(TenantPrefixAuthProvider::new());
    let state = AppState::open_with_extensions(
        AppConfig {
            data_dir: dir.path().to_path_buf(),
            warm_lease_ms: Some(0),
            ..Default::default()
        },
        AppExtensions {
            auth_provider: Some(Arc::clone(&provider) as Arc<dyn AuthProvider>),
            ..Default::default()
        },
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ct = CancellationToken::new();
    let ct_srv = ct.clone();
    let app = http::router_with_shutdown(state.clone(), ct_srv.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { ct_srv.cancelled().await })
            .await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Seed tenant A and tenant B workspaces.
    for (ws, tok) in [("ta-ws", "tok-tenant-a"), ("tb-ws", "tok-tenant-b")] {
        let r = client
            .post(format!("{base}/workspaces"))
            .bearer_auth(tok)
            .json(&json!({ "workspace_id": ws }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "create {ws} failed");
    }

    // Tenant A cannot access Tenant B's workspace routes (despite allowed_workspaces: None!).
    assert_eq!(
        client
            .get(format!("{base}/workspaces/tb-ws/head"))
            .bearer_auth("tok-tenant-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{base}/workspaces/tb-ws/fanout"))
            .bearer_auth("tok-tenant-a")
            .json(&json!({ "count": 2, "prefix": "exp" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!(
                "{base}/workspaces/tb-ws/compare?base=main&head=main"
            ))
            .bearer_auth("tok-tenant-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("{base}/workspaces/tb-ws/policy"))
            .bearer_auth("tok-tenant-a")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // GET /workspaces filters via AuthProvider::filter_visible_workspaces.
    let list_a: Value = client
        .get(format!("{base}/workspaces"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names_a: Vec<&str> = list_a["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["workspace_id"].as_str().unwrap())
        .collect();
    assert_eq!(names_a, vec!["ta-ws"]);

    // Background processes & leases are filtered by tenant.
    let p_a: Value = client
        .post(format!("{base}/compute/processes"))
        .bearer_auth("tok-tenant-a")
        .json(&json!({ "workspace_id": "ta-ws", "command": "sleep 20" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p_b: Value = client
        .post(format!("{base}/compute/processes"))
        .bearer_auth("tok-tenant-b")
        .json(&json!({ "workspace_id": "tb-ws", "command": "sleep 20" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let procs_a: Value = client
        .get(format!("{base}/compute/processes"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proc_ws_a: Vec<&str> = procs_a["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["workspace_id"].as_str().unwrap())
        .collect();
    assert_eq!(proc_ws_a, vec!["ta-ws"]);

    // Manual attachment + checkpoint on tb-ws cannot be resumed by Tenant A.
    let att_b: Value = client
        .post(format!("{base}/compute/attach"))
        .bearer_auth("tok-tenant-b")
        .json(&json!({ "workspace_id": "tb-ws" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let att_b_id = att_b["attachment_id"].as_str().unwrap();
    let cp_b: Value = client
        .post(format!("{base}/compute/checkpoint"))
        .bearer_auth("tok-tenant-b")
        .json(&json!({ "attachment_id": att_b_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cp_b_id = cp_b["checkpoint_id"].as_str().unwrap();
    assert_eq!(
        client
            .post(format!("{base}/compute/resume"))
            .bearer_auth("tok-tenant-a")
            .json(&json!({ "checkpoint_id": cp_b_id }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Leases list hides tb-ws manual attachment from Tenant A.
    let leases_a: Value = client
        .get(format!("{base}/compute/leases"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        leases_a["manual_attachments"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Sessions list & commit isolate Tenant B's session from Tenant A.
    let head_a: Value = client
        .get(format!("{base}/workspaces/ta-ws/head"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let head_b: Value = client
        .get(format!("{base}/workspaces/tb-ws/head"))
        .bearer_auth("tok-tenant-b")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("{base}/sessions/commit"))
            .bearer_auth("tok-tenant-a")
            .json(&json!({
                "session_id": "sess-a",
                "entry_id": "e1",
                "role": "user",
                "content": "hi a",
                "workspace_id": "ta-ws",
                "version_id": head_a["head"]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/sessions/commit"))
            .bearer_auth("tok-tenant-b")
            .json(&json!({
                "session_id": "sess-b",
                "entry_id": "e1",
                "role": "user",
                "content": "hi b",
                "workspace_id": "tb-ws",
                "version_id": head_b["head"]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let sess_list_a: Value = client
        .get(format!("{base}/sessions"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sids_a: Vec<&str> = sess_list_a["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session_id"].as_str().unwrap())
        .collect();
    assert_eq!(sids_a, vec!["sess-a"]);
    assert_eq!(
        client
            .post(format!("{base}/sessions/commit"))
            .bearer_auth("tok-tenant-a")
            .json(&json!({
                "session_id": "sess-b",
                "entry_id": "e2",
                "role": "user",
                "content": "hijack"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // MCP over Streamable HTTP: tools, prompts, resources, subscribe all enforce AuthProvider!
    let mcp_url = format!("{base}/mcp");
    let mcp_call = |tok: &'static str, sid: Option<String>, body: Value| {
        let client = client.clone();
        let mcp_url = mcp_url.clone();
        async move {
            let mut req = client
                .post(&mcp_url)
                .bearer_auth(tok)
                .header("accept", "application/json, text/event-stream")
                .header("content-type", "application/json")
                .json(&body);
            if let Some(s) = sid {
                req = req.header("mcp-session-id", s);
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            let out_sid = resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let text = resp.text().await.unwrap();
            let parsed = if text.trim().is_empty() {
                Value::Null
            } else {
                parse_mcp_body(&ct, &text)
            };
            (status, out_sid, parsed)
        }
    };

    let (st, sid_a, _) = mcp_call(
        "tok-tenant-a",
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "tenant-a-test", "version": "1.0" }
            }
        }),
    )
    .await;
    assert_eq!(st, 200);
    let _ = mcp_call(
        "tok-tenant-a",
        sid_a.clone(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    // MCP workspace_list_all sees ONLY ta-ws.
    let (_, _, ws_all) = mcp_call(
        "tok-tenant-a",
        sid_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "workspace_list_all", "arguments": {} }
        }),
    )
    .await;
    let ws_all_txt = ws_all["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ws_all_txt.contains("ta-ws"));
    assert!(!ws_all_txt.contains("tb-ws"));

    // MCP process_list sees ONLY ta-ws.
    let (_, _, proc_list) = mcp_call(
        "tok-tenant-a",
        sid_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "process_list", "arguments": {} }
        }),
    )
    .await;
    let proc_txt = proc_list["result"]["content"][0]["text"].as_str().unwrap();
    assert!(proc_txt.contains("ta-ws"));
    assert!(!proc_txt.contains("tb-ws"));

    // MCP resources/list and resources/read kelson://workspaces see ONLY ta-ws.
    let (_, _, res_list) = mcp_call(
        "tok-tenant-a",
        sid_a.clone(),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {} }),
    )
    .await;
    let uris: Vec<&str> = res_list["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert!(uris.contains(&"kelson://workspace/ta-ws/branches"));
    assert!(!uris.contains(&"kelson://workspace/tb-ws/branches"));

    let (_, _, res_read) = mcp_call(
        "tok-tenant-a",
        sid_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "kelson://workspaces" }
        }),
    )
    .await;
    let res_read_txt = res_read["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(res_read_txt.contains("ta-ws"));
    assert!(!res_read_txt.contains("tb-ws"));

    // MCP prompts/get (safe_refactor, parallel_explore, review_patch) deny tb-ws and allow ta-ws!
    for (id, prompt_name, args_ok, args_denied) in [
        (
            10,
            "safe_refactor",
            json!({ "workspace_id": "ta-ws", "goal": "clean" }),
            json!({ "workspace_id": "tb-ws", "goal": "steal" }),
        ),
        (
            12,
            "parallel_explore",
            json!({ "workspace_id": "ta-ws", "approaches": "a, b" }),
            json!({ "workspace_id": "tb-ws", "approaches": "a, b" }),
        ),
        (
            14,
            "review_patch",
            json!({ "workspace_id": "ta-ws", "from_version": head_a["head"], "to_version": head_a["head"] }),
            json!({ "workspace_id": "tb-ws", "from_version": head_b["head"], "to_version": head_b["head"] }),
        ),
    ] {
        let (_, _, ok_resp) = mcp_call(
            "tok-tenant-a",
            sid_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "prompts/get",
                "params": { "name": prompt_name, "arguments": args_ok }
            }),
        )
        .await;
        assert!(
            ok_resp["result"]["messages"].is_array(),
            "prompt {prompt_name} should succeed for ta-ws: {ok_resp}"
        );
        let (_, _, deny_resp) = mcp_call(
            "tok-tenant-a",
            sid_a.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": id + 1,
                "method": "prompts/get",
                "params": { "name": prompt_name, "arguments": args_denied }
            }),
        )
        .await;
        assert!(
            deny_resp["error"].is_object(),
            "prompt {prompt_name} MUST deny tb-ws: {deny_resp}"
        );
    }

    // MCP resources/subscribe denies tb-ws.
    let (_, _, sub_deny) = mcp_call(
        "tok-tenant-a",
        sid_a.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "resources/subscribe",
            "params": { "uri": "kelson://workspace/tb-ws/branches" }
        }),
    )
    .await;
    assert!(
        sub_deny["error"].is_object(),
        "subscribe to tb-ws MUST be denied: {sub_deny}"
    );

    // Clean up background processes & manual attachment.
    for (pid, tok) in [
        (p_a["proc_id"].as_str().unwrap(), "tok-tenant-a"),
        (p_b["proc_id"].as_str().unwrap(), "tok-tenant-b"),
    ] {
        let _ = client
            .delete(format!("{base}/compute/processes/{pid}?commit=false"))
            .bearer_auth(tok)
            .send()
            .await;
    }
    let _ = client
        .post(format!("{base}/compute/release"))
        .bearer_auth("tok-tenant-b")
        .json(&json!({ "attachment_id": att_b_id }))
        .send()
        .await;

    ct.cancel();
    state.shutdown().await;

    // Now test pre-verified AuthPrincipal attached by an outer Enterprise middleware -> 0 authenticate_http calls!
    let dir2 = tempfile::tempdir().unwrap();
    let provider2 = Arc::new(TenantPrefixAuthProvider::new());
    let state2 = AppState::open_with_extensions(
        AppConfig {
            data_dir: dir2.path().to_path_buf(),
            warm_lease_ms: Some(0),
            ..Default::default()
        },
        AppExtensions {
            auth_provider: Some(Arc::clone(&provider2) as Arc<dyn AuthProvider>),
            ..Default::default()
        },
    )
    .unwrap();
    state2
        .ws_store
        .create_workspace(Some(kelson_core::WorkspaceId::new("ta-pre")))
        .unwrap();
    state2
        .ws_store
        .create_workspace(Some(kelson_core::WorkspaceId::new("tb-pre")))
        .unwrap();

    async fn inject_enterprise_principal(mut req: Request, next: Next) -> Response {
        req.extensions_mut().insert(AuthPrincipal {
            subject: "ent-pre-verified".to_string(),
            role: AuthRole::Writer,
            allowed_workspaces: None,
            scope_owner: Some("ta-".to_string()),
            metadata: Default::default(),
        });
        next.run(req).await
    }

    let ct2 = CancellationToken::new();
    let ct2_srv = ct2.clone();
    let wrapped = http::router_with_shutdown(state2.clone(), ct2_srv.clone())
        .layer(middleware::from_fn(inject_enterprise_principal));
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l2, wrapped)
            .with_graceful_shutdown(async move { ct2_srv.cancelled().await })
            .await;
    });
    let base2 = format!("http://{a2}");

    // Even WITHOUT an Authorization header, outer middleware's pre-verified AuthPrincipal is honored
    // and authenticate_http is NOT called a second time!
    let pre_list: Value = client
        .get(format!("{base2}/workspaces"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pre_names: Vec<&str> = pre_list["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["workspace_id"].as_str().unwrap())
        .collect();
    assert_eq!(pre_names, vec!["ta-pre"]);
    assert_eq!(
        client
            .get(format!("{base2}/workspaces/tb-pre/head"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        provider2.auth_calls.load(Ordering::SeqCst),
        0,
        "bearer_auth_middleware must NOT re-authenticate when AuthPrincipal is pre-verified"
    );

    ct2.cancel();
    state2.shutdown().await;
}

struct TrackingQuota {
    sizes: Mutex<HashMap<String, u64>>,
    deleted: Mutex<Vec<String>>,
}

impl TrackingQuota {
    fn new() -> Self {
        Self {
            sizes: Mutex::new(HashMap::new()),
            deleted: Mutex::new(Vec::new()),
        }
    }
}

impl QuotaEnforcer for TrackingQuota {
    fn check_rate_limit(&self, _subject: &str, _client_ip: &str) -> Result<(), u64> {
        Ok(())
    }
    fn check_workspace_create(&self, _current_count: usize) -> Result<(), String> {
        Ok(())
    }
    fn check_workspace_bytes(&self, _ws_id: &str, _projected_bytes: u64) -> Result<(), String> {
        Ok(())
    }
    fn on_workspace_mutated(&self, _subject: &str, ws_id: &str, current_bytes: u64) {
        self.sizes
            .lock()
            .unwrap()
            .insert(ws_id.to_string(), current_bytes);
    }
    fn on_workspace_deleted(&self, ws_id: &str) {
        self.sizes.lock().unwrap().remove(ws_id);
        self.deleted.lock().unwrap().push(ws_id.to_string());
    }
}

#[tokio::test]
async fn quota_enforcer_workspace_size_hooks_fire_on_mutations_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let quota = Arc::new(TrackingQuota::new());
    let state = AppState::open_with_extensions(
        AppConfig {
            data_dir: dir.path().to_path_buf(),
            warm_lease_ms: Some(0),
            ..Default::default()
        },
        AppExtensions {
            quota_enforcer: Some(Arc::clone(&quota) as Arc<dyn QuotaEnforcer>),
            ..Default::default()
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ct = CancellationToken::new();
    let ct_srv = ct.clone();
    let app = http::router_with_shutdown(state.clone(), ct_srv.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { ct_srv.cancelled().await })
            .await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    client
        .post(format!("{base}/workspaces"))
        .json(&json!({ "workspace_id": "q-ws" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(quota.sizes.lock().unwrap().get("q-ws").copied(), Some(0));

    client
        .put(format!("{base}/workspaces/q-ws/file"))
        .json(&json!({ "path": "a.txt", "content": "0123456789" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(quota.sizes.lock().unwrap().get("q-ws").copied(), Some(10));

    // MCP write updates tracked workspace bytes as well.
    kelson_server::mcp::dispatch_tool(
        &state,
        "workspace_write",
        &json!({ "workspace_id": "q-ws", "path": "b.txt", "content": "hello" }),
    )
    .await
    .unwrap();
    assert_eq!(quota.sizes.lock().unwrap().get("q-ws").copied(), Some(15));

    // Delete workspace invokes on_workspace_deleted.
    client
        .delete(format!("{base}/workspaces/q-ws"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert!(!quota.sizes.lock().unwrap().contains_key("q-ws"));
    assert!(quota.deleted.lock().unwrap().iter().any(|w| w == "q-ws"));

    ct.cancel();
    state.shutdown().await;
}

#[tokio::test]
async fn control_plane_exact_same_origin_allows_https_ui_and_blocks_mismatches() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open_with_config(AppConfig {
        data_dir: dir.path().to_path_buf(),
        api_key: Some("origin-test-key".to_string()),
        preview_domain: Some("preview.corp.internal".to_string()),
        trusted_proxies: vec!["127.0.0.1".to_string()],
        warm_lease_ms: Some(0),
        ..Default::default()
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ct = CancellationToken::new();
    let ct_srv = ct.clone();
    let app = http::router_with_shutdown(state.clone(), ct_srv.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move { ct_srv.cancelled().await })
        .await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Exact same-origin on non-loopback HTTPS host succeeds WITHOUT KELSON_ALLOWED_ORIGINS!
    let ok = client
        .post(format!("{base}/workspaces"))
        .bearer_auth("origin-test-key")
        .header("host", "kelson.corp.internal")
        .header("x-forwarded-proto", "https")
        .header("origin", "https://kelson.corp.internal")
        .json(&json!({ "workspace_id": "same-origin-ws" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok.status(),
        200,
        "exact same-origin HTTPS control-plane POST must succeed"
    );

    // Scheme mismatch, port mismatch, cross-origin, Origin: null, and preview subdomain Origin MUST be rejected 403!
    for bad_origin in [
        "http://kelson.corp.internal",
        "https://kelson.corp.internal:8443",
        "https://evil.example",
        "null",
        "https://3000-same-origin-ws.preview.corp.internal",
    ] {
        let resp = client
            .get(format!("{base}/workspaces"))
            .bearer_auth("origin-test-key")
            .header("host", "kelson.corp.internal")
            .header("x-forwarded-proto", "https")
            .header("origin", bad_origin)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            403,
            "expected 403 for control-plane origin '{bad_origin}'"
        );
    }

    ct.cancel();
    state.shutdown().await;
}

#[tokio::test]
async fn http_and_mcp_fanout_compare_policy_and_openapi_schemas() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ct = CancellationToken::new();
    let ct_srv = ct.clone();
    let app = http::router_with_shutdown(state.clone(), ct_srv.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { ct_srv.cancelled().await })
            .await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // OpenAPI spec advertises all new endpoints & DTOs.
    let spec: Value = client
        .get(format!("{base}/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for path in [
        "/workspaces/{ws_id}/fanout",
        "/workspaces/{ws_id}/compare",
        "/workspaces/{ws_id}/policy",
    ] {
        assert!(
            spec["paths"][path].is_object(),
            "missing OpenAPI path {path}"
        );
    }
    for schema in [
        "FanoutBranchesRequest",
        "FanoutBranchesResponse",
        "CompareBranchesResponse",
        "WorkspacePolicyResponse",
        "UpdateWorkspacePolicyRequest",
    ] {
        assert!(
            spec["components"]["schemas"][schema].is_object(),
            "missing OpenAPI schema {schema}"
        );
    }

    // Create workspace, seed a file, fanout 3 branches, edit exp-1, compare main..exp-1.
    client
        .post(format!("{base}/workspaces"))
        .json(&json!({ "workspace_id": "fc-ws" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .put(format!("{base}/workspaces/fc-ws/file"))
        .json(&json!({ "path": "app.rs", "content": "fn main() {}\n" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let fanout: Value = client
        .post(format!("{base}/workspaces/fc-ws/fanout"))
        .json(&json!({ "count": 3, "prefix": "exp" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fanout["branches"].as_array().unwrap().len(), 3);
    assert_eq!(fanout["branches"][0]["branch"], "exp-1");
    assert_eq!(fanout["branches"][2]["branch"], "exp-3");

    client
        .put(format!("{base}/workspaces/fc-ws/file"))
        .json(&json!({
            "path": "app.rs",
            "branch": "exp-1",
            "content": "fn main() { println!(\"hi\"); }\n"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let cmp: Value = client
        .get(format!(
            "{base}/workspaces/fc-ws/compare?base=main&head=exp-1"
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cmp["total_changed_files"], 1);
    assert_eq!(cmp["can_fast_forward"], true);
    assert_eq!(cmp["has_conflicts_preview"], false);
    assert!(cmp["unified_diff"].as_str().unwrap().contains("println!"));

    // GET & PATCH /policy
    let pol0: Value = client
        .get(format!("{base}/workspaces/fc-ws/policy"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pol0["is_default"], true);

    let pol1: Value = client
        .patch(format!("{base}/workspaces/fc-ws/policy"))
        .json(&json!({ "scratch_prefixes": ["node_modules", "custom_cache"] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pol1["is_default"], false);
    assert!(
        pol1["scratch_prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "custom_cache")
    );

    // MCP workspace_fanout & workspace_compare
    let mcp_fan = kelson_server::mcp::dispatch_tool(
        &state,
        "workspace_fanout",
        &json!({ "workspace_id": "fc-ws", "count": 2, "prefix": "mcp-exp" }),
    )
    .await
    .unwrap();
    assert_eq!(mcp_fan["branches"].as_array().unwrap().len(), 2);

    let mcp_cmp = kelson_server::mcp::dispatch_tool(
        &state,
        "workspace_compare",
        &json!({ "workspace_id": "fc-ws", "base_branch": "main", "head_branch": "exp-1" }),
    )
    .await
    .unwrap();
    assert_eq!(mcp_cmp["total_changed_files"], 1);

    ct.cancel();
    state.shutdown().await;
}

#[tokio::test]
async fn cli_demo_fanout_compare_policy_exec_stream_kelsonignore_and_stale_daemon() {
    let fake_home = tempfile::tempdir().unwrap();
    let proj_dir = tempfile::tempdir().unwrap();
    let data_dir = tempfile::tempdir().unwrap();

    // 1. `kelson demo --json` executes all 4 acts cleanly and verifies BLAKE3 audit PASS.
    let mut demo_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut demo_cmd);
    let demo_out = demo_cmd
        .env("HOME", fake_home.path())
        .args(["demo", "--json"])
        .output()
        .unwrap();
    assert!(
        demo_out.status.success(),
        "kelson demo --json failed: {}",
        String::from_utf8_lossy(&demo_out.stderr)
    );
    let demo_json: Value = serde_json::from_slice(&demo_out.stdout).unwrap();
    assert_eq!(demo_json["act1_zero_vm"]["vms_booted"], 0);
    assert_eq!(
        demo_json["act2_fanout"]["branches"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(demo_json["act3_staged_rollback"]["main_untouched"], true);
    assert_eq!(demo_json["act4_merge_and_audit"]["merge_clean"], true);
    assert_eq!(demo_json["act4_merge_and_audit"]["audit_valid"], true);

    // 2. `kelson init` honors `.kelsonignore` and persists custom scratch prefixes.
    std::fs::write(proj_dir.path().join("hello.txt"), "hello world\n").unwrap();
    std::fs::create_dir_all(proj_dir.path().join("build_cache")).unwrap();
    std::fs::write(proj_dir.path().join("build_cache/artifact.bin"), "heavy").unwrap();
    std::fs::write(
        proj_dir.path().join(".kelsonignore"),
        "# scratch\nbuild_cache/\n",
    )
    .unwrap();

    let mut init_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut init_cmd);
    let init_out = init_cmd
        .env("HOME", fake_home.path())
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "init",
            proj_dir.path().to_str().unwrap(),
            "--ws",
            "ignore-ws",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "kelson init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Verify `kelson ws policy` shows `build_cache` persisted!
    let mut pol_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut pol_cmd);
    let pol_out = pol_cmd
        .env("HOME", fake_home.path())
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "ws",
            "policy",
            "--ws",
            "ignore-ws",
        ])
        .output()
        .unwrap();
    assert!(pol_out.status.success());
    let pol_json: Value = serde_json::from_slice(&pol_out.stdout).unwrap();
    assert_eq!(pol_json["is_default"], false);
    assert!(
        pol_json["scratch_prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "build_cache")
    );

    // 3. `kelson ws fanout` & `kelson ws compare` & `kelson exec --stream` in local mode.
    let mut fan_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut fan_cmd);
    let fan_out = fan_cmd
        .env("HOME", fake_home.path())
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "ws",
            "fanout",
            "--ws",
            "ignore-ws",
            "--count",
            "2",
            "--prefix",
            "trial",
        ])
        .output()
        .unwrap();
    assert!(fan_out.status.success());
    let fan_json: Value = serde_json::from_slice(&fan_out.stdout).unwrap();
    assert_eq!(fan_json["branches"].as_array().unwrap().len(), 2);

    let mut exec_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut exec_cmd);
    let exec_out = exec_cmd
        .env("HOME", fake_home.path())
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "exec",
            "--ws",
            "ignore-ws",
            "--branch",
            "trial-1",
            "--stream",
            "--",
            "sh",
            "-c",
            "echo streamed-ok && echo updated > hello.txt",
        ])
        .output()
        .unwrap();
    assert!(
        exec_out.status.success(),
        "exec --stream failed: {}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    assert!(String::from_utf8_lossy(&exec_out.stdout).contains("streamed-ok"));

    let mut cmp_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut cmp_cmd);
    let cmp_out = cmp_cmd
        .env("HOME", fake_home.path())
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "ws",
            "compare",
            "--ws",
            "ignore-ws",
            "--base",
            "main",
            "--head",
            "trial-1",
        ])
        .output()
        .unwrap();
    assert!(cmp_out.status.success());
    let cmp_json: Value = serde_json::from_slice(&cmp_out.stdout).unwrap();
    assert_eq!(cmp_json["total_changed_files"], 1);

    // 4. Stale `~/.kelson/daemon.json` with a dead PID still triggers the daemon-not-running hint
    //    AND `kelson mcp install antigravity --with-skill` writes both MCP config and SKILL.md!
    let kelson_home = fake_home.path().join(".kelson");
    std::fs::create_dir_all(&kelson_home).unwrap();
    std::fs::write(
        kelson_home.join("daemon.json"),
        serde_json::to_string_pretty(&json!({
            "pid": 999999,
            "addr": "127.0.0.1:8080",
            "url": "http://127.0.0.1:8080",
            "mcp_url": "http://127.0.0.1:8080/mcp",
            "openapi_url": "http://127.0.0.1:8080/openapi.json",
            "data_dir": data_dir.path(),
            "compute_backend": "local",
            "log_path": kelson_home.join("daemon.log"),
            "started_at": "2026-01-01T00:00:00Z",
            "auth_enabled": false
        }))
        .unwrap(),
    )
    .unwrap();

    let mut inst_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut inst_cmd);
    let inst_out = inst_cmd
        .env("HOME", fake_home.path())
        .args(["mcp", "install", "antigravity", "--with-skill"])
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "mcp install antigravity --with-skill failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );
    let inst_stderr = String::from_utf8_lossy(&inst_out.stderr);
    assert!(
        inst_stderr.contains("no local Kelson daemon is running"),
        "expected stale daemon.json to trigger daemon-not-running note, got stderr: {inst_stderr}"
    );
    assert!(
        fake_home
            .path()
            .join(".gemini/config/mcp_config.json")
            .is_file()
    );
    assert!(
        fake_home
            .path()
            .join(".agents/skills/kelson/SKILL.md")
            .is_file()
    );
}
