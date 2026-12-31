use flate2::{Compression, write::GzEncoder};
use kelson_server::{
    archive::import_tar_bytes,
    http,
    mcp::dispatch_tool,
    state::{AppConfig, AppState},
};
use serde_json::{Value, json};
use std::io::Read;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn start_server(
    api_key: Option<&str>,
) -> (String, AppState, tempfile::TempDir, CancellationToken) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = AppState::open_with_config(AppConfig {
        data_dir: tmp.path().to_path_buf(),
        api_key: api_key.map(String::from),
        warm_lease_ms: Some(0),
        ..Default::default()
    })
    .expect("open state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    state.set_bound_port(addr.port());
    let ct = CancellationToken::new();
    let ct_srv = ct.clone();
    let app = http::router_with_shutdown(state.clone(), ct_srv.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { ct_srv.cancelled().await })
            .await;
    });
    (format!("http://{addr}"), state, tmp, ct)
}

#[tokio::test]
async fn h2_host_origin_csrf_and_security_headers() {
    let (base, state, _tmp, ct) = start_server(None).await;
    let client = reqwest::Client::new();

    // Security headers on UI and API.
    let ui = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(ui.status(), 200);
    assert_eq!(
        ui.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(ui.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(ui.headers().get("referrer-policy").unwrap(), "no-referrer");
    assert!(ui.headers().get("content-security-policy").is_some());

    // DNS rebinding Host guard when api_key is None.
    let bad_host = client
        .get(format!("{base}/workspaces"))
        .header("host", "evil.example:8080")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), 403);

    // Strict Origin parsing rejects userinfo and IPv6 trailing junk.
    for evil_origin in [
        "http://localhost@evil.com",
        "http://[::1]evil.com",
        "https://evil.example/path",
    ] {
        let r = client
            .get(format!("{base}/workspaces"))
            .header("origin", evil_origin)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "expected 403 for origin {evil_origin}");
    }

    // Sec-Fetch-Site: cross-site rejected on mutating methods without allowlisted Origin.
    let csrf = client
        .post(format!("{base}/workspaces"))
        .header("sec-fetch-site", "cross-site")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf.status(), 403);

    ct.cancel();
    state.shutdown().await;
}

#[tokio::test]
async fn h2_pty_shell_allowlist_and_preview_port_ownership_block() {
    let (base, state, _tmp, ct) = start_server(None).await;
    let client = reqwest::Client::new();
    let ws: Value = client
        .post(format!("{base}/workspaces"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = ws["workspace_id"].as_str().unwrap();

    // Disallowed PTY shell rejected before attach with 400.
    let bad_shell = client
        .get(format!(
            "{base}/compute/pty?workspace_id={ws_id}&shell=/bin/evil"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_shell.status(), 400);

    // Foreign listening socket on an exposed port must be blocked by port-ownership check on Linux.
    #[cfg(target_os = "linux")]
    {
        let foreign = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let foreign_port = foreign.local_addr().unwrap().port();
        let proc_info: Value = client
            .post(format!("{base}/compute/processes"))
            .json(&json!({
                "workspace_id": ws_id,
                "command": "sleep 30",
                "expose_ports": [foreign_port]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let proc_id = proc_info["proc_id"].as_str().unwrap();
        let resp = client
            .get(format!("{base}/preview/{proc_id}/{foreign_port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        let err: Value = resp.json().await.unwrap();
        assert_eq!(err["code"], "port_not_owned");
        let _ = client
            .delete(format!("{base}/compute/processes/{proc_id}?commit=false"))
            .send()
            .await;
        drop(foreign);
    }

    ct.cancel();
    state.shutdown().await;
}

fn parse_mcp_body(content_type: &str, body: &str) -> Value {
    if content_type.contains("text/event-stream") {
        let mut last = None;
        for line in body.lines() {
            if let Some(data) = line.strip_prefix("data:") {
                let trimmed = data.trim();
                if !trimmed.is_empty()
                    && let Ok(val) = serde_json::from_str::<Value>(trimmed)
                {
                    last = Some(val);
                }
            }
        }
        last.unwrap_or_else(|| panic!("no JSON-RPC payload in SSE body: {body}"))
    } else {
        serde_json::from_str(body)
            .unwrap_or_else(|e| panic!("failed to parse JSON body ({e}): {body}"))
    }
}

async fn mcp_post(
    client: &reqwest::Client,
    url: &str,
    session_id: Option<&str>,
    protocol_version: Option<&str>,
    payload: &Value,
) -> (reqwest::StatusCode, Option<String>, String, Option<Value>) {
    let mut req = client
        .post(url)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .json(payload);
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }
    if let Some(ver) = protocol_version {
        req = req.header("mcp-protocol-version", ver);
        if ver >= "2026-07-28"
            && let Some(method) = payload.get("method").and_then(Value::as_str)
        {
            req = req.header("mcp-method", method);
            if method == "resources/read"
                && let Some(uri) = payload
                    .get("params")
                    .and_then(|p| p.get("uri"))
                    .and_then(Value::as_str)
            {
                req = req.header("mcp-name", uri);
            }
        }
    }
    let resp = req.send().await.expect("send /mcp POST");
    let status = resp.status();
    let sid_out = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let text = resp.text().await.expect("read /mcp response text");
    let parsed = if text.trim().is_empty() {
        None
    } else if status.is_success() {
        Some(parse_mcp_body(&ctype, &text))
    } else {
        serde_json::from_str(&text).ok()
    };
    (status, sid_out, ctype, parsed)
}

#[test]
fn h2_archive_gzip_bomb_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::open(tmp.path()).unwrap();
    let ws = kelson_core::WorkspaceId::new("bomb-ws");
    let br = kelson_core::BranchName::main_branch();
    state.ws_store.create_workspace(Some(ws.clone())).unwrap();

    // Build a valid tar.gz containing a 270 MiB scratch entry (node_modules/bomb.bin)
    // followed by a tiny hello.txt so CountingReader must reject the decompressed stream
    // at 256 MiB even though node_modules/ is skipped as ScratchBlock.
    let bomb_size: u64 = 270 * 1024 * 1024;
    let compressed = {
        let enc = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(bomb_size);
        hdr.set_cksum();
        builder
            .append_data(
                &mut hdr,
                "node_modules/bomb.bin",
                std::io::repeat(0u8).take(bomb_size),
            )
            .unwrap();

        let hello = b"hi\n";
        let mut hello_hdr = tar::Header::new_gnu();
        hello_hdr.set_entry_type(tar::EntryType::Regular);
        hello_hdr.set_mode(0o644);
        hello_hdr.set_size(hello.len() as u64);
        hello_hdr.set_cksum();
        builder
            .append_data(&mut hello_hdr, "hello.txt", &hello[..])
            .unwrap();

        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap()
    };

    let err = import_tar_bytes(&state.ws_store, &ws, &br, &compressed, "bomb")
        .expect_err("gzip bomb must be rejected");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("limit") || msg.contains("exceed") || msg.contains("byte"),
        "unexpected error message: {msg}"
    );
}

#[tokio::test]
async fn h2_mcp_slash_branch_blob_and_new_tools() {
    let (base, state, _tmp, ct) = start_server(None).await;
    let mcp_url = format!("{base}/mcp");
    let client = reqwest::Client::new();

    dispatch_tool(
        &state,
        "workspace_create",
        &json!({ "workspace_id": "mcp-h2" }),
    )
    .await
    .unwrap();
    dispatch_tool(
        &state,
        "workspace_fork",
        &json!({ "workspace_id": "mcp-h2", "new_branch": "feat/slash" }),
    )
    .await
    .unwrap();
    dispatch_tool(
        &state,
        "workspace_mkdir",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash", "path": "dir" }),
    )
    .await
    .unwrap();
    dispatch_tool(
        &state,
        "workspace_write",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash", "path": "dir/a.txt", "content": "foo foo", "executable": true }),
    )
    .await
    .unwrap();
    dispatch_tool(
        &state,
        "workspace_edit",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash", "path": "dir/a.txt", "old_text": "foo", "new_text": "bar", "replace_all": true }),
    )
    .await
    .unwrap();
    dispatch_tool(
        &state,
        "workspace_rename",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash", "source": "dir/a.txt", "destination": "dir/b.txt" }),
    )
    .await
    .unwrap();
    let read_res = dispatch_tool(
        &state,
        "workspace_read",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash", "path": "dir/b.txt" }),
    )
    .await
    .unwrap();
    assert_eq!(read_res["content"], "bar bar");

    // Write binary blob directly so MCP resource returns base64 blob content.
    let mut tx = state
        .ws_store
        .begin(
            &kelson_core::WorkspaceId::new("mcp-h2"),
            &kelson_core::BranchName::new("feat/slash"),
            kelson_core::Provenance::harness(None, None),
        )
        .unwrap();
    tx.write("bin.dat", &[0xff, 0x00, 0xfe, 0x80], false)
        .unwrap();
    tx.commit("binary blob").unwrap();

    // Test MCP resource read over HTTP session handshake (2025-11-25) with slash branch and binary blob.
    let (init_status, session_id, _init_ctype, init_body) = mcp_post(
        &client,
        &mcp_url,
        None,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0.1" }
            }
        }),
    )
    .await;
    assert_eq!(init_status, reqwest::StatusCode::OK);
    let init = init_body.expect("initialize JSON body");
    assert_eq!(init["result"]["serverInfo"]["name"], "kelson");
    let sid = session_id.as_deref();
    let proto = "2025-11-25";

    let (notif_status, _, _, _) = mcp_post(
        &client,
        &mcp_url,
        sid,
        Some(proto),
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
    assert!(notif_status.is_success());

    let (text_status, _, _, text_body) = mcp_post(
        &client,
        &mcp_url,
        sid,
        Some(proto),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": "kelson://workspace/mcp-h2/feat/slash/file/dir/b.txt" }
        }),
    )
    .await;
    assert_eq!(text_status, reqwest::StatusCode::OK);
    assert_eq!(
        text_body.unwrap()["result"]["contents"][0]["text"],
        "bar bar"
    );

    let (blob_status, _, _, blob_body) = mcp_post(
        &client,
        &mcp_url,
        sid,
        Some(proto),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "kelson://workspace/mcp-h2/feat/slash/file/bin.dat" }
        }),
    )
    .await;
    assert_eq!(blob_status, reqwest::StatusCode::OK);
    assert_eq!(
        blob_body.unwrap()["result"]["contents"][0]["blob"],
        "/wD+gA=="
    );

    // Test log resource with slash branch and missing workspace error.
    let (log_status, _, _, log_body) = mcp_post(
        &client,
        &mcp_url,
        sid,
        Some(proto),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": { "uri": "kelson://workspace/mcp-h2/feat/slash/log" }
        }),
    )
    .await;
    assert_eq!(log_status, reqwest::StatusCode::OK);
    assert!(log_body.unwrap()["result"]["contents"][0]["text"].is_string());

    let (_missing_status, _, _, missing_ws) = mcp_post(
        &client,
        &mcp_url,
        sid,
        Some(proto),
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "kelson://workspace/no-such-ws/branches" }
        }),
    )
    .await;
    let missing_ws = missing_ws.expect("missing workspace JSON-RPC error");
    assert!(
        missing_ws.get("error").is_some(),
        "expected error: {missing_ws}"
    );

    // Test stateless 2026-07-28 resources/read returns application/json.
    let (stateless_status, stateless_sid, stateless_ctype, stateless_body) = mcp_post(
        &client,
        &mcp_url,
        None,
        Some("2026-07-28"),
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": {
                "uri": "kelson://workspace/mcp-h2/feat/slash/file/dir/b.txt",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(
        stateless_status,
        reqwest::StatusCode::OK,
        "stateless body: {stateless_body:?}"
    );
    assert!(stateless_sid.is_none());
    assert!(
        stateless_ctype.contains("application/json"),
        "expected application/json content-type, got {stateless_ctype}"
    );
    assert_eq!(
        stateless_body.unwrap()["result"]["contents"][0]["text"],
        "bar bar"
    );

    // GPU approval check returns ApprovalRequired (which rmcp maps to isError: true).
    let gpu_err = dispatch_tool(
        &state,
        "compute_exec",
        &json!({ "workspace_id": "mcp-h2", "cmd": "true", "spec_hint": "gpu" }),
    )
    .await
    .expect_err("gpu without approval must fail");
    assert!(matches!(
        gpu_err,
        kelson_core::KelsonError::ApprovalRequired(_)
    ));

    // Remove file and delete branch tools.
    dispatch_tool(
        &state,
        "workspace_remove",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash", "path": "dir/b.txt" }),
    )
    .await
    .unwrap();
    let del_br = dispatch_tool(
        &state,
        "workspace_delete_branch",
        &json!({ "workspace_id": "mcp-h2", "branch": "feat/slash" }),
    )
    .await
    .unwrap();
    assert_eq!(del_br["deleted"], true);

    ct.cancel();
    state.shutdown().await;
}

#[test]
fn h2_openapi_has_bearer_auth_and_valid_preview_urls_schema() {
    let spec = http::openapi_json();
    assert_eq!(
        spec["components"]["securitySchemes"]["bearerAuth"]["scheme"],
        "bearer"
    );
    let preview_urls =
        &spec["components"]["schemas"]["ProcessSummaryDto"]["properties"]["preview_urls"];
    assert_eq!(preview_urls["type"], "object");
    assert_eq!(preview_urls["additionalProperties"]["type"], "string");
    assert!(spec["paths"]["/compute/pty/ticket"]["post"].is_object());
    assert!(spec["paths"]["/compute/processes/{proc_id}/preview-session"]["post"].is_object());
}
