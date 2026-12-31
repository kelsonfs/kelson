use kelson_server::{http, mcp_install, state::AppConfig, state::AppState};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

fn kelson_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kelson")
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

fn strip_kelson_env(cmd: &mut Command) {
    for var in [
        "KELSON_PG_URL",
        "KELSON_S3_ENDPOINT",
        "KELSON_S3_BUCKET",
        "KELSON_S3_REGION",
        "KELSON_S3_ACCESS_KEY",
        "KELSON_S3_SECRET_KEY",
        "KELSON_API_KEY",
        "KELSON_COMPUTE_BACKEND",
        "KELSON_WARM_LEASE_MS",
        "KELSON_DOCKER_IMAGE",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "GROK_HOME",
        "CLINE_MCP_SETTINGS_PATH",
    ] {
        cmd.env_remove(var);
    }
}

fn parse_mcp_http_body(content_type: &str, body: &str) -> Value {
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
        last.unwrap_or_else(|| panic!("no JSON-RPC payload found in SSE body: {body}"))
    } else {
        serde_json::from_str(body)
            .unwrap_or_else(|e| panic!("failed to parse JSON body ({e}): {body}"))
    }
}

async fn mcp_post(
    client: &reqwest::Client,
    url: &str,
    session_id: Option<&str>,
    api_key: Option<&str>,
    origin: Option<&str>,
    protocol_version: Option<&str>,
    payload: &Value,
) -> (reqwest::StatusCode, Option<String>, Option<Value>) {
    let mut req = client
        .post(url)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .json(payload);
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }
    if let Some(key) = api_key {
        req = req.bearer_auth(key);
    }
    if let Some(orig) = origin {
        req = req.header("origin", orig);
    }
    if let Some(ver) = protocol_version {
        req = req.header("mcp-protocol-version", ver);
        if ver >= "2026-07-28"
            && let Some(method) = payload.get("method").and_then(Value::as_str)
        {
            req = req.header("mcp-method", method);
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
        Some(parse_mcp_http_body(&ctype, &text))
    } else {
        serde_json::from_str(&text).ok()
    };
    (status, sid_out, parsed)
}

fn tool_json_payload(resp: &Value) -> Value {
    assert_eq!(
        resp["result"]["isError"],
        json!(false),
        "expected tool call success, got: {resp}"
    );
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text content");
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid JSON tool text ({e}): {text}"))
}

#[tokio::test]
async fn streamable_http_mcp_tools_resources_prompts_and_security() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open_with_config(AppConfig {
        data_dir: dir.path().to_path_buf(),
        warm_lease_ms: Some(10_000),
        ..Default::default()
    })
    .unwrap();
    let ct = CancellationToken::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ct = ct.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, http::router_with_shutdown(state, srv_ct)).await;
    });

    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();

    // Origin guard rejects foreign web origins and accepts localhost.
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "kelson-test", "version": "0.1.0" }
        }
    });
    let (evil_status, _, _) = mcp_post(
        &client,
        &url,
        None,
        None,
        Some("https://evil.example"),
        None,
        &init_req,
    )
    .await;
    assert_eq!(evil_status, reqwest::StatusCode::FORBIDDEN);

    // Cross-port loopback Origin must ALSO be rejected (H9) unless in KELSON_ALLOWED_ORIGINS.
    let (cross_port_status, _, _) = mcp_post(
        &client,
        &url,
        None,
        None,
        Some("http://localhost:3000"),
        None,
        &init_req,
    )
    .await;
    assert_eq!(cross_port_status, reqwest::StatusCode::FORBIDDEN);

    // Initialize session with exact same-origin.
    let same_origin = format!("http://{addr}");
    let (init_status, session_id, init_body) = mcp_post(
        &client,
        &url,
        None,
        None,
        Some(same_origin.as_str()),
        None,
        &init_req,
    )
    .await;
    assert_eq!(init_status, reqwest::StatusCode::OK);
    let init_body = init_body.expect("initialize JSON response");
    assert_eq!(init_body["result"]["serverInfo"]["name"], "kelson");
    assert!(init_body["result"]["capabilities"]["tools"].is_object());
    assert!(init_body["result"]["capabilities"]["resources"].is_object());
    assert!(init_body["result"]["capabilities"]["prompts"].is_object());
    let negotiated = init_body["result"]["protocolVersion"]
        .as_str()
        .unwrap_or("2025-11-25")
        .to_string();
    let sid = session_id.as_deref();

    // Complete handshake notification.
    let (notif_status, _, _) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
    assert!(notif_status.is_success());

    // List tools and verify all 34 tools + readOnlyHint/destructiveHint annotations.
    let (list_status, _, list_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(list_status, reqwest::StatusCode::OK);
    let tools = list_body.unwrap()["result"]["tools"]
        .as_array()
        .cloned()
        .expect("tools array");
    assert_eq!(tools.len(), 34, "expected 34 MCP tools, got {tools:?}");
    let find_tool = |name: &str| -> &Value {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    assert_eq!(
        find_tool("workspace_read")["annotations"]["readOnlyHint"],
        true
    );
    assert_eq!(
        find_tool("workspace_compare")["annotations"]["readOnlyHint"],
        true
    );
    assert_eq!(
        find_tool("workspace_fanout")["annotations"]["readOnlyHint"],
        false
    );
    assert_eq!(
        find_tool("workspace_patch")["annotations"]["readOnlyHint"],
        true
    );
    assert_eq!(
        find_tool("compute_exec")["annotations"]["destructiveHint"],
        true
    );

    // Exercise workspace CRUD/branch/patch/merge + compute_exec default commit=true.
    let call_tool = |id: i64, name: &str, args: Value| {
        let client = &client;
        let url = &url;
        let negotiated = &negotiated;
        let name = name.to_string();
        async move {
            let (st, _, body) = mcp_post(
                client,
                url,
                sid,
                None,
                None,
                Some(negotiated),
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }),
            )
            .await;
            assert_eq!(st, reqwest::StatusCode::OK);
            tool_json_payload(&body.expect("tool call body"))
        }
    };

    let created = call_tool(3, "workspace_create", json!({ "workspace_id": "mcp-e2e" })).await;
    assert_eq!(created["workspace_id"], "mcp-e2e");
    let base_head = created["head"].as_str().unwrap().to_string();

    let all_ws = call_tool(4, "workspace_list_all", json!({})).await;
    assert!(
        all_ws["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["workspace_id"] == "mcp-e2e")
    );

    let w1 = call_tool(
        5,
        "workspace_write",
        json!({
            "workspace_id": "mcp-e2e",
            "path": "src/hello.txt",
            "content": "hello world\n",
            "message": "init hello"
        }),
    )
    .await;
    let main_v1 = w1["commit"].as_str().unwrap().to_string();

    let forked = call_tool(
        6,
        "workspace_fork",
        json!({
            "workspace_id": "mcp-e2e",
            "as_of": main_v1,
            "new_branch": "trial"
        }),
    )
    .await;
    assert_eq!(forked["branch"], "trial");

    let edited = call_tool(
        7,
        "workspace_edit",
        json!({
            "workspace_id": "mcp-e2e",
            "branch": "trial",
            "path": "src/hello.txt",
            "old_text": "world",
            "new_text": "kelson"
        }),
    )
    .await;
    let trial_dir = edited["commit"].as_str().unwrap().to_string();

    // compute_exec MUST commit mutations by default (no `commit` arg passed).
    let exec_res = call_tool(
        8,
        "compute_exec",
        json!({
            "workspace_id": "mcp-e2e",
            "branch": "trial",
            "cmd": "printf 'from-shell\\n' > generated.txt"
        }),
    )
    .await;
    assert_eq!(exec_res["exit_code"], 0);
    assert!(
        exec_res["committed_version"].is_string(),
        "expected default commit=true in compute_exec, got: {exec_res}"
    );
    let trial_v3 = exec_res["committed_version"].as_str().unwrap().to_string();

    let read_gen = call_tool(
        9,
        "workspace_read",
        json!({
            "workspace_id": "mcp-e2e",
            "branch": "trial",
            "path": "generated.txt"
        }),
    )
    .await;
    assert_eq!(read_gen["content"], "from-shell\n");

    let branches = call_tool(
        10,
        "workspace_branches",
        json!({ "workspace_id": "mcp-e2e" }),
    )
    .await;
    assert_eq!(branches["branches"].as_array().unwrap().len(), 2);

    let log = call_tool(
        11,
        "workspace_log",
        json!({ "workspace_id": "mcp-e2e", "branch": "trial", "limit": 5 }),
    )
    .await;
    assert!(log["commits"].as_array().unwrap().len() >= 3);

    let patch = call_tool(
        12,
        "workspace_patch",
        json!({ "workspace_id": "mcp-e2e", "from": main_v1, "to": trial_v3 }),
    )
    .await;
    let patch_text = patch["patch"].as_str().unwrap();
    assert!(patch_text.contains("kelson") && patch_text.contains("generated.txt"));

    let merged = call_tool(
        13,
        "workspace_merge",
        json!({
            "workspace_id": "mcp-e2e",
            "base": main_v1,
            "ours": "main",
            "theirs": "trial"
        }),
    )
    .await;
    assert_eq!(merged["clean"], true);
    assert_ne!(merged["commit"].as_str().unwrap(), base_head);

    let main_gen = call_tool(
        14,
        "workspace_read",
        json!({ "workspace_id": "mcp-e2e", "path": "generated.txt" }),
    )
    .await;
    assert_eq!(main_gen["content"], "from-shell\n");

    // Resources & Resource Templates.
    let (res_st, _, res_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({ "jsonrpc": "2.0", "id": 15, "method": "resources/list", "params": {} }),
    )
    .await;
    assert_eq!(res_st, reqwest::StatusCode::OK);
    let resources = res_body.unwrap()["result"]["resources"]
        .as_array()
        .cloned()
        .unwrap();
    assert!(resources.iter().any(|r| r["uri"] == "kelson://workspaces"));

    let (tpl_st, _, tpl_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({ "jsonrpc": "2.0", "id": 16, "method": "resources/templates/list", "params": {} }),
    )
    .await;
    assert_eq!(tpl_st, reqwest::StatusCode::OK);
    assert_eq!(
        tpl_body.unwrap()["result"]["resourceTemplates"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    let (read_st, _, read_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "resources/read",
            "params": { "uri": "kelson://workspace/mcp-e2e/main/file/src/hello.txt" }
        }),
    )
    .await;
    assert_eq!(read_st, reqwest::StatusCode::OK);
    assert_eq!(
        read_body.unwrap()["result"]["contents"][0]["text"],
        "hello kelson\n"
    );

    let (log_st, _, log_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "resources/read",
            "params": { "uri": "kelson://workspace/mcp-e2e/main/log" }
        }),
    )
    .await;
    assert_eq!(log_st, reqwest::StatusCode::OK);
    assert!(
        log_body.unwrap()["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("commits")
    );

    // Prompts.
    let (pr_st, _, pr_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({ "jsonrpc": "2.0", "id": 19, "method": "prompts/list", "params": {} }),
    )
    .await;
    assert_eq!(pr_st, reqwest::StatusCode::OK);
    assert_eq!(
        pr_body.unwrap()["result"]["prompts"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    let (gp_st, _, gp_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "prompts/get",
            "params": {
                "name": "safe_refactor",
                "arguments": { "workspace_id": "mcp-e2e", "goal": "extract helper" }
            }
        }),
    )
    .await;
    assert_eq!(gp_st, reqwest::StatusCode::OK);
    assert!(
        gp_body.unwrap()["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("workspace_fork")
    );

    let (rp_st, _, rp_body) = mcp_post(
        &client,
        &url,
        sid,
        None,
        None,
        Some(&negotiated),
        &json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "prompts/get",
            "params": {
                "name": "review_patch",
                "arguments": {
                    "workspace_id": "mcp-e2e",
                    "from_version": main_v1,
                    "to_version": trial_dir
                }
            }
        }),
    )
    .await;
    assert_eq!(rp_st, reqwest::StatusCode::OK);
    assert!(
        rp_body.unwrap()["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("kelson")
    );

    // MCP 2026-07-28 (SEP-2567 + SEP-2575) replaces `initialize` with stateless `server/discover`
    // and requires per-request `params._meta` protocolVersion + clientCapabilities.
    let meta_2026 = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });

    let (disc_status, disc_sid, disc_body) = mcp_post(
        &client,
        &url,
        None,
        None,
        None,
        Some("2026-07-28"),
        &json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "server/discover",
            "params": { "_meta": meta_2026 }
        }),
    )
    .await;
    assert_eq!(
        disc_status,
        reqwest::StatusCode::OK,
        "server/discover failed: {disc_body:?}"
    );
    assert!(
        disc_sid.is_none(),
        "expected stateless 2026-07-28 server/discover without session id, got: {disc_sid:?}"
    );
    let disc_result = disc_body.unwrap();
    let supported = disc_result["result"]["supportedVersions"]
        .as_array()
        .expect("supportedVersions array");
    assert!(
        supported.iter().any(|v| v == "2026-07-28"),
        "expected 2026-07-28 in supportedVersions, got: {disc_result}"
    );
    assert!(disc_result["result"]["capabilities"]["tools"].is_object());
    assert!(disc_result["result"]["capabilities"]["resources"].is_object());
    assert!(disc_result["result"]["capabilities"]["prompts"].is_object());

    let (s26_list_status, s26_list_sid, s26_list) = mcp_post(
        &client,
        &url,
        None,
        None,
        None,
        Some("2026-07-28"),
        &json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/list",
            "params": { "_meta": meta_2026 }
        }),
    )
    .await;
    assert_eq!(
        s26_list_status,
        reqwest::StatusCode::OK,
        "stateless tools/list failed: {s26_list:?}"
    );
    assert!(
        s26_list_sid.is_none(),
        "expected stateless 2026-07-28 response without session id, got: {s26_list_sid:?}"
    );
    assert_eq!(
        s26_list.unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        34
    );

    // An `initialize` request naming 2026-07-28 negotiates down to LATEST_WITH_INITIALIZE (2025-11-25).
    let (s26_status, _, s26_init) = mcp_post(
        &client,
        &url,
        None,
        None,
        None,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "kelson-compat-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert_eq!(s26_status, reqwest::StatusCode::OK);
    assert_eq!(
        s26_init.expect("initialize compat response")["result"]["protocolVersion"],
        "2025-11-25"
    );

    // Bearer auth protects /mcp when api_key is configured.
    ct.cancel();
    srv.abort();

    let dir2 = tempfile::tempdir().unwrap();
    let auth_state = AppState::open_with_config(AppConfig {
        data_dir: dir2.path().to_path_buf(),
        api_key: Some("kelson-wave2-secret".to_string()),
        ..Default::default()
    })
    .unwrap();
    let ct2 = CancellationToken::new();
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let srtiered_ct = ct2.clone();
    let srv2 = tokio::spawn(async move {
        let _ = axum::serve(l2, http::router_with_shutdown(auth_state, srtiered_ct)).await;
    });
    let auth_url = format!("http://{a2}/mcp");
    let (unauth, _, _) = mcp_post(&client, &auth_url, None, None, None, None, &init_req).await;
    assert_eq!(unauth, reqwest::StatusCode::UNAUTHORIZED);
    let (auth_ok, _, _) = mcp_post(
        &client,
        &auth_url,
        None,
        Some("kelson-wave2-secret"),
        None,
        None,
        &init_req,
    )
    .await;
    assert_eq!(auth_ok, reqwest::StatusCode::OK);
    ct2.cancel();
    srv2.abort();
}

#[test]
fn stdio_mcp_subprocess_default_commit_and_warm_lease_hit() {
    fn send_recv(
        stdin: &mut std::process::ChildStdin,
        reader: &mut BufReader<std::process::ChildStdout>,
        req: &Value,
    ) -> Value {
        let line = serde_json::to_string(req).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).unwrap();
        serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("invalid stdio JSON-RPC response ({e}): {resp_line}"))
    }

    // 1. Verify default `kelson mcp` advertises the lean 4-tool Minimal Code-Mode profile.
    {
        let dir_min = tempfile::tempdir().unwrap();
        let mut cmd_min = Command::new(kelson_bin());
        strip_kelson_env(&mut cmd_min);
        cmd_min
            .env_remove("KELSON_MCP_PROFILE")
            .args(["--data-dir", dir_min.path().to_str().unwrap(), "mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child_min = cmd_min.spawn().expect("spawn default minimal kelson mcp");
        let mut stdin_min = child_min.stdin.take().unwrap();
        let mut reader_min = BufReader::new(child_min.stdout.take().unwrap());

        let init_min = send_recv(
            &mut stdin_min,
            &mut reader_min,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "stdio-min-test", "version": "0.1.0" }
                }
            }),
        );
        assert_eq!(init_min["result"]["serverInfo"]["name"], "kelson");
        writeln!(
            stdin_min,
            "{}",
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
        )
        .unwrap();
        stdin_min.flush().unwrap();

        let list_min = send_recv(
            &mut stdin_min,
            &mut reader_min,
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        );
        let tools_min = list_min["result"]["tools"].as_array().unwrap();
        assert_eq!(
            tools_min.len(),
            4,
            "default kelson mcp must expose 4 Minimal Code-Mode tools, got: {tools_min:?}"
        );
        let exec_min = tool_json_payload(&send_recv(
            &mut stdin_min,
            &mut reader_min,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "sandbox_exec",
                    "arguments": { "workspace_id": "stdio-min-ws", "cmd": "printf 'ok' > min.txt" }
                }
            }),
        ));
        assert_eq!(exec_min["exit_code"], 0);
        assert!(
            exec_min["receipt_id"]
                .as_str()
                .unwrap()
                .starts_with("rcpt_")
        );
        drop(stdin_min);
        assert!(child_min.wait().unwrap().success());
    }

    // 2. Verify `--mcp-profile legacy` preserves all 34 tools + warm lease hit behavior.
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut cmd);
    cmd.env_remove("KELSON_MCP_PROFILE")
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "mcp",
            "--mcp-profile",
            "legacy",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn kelson mcp --mcp-profile legacy");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let init = send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "stdio-test", "version": "0.1.0" }
            }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "kelson");

    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .unwrap();
    stdin.flush().unwrap();

    let list = send_recv(
        &mut stdin,
        &mut reader,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 34);

    let ws = tool_json_payload(&send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "workspace_create", "arguments": { "workspace_id": "stdio-ws" } }
        }),
    ));
    assert_eq!(ws["workspace_id"], "stdio-ws");

    let run1 = tool_json_payload(&send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "compute_exec",
                "arguments": { "workspace_id": "stdio-ws", "cmd": "echo persisted > out.txt" }
            }
        }),
    ));
    assert_eq!(run1["exit_code"], 0);
    assert!(run1["committed_version"].is_string());

    let run2 = tool_json_payload(&send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "compute_exec",
                "arguments": { "workspace_id": "stdio-ws", "cmd": "cat out.txt" }
            }
        }),
    ));
    assert_eq!(run2["exit_code"], 0);
    assert_eq!(run2["stdout"], "persisted\n");
    assert_eq!(
        run2["warm_lease_hit"], true,
        "expected warm lease hit on second stdio compute_exec: {run2}"
    );

    drop(stdin);
    let status = child.wait().expect("wait kelson mcp");
    assert!(status.success(), "expected clean exit, got {status}");
}

struct DaemonCleanup {
    home: PathBuf,
}

impl Drop for DaemonCleanup {
    fn drop(&mut self) {
        let mut down = Command::new(kelson_bin());
        strip_kelson_env(&mut down);
        down.env("KELSON_HOME", &self.home).arg("down");
        let _ = down.status();
    }
}

#[tokio::test]
async fn zero_friction_cli_doctor_up_status_init_down() {
    let kelson_home = tempfile::tempdir().unwrap();
    let project_dir = tempfile::tempdir().unwrap();
    let _cleanup = DaemonCleanup {
        home: kelson_home.path().to_path_buf(),
    };

    // Seed project files including .git and scratch node_modules that must be excluded.
    std::fs::create_dir_all(project_dir.path().join("src")).unwrap();
    std::fs::create_dir_all(project_dir.path().join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(project_dir.path().join(".git")).unwrap();
    std::fs::write(project_dir.path().join("src/app.py"), "print('hi')\n").unwrap();
    std::fs::write(
        project_dir.path().join("node_modules/pkg/index.js"),
        "module.exports = 1;\n",
    )
    .unwrap();
    std::fs::write(
        project_dir.path().join(".git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();

    // kelson doctor --json
    let mut doc_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut doc_cmd);
    let doc_out = doc_cmd
        .env("KELSON_HOME", kelson_home.path())
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doc_out.status.success(), "doctor failed: {doc_out:?}");
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert!(doc_json["checks"].as_array().unwrap().len() >= 6);
    assert!(doc_json["recommended_backend"].is_string());

    // kelson up
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut up_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut up_cmd);
    let up_out = up_cmd
        .env("KELSON_HOME", kelson_home.path())
        .args(["up", "--compute-backend", "local", "--addr", &addr])
        .output()
        .unwrap();
    assert!(
        up_out.status.success(),
        "up failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&up_out.stdout),
        String::from_utf8_lossy(&up_out.stderr)
    );
    assert!(kelson_home.path().join("daemon.json").is_file());

    // kelson status --json
    let mut st_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut st_cmd);
    let st_out = st_cmd
        .env("KELSON_HOME", kelson_home.path())
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(st_out.status.success(), "status failed: {st_out:?}");
    let st_json: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_json["running"], true);

    // kelson init <project_dir>
    let mut init_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut init_cmd);
    let init_out = init_cmd
        .env("KELSON_HOME", kelson_home.path())
        .args([
            "init",
            project_dir.path().to_str().unwrap(),
            "--ws",
            "demo-proj",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    let marker: Value = serde_json::from_str(
        &std::fs::read_to_string(project_dir.path().join(".kelson.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(marker["workspace_id"], "demo-proj");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let app_file: Value = client
        .get(format!(
            "http://{addr}/workspaces/demo-proj/file?path=src/app.py"
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app_file["content"], "print('hi')\n");

    let scratch_resp = client
        .get(format!(
            "http://{addr}/workspaces/demo-proj/file?path=node_modules/pkg/index.js"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(scratch_resp.status(), reqwest::StatusCode::NOT_FOUND);

    let git_resp = client
        .get(format!(
            "http://{addr}/workspaces/demo-proj/file?path=.git/HEAD"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(git_resp.status(), reqwest::StatusCode::NOT_FOUND);

    // kelson down
    let mut down_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut down_cmd);
    let down_out = down_cmd
        .env("KELSON_HOME", kelson_home.path())
        .arg("down")
        .output()
        .unwrap();
    assert!(down_out.status.success(), "down failed: {down_out:?}");
    assert!(!kelson_home.path().join("daemon.json").exists());

    // Subsequent status exits non-zero with clean JSON on stdout and no stderr pollution.
    let mut st2_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut st2_cmd);
    let st2_out = st2_cmd
        .env("KELSON_HOME", kelson_home.path())
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(!st2_out.status.success());
    let st2_json: Value = serde_json::from_slice(&st2_out.stdout).unwrap();
    assert_eq!(st2_json["running"], false);
    assert!(
        st2_out.stderr.is_empty(),
        "expected empty stderr on stopped `status --json`, got: {}",
        String::from_utf8_lossy(&st2_out.stderr)
    );
}

#[test]
fn mcp_install_and_uninstall_all_ten_clients_with_backups() {
    let fake_home = tempfile::tempdir().unwrap();
    let proj_dir = tempfile::tempdir().unwrap();
    let home = fake_home.path();

    // Seed pre-existing configs with unrelated keys/comments to verify non-destructive merging.
    let cases: Vec<(&str, PathBuf, &str, &str)> = vec![
        (
            "claude-code",
            home.join(".claude.json"),
            "mcpServers",
            "http",
        ),
        (
            "codex",
            home.join(".codex/config.toml"),
            "mcp_servers",
            "http",
        ),
        (
            "grok-build",
            home.join(".grok/config.toml"),
            "mcp_servers",
            "http",
        ),
        (
            "grok-build-desktop",
            home.join(".cursor/mcp.json"),
            "mcpServers",
            "http",
        ),
        (
            "antigravity",
            home.join(".gemini/antigravity/mcp_config.json"),
            "mcpServers",
            "http",
        ),
        (
            "gemini-cli",
            home.join(".gemini/settings.json"),
            "mcpServers",
            "http",
        ),
        (
            "vscode",
            mcp_install::resolve_config_path(
                mcp_install::ClientKind::Vscode,
                false,
                proj_dir.path(),
                home,
            ),
            "servers",
            "http",
        ),
        (
            "claude-desktop",
            mcp_install::resolve_config_path(
                mcp_install::ClientKind::ClaudeDesktop,
                false,
                proj_dir.path(),
                home,
            ),
            "mcpServers",
            "stdio",
        ),
        (
            "windsurf",
            mcp_install::resolve_config_path(
                mcp_install::ClientKind::Windsurf,
                false,
                proj_dir.path(),
                home,
            ),
            "mcpServers",
            "http",
        ),
        (
            "cline",
            home.join(".cline/data/settings/cline_mcp_settings.json"),
            "mcpServers",
            "http",
        ),
        (
            "zed",
            mcp_install::resolve_config_path(
                mcp_install::ClientKind::Zed,
                false,
                proj_dir.path(),
                home,
            ),
            "context_servers",
            "http",
        ),
    ];

    for (client, cfg_path, container_key, expected_transport) in &cases {
        if let Some(parent) = cfg_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let is_toml = *client == "codex" || *client == "grok-build";
        if is_toml {
            std::fs::write(
                cfg_path,
                "# keep this comment\nmodel = \"o4-mini\"\n\n[mcp_servers.other]\nurl = \"http://127.0.0.1:9999/mcp\"\n",
            )
            .unwrap();
        } else {
            let seed = json!({
                "unrelated": true,
                (*container_key): { "other": { "url": "http://127.0.0.1:9999/mcp" } }
            });
            std::fs::write(cfg_path, serde_json::to_string_pretty(&seed).unwrap()).unwrap();
        }

        // Install via CLI with HOME isolated (and explicit --config-path for OS portability).
        let mut inst = Command::new(kelson_bin());
        strip_kelson_env(&mut inst);
        let out = inst
            .env("HOME", home)
            .args([
                "mcp",
                "install",
                client,
                "--config-path",
                cfg_path.to_str().unwrap(),
                "--url",
                "http://127.0.0.1:8080/mcp",
                "--bin",
                "/usr/local/bin/kelson",
                "--api-key-env",
                "KELSON_API_KEY",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "install failed for {client}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let bak_path = Path::new(&format!("{}.kelson.bak", cfg_path.display())).to_path_buf();
        assert!(bak_path.is_file(), "backup missing for {client}");

        let body = std::fs::read_to_string(cfg_path).unwrap();
        if is_toml {
            assert!(body.contains("# keep this comment"));
            assert!(body.contains("model = \"o4-mini\""));
            assert!(body.contains("[mcp_servers.other]"));
            assert!(body.contains("[mcp_servers.kelson]"));
            assert!(body.contains("url = \"http://127.0.0.1:8080/mcp\""));
            assert!(body.contains("tool_timeout_sec = 600"));
            if *client == "codex" {
                assert!(body.contains("bearer_token_env_var = \"KELSON_API_KEY\""));
            } else {
                assert!(
                    body.contains("Authorization = \"Bearer ${KELSON_API_KEY}\""),
                    "unexpected grok-build TOML:\n{body}"
                );
            }
        } else {
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["unrelated"], true, "lost unrelated key for {client}");
            assert!(parsed[*container_key]["other"].is_object());
            let entry = &parsed[*container_key]["kelson"];
            assert!(entry.is_object(), "missing kelson entry for {client}");
            if *expected_transport == "stdio" {
                assert_eq!(entry["command"], "/usr/local/bin/kelson");
            } else {
                match *client {
                    "windsurf" | "antigravity" => {
                        assert_eq!(entry["serverUrl"], "http://127.0.0.1:8080/mcp")
                    }
                    "gemini-cli" => assert_eq!(entry["httpUrl"], "http://127.0.0.1:8080/mcp"),
                    "cline" => {
                        assert_eq!(entry["type"], "streamableHttp");
                        assert_eq!(entry["url"], "http://127.0.0.1:8080/mcp");
                    }
                    "grok-build-desktop" => {
                        assert_eq!(entry["url"], "http://127.0.0.1:8080/mcp");
                        assert_eq!(
                            entry["headers"]["Authorization"],
                            "Bearer ${env:KELSON_API_KEY}"
                        );
                    }
                    _ => assert_eq!(entry["url"], "http://127.0.0.1:8080/mcp"),
                }
            }
        }

        // Uninstall preserves unrelated keys/comments.
        let mut uninst = Command::new(kelson_bin());
        strip_kelson_env(&mut uninst);
        let u_out = uninst
            .env("HOME", home)
            .args([
                "mcp",
                "uninstall",
                client,
                "--config-path",
                cfg_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(u_out.status.success(), "uninstall failed for {client}");
        let after = std::fs::read_to_string(cfg_path).unwrap();
        if is_toml {
            assert!(after.contains("# keep this comment"));
            assert!(after.contains("[mcp_servers.other]"));
            assert!(!after.contains("[mcp_servers.kelson]"));
        } else {
            let parsed: Value = serde_json::from_str(&after).unwrap();
            assert_eq!(parsed["unrelated"], true);
            assert!(parsed[*container_key]["other"].is_object());
            assert!(parsed[*container_key].get("kelson").is_none());
        }
    }

    // Verify `all` detects and configures every seeded client in isolated HOME.
    let mut all_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut all_cmd);
    let all_out = all_cmd
        .env("HOME", home)
        .args([
            "mcp",
            "install",
            "all",
            "--url",
            "http://127.0.0.1:8080/mcp",
            "--bin",
            "/usr/local/bin/kelson",
        ])
        .output()
        .unwrap();
    assert!(all_out.status.success(), "install all failed: {all_out:?}");
    let all_stdout = String::from_utf8_lossy(&all_out.stdout);
    for (client, _, _, _) in &cases {
        assert!(
            all_stdout.contains(client),
            "expected 'all' output to include {client}, got:\n{all_stdout}"
        );
    }
}

#[test]
fn mcp_install_2026_aliases_project_scope_env_overrides_and_name_guards() {
    let fake_home = tempfile::tempdir().unwrap();
    let proj_dir = tempfile::tempdir().unwrap();
    let env_root = tempfile::tempdir().unwrap();
    let home = fake_home.path();
    let proj = proj_dir.path();

    // 1. Zero-breakage `cursor` alias writes ~/.cursor/mcp.json with "type": "stdio" on stdio.
    let mut cur_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut cur_cmd);
    let cur_out = cur_cmd
        .env("HOME", home)
        .args([
            "mcp",
            "install",
            "cursor",
            "--transport",
            "stdio",
            "--bin",
            "/usr/local/bin/kelson",
        ])
        .output()
        .unwrap();
    assert!(
        cur_out.status.success(),
        "cursor alias failed: {}",
        String::from_utf8_lossy(&cur_out.stderr)
    );
    let cur_cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(home.join(".cursor/mcp.json")).unwrap())
            .unwrap();
    assert_eq!(cur_cfg["mcpServers"]["kelson"]["type"], "stdio");
    assert_eq!(
        cur_cfg["mcpServers"]["kelson"]["command"],
        "/usr/local/bin/kelson"
    );

    // 2. Project-scoped `grok` alias (.grok/config.toml) and `codex` (.codex/config.toml).
    for (alias, rel_cfg, auth_marker) in [
        (
            "grok",
            ".grok/config.toml",
            "Authorization = \"Bearer ${KELSON_API_KEY}\"",
        ),
        (
            "codex",
            ".codex/config.toml",
            "bearer_token_env_var = \"KELSON_API_KEY\"",
        ),
    ] {
        let mut cmd = Command::new(kelson_bin());
        strip_kelson_env(&mut cmd);
        let out = cmd
            .current_dir(proj)
            .env("HOME", home)
            .args([
                "mcp",
                "install",
                alias,
                "--project",
                "--url",
                "http://127.0.0.1:8080/mcp",
                "--api-key-env",
                "KELSON_API_KEY",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "project install failed for {alias}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body = std::fs::read_to_string(proj.join(rel_cfg)).unwrap();
        assert!(body.contains("[mcp_servers.kelson]"), "{alias}:\n{body}");
        assert!(body.contains("tool_timeout_sec = 600"), "{alias}:\n{body}");
        assert!(body.contains(auth_marker), "{alias}:\n{body}");
    }

    // 3. Grok Build TUI stdio entry includes tool_timeout_sec = 600.
    let mut grok_stdio = Command::new(kelson_bin());
    strip_kelson_env(&mut grok_stdio);
    let gs_out = grok_stdio
        .env("HOME", home)
        .args([
            "mcp",
            "install",
            "grok-tui",
            "--transport",
            "stdio",
            "--bin",
            "/usr/local/bin/kelson",
        ])
        .output()
        .unwrap();
    assert!(gs_out.status.success());
    let gs_body = std::fs::read_to_string(home.join(".grok/config.toml")).unwrap();
    assert!(gs_body.contains("command = \"/usr/local/bin/kelson\""));
    assert!(gs_body.contains("tool_timeout_sec = 600"));

    // 4. CLAUDE_CONFIG_DIR, CODEX_HOME, and GROK_HOME env overrides work in CLI install & `all`.
    let custom_claude = env_root.path().join("claude-cfg");
    let custom_codex = env_root.path().join("codex-home");
    let custom_grok = env_root.path().join("grok-home");
    for d in [&custom_claude, &custom_codex, &custom_grok] {
        std::fs::create_dir_all(d).unwrap();
    }
    let fresh_home = env_root.path().join("empty-home");
    std::fs::create_dir_all(&fresh_home).unwrap();

    let mut env_all = Command::new(kelson_bin());
    strip_kelson_env(&mut env_all);
    let env_all_out = env_all
        .env("HOME", &fresh_home)
        .env("CLAUDE_CONFIG_DIR", &custom_claude)
        .env("CODEX_HOME", &custom_codex)
        .env("GROK_HOME", &custom_grok)
        .args([
            "mcp",
            "install",
            "all",
            "--url",
            "http://127.0.0.1:8080/mcp",
        ])
        .output()
        .unwrap();
    assert!(
        env_all_out.status.success(),
        "env-override install all failed: {}",
        String::from_utf8_lossy(&env_all_out.stderr)
    );
    assert!(custom_claude.join(".claude.json").is_file());
    assert!(custom_codex.join("config.toml").is_file());
    assert!(custom_grok.join("config.toml").is_file());
    assert!(!fresh_home.join(".claude.json").exists());
    assert!(!fresh_home.join(".codex/config.toml").exists());
    assert!(!fresh_home.join(".grok/config.toml").exists());

    // 5. Zed stdio emits flat "command" + "args" (no deprecated nested command.path).
    let zed_cfg = env_root.path().join("zed-settings.json");
    let mut zed_cmd = Command::new(kelson_bin());
    strip_kelson_env(&mut zed_cmd);
    let zed_out = zed_cmd
        .env("HOME", home)
        .args([
            "mcp",
            "install",
            "zed",
            "--transport",
            "stdio",
            "--bin",
            "/usr/local/bin/kelson",
            "--config-path",
            zed_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(zed_out.status.success());
    let zed_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&zed_cfg).unwrap()).unwrap();
    assert_eq!(
        zed_json["context_servers"]["kelson"]["command"],
        "/usr/local/bin/kelson"
    );
    assert!(zed_json["context_servers"]["kelson"]["args"].is_array());

    // 6. Invalid --name is rejected via CLI before touching config files.
    let too_long = "k".repeat(65);
    for bad_name in [
        "1bad",
        "kelson_",
        "kelson__sub",
        "workspace",
        too_long.as_str(),
    ] {
        let mut bad_cmd = Command::new(kelson_bin());
        strip_kelson_env(&mut bad_cmd);
        let bad_out = bad_cmd
            .env("HOME", home)
            .args([
                "mcp",
                "install",
                "claude-code",
                "--name",
                bad_name,
                "--dry-run",
            ])
            .output()
            .unwrap();
        assert!(
            !bad_out.status.success(),
            "expected invalid --name '{bad_name}' to fail"
        );
    }
}
