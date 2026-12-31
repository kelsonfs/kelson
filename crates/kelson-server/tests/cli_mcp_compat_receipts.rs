//! Kelson Wave 2B integration tests:
//! - Persistent Ed25519+BLAKE3 execution receipts wired on `/compute/exec` + `/receipts` routes
//! - Drop-in E2B-compatible HTTP + envd shim mounted via `HttpConfig { e2b_compat: true }`
//! - 4-tool Code-Mode default MCP (`McpProfile::Minimal`) vs 34-tool `Legacy` profile
//! - 5 Golden Zero-Ceremony CLI verbs (`run`, `fork`, `diff`, `apply`, `rollback`) + `receipt verify`

use axum::http::HeaderMap;
use kelson_server::{
    extensions::{AppExtensions, AuthDecision, AuthPrincipal, AuthProvider, AuthRole},
    http::{self, HttpConfig},
    mcp::{self, McpProfile},
    receipt::{
        ExecutionReceiptV1, RECEIPT_SCHEMA_VERSION, ReceiptSigner, SignedExecutionReceipt,
        verify_signed_receipt,
    },
    state::{AppConfig, AppState},
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn kelson_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kelson")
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
        "KELSON_URL",
        "KELSON_MCP_PROFILE",
        "KELSON_E2B_COMPAT",
        "KELSON_HOME",
        "KELSON_CACHE_DIR",
        "XDG_CACHE_HOME",
    ] {
        cmd.env_remove(var);
    }
}

fn parse_mcp_http_body(content_type: &str, body: &str) -> Option<Value> {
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
        last
    } else {
        serde_json::from_str(body).ok()
    }
}

async fn mcp_post(
    client: &reqwest::Client,
    url: &str,
    session_id: Option<&str>,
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
    if let Some(ver) = protocol_version {
        req = req.header("mcp-protocol-version", ver);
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
    let text = resp.text().await.expect("read body");
    let parsed = if text.trim().is_empty() {
        None
    } else {
        parse_mcp_http_body(&ctype, &text)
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
async fn http_compute_exec_issues_verifiable_receipt_and_auth_protects_receipt_routes() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open_with_config(AppConfig {
        data_dir: dir.path().to_path_buf(),
        api_key: Some("sandbox-secret-key".to_string()),
        ..Default::default()
    })
    .unwrap();
    let ct = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ct = ct.clone();
    let srv = tokio::spawn(async move {
        let app = http::router_with_config(
            state,
            srv_ct,
            HttpConfig {
                mcp_profile: McpProfile::Minimal,
                e2b_compat: true,
            },
        );
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Unauthenticated /receipts must fail 401 when auth is enabled.
    let unauth_rcpt = client.get(format!("{base}/receipts")).send().await.unwrap();
    assert_eq!(unauth_rcpt.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Create workspace and execute command via POST /compute/exec.
    let create = client
        .post(format!("{base}/workspaces"))
        .bearer_auth("sandbox-secret-key")
        .json(&json!({ "workspace_id": "ws-rcpt-http" }))
        .send()
        .await
        .unwrap();
    assert!(create.status().is_success());

    let exec_resp = client
        .post(format!("{base}/compute/exec"))
        .bearer_auth("sandbox-secret-key")
        .json(&json!({
            "workspace_id": "ws-rcpt-http",
            "command": "printf 'hello-receipt\\n' > proof.txt"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), reqwest::StatusCode::OK);
    let rcpt_id = exec_resp
        .headers()
        .get("x-kelson-receipt-id")
        .expect("POST /compute/exec must attach X-Kelson-Receipt-Id header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(rcpt_id.starts_with("rcpt_"));
    let exec_body: Value = exec_resp.json().await.unwrap();
    assert_eq!(exec_body["exit_code"], 0);
    assert!(exec_body["committed_version"].is_string());

    // GET /receipts lists the receipt.
    let list_body: Value = client
        .get(format!("{base}/receipts"))
        .bearer_auth("sandbox-secret-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = list_body["receipts"].as_array().unwrap();
    assert!(arr.iter().any(|r| r["receipt"]["receipt_id"] == rcpt_id));

    // GET /receipts/{id} returns full SignedExecutionReceipt and verifies offline.
    let signed: SignedExecutionReceipt = client
        .get(format!("{base}/receipts/{rcpt_id}"))
        .bearer_auth("sandbox-secret-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(verify_signed_receipt(&signed).unwrap());
    assert_eq!(signed.receipt.workspace_id, "ws-rcpt-http");
    assert_eq!(signed.receipt.exit_code, 0);
    assert!(
        signed
            .receipt
            .changed_files
            .contains(&"proof.txt".to_string())
    );

    // GET /receipts/{id}/verify confirms server-side + local-key match.
    let verify_body: Value = client
        .get(format!("{base}/receipts/{rcpt_id}/verify"))
        .bearer_auth("sandbox-secret-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_body["valid"], true);
    assert_eq!(verify_body["matches_local_key"], true);

    // E2B compat routes mounted under the same server authenticate natively with X-API-KEY
    // and share the same ReceiptStore!
    let e2b_unauth = client
        .post(format!("{base}/v2/sandboxes"))
        .json(&json!({ "templateID": "base" }))
        .send()
        .await
        .unwrap();
    assert_eq!(e2b_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let e2b_create = client
        .post(format!("{base}/v2/sandboxes"))
        .header("x-api-key", "sandbox-secret-key")
        .json(&json!({ "templateID": "base", "timeout": 300 }))
        .send()
        .await
        .unwrap();
    assert_eq!(e2b_create.status(), reqwest::StatusCode::CREATED);
    let sbx_body: Value = e2b_create.json().await.unwrap();
    let sbx_id = sbx_body["sandboxID"].as_str().unwrap().to_string();

    let e2b_exec = client
        .post(format!("{base}/envd/{sbx_id}/commands/run"))
        .header("x-api-key", "sandbox-secret-key")
        .json(&json!({ "cmd": "printf 'from-e2b' > e2b.txt && cat e2b.txt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(e2b_exec.status(), reqwest::StatusCode::OK);
    let e2b_rcpt_id = e2b_exec
        .headers()
        .get("x-kelson-receipt-id")
        .expect("E2B command execution must attach X-Kelson-Receipt-Id")
        .to_str()
        .unwrap()
        .to_string();
    let e2b_verify: Value = client
        .get(format!("{base}/receipts/{e2b_rcpt_id}/verify"))
        .bearer_auth("sandbox-secret-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(e2b_verify["valid"], true);
    assert_eq!(e2b_verify["matches_local_key"], true);

    ct.cancel();
    srv.abort();
}

#[tokio::test]
async fn minimal_4_tool_code_mode_mcp_profile_and_tool_surface() {
    // Compare schema sizes: Minimal (4 tools) must be dramatically leaner than Legacy (34 tools).
    let minimal_defs = mcp::tool_definitions_for_profile(McpProfile::Minimal);
    let legacy_defs = mcp::tool_definitions_for_profile(McpProfile::Legacy);
    let min_arr = minimal_defs.as_array().unwrap();
    let leg_arr = legacy_defs.as_array().unwrap();
    assert_eq!(
        min_arr.len(),
        4,
        "Minimal profile must expose exactly 4 tools"
    );
    assert_eq!(leg_arr.len(), 34, "Legacy profile must expose all 34 tools");

    let min_names: Vec<&str> = min_arr
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "sandbox_exec",
        "workspace_branch",
        "workspace_diff",
        "workspace_policy",
    ] {
        assert!(
            min_names.contains(&expected),
            "missing Minimal tool {expected} in {min_names:?}"
        );
    }
    for forbidden in [
        "workspace_read",
        "workspace_write",
        "workspace_edit",
        "workspace_grep",
        "workspace_glob",
        "workspace_list",
        "fs_batch",
        "fs_stat",
    ] {
        assert!(
            !min_names.contains(&forbidden),
            "Minimal profile must NOT expose POSIX-shadowing tool {forbidden}"
        );
    }
    let min_bytes = serde_json::to_string(&minimal_defs).unwrap().len();
    let leg_bytes = serde_json::to_string(&legacy_defs).unwrap().len();
    assert!(
        min_bytes * 4 < leg_bytes,
        "Minimal schema ({min_bytes} B) should be >4x smaller than Legacy ({leg_bytes} B)"
    );

    // Boot Streamable HTTP /mcp in Minimal profile and exercise all 4 tools end-to-end.
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let ct = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ct = ct.clone();
    let srv = tokio::spawn(async move {
        let app = http::router_with_config(
            state,
            srv_ct,
            HttpConfig {
                mcp_profile: McpProfile::Minimal,
                e2b_compat: false,
            },
        );
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();
    let (st, sid, init) = mcp_post(
        &client,
        &url,
        None,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "minimal-mcp-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);
    let ver = init.unwrap()["result"]["protocolVersion"]
        .as_str()
        .unwrap_or("2025-11-25")
        .to_string();
    let _ = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    let (_, _, list_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let tools = list_resp.unwrap()["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap();
    assert_eq!(tools.len(), 4);

    // 1. sandbox_exec auto-creates workspace and issues signed receipt.
    let (_, _, exec_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": {
                    "workspace_id": "min-ws",
                    "cmd": "printf 'line1\\ntarget-token\\n' > app.txt"
                }
            }
        }),
    )
    .await;
    let exec_payload = tool_json_payload(&exec_resp.unwrap());
    assert_eq!(exec_payload["exit_code"], 0);
    assert_eq!(exec_payload["changed_files"], json!(["app.txt"]));
    let rcpt_id = exec_payload["receipt_id"].as_str().unwrap().to_string();
    assert!(rcpt_id.starts_with("rcpt_"));

    // 2. workspace_branch: fork + list + fanout.
    let (_, _, fork_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "workspace_branch",
                "arguments": {
                    "action": "fork",
                    "workspace_id": "min-ws",
                    "branch": "main",
                    "target": "trial-1"
                }
            }
        }),
    )
    .await;
    let fork_payload = tool_json_payload(&fork_resp.unwrap());
    assert_eq!(fork_payload["branch"], "trial-1");

    // Mutate trial-1 via sandbox_exec.
    let (_, _, exec_trial) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": {
                    "workspace_id": "min-ws",
                    "branch": "trial-1",
                    "cmd": "printf 'line1\\ntarget-token-v2\\n' > app.txt && printf 'extra\\n' > new.txt"
                }
            }
        }),
    )
    .await;
    let trial_payload = tool_json_payload(&exec_trial.unwrap());
    let trial_rcpt = trial_payload["receipt_id"].as_str().unwrap().to_string();

    // 3. workspace_diff: stat, patch, read, grep (all zero-VM!).
    let (_, _, stat_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": {
                    "workspace_id": "min-ws",
                    "branch": "trial-1",
                    "mode": "stat"
                }
            }
        }),
    )
    .await;
    let stat_payload = tool_json_payload(&stat_resp.unwrap());
    assert_eq!(stat_payload["added"], json!(["new.txt"]));
    assert_eq!(stat_payload["modified"], json!(["app.txt"]));

    let (_, _, read_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": {
                    "workspace_id": "min-ws",
                    "branch": "trial-1",
                    "mode": "read",
                    "path": "app.txt"
                }
            }
        }),
    )
    .await;
    let read_payload = tool_json_payload(&read_resp.unwrap());
    assert_eq!(read_payload["content"], "line1\ntarget-token-v2\n");

    let (_, _, grep_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": {
                    "workspace_id": "min-ws",
                    "branch": "trial-1",
                    "mode": "grep",
                    "query": "target-token-v2"
                }
            }
        }),
    )
    .await;
    let grep_payload = tool_json_payload(&grep_resp.unwrap());
    assert_eq!(grep_payload["matches"].as_array().unwrap().len(), 1);

    // 4. workspace_policy: get, set, verify_receipt.
    let (_, _, verify_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "workspace_policy",
                "arguments": {
                    "action": "verify_receipt",
                    "receipt_id": trial_rcpt
                }
            }
        }),
    )
    .await;
    let verify_payload = tool_json_payload(&verify_resp.unwrap());
    assert_eq!(verify_payload["valid"], true);
    assert_eq!(verify_payload["matches_local_key"], true);

    // Rollback trial-1 by receipt ID -> restores app.txt to pre-exec state!
    let (_, _, rb_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "workspace_branch",
                "arguments": {
                    "action": "rollback",
                    "workspace_id": "min-ws",
                    "branch": "trial-1",
                    "target": trial_rcpt
                }
            }
        }),
    )
    .await;
    let _ = tool_json_payload(&rb_resp.unwrap());

    let (_, _, after_rb_read) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": {
                    "workspace_id": "min-ws",
                    "branch": "trial-1",
                    "mode": "read",
                    "path": "app.txt"
                }
            }
        }),
    )
    .await;
    assert_eq!(
        tool_json_payload(&after_rb_read.unwrap())["content"],
        "line1\ntarget-token\n"
    );

    ct.cancel();
    srv.abort();
}

#[test]
fn golden_cli_verbs_run_fork_diff_apply_conflict_guard_rollback_and_receipt_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("my-repo");
    let cache_dir = tmp.path().join("cache");
    let data_dir = tmp.path().join("data");
    let home_dir = tmp.path().join("kelson-home");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join(".gitignore"), "*.log\n").unwrap();
    std::fs::write(repo.join("app.txt"), "hello v1\n").unwrap();
    std::fs::write(repo.join("ignored.log"), "skip me\n").unwrap();

    let run_cli = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(kelson_bin());
        strip_kelson_env(&mut cmd);
        cmd.current_dir(&repo)
            .env("KELSON_HOME", &home_dir)
            .env("KELSON_CACHE_DIR", &cache_dir)
            .args(["--data-dir", data_dir.to_str().unwrap()])
            .args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("spawn kelson CLI")
    };

    // 1. `kelson run` (zero ceremony — NO .kelson.json created, host cwd untouched!)
    let run_out = run_cli(
        &[
            "run",
            "--",
            "sh",
            "-c",
            "printf 'hello v2\\n' > app.txt && printf 'new file\\n' > added.txt",
        ],
        &[],
    );
    assert!(
        run_out.status.success(),
        "kelson run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_stdout.is_empty(),
        "kelson run must keep command stdout clean (status footer goes to stderr), got:\n{run_stdout}"
    );
    assert!(
        run_stderr.contains("exit 0") && run_stderr.contains("+2/-0 files"),
        "expected crisp summary footer on stderr, got:\n{run_stderr}"
    );
    assert!(run_stderr.contains("receipt rcpt_"), "got:\n{run_stderr}");
    assert!(
        run_stderr.contains("Next: kelson diff") && run_stderr.contains("kelson apply"),
        "got:\n{run_stderr}"
    );

    // Repo stays 100% clean: no .kelson.json, host files untouched!
    assert!(!repo.join(".kelson.json").exists(), "must not pollute repo");
    assert_eq!(
        std::fs::read_to_string(repo.join("app.txt")).unwrap(),
        "hello v1\n"
    );
    assert!(!repo.join("added.txt").exists());
    assert!(
        cache_dir.join("repos").read_dir().unwrap().count() == 1,
        "expected out-of-repo cache json under cache/repos"
    );

    // Extract receipt ID from stderr footer.
    let rcpt_id = run_stderr
        .split_whitespace()
        .find(|tok| tok.starts_with("rcpt_"))
        .expect("receipt id in stderr footer")
        .to_string();

    // 2. `kelson run --secret ENV@host`:
    //    - Against forced unsandboxed `local` backend -> MUST fail closed!
    let secret_local_fail = run_cli(
        &[
            "run",
            "--secret",
            "DEMO_API_SECRET@api.example.com",
            "--",
            "sh",
            "-c",
            "printf '%s' \"$DEMO_API_SECRET\"",
        ],
        &[
            ("KELSON_COMPUTE_BACKEND", "local"),
            ("DEMO_API_SECRET", "sk-super-secret-do-not-leak"),
        ],
    );
    assert!(
        !secret_local_fail.status.success(),
        "--secret MUST fail closed on unsandboxed local backend"
    );
    let secret_local_err = String::from_utf8_lossy(&secret_local_fail.stderr);
    assert!(
        secret_local_err.contains("isolated compute backend"),
        "expected clear fail-closed diagnostic, got:\n{secret_local_err}"
    );

    //    - When Docker is available, auto-detect picks Docker + MITM CA proxy and injects ONLY placeholder!
    if kelson_compute::has_docker() {
        let secret_out = run_cli(
            &[
                "run",
                "--secret",
                "DEMO_API_SECRET@api.example.com",
                "--",
                "sh",
                "-c",
                "printf '%s' \"$DEMO_API_SECRET\"",
            ],
            &[("DEMO_API_SECRET", "sk-super-secret-do-not-leak")],
        );
        assert!(
            secret_out.status.success(),
            "secret run on Docker failed: {}",
            String::from_utf8_lossy(&secret_out.stderr)
        );
        let secret_stdout = String::from_utf8_lossy(&secret_out.stdout);
        assert!(
            secret_stdout.starts_with("kelson_ph_"),
            "expected clean cryptographic placeholder on stdout, got:\n{secret_stdout}"
        );
        assert!(
            !secret_stdout.contains("sk-super-secret-do-not-leak"),
            "real host secret MUST NEVER enter sandbox env!"
        );
    }

    // 3. `kelson diff <rcpt_id> --stat` and `kelson diff <rcpt_id>` (zero-VM!)
    let diff_stat = run_cli(&["diff", &rcpt_id, "--stat"], &[]);
    assert!(diff_stat.status.success());
    let diff_stat_str = String::from_utf8_lossy(&diff_stat.stdout);
    assert!(diff_stat_str.contains("added.txt") && diff_stat_str.contains("app.txt"));

    let diff_full = run_cli(&["diff", &rcpt_id], &[]);
    assert!(diff_full.status.success());
    let diff_full_str = String::from_utf8_lossy(&diff_full.stdout);
    assert!(diff_full_str.contains("+hello v2"));

    // 4. `kelson receipt verify <id> --json` + offline file verification + tamper detection!
    let verify_ok = run_cli(&["receipt", "verify", &rcpt_id, "--json"], &[]);
    assert!(
        verify_ok.status.success(),
        "receipt verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(verify_json["verification"]["valid"], true);

    // Tamper a copied receipt file on disk -> standalone offline verify MUST fail non-zero!
    let rcpt_file = data_dir.join("receipts").join(format!("{rcpt_id}.json"));
    assert!(rcpt_file.is_file());
    let tampered_path = tmp.path().join("tampered.json");
    let mut tampered_val: Value =
        serde_json::from_slice(&std::fs::read(&rcpt_file).unwrap()).unwrap();
    tampered_val["receipt"]["exit_code"] = json!(99);
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered_val).unwrap(),
    )
    .unwrap();
    let verify_bad = run_cli(
        &[
            "receipt",
            "verify",
            tampered_path.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(
        !verify_bad.status.success(),
        "tampered receipt MUST fail verification"
    );

    // 5. `kelson apply` conflict guard: unsaved IDE edit on host MUST abort without clobbering!
    std::fs::write(repo.join("app.txt"), "unsaved ide edit\n").unwrap();
    let apply_conflict = run_cli(&["apply", &rcpt_id], &[]);
    assert!(
        !apply_conflict.status.success(),
        "kelson apply must abort on host file conflict"
    );
    let conflict_err = String::from_utf8_lossy(&apply_conflict.stderr);
    assert!(
        conflict_err.contains("conflict") && conflict_err.contains("app.txt"),
        "expected clear conflict message, got:\n{conflict_err}"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("app.txt")).unwrap(),
        "unsaved ide edit\n"
    );
    assert!(!repo.join("added.txt").exists());

    // Restore original host file -> dry-run leaves disk untouched -> real apply updates host!
    std::fs::write(repo.join("app.txt"), "hello v1\n").unwrap();
    let apply_dry = run_cli(&["apply", &rcpt_id, "--dry-run"], &[]);
    assert!(apply_dry.status.success());
    assert!(!repo.join("added.txt").exists());

    let apply_ok = run_cli(&["apply", &rcpt_id], &[]);
    assert!(
        apply_ok.status.success(),
        "kelson apply failed: {}",
        String::from_utf8_lossy(&apply_ok.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("app.txt")).unwrap(),
        "hello v2\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("added.txt")).unwrap(),
        "new file\n"
    );

    // 6. `kelson rollback` reverses the applied delta back to exact pre-apply state!
    let rb_out = run_cli(&["rollback"], &[]);
    assert!(
        rb_out.status.success(),
        "kelson rollback failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("app.txt")).unwrap(),
        "hello v1\n"
    );
    assert!(!repo.join("added.txt").exists());

    // 7. `kelson fork -n 3 -- <cmd>` runs 3 concurrent O(1) branches and prints comparison table!
    let fork_out = run_cli(
        &[
            "fork",
            "-n",
            "3",
            "--",
            "sh",
            "-c",
            "printf 'lane-%s\\n' \"$KELSON_FORK_INDEX\" > lane.txt",
        ],
        &[],
    );
    assert!(
        fork_out.status.success(),
        "kelson fork failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
    let fork_stdout = String::from_utf8_lossy(&fork_out.stdout);
    assert!(
        fork_stdout.contains("BRANCH")
            && fork_stdout.contains("RECEIPT")
            && fork_stdout.contains("Next: kelson diff"),
        "expected comparison table, got:\n{fork_stdout}"
    );
    let rcpt_count = fork_stdout.matches("rcpt_").count();
    assert_eq!(
        rcpt_count, 3,
        "expected 3 distinct receipts in fork table:\n{fork_stdout}"
    );
}

struct ScopedTestAuth {
    tokens: HashMap<String, AuthPrincipal>,
}

impl AuthProvider for ScopedTestAuth {
    fn auth_enabled(&self) -> bool {
        true
    }

    fn authenticate_http(
        &self,
        _method: &str,
        _path: &str,
        headers: &HeaderMap,
        _peer_ip: Option<std::net::IpAddr>,
    ) -> AuthDecision {
        let Some(auth) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
        else {
            return AuthDecision::Unauthorized {
                message: "missing bearer token".to_string(),
                www_authenticate: None,
            };
        };
        match self.tokens.get(auth) {
            Some(p) => AuthDecision::Allowed(p.clone()),
            None => AuthDecision::Unauthorized {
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
        match principal.allowed_workspaces {
            None => true,
            Some(ref list) => list.iter().any(|pat| {
                pat == "*"
                    || pat == workspace_id
                    || pat
                        .strip_suffix('*')
                        .is_some_and(|prefix| workspace_id.starts_with(prefix))
            }),
        }
    }
}

#[tokio::test]
async fn multi_tenant_receipt_isolation_and_e2b_snapshot_auth() {
    let dir = tempfile::tempdir().unwrap();
    let mut tokens = HashMap::new();
    tokens.insert(
        "tok-tenant-a".to_string(),
        AuthPrincipal::new(
            "tenant-a",
            AuthRole::Writer,
            Some(vec!["ws-a*".to_string(), "e2b-*".to_string()]),
        )
        .with_scope_owner("tenant-a"),
    );
    tokens.insert(
        "tok-tenant-b".to_string(),
        AuthPrincipal::new(
            "tenant-b",
            AuthRole::Writer,
            Some(vec!["ws-b*".to_string()]),
        )
        .with_scope_owner("tenant-b"),
    );
    tokens.insert(
        "tok-admin".to_string(),
        AuthPrincipal::admin().with_subject("global-admin"),
    );
    let auth_provider: Arc<dyn AuthProvider> = Arc::new(ScopedTestAuth { tokens });

    let state = AppState::open_with_extensions_async(
        AppConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        },
        AppExtensions {
            auth_provider: Some(auth_provider),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let ct = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ct = ct.clone();
    let srv = tokio::spawn(async move {
        let app = http::router_with_config(
            state,
            srv_ct,
            HttpConfig {
                mcp_profile: McpProfile::Minimal,
                e2b_compat: true,
            },
        );
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Create ws-a1 (Tenant A) and ws-b1 (Tenant B) and execute commands to issue receipts.
    for (tok, ws) in [("tok-tenant-a", "ws-a1"), ("tok-tenant-b", "ws-b1")] {
        let cr = client
            .post(format!("{base}/workspaces"))
            .bearer_auth(tok)
            .json(&json!({ "workspace_id": ws }))
            .send()
            .await
            .unwrap();
        assert!(
            cr.status().is_success(),
            "create {ws} failed: {}",
            cr.status()
        );
    }

    let exec_a = client
        .post(format!("{base}/compute/exec"))
        .bearer_auth("tok-tenant-a")
        .json(&json!({ "workspace_id": "ws-a1", "command": "printf a > a.txt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_a.status(), reqwest::StatusCode::OK);
    let rcpt_a = exec_a
        .headers()
        .get("x-kelson-receipt-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let exec_b = client
        .post(format!("{base}/compute/exec"))
        .bearer_auth("tok-tenant-b")
        .json(&json!({ "workspace_id": "ws-b1", "command": "printf b > b.txt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_b.status(), reqwest::StatusCode::OK);
    let rcpt_b = exec_b
        .headers()
        .get("x-kelson-receipt-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // 1. GET /receipts filters strictly to caller's authorized workspaces.
    let list_a: Value = client
        .get(format!("{base}/receipts"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids_a: Vec<&str> = list_a["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["receipt"]["receipt_id"].as_str().unwrap())
        .collect();
    assert!(ids_a.contains(&rcpt_a.as_str()));
    assert!(
        !ids_a.contains(&rcpt_b.as_str()),
        "Tenant A must NEVER see Tenant B's receipts"
    );

    let list_b: Value = client
        .get(format!("{base}/receipts"))
        .bearer_auth("tok-tenant-b")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids_b: Vec<&str> = list_b["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["receipt"]["receipt_id"].as_str().unwrap())
        .collect();
    assert!(ids_b.contains(&rcpt_b.as_str()));
    assert!(
        !ids_b.contains(&rcpt_a.as_str()),
        "Tenant B must NEVER see Tenant A's receipts"
    );

    // 2. GET /receipts/{id} and GET /receipts/{id}/verify enforce workspace Reader auth (403 cross-tenant).
    let get_a_by_b = client
        .get(format!("{base}/receipts/{rcpt_a}"))
        .bearer_auth("tok-tenant-b")
        .send()
        .await
        .unwrap();
    assert_eq!(get_a_by_b.status(), reqwest::StatusCode::FORBIDDEN);

    let verify_a_by_b = client
        .get(format!("{base}/receipts/{rcpt_a}/verify"))
        .bearer_auth("tok-tenant-b")
        .send()
        .await
        .unwrap();
    assert_eq!(verify_a_by_b.status(), reqwest::StatusCode::FORBIDDEN);

    // Fetch Tenant A's full signed JSON (as Tenant A) for MCP receipt_json cross-tenant check.
    let signed_a: Value = client
        .get(format!("{base}/receipts/{rcpt_a}"))
        .bearer_auth("tok-tenant-a")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 3. MCP workspace_policy(action="verify_receipt") blocks Tenant B on Tenant A's receipt_id AND receipt_json.
    let mcp_url = format!("{base}/mcp");
    let mcp_authed = |tok: &'static str, sid: Option<&str>, ver: Option<&str>, body: Value| {
        let client = client.clone();
        let mcp_url = mcp_url.clone();
        let sid = sid.map(str::to_string);
        let ver = ver.map(str::to_string);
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
            if let Some(v) = ver {
                req = req.header("mcp-protocol-version", v);
            }
            let resp = req.send().await.unwrap();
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
            let txt = resp.text().await.unwrap();
            (sid_out, parse_mcp_http_body(&ctype, &txt))
        }
    };
    let (sid_b, init_b) = mcp_authed(
        "tok-tenant-b",
        None,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "tenant-b-client", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let ver_b = init_b.unwrap()["result"]["protocolVersion"]
        .as_str()
        .unwrap_or("2025-11-25")
        .to_string();
    let _ = mcp_authed(
        "tok-tenant-b",
        sid_b.as_deref(),
        Some(&ver_b),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    let (_, cross_by_id) = mcp_authed(
        "tok-tenant-b",
        sid_b.as_deref(),
        Some(&ver_b),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "workspace_policy",
                "arguments": { "action": "verify_receipt", "receipt_id": rcpt_a }
            }
        }),
    )
    .await;
    let cross_id_val = cross_by_id.unwrap();
    assert_eq!(
        cross_id_val["result"]["isError"],
        json!(true),
        "MCP verify_receipt(receipt_id) must deny cross-tenant receipt: {cross_id_val}"
    );

    let (_, cross_by_json) = mcp_authed(
        "tok-tenant-b",
        sid_b.as_deref(),
        Some(&ver_b),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "workspace_policy",
                "arguments": { "action": "verify_receipt", "receipt_json": signed_a }
            }
        }),
    )
    .await;
    let cross_json_val = cross_by_json.unwrap();
    assert_eq!(
        cross_json_val["result"]["isError"],
        json!(true),
        "MCP verify_receipt(receipt_json) must deny cross-tenant receipt: {cross_json_val}"
    );

    // 4. E2B snapshot fork enforces check_principal_workspace on snap.workspace_id (403 cross-tenant).
    let sbx_a: Value = client
        .post(format!("{base}/v2/sandboxes"))
        .header("x-api-key", "tok-tenant-a")
        .json(&json!({ "templateID": "base", "timeout": 300 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sbx_a_id = sbx_a["sandboxID"].as_str().unwrap();

    let snap_a: Value = client
        .post(format!("{base}/sandboxes/{sbx_a_id}/snapshots"))
        .header("x-api-key", "tok-tenant-a")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap_a_id = snap_a["snapshotID"].as_str().unwrap();

    let cross_snap_fork = client
        .post(format!("{base}/v2/sandboxes"))
        .header("x-api-key", "tok-tenant-b")
        .json(&json!({ "templateID": "base", "snapshotID": snap_a_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_snap_fork.status(),
        reqwest::StatusCode::FORBIDDEN,
        "Tenant B must NOT fork Tenant A's E2B snapshot"
    );

    ct.cancel();
    srv.abort();
}

#[tokio::test]
async fn minimal_mcp_prompts_hints_filtered_patch_and_install_profile() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let ct = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ct = ct.clone();
    let srv = tokio::spawn(async move {
        let app = http::router_with_config(
            state,
            srv_ct,
            HttpConfig {
                mcp_profile: McpProfile::Minimal,
                e2b_compat: false,
            },
        );
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();
    let (_, sid, init) = mcp_post(
        &client,
        &url,
        None,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "minimal-check", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let ver = init.unwrap()["result"]["protocolVersion"]
        .as_str()
        .unwrap_or("2025-11-25")
        .to_string();
    let _ = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    // 1. Minimal prompts MUST NOT mention legacy 34-tool names.
    let legacy_names = [
        "workspace_branches",
        "workspace_fork",
        "workspace_fanout",
        "workspace_compare",
        "workspace_patch",
        "workspace_merge",
        "workspace_list_all",
        "workspace_create",
        "workspace_read",
        "workspace_edit",
        "compute_exec",
    ];
    for (id, name, args) in [
        (
            2,
            "safe_refactor",
            json!({ "workspace_id": "demo-ws", "goal": "clean code" }),
        ),
        (
            3,
            "parallel_explore",
            json!({ "workspace_id": "demo-ws", "approaches": "a vs b" }),
        ),
    ] {
        let (_, _, resp) = mcp_post(
            &client,
            &url,
            sid.as_deref(),
            Some(&ver),
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "prompts/get",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        let text = resp.unwrap()["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            text.contains("sandbox_exec") && text.contains("workspace_branch"),
            "Minimal prompt {name} must reference Minimal tools:\n{text}"
        );
        for bad in legacy_names {
            assert!(
                !text.contains(bad),
                "Minimal prompt {name} must NOT mention legacy tool '{bad}':\n{text}"
            );
        }
    }

    // 2. Minimal error hints MUST NOT mention legacy tools.
    let (_, _, missing_ws) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "workspace_branch",
                "arguments": { "action": "list", "workspace_id": "does-not-exist" }
            }
        }),
    )
    .await;
    let err_txt = missing_ws.unwrap()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    for bad in legacy_names {
        assert!(
            !err_txt.contains(bad),
            "Minimal error hint must NOT mention legacy tool '{bad}':\n{err_txt}"
        );
    }

    // 3. workspace_diff(mode="patch") honors path/paths filters!
    let (_, _, _) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": {
                    "workspace_id": "patch-ws",
                    "cmd": "printf 'one\\n' > app.txt && printf 'two\\n' > other.txt"
                }
            }
        }),
    )
    .await;
    let (_, _, patch_resp) = mcp_post(
        &client,
        &url,
        sid.as_deref(),
        Some(&ver),
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": {
                    "workspace_id": "patch-ws",
                    "mode": "patch",
                    "path": "app.txt"
                }
            }
        }),
    )
    .await;
    let patch_payload = tool_json_payload(&patch_resp.unwrap());
    let patch_str = patch_payload["patch"].as_str().unwrap();
    assert!(
        patch_str.contains("app.txt"),
        "expected app.txt in filtered patch:\n{patch_str}"
    );
    assert!(
        !patch_str.contains("other.txt"),
        "filtered patch must omit other.txt:\n{patch_str}"
    );

    // 4. `kelson mcp install --mcp-profile legacy` writes `--mcp-profile legacy` into stdio JSON & TOML configs!
    let claude_cfg = dir.path().join("claude-legacy.json");
    let codex_cfg = dir.path().join("codex-legacy.toml");
    let mut cmd_json = Command::new(kelson_bin());
    strip_kelson_env(&mut cmd_json);
    let out_json = cmd_json
        .args([
            "mcp",
            "install",
            "claude-code",
            "--transport",
            "stdio",
            "--mcp-profile",
            "legacy",
            "--config-path",
            claude_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "mcp install claude-code failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed_claude: Value =
        serde_json::from_str(&std::fs::read_to_string(&claude_cfg).unwrap()).unwrap();
    let args_arr: Vec<&str> = parsed_claude["mcpServers"]["kelson"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        args_arr
            .windows(2)
            .any(|w| w == ["--mcp-profile", "legacy"]),
        "expected --mcp-profile legacy in Claude stdio args: {args_arr:?}"
    );

    let mut cmd_toml = Command::new(kelson_bin());
    strip_kelson_env(&mut cmd_toml);
    let out_toml = cmd_toml
        .args([
            "mcp",
            "install",
            "codex",
            "--transport",
            "stdio",
            "--mcp-profile",
            "legacy",
            "--config-path",
            codex_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_toml.status.success(),
        "mcp install codex failed: {}",
        String::from_utf8_lossy(&out_toml.stderr)
    );
    let toml_raw = std::fs::read_to_string(&codex_cfg).unwrap();
    assert!(
        toml_raw.contains("\"--mcp-profile\"") && toml_raw.contains("\"legacy\""),
        "expected --mcp-profile legacy in Codex TOML:\n{toml_raw}"
    );

    ct.cancel();
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_verbs_ergonomics_fail_closed_security_and_receipt_remote_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("git-repo");
    let subdir = repo.join("packages/sub");
    let docs_dir = repo.join("docs");
    let other_repo = tmp.path().join("other-repo");
    let cache_dir = tmp.path().join("cache");
    let data_dir = tmp.path().join("data");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(&subdir).unwrap();
    std::fs::create_dir_all(&docs_dir).unwrap();
    std::fs::create_dir_all(&other_repo).unwrap();
    std::fs::write(repo.join("base.txt"), "base\n").unwrap();
    std::fs::write(docs_dir.join("README.md"), "# docs\n").unwrap();
    std::fs::write(other_repo.join("other.txt"), "other\n").unwrap();

    let run_in = |cwd: &std::path::Path, args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(kelson_bin());
        strip_kelson_env(&mut cmd);
        cmd.current_dir(cwd)
            .env("KELSON_HOME", &home_dir)
            .env("KELSON_CACHE_DIR", &cache_dir)
            .args(["--data-dir", data_dir.to_str().unwrap()])
            .args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("spawn kelson CLI")
    };

    // 1. KELSON_COMPUTE_BACKEND=auto succeeds (never crashes with unknown compute backend 'auto')
    //    and keeps pure JSON on stdout!
    let json_run = run_in(
        &repo,
        &["run", "--", "sh", "-c", "printf '{\"ok\":true}'"],
        &[("KELSON_COMPUTE_BACKEND", "auto")],
    );
    assert!(
        json_run.status.success(),
        "KELSON_COMPUTE_BACKEND=auto failed: {}",
        String::from_utf8_lossy(&json_run.stderr)
    );
    let parsed_stdout: Value = serde_json::from_slice(&json_run.stdout)
        .expect("kelson run stdout must be pure command output parseable by jq");
    assert_eq!(parsed_stdout, json!({"ok": true}));

    // 2. Fail closed on `--net allow:...`, `--net none` with local backend, and remote `--url` + `--secret`.
    for bad_args in [
        vec!["run", "--net", "allow:api.openai.com", "--", "true"],
        vec!["run", "--net", "none", "--", "true"],
    ] {
        let out = run_in(&repo, &bad_args, &[("KELSON_COMPUTE_BACKEND", "local")]);
        assert!(
            !out.status.success(),
            "expected fail-closed for {bad_args:?} on local backend"
        );
    }
    let remote_secret = run_in(
        &repo,
        &[
            "run",
            "--url",
            "http://127.0.0.1:19999",
            "--secret",
            "TEST_TOK@api.openai.com",
            "--",
            "true",
        ],
        &[("TEST_TOK", "sk-secret")],
    );
    assert!(
        !remote_secret.status.success(),
        "--secret against remote --url must fail closed"
    );

    // 3. Repeated runs on explicit `--branch exp` preserve run #1's base_commit_id!
    let r1 = run_in(
        &repo,
        &[
            "run",
            "--branch",
            "exp",
            "--",
            "sh",
            "-c",
            "printf 'one\\n' > first.txt",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(r1.status.success());
    let r2 = run_in(
        &repo,
        &[
            "run",
            "--branch",
            "exp",
            "--",
            "sh",
            "-c",
            "printf 'two\\n' > second.txt",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(r2.status.success());

    // Run `kelson diff exp --stat` from a nested subdir inside `.git` repo!
    let diff_sub = run_in(&subdir, &["diff", "exp", "--stat"], &[]);
    assert!(
        diff_sub.status.success(),
        "diff from subdir failed: {}",
        String::from_utf8_lossy(&diff_sub.stderr)
    );
    let diff_sub_out = String::from_utf8_lossy(&diff_sub.stdout);
    assert!(
        diff_sub_out.contains("first.txt") && diff_sub_out.contains("second.txt"),
        "repeated runs on --branch exp must preserve run #1 in diff:\n{diff_sub_out}"
    );

    // 4. `kelson diff docs` when local `docs/` dir exists AND branch `docs` was run does NOT misroute!
    let r_docs = run_in(
        &repo,
        &[
            "run",
            "--branch",
            "docs",
            "--",
            "sh",
            "-c",
            "printf 'guide\\n' > docs/guide.md",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(r_docs.status.success());
    let diff_docs = run_in(&repo, &["diff", "docs"], &[]);
    assert!(
        diff_docs.status.success(),
        "kelson diff docs failed (misrouted to legacy dir diff?): {}",
        String::from_utf8_lossy(&diff_docs.stderr)
    );
    assert!(
        String::from_utf8_lossy(&diff_docs.stdout).contains("+guide"),
        "expected unified diff for branch docs"
    );

    // 5. `kelson apply exp` applies BOTH run #1 & run #2, and `kelson rollback` refuses to clobber
    //    post-apply host modifications!
    let apply_exp = run_in(&subdir, &["apply", "exp"], &[]);
    assert!(
        apply_exp.status.success(),
        "apply from subdir failed: {}",
        String::from_utf8_lossy(&apply_exp.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("first.txt")).unwrap(),
        "one\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("second.txt")).unwrap(),
        "two\n"
    );

    std::fs::write(repo.join("first.txt"), "user post-apply edit\n").unwrap();
    let rb_conflict = run_in(&repo, &["rollback"], &[]);
    assert!(
        !rb_conflict.status.success(),
        "kelson rollback must abort when host file was modified after apply"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("first.txt")).unwrap(),
        "user post-apply edit\n"
    );
    // Restore applied content -> rollback succeeds cleanly!
    std::fs::write(repo.join("first.txt"), "one\n").unwrap();
    let rb_ok = run_in(&repo, &["rollback"], &[]);
    assert!(
        rb_ok.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rb_ok.stderr)
    );
    assert!(!repo.join("first.txt").exists());
    assert!(!repo.join("second.txt").exists());

    // 6. `kelson rollback <branch>` rewinds branch `docs` to its pre-run base!
    let rb_branch = run_in(&repo, &["rollback", "docs"], &[]);
    assert!(
        rb_branch.status.success(),
        "kelson rollback <branch> failed: {}",
        String::from_utf8_lossy(&rb_branch.stderr)
    );
    let diff_docs_after = run_in(&repo, &["diff", "docs"], &[]);
    assert!(String::from_utf8_lossy(&diff_docs_after.stdout).contains("(no differences)"));

    // 7. Cross-repo receipt apply MUST be rejected!
    let other_run = run_in(
        &other_repo,
        &["run", "--", "sh", "-c", "printf 'x\\n' > other_new.txt"],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(other_run.status.success());
    let other_rcpt = String::from_utf8_lossy(&other_run.stderr)
        .split_whitespace()
        .find(|t| t.starts_with("rcpt_"))
        .unwrap()
        .to_string();
    let cross_apply = run_in(&repo, &["apply", &other_rcpt], &[]);
    assert!(
        !cross_apply.status.success(),
        "applying a receipt from another repo workspace must fail"
    );
    assert!(!repo.join("other_new.txt").exists());

    // 8. `kelson fork -n 2 --branch fx` prints failing lane output, includes stdout/stderr in --json,
    //    and succeeds cleanly on rerun with the SAME `--branch fx`!
    let fork_fail = run_in(
        &repo,
        &[
            "fork",
            "-n",
            "2",
            "--branch",
            "fx",
            "--",
            "sh",
            "-c",
            "echo boom-err >&2; exit 2",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(!fork_fail.status.success());
    assert!(
        String::from_utf8_lossy(&fork_fail.stderr).contains("boom-err"),
        "failing fork lane stderr must be shown"
    );

    let fork_rerun = run_in(
        &repo,
        &[
            "fork",
            "-n",
            "2",
            "--branch",
            "fx",
            "--json",
            "--",
            "sh",
            "-c",
            "printf 'hi-%s' \"$KELSON_FORK_INDEX\"",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(
        fork_rerun.status.success(),
        "rerunning fork with existing --branch fx must succeed: {}",
        String::from_utf8_lossy(&fork_rerun.stderr)
    );
    let fork_json: Value = serde_json::from_slice(&fork_rerun.stdout).unwrap();
    assert_eq!(fork_json["lanes"][0]["stdout"], "hi-1");
    assert_eq!(fork_json["lanes"][1]["stdout"], "hi-2");

    // 9. `kelson receipt verify <external.json>` warns explicitly when unpinned and key != local key!
    let foreign_signer = ReceiptSigner::from_seed(&[42u8; 32]).unwrap();
    let foreign_signed = foreign_signer
        .sign(ExecutionReceiptV1 {
            receipt_id: ExecutionReceiptV1::generate_receipt_id(),
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            timestamp_utc: "2026-12-30T00:00:00Z".to_string(),
            workspace_id: "ws-foreign".to_string(),
            branch: "main".to_string(),
            pre_commit_id: "a".repeat(64),
            post_commit_id: "b".repeat(64),
            pre_volume_manifest: None,
            post_volume_manifest: None,
            command_blake3: ExecutionReceiptV1::command_digest("echo forged"),
            exit_code: 0,
            changed_files: Vec::new(),
            egress_audit_root: None,
            egress_blocked_count: 0,
            backend: "local".to_string(),
        })
        .unwrap();
    let foreign_path = tmp.path().join("foreign-receipt.json");
    std::fs::write(
        &foreign_path,
        serde_json::to_vec_pretty(&foreign_signed).unwrap(),
    )
    .unwrap();
    let verify_foreign = run_in(
        &repo,
        &["receipt", "verify", foreign_path.to_str().unwrap()],
        &[],
    );
    assert!(verify_foreign.status.success());
    let foreign_stderr = String::from_utf8_lossy(&verify_foreign.stderr);
    assert!(
        foreign_stderr.contains("warning:") && foreign_stderr.contains("--public-key"),
        "unpinned foreign receipt verify must warn on stderr, got:\n{foreign_stderr}"
    );

    // 10. `kelson receipt list --url <server> --api-key <key> --json` honors remote server flags!
    let srv_dir = tempfile::tempdir().unwrap();
    let srv_state = AppState::open_with_config(AppConfig {
        data_dir: srv_dir.path().to_path_buf(),
        api_key: Some("list-secret".to_string()),
        ..Default::default()
    })
    .unwrap();
    let remote_rcpt = srv_state
        .receipts
        .issue_and_store(ExecutionReceiptV1 {
            receipt_id: ExecutionReceiptV1::generate_receipt_id(),
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            timestamp_utc: "2026-12-30T00:00:00Z".to_string(),
            workspace_id: "ws-remote-list".to_string(),
            branch: "main".to_string(),
            pre_commit_id: "c".repeat(64),
            post_commit_id: "d".repeat(64),
            pre_volume_manifest: None,
            post_volume_manifest: None,
            command_blake3: ExecutionReceiptV1::command_digest("true"),
            exit_code: 0,
            changed_files: Vec::new(),
            egress_audit_root: None,
            egress_blocked_count: 0,
            backend: "local".to_string(),
        })
        .unwrap();
    let ct = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ct = ct.clone();
    let srv = tokio::spawn(async move {
        let app = http::router_with_config(
            srv_state,
            srv_ct,
            HttpConfig {
                mcp_profile: McpProfile::Minimal,
                e2b_compat: false,
            },
        );
        let _ = axum::serve(listener, app).await;
    });
    let list_remote = run_in(
        &repo,
        &[
            "receipt",
            "list",
            "--url",
            &format!("http://{addr}"),
            "--api-key",
            "list-secret",
            "--json",
        ],
        &[],
    );
    assert!(
        list_remote.status.success(),
        "kelson receipt list --url failed: {}",
        String::from_utf8_lossy(&list_remote.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_remote.stdout).unwrap();
    assert!(
        list_json["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["receipt"]["receipt_id"] == remote_rcpt.receipt.receipt_id),
        "kelson receipt list --url must return receipts from the remote server: {list_json}"
    );
    ct.cancel();
    srv.abort();
}

#[tokio::test]
async fn wave2_day1_ux_and_security_cli_e2e() {
    use std::io::BufRead;
    use std::process::Stdio;

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home_dir = tmp.path().join("home");
    let cache_dir = tmp.path().join("cache");
    let data_dir = tmp.path().join("data");
    let isolated_data_dir = tmp.path().join("isolated-daemon-data");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&home_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&isolated_data_dir).unwrap();
    std::fs::write(repo.join("hello.txt"), "hello\n").unwrap();

    let run_cli = |cwd: &std::path::Path, args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(kelson_bin());
        strip_kelson_env(&mut cmd);
        cmd.current_dir(cwd)
            .env("HOME", &home_dir)
            .env("KELSON_HOME", home_dir.join(".kelson"))
            .env("KELSON_CACHE_DIR", &cache_dir)
            .args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("run kelson CLI")
    };

    // 1. `kelson serve --addr 127.0.0.1:0` MUST log actual bound port (NOT `:0`).
    {
        let mut child = Command::new(kelson_bin());
        strip_kelson_env(&mut child);
        let mut proc = child
            .env("KELSON_HOME", home_dir.join(".kelson"))
            .args([
                "--data-dir",
                data_dir.to_str().unwrap(),
                "serve",
                "--addr",
                "127.0.0.1:0",
                "--compute-backend",
                "local",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kelson serve");
        let stderr = proc.stderr.take().unwrap();
        let mut reader = std::io::BufReader::new(stderr);
        let mut first_listen_line = String::new();
        for _ in 0..20 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if line.contains("kelson HTTP server listening on") {
                first_listen_line = line;
                break;
            }
        }
        let _ = proc.kill();
        let _ = proc.wait();
        assert!(
            first_listen_line.contains("http://127.0.0.1:"),
            "expected listening banner on stderr, got: {first_listen_line:?}"
        );
        assert!(
            !first_listen_line.contains("127.0.0.1:0"),
            "listening banner must report kernel-assigned bound_addr, not :0: {first_listen_line}"
        );
    }

    // 2. `kelson mcp install claude-code --dry-run` MUST NOT print "ready — reload".
    let dry_install = run_cli(&repo, &["mcp", "install", "claude-code", "--dry-run"], &[]);
    assert!(
        dry_install.status.success(),
        "mcp install --dry-run failed: {}",
        String::from_utf8_lossy(&dry_install.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry_install.stdout);
    assert!(
        !dry_stdout.contains("Kelson MCP ready") && !dry_stdout.contains("reload or restart"),
        "mcp install --dry-run must not print ready/reload message:\n{dry_stdout}"
    );

    // 3. `kelson run` + `kelson diff <missing-branch>` friendly error + `kelson receipt list` alignment.
    let run_ok = run_cli(
        &repo,
        &[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "--",
            "sh",
            "-c",
            "echo ok > out.txt",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(
        run_ok.status.success(),
        "kelson run failed: {}",
        String::from_utf8_lossy(&run_ok.stderr)
    );

    let bad_diff = run_cli(
        &repo,
        &[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "diff",
            "nonexistent-branch-xyz",
        ],
        &[],
    );
    assert!(!bad_diff.status.success());
    let bad_diff_err = String::from_utf8_lossy(&bad_diff.stderr);
    assert!(
        bad_diff_err.contains("branch or commit 'nonexistent-branch-xyz' not found"),
        "expected friendly missing-branch error, got:\n{bad_diff_err}"
    );
    assert!(
        !bad_diff_err.contains("ws/repo-") && !bad_diff_err.contains("/commits/"),
        "must not leak internal object path:\n{bad_diff_err}"
    );

    let rcpt_list = run_cli(
        &repo,
        &["--data-dir", data_dir.to_str().unwrap(), "receipt", "list"],
        &[],
    );
    assert!(rcpt_list.status.success());
    let rcpt_stdout = String::from_utf8_lossy(&rcpt_list.stdout);
    let lines: Vec<&str> = rcpt_stdout.lines().collect();
    assert!(lines.len() >= 2, "expected header + row:\n{rcpt_stdout}");
    let header_pipe = lines[0].find('|').expect("header pipe");
    let row_pipe = lines[1].find('|').expect("row pipe");
    assert_eq!(
        header_pipe, row_pipe,
        "RECEIPT column must align with 37-char rcpt_<32hex> IDs:\n{rcpt_stdout}"
    );
    assert!(header_pipe >= 37);

    // 4. Local direct `kelson exec --gpu-count 1` MUST require `--approved` (fail closed without it).
    let ws_create = run_cli(
        &repo,
        &[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "ws",
            "create",
            "--id",
            "gpu-cli-ws",
        ],
        &[],
    );
    assert!(
        ws_create.status.success(),
        "ws create failed: {}",
        String::from_utf8_lossy(&ws_create.stderr)
    );
    let gpu_denied = run_cli(
        &repo,
        &[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "exec",
            "--ws",
            "gpu-cli-ws",
            "--gpu-count",
            "1",
            "--",
            "echo",
            "hi",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(
        !gpu_denied.status.success(),
        "local kelson exec --gpu-count 1 without --approved must fail closed"
    );
    let gpu_denied_err = String::from_utf8_lossy(&gpu_denied.stderr);
    assert!(
        gpu_denied_err.contains("approval_required") && gpu_denied_err.contains("--approved"),
        "expected approval_required hint, got:\n{gpu_denied_err}"
    );

    let gpu_ok = run_cli(
        &repo,
        &[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "exec",
            "--ws",
            "gpu-cli-ws",
            "--gpu-count",
            "1",
            "--approved",
            "--",
            "echo",
            "gpu-approved-local",
        ],
        &[("KELSON_COMPUTE_BACKEND", "local")],
    );
    assert!(
        gpu_ok.status.success(),
        "local kelson exec --gpu-count 1 --approved failed: {}",
        String::from_utf8_lossy(&gpu_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&gpu_ok.stdout).contains("gpu-approved-local"));

    // 5. `kelson --data-dir <isolated> up/status/down` writes daemon.json & daemon.log into
    //    `<isolated>` instead of `~/.kelson/`.
    let listener_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free_port = listener_probe.local_addr().unwrap().port();
    drop(listener_probe);
    let up_out = run_cli(
        &repo,
        &[
            "--data-dir",
            isolated_data_dir.to_str().unwrap(),
            "up",
            "--addr",
            &format!("127.0.0.1:{free_port}"),
            "--compute-backend",
            "local",
        ],
        &[],
    );
    assert!(
        up_out.status.success(),
        "isolated kelson up failed: {}",
        String::from_utf8_lossy(&up_out.stderr)
    );
    assert!(
        isolated_data_dir.join("daemon.json").is_file(),
        "daemon.json must live in --data-dir when specified"
    );
    assert!(
        isolated_data_dir.join("daemon.log").is_file(),
        "daemon.log must live in --data-dir when specified"
    );
    assert!(
        !home_dir.join(".kelson").join("daemon.json").exists(),
        "isolated --data-dir daemon must not pollute ~/.kelson/daemon.json"
    );

    let st_out = run_cli(
        &repo,
        &[
            "--data-dir",
            isolated_data_dir.to_str().unwrap(),
            "status",
            "--json",
        ],
        &[],
    );
    assert!(
        st_out.status.success(),
        "isolated kelson status failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_json: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_json["running"], true);

    let down_out = run_cli(
        &repo,
        &["--data-dir", isolated_data_dir.to_str().unwrap(), "down"],
        &[],
    );
    assert!(
        down_out.status.success(),
        "isolated kelson down failed: {}",
        String::from_utf8_lossy(&down_out.stderr)
    );
    assert!(!isolated_data_dir.join("daemon.json").exists());

    // 6. `kelson doctor` non-TTY output uses explicit `[ok]` / `[--]` markers (never ambiguous `·`).
    std::fs::create_dir_all(home_dir.join(".claude")).unwrap();
    let doc_out = run_cli(&repo, &["doctor"], &[]);
    assert!(doc_out.status.success());
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(
        doc_stdout.contains("MCP [--]") || doc_stdout.contains("MCP [ok]"),
        "non-TTY doctor output must use explicit [ok]/[--] markers:\n{doc_stdout}"
    );
    assert!(
        !doc_stdout.contains("MCP ·"),
        "non-TTY doctor output must not use ambiguous middle-dot marker:\n{doc_stdout}"
    );
}
