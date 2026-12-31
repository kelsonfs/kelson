use kelson_server::{
    http,
    mcp_install::{self, InstallOptions},
    state::{AppConfig, AppState},
};
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn kelson_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kelson")
}

#[test]
fn h4_jsonc_strip_and_mcp_install_guards() {
    let input = r#"{
        // top-level comment
        "url": "https://example.com/a//b/*not-comment*/, ",
        /* multi
           line */
        "servers": {
            "other": { "url": "http://127.0.0.1:9999/mcp", },
        },
    }"#;
    let stripped = mcp_install::strip_jsonc(input);
    let parsed: Value = serde_json::from_str(&stripped).expect("stripped JSONC parses");
    assert_eq!(parsed["url"], "https://example.com/a//b/*not-comment*/, ");
    assert_eq!(
        parsed["servers"]["other"]["url"],
        "http://127.0.0.1:9999/mcp"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = tmp.path().join("vscode-mcp.json");
    std::fs::write(&cfg, input).unwrap();

    // Reject claude-desktop --transport http.
    let err = mcp_install::run_install(&InstallOptions {
        client: "claude-desktop".into(),
        transport: "http".into(),
        project: false,
        url: Some("http://127.0.0.1:8080/mcp".into()),
        name: "kelson".into(),
        api_key_env: None,
        bin_path: Some("/usr/local/bin/kelson".into()),
        data_dir: None,
        config_path: Some(tmp.path().join("desktop.json")),
        mcp_profile: None,
        dry_run: true,
        uninstall: false,
    })
    .expect_err("claude-desktop http should fail");
    assert!(err.to_string().contains("stdio"), "unexpected err: {err}");

    // Reject invalid --api-key-env (also verifies zero-breakage `cursor` alias).
    let err_env = mcp_install::run_install(&InstallOptions {
        client: "cursor".into(),
        transport: "http".into(),
        project: false,
        url: Some("http://127.0.0.1:8080/mcp".into()),
        name: "kelson".into(),
        api_key_env: Some("BAD-NAME;rm -rf /".into()),
        bin_path: None,
        data_dir: None,
        config_path: Some(tmp.path().join("cursor.json")),
        mcp_profile: None,
        dry_run: true,
        uninstall: false,
    })
    .expect_err("invalid env var should fail");
    assert!(
        err_env.to_string().contains("api-key-env"),
        "unexpected err: {err_env}"
    );

    // Reject invalid MCP server names (trailing `_`, `__`, reserved `workspace`, leading digit).
    for bad_name in ["kelson_", "kelson__dev", "workspace", "1bad"] {
        let err_name = mcp_install::run_install(&InstallOptions {
            client: "grok-build".into(),
            transport: "http".into(),
            project: false,
            url: Some("http://127.0.0.1:8080/mcp".into()),
            name: bad_name.into(),
            api_key_env: None,
            bin_path: None,
            data_dir: None,
            config_path: Some(tmp.path().join("grok.toml")),
            mcp_profile: None,
            dry_run: true,
            uninstall: false,
        })
        .expect_err("invalid server name should fail");
        assert!(
            err_name.to_string().contains("server name"),
            "unexpected err for '{bad_name}': {err_name}"
        );
    }

    // Install into JSONC VS Code file preserves existing keys and parses cleanly.
    let outcomes = mcp_install::run_install(&InstallOptions {
        client: "vscode".into(),
        transport: "stdio".into(),
        project: false,
        url: None,
        name: "kelson".into(),
        api_key_env: None,
        bin_path: Some("/usr/local/bin/kelson".into()),
        data_dir: None,
        config_path: Some(cfg.clone()),
        mcp_profile: None,
        dry_run: false,
        uninstall: false,
    })
    .expect("vscode JSONC install");
    assert_eq!(outcomes.len(), 1);
    let updated: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    assert_eq!(
        updated["servers"]["other"]["url"],
        "http://127.0.0.1:9999/mcp"
    );
    let args = updated["servers"]["kelson"]["args"]
        .as_array()
        .expect("stdio args array");
    assert_eq!(args[0], "--data-dir");
    assert_eq!(args[2], "mcp");
}

#[test]
fn h4_down_refuses_unrelated_pid_and_cleans_corrupt_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let state_path = home.join("daemon.json");

    // 1. Corrupt daemon.json is cleaned up gracefully.
    std::fs::write(&state_path, "{not-valid-json").unwrap();
    let out = Command::new(kelson_bin())
        .env("KELSON_HOME", home)
        .arg("down")
        .output()
        .expect("run kelson down on corrupt state");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!state_path.exists());

    // 2. Unrelated PID (sleep 30) is NOT killed by `kelson down`.
    #[cfg(unix)]
    {
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let fake_state = json!({
            "pid": pid,
            "addr": "127.0.0.1:18080",
            "url": "http://127.0.0.1:18080",
            "mcp_url": "http://127.0.0.1:18080/mcp",
            "openapi_url": "http://127.0.0.1:18080/openapi.json",
            "data_dir": home.join("data"),
            "compute_backend": "local",
            "log_path": home.join("daemon.log"),
            "started_at": "2026-12-26T00:00:00Z",
            "auth_enabled": false
        });
        std::fs::write(&state_path, serde_json::to_string(&fake_state).unwrap()).unwrap();
        let out2 = Command::new(kelson_bin())
            .env("KELSON_HOME", home)
            .arg("down")
            .output()
            .expect("run kelson down on unrelated pid");
        assert!(out2.status.success());
        assert!(!state_path.exists());
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "unrelated sleep process must NOT be killed"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[tokio::test]
async fn h4_shell_piped_stdin_waits_and_propagates_exit_code() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = AppState::open_with_config_async(AppConfig {
        data_dir: tmp.path().to_path_buf(),
        warm_lease_ms: Some(0),
        ..Default::default()
    })
    .await
    .expect("open state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    state.set_bound_port(addr.port());
    let ct = CancellationToken::new();
    let app = http::router_with_shutdown(state.clone(), ct.clone());
    let ct_srv = ct.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                ct_srv.cancelled().await;
            })
            .await;
    });

    let ws = state.ws_store.create_workspace(None).expect("create ws");
    let url = format!("http://{addr}");
    let bin = kelson_bin().to_string();
    let ws_id = ws.workspace_id.0.clone();

    let out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin)
            .args(["shell", "--ws", &ws_id, "--url", &url])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kelson shell");
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(b"echo H4_SHELL_MARKER; exit 42\n")
                .expect("write stdin");
        }
        child.wait_with_output().expect("wait shell")
    })
    .await
    .expect("join");

    ct.cancel();
    state.shutdown().await;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("H4_SHELL_MARKER"),
        "missing marker; stdout={stdout} stderr={stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(42),
        "expected exit code 42; status={:?} stdout={stdout} stderr={stderr}",
        out.status
    );
}

#[test]
fn h4_ui_html_security_invariants() {
    let ui = include_str!("../src/ui.html");
    assert!(!ui.contains("innerHTML"), "ui.html must not use innerHTML");
    assert!(
        !ui.contains("kelson-auth."),
        "ui.html must use single-use tickets, not kelson-auth."
    );
    assert!(
        !ui.contains("prompt(") && !ui.contains("confirm("),
        "ui.html must use inline modals instead of native prompt/confirm"
    );
    assert!(ui.contains("/compute/pty/ticket"));
    assert!(ui.contains("/preview-session"));
    assert!(ui.contains("/fs/watch"));
    assert!(ui.contains("executable"));
}
