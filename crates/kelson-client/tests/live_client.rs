use kelson_api_types::{BatchOp, GrepRequest, TextEditDto};
use kelson_client::{ExecOptions, KelsonClient, KelsonClientError, WatchOptions};
use kelson_server::{
    http,
    state::{AppConfig, AppState},
};
use std::time::Duration;

#[tokio::test]
async fn rust_client_full_wave1_wave2_surface_and_sse_replay() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open_with_config(AppConfig {
        data_dir: dir.path().to_path_buf(),
        warm_lease_ms: Some(10_000),
        ..Default::default()
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, http::router(state)).await;
    });

    let client = KelsonClient::new(format!("http://{addr}"));
    assert_eq!(client.health().await.unwrap().status, "ok");
    assert!(client.metrics().await.unwrap().get("offline_ops").is_some());
    assert_eq!(client.openapi().await.unwrap()["openapi"], "3.1.0");

    let ws = client.create_workspace(Some("rust-sdk-e2e")).await.unwrap();
    assert_eq!(ws.workspace_id(), "rust-sdk-e2e");
    assert!(
        client
            .list_workspaces()
            .await
            .unwrap()
            .iter()
            .any(|w| w.workspace_id == "rust-sdk-e2e")
    );

    let w1 = ws
        .write(
            "src/lib.rs",
            "pub fn answer() -> i32 { 41 }\n",
            Some("init"),
            false,
        )
        .await
        .unwrap();
    let e1 = ws
        .edit(
            "src/lib.rs",
            vec![TextEditDto {
                old_text: "41".to_string(),
                new_text: "42".to_string(),
            }],
            Some("bump answer"),
        )
        .await
        .unwrap();

    let patch = ws.patch(&w1.commit, &e1.commit).await.unwrap();
    assert!(patch.contains("41") && patch.contains("42"));
    assert!(
        ws.diff(&w1.commit, &e1.commit)
            .await
            .unwrap()
            .unified_diff
            .contains("42")
    );

    let blob_data = b"\x00\x01\x02kelson-bin\xff";
    ws.write_bytes("bin/data.bin", blob_data, false, Some("binary blob"))
        .await
        .unwrap();
    assert_eq!(
        ws.read_bytes("bin/data.bin", None).await.unwrap(),
        blob_data
    );

    let batch_res = ws
        .batch(
            vec![
                BatchOp::Mkdir {
                    path: "notes".to_string(),
                    recursive: Some(true),
                },
                BatchOp::Write {
                    path: "notes/a.txt".to_string(),
                    content: Some("alpha\n".to_string()),
                    content_b64: None,
                    executable: Some(false),
                },
            ],
            Some("batch write"),
        )
        .await
        .unwrap();
    assert_eq!(batch_res.ops_applied, 2);
    assert!(
        ws.glob("notes/*.txt")
            .await
            .unwrap()
            .matches
            .contains(&"notes/a.txt".to_string())
    );
    assert_eq!(
        ws.grep(GrepRequest {
            pattern: "alpha".to_string(),
            branch: None,
            at: None,
            paths: None,
            max_matches: None,
            smart_case: Some(false),
            case_insensitive: Some(false),
        })
        .await
        .unwrap()
        .matches
        .len(),
        1
    );
    assert_eq!(ws.stat("notes/a.txt").await.unwrap()["kind"], "file");

    ws.mkdir("tmp", true).await.unwrap();
    ws.rename("notes/a.txt", "notes/b.txt").await.unwrap();
    assert_eq!(
        ws.read("notes/b.txt", None).await.unwrap().content,
        "alpha\n"
    );
    ws.remove("tmp", true, true).await.unwrap();

    // Archive round-trip into a forked workspace.
    let exported = ws.export_archive("tar.gz", None).await.unwrap();
    let dst = client
        .create_workspace(Some("rust-sdk-import"))
        .await
        .unwrap();
    let imp = dst
        .import_archive(&exported, Some("restore"))
        .await
        .unwrap();
    assert!(imp.files_imported >= 3);
    assert_eq!(
        dst.read_bytes("bin/data.bin", None).await.unwrap(),
        blob_data
    );

    // Fork branch, exec (default commit + warm lease hit), and three-way merge.
    let gen_before_exec = ws.head().await.unwrap().generation;
    let base_head = ws.head().await.unwrap().head;
    let feat = ws.fork_branch("feat/sdk", Some(&base_head)).await.unwrap();
    let run1 = feat
        .exec(ExecOptions::shell("printf 'ok\\n' > exec.txt"))
        .await
        .unwrap();
    assert!(run1.ok());
    assert!(run1.response.committed_version.is_some());
    let run2 = feat.exec(ExecOptions::shell("cat exec.txt")).await.unwrap();
    assert!(run2.ok());
    assert_eq!(run2.stdout, "ok\n");
    assert!(run2.response.warm_lease_hit);

    let merged = ws.merge(&base_head, "feat/sdk").await.unwrap();
    assert!(merged.clean);
    assert_eq!(ws.read("exec.txt", None).await.unwrap().content, "ok\n");
    assert_eq!(ws.branches().await.unwrap().len(), 2);
    assert!(!ws.log(Some(5)).await.unwrap().is_empty());

    // SSE watch replay via Last-Event-ID catches the merge commit immediately.
    let mut stream = ws
        .watch(WatchOptions {
            last_event_id: Some(gen_before_exec.to_string()),
            since_generation: None,
        })
        .await
        .unwrap();
    let mut saw_change = false;
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while let Ok(Some(ev)) = stream.next_event().await {
            if ev.event == "change" {
                saw_change = true;
                break;
            }
        }
    })
    .await;
    assert!(
        saw_change,
        "expected replayed SSE change event via Last-Event-ID"
    );

    assert!(ws.delete_branch("feat/sdk").await.unwrap().deleted);
    assert!(
        client
            .delete_workspace("rust-sdk-import")
            .await
            .unwrap()
            .deleted
    );
    let _ = client.list_sessions(Some(10)).await.unwrap();
    let _ = client.list_audit(Some(10)).await.unwrap();

    srv.abort();
}

#[tokio::test]
async fn rust_client_bearer_auth_enforcement() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open_with_config(AppConfig {
        data_dir: dir.path().to_path_buf(),
        api_key: Some("kelson-rs-token".to_string()),
        ..Default::default()
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, http::router(state)).await;
    });

    let unauth = KelsonClient::new(format!("http://{addr}"));
    assert!(unauth.health().await.unwrap().auth_enabled);
    match unauth.list_workspaces().await {
        Err(KelsonClientError::Http { status: 401, .. }) => {}
        other => panic!("expected HTTP 401, got {other:?}"),
    }

    let authed = unauth.with_api_key("kelson-rs-token");
    assert!(authed.list_workspaces().await.unwrap().is_empty());

    // Wave 4 surface: exec_stream, process lifecycle, preview session, PTY ticket, and identifier guard.
    let ws = authed.create_workspace(Some("rust-w4")).await.unwrap();
    let mut es = ws
        .exec_stream(ExecOptions::shell("printf 'stream-ok\\n'"))
        .await
        .unwrap();
    let mut saw_stream_out = false;
    let mut saw_stream_exit = false;
    while let Some(ev) = es.next_frame().await.unwrap() {
        if ev.event == "stdout" && ev.data.contains("stream-ok") {
            saw_stream_out = true;
        } else if ev.event == "exit" {
            saw_stream_exit = true;
        }
    }
    assert!(saw_stream_out && saw_stream_exit);

    let proc_info = ws
        .start_process(kelson_api_types::StartProcessRequest {
            workspace_id: ws.workspace_id().to_string(),
            branch: Some(ws.branch().to_string()),
            command: Some("printf 'proc-hi\\n'; sleep 10".to_string()),
            argv: None,
            cwd: None,
            env: None,
            inherit_env: Some(false),
            expose_ports: Some(vec![8089]),
            network: None,
            allowed_hosts: None,
            ..Default::default()
        })
        .await
        .unwrap();
    let listed = authed
        .list_processes(Some(ws.workspace_id()))
        .await
        .unwrap();
    assert!(listed.iter().any(|p| p.proc_id == proc_info.proc_id));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let logs = authed.process_logs(&proc_info.proc_id).await.unwrap();
    assert!(logs.entries.iter().any(|e| e.text.contains("proc-hi")));
    let prev = authed
        .create_preview_session(&proc_info.proc_id, 8089)
        .await
        .unwrap();
    assert_eq!(prev.port, 8089);
    let stopped = authed
        .stop_process(&proc_info.proc_id, false)
        .await
        .unwrap();
    assert!(stopped.stopped);

    let ticket = authed.create_pty_ticket().await.unwrap();
    assert!(ticket.subprotocol.starts_with("kelson-ticket."));
    let scoped_ticket = ws.create_pty_ticket().await.unwrap();
    assert!(scoped_ticket.subprotocol.starts_with("kelson-ticket."));
    let audit_ok = authed.audit_verify().await.unwrap();
    assert!(audit_ok.valid);
    assert!(
        ws.pty_ws_url(80, 24, None, true)
            .unwrap()
            .contains("/compute/pty?")
    );
    assert!(authed.delete_workspace("../bad").await.is_err());

    srv.abort();
}
