use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use kelson_compute::{ExecCommand, ExecSpec, ExecStatus, ExecStream};
use kelson_core::{BranchName, ComputeSpec, Provenance};
use kelson_server::{http, state::AppConfig, state::AppState};
use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::process::Command;
use std::time::Duration;
use tar::{Archive, Builder, EntryType, Header};
use tokio::net::TcpListener;

async fn spawn_http_server(
    data_dir: &std::path::Path,
    api_key: Option<String>,
    warm_lease_ms: u64,
) -> (String, AppState, tokio::task::JoinHandle<()>) {
    let state = AppState::open_with_config_async(AppConfig {
        data_dir: data_dir.to_path_buf(),
        api_key,
        warm_lease_ms: Some(warm_lease_ms),
        ..Default::default()
    })
    .await
    .unwrap();
    state.leases.start_reaper();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = http::router(state.clone());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), state, task)
}

fn build_test_targz(entries: &[(&str, &[u8], EntryType, Option<&str>)]) -> Vec<u8> {
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        for (path, data, etype, link_target) in entries {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(*etype);
            hdr.set_mode(if *etype == EntryType::Directory {
                0o755
            } else if *etype == EntryType::Symlink {
                0o777
            } else {
                0o644
            });
            hdr.set_size(data.len() as u64);
            hdr.set_mtime(0);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_cksum();
            if *etype == EntryType::Symlink {
                builder
                    .append_link(&mut hdr, *path, link_target.unwrap())
                    .unwrap();
            } else {
                builder
                    .append_data(&mut hdr, *path, Cursor::new(*data))
                    .unwrap();
            }
        }
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&raw).unwrap();
    gz.finish().unwrap()
}

fn build_malicious_targz(raw_path: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    let p_bytes = raw_path.as_bytes();
    header[..p_bytes.len()].copy_from_slice(p_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());

    let mut raw = Vec::new();
    raw.extend_from_slice(&header);
    raw.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    raw.resize(raw.len() + pad, 0);
    raw.resize(raw.len() + 1024, 0);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&raw).unwrap();
    gz.finish().unwrap()
}

#[tokio::test]
async fn persistent_scratch_survives_release_invalidation_and_discard() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let init = state.ws_store.create_workspace(None).unwrap();
    let ws = init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx = state
        .ws_store
        .begin(&ws, &main, Provenance::system())
        .unwrap();
    tx.write("app.txt", b"v1\n", false).unwrap();
    let v1 = tx.commit("v1").unwrap().id;

    // 1. Attach, populate scratch `node_modules/pkg/index.js`, mutate tracked `app.txt`, discard.
    let att1 = state
        .compute
        .attach(&ws, &main, ComputeSpec::small_cpu(), false)
        .await
        .unwrap();
    let r1 = state
        .compute
        .exec(
            &att1.attachment_id,
            "mkdir -p node_modules/pkg && printf 'ok' > node_modules/pkg/index.js && printf 'bad' > app.txt",
        )
        .await
        .unwrap();
    assert_eq!(r1.exit_code, 0);
    state
        .compute
        .discard_staged(&att1.attachment_id)
        .await
        .unwrap();
    let check_after_discard = state
        .compute
        .exec(
            &att1.attachment_id,
            "cat app.txt && cat node_modules/pkg/index.js",
        )
        .await
        .unwrap();
    assert_eq!(check_after_discard.stdout, "v1\nok");
    state.compute.release(&att1.attachment_id).await.unwrap();

    // 2. Offline write advances main (would invalidate any warm lease) and verify scratch is NOT in FileTree.
    let mut tx2 = state
        .ws_store
        .begin(&ws, &main, Provenance::system())
        .unwrap();
    tx2.write("app.txt", b"v2\n", false).unwrap();
    let v2 = tx2.commit("v2").unwrap().id;
    assert_ne!(v1, v2);
    let files = state.ws_store.list(&ws, &v2, "", true).unwrap();
    assert!(!files.iter().any(|p| p.contains("node_modules")));

    // 3. Fresh attach sees v2 AND preserved `node_modules/pkg/index.js`.
    let att2 = state
        .compute
        .attach(&ws, &main, ComputeSpec::small_cpu(), false)
        .await
        .unwrap();
    let r2 = state
        .compute
        .exec(
            &att2.attachment_id,
            "cat app.txt && cat node_modules/pkg/index.js",
        )
        .await
        .unwrap();
    assert_eq!(r2.stdout, "v2\nok");
    state.compute.release(&att2.attachment_id).await.unwrap();

    // 4. `inherit_env: false` preserves a usable default PATH.
    let att3 = state
        .compute
        .attach(&ws, &main, ComputeSpec::small_cpu(), false)
        .await
        .unwrap();
    let det = state
        .compute
        .exec_detailed(
            &att3.attachment_id,
            ExecSpec {
                command: ExecCommand::Shell("sh -c 'cat app.txt'".to_string()),
                cwd: None,
                env: BTreeMap::new(),
                inherit_env: false,
                timeout_ms: Some(10_000),
            },
        )
        .await
        .unwrap();
    assert!(matches!(det.status, ExecStatus::Exited(0)));
    let out: Vec<u8> = det
        .chunks
        .into_iter()
        .filter(|c| c.stream == ExecStream::Stdout)
        .flat_map(|c| c.data)
        .collect();
    assert_eq!(String::from_utf8_lossy(&out), "v2\n");
    state.compute.release(&att3.attachment_id).await.unwrap();
}

#[tokio::test]
async fn wave1_http_endpoints_openapi_patch_archive_and_sse_replay() {
    let dir = tempfile::tempdir().unwrap();
    let (base, _state, server) = spawn_http_server(dir.path(), None, 5_000).await;
    let client = reqwest::Client::new();

    // 1. OpenAPI 3.1 JSON check.
    let oapi: serde_json::Value = client
        .get(format!("{base}/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oapi["openapi"], "3.1.0");
    assert!(oapi["paths"]["/workspaces/{ws_id}/patch"].is_object());
    assert!(oapi["paths"]["/workspaces/{ws_id}/fs/batch"].is_object());
    assert!(oapi["paths"]["/workspaces/{ws_id}/import"].is_object());
    assert!(oapi["paths"]["/compute/attach"].is_object());

    // 2. Create workspace & list workspaces.
    let created: serde_json::Value = client
        .post(format!("{base}/workspaces"))
        .json(&serde_json::json!({ "workspace_id": "ws-wave1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let v0 = created["head"].as_str().unwrap().to_string();
    let ws_list: serde_json::Value = client
        .get(format!("{base}/workspaces"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ws_list["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["workspace_id"] == "ws-wave1")
    );

    // 3. Batch commit (atomic multi-op).
    let batch_res = client
        .post(format!("{base}/workspaces/ws-wave1/fs/batch"))
        .json(&serde_json::json!({
            "message": "seed project",
            "ops": [
                { "op": "mkdir", "path": "src", "recursive": true },
                { "op": "write", "path": "src/main.rs", "content": "fn main() {\n    println!(\"old\");\n}\n" },
                { "op": "write", "path": "bin.dat", "content_b64": BASE64.encode([0u8, 1, 2, 255]) },
                { "op": "write", "path": "tmp.txt", "content": "delete me" },
                { "op": "rename", "source": "tmp.txt", "destination": "old.txt" },
                { "op": "delete", "path": "old.txt", "force": true }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(batch_res.status(), 200);
    let batch_json: serde_json::Value = batch_res.json().await.unwrap();
    let v1 = batch_json["version"].as_str().unwrap().to_string();
    assert_eq!(batch_json["ops_applied"], 6);

    // 4. Raw blob write + edit + glob + log.
    let blob_bytes = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42];
    let blob_res = client
        .put(format!("{base}/workspaces/ws-wave1/fs/blob?path=raw.bin"))
        .body(blob_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(blob_res.status(), 200);
    let read_raw = client
        .get(format!("{base}/workspaces/ws-wave1/fs/read?path=raw.bin"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(&read_raw[..], &blob_bytes[..]);

    let edit_res: serde_json::Value = client
        .post(format!("{base}/workspaces/ws-wave1/edit"))
        .json(&serde_json::json!({
            "path": "src/main.rs",
            "edits": [{ "old_text": "old", "new_text": "new" }],
            "message": "update greeting"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let v_edit = edit_res["commit"].as_str().unwrap().to_string();

    let glob_res: serde_json::Value = client
        .get(format!(
            "{base}/workspaces/ws-wave1/glob?pattern=src/**/*.rs"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(glob_res["matches"], serde_json::json!(["src/main.rs"]));

    let log_res: serde_json::Value = client
        .get(format!("{base}/workspaces/ws-wave1/log?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(log_res["commits"].as_array().unwrap().len() >= 4);

    // 5. Patch endpoint validated with real `git apply --check`.
    let patch_text = client
        .get(format!(
            "{base}/workspaces/ws-wave1/patch?from={v1}&to={v_edit}"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(patch_text.contains("diff --git a/src/main.rs b/src/main.rs"));
    let git_dir = tempfile::tempdir().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(git_dir.path())
            .status()
            .unwrap()
            .success()
    );
    std::fs::create_dir_all(git_dir.path().join("src")).unwrap();
    std::fs::write(
        git_dir.path().join("src/main.rs"),
        "fn main() {\n    println!(\"old\");\n}\n",
    )
    .unwrap();
    std::fs::write(git_dir.path().join("bin.dat"), [0u8, 1, 2, 255]).unwrap();
    let patch_file = git_dir.path().join("change.patch");
    std::fs::write(&patch_file, &patch_text).unwrap();
    // Apply text-file hunk check (excluding binary marker).
    let text_patch_only: String = patch_text
        .split("diff --git ")
        .filter(|s| !s.is_empty() && !s.contains("Binary files"))
        .map(|s| format!("diff --git {s}"))
        .collect();
    let text_patch_file = git_dir.path().join("text.patch");
    std::fs::write(&text_patch_file, &text_patch_only).unwrap();
    let git_check = Command::new("git")
        .args(["apply", "--check", text_patch_file.to_str().unwrap()])
        .current_dir(git_dir.path())
        .output()
        .unwrap();
    assert!(
        git_check.status.success(),
        "git apply --check failed: {}\npatch:\n{text_patch_only}",
        String::from_utf8_lossy(&git_check.stderr)
    );

    // 6. Archive import/export round-trip + scratch skipping + path traversal rejection.
    let good_tar = build_test_targz(&[
        (
            "pkg/hello.txt",
            b"hello archive\n",
            EntryType::Regular,
            None,
        ),
        ("pkg/link.txt", b"", EntryType::Symlink, Some("hello.txt")),
        ("node_modules/skip/a.js", b"skip", EntryType::Regular, None),
    ]);
    let imp_res: serde_json::Value = client
        .post(format!("{base}/workspaces/ws-wave1/import"))
        .body(good_tar)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(imp_res["files_imported"], 1);
    assert_eq!(imp_res["symlinks_imported"], 1);
    assert_eq!(imp_res["scratch_skipped"], 1);

    let exported = client
        .get(format!("{base}/workspaces/ws-wave1/export?format=tar.gz"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut arc = Archive::new(GzDecoder::new(Cursor::new(exported)));
    let names: Vec<String> = arc
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&"pkg/hello.txt".to_string()));
    assert!(names.contains(&"pkg/link.txt".to_string()));
    assert!(!names.iter().any(|n| n.contains("node_modules")));

    let bad_tar = build_malicious_targz("../escape.txt", b"nope");
    let bad_imp = client
        .post(format!("{base}/workspaces/ws-wave1/import"))
        .body(bad_tar)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_imp.status(), 400);

    // 7. Manual compute lifecycle: attach -> staged -> commit -> checkpoint -> resume -> release.
    let att: serde_json::Value = client
        .post(format!("{base}/compute/attach"))
        .json(&serde_json::json!({ "workspace_id": "ws-wave1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let att_id = att["attachment_id"].as_str().unwrap().to_string();
    let cp: serde_json::Value = client
        .post(format!("{base}/compute/checkpoint"))
        .json(&serde_json::json!({ "attachment_id": att_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cp_id = cp["checkpoint_id"].as_str().unwrap().to_string();
    let staged: serde_json::Value = client
        .get(format!("{base}/compute/staged/{att_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(staged["changes"].as_array().unwrap().is_empty());
    assert_eq!(
        client
            .post(format!("{base}/compute/staged/{att_id}/discard"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let resumed: serde_json::Value = client
        .post(format!("{base}/compute/resume"))
        .json(&serde_json::json!({ "checkpoint_id": cp_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resumed_att_id = resumed["attachment_id"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("{base}/compute/release"))
            .json(&serde_json::json!({ "attachment_id": att_id }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/compute/release"))
            .json(&serde_json::json!({ "attachment_id": resumed_att_id }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 8. Branches listing & delete (protect main).
    let _: serde_json::Value = client
        .post(format!("{base}/workspaces/ws-wave1/fork"))
        .json(&serde_json::json!({ "as_of": v0, "new_branch": "feat/cleanup" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let branches: serde_json::Value = client
        .get(format!("{base}/workspaces/ws-wave1/branches"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        branches["branches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["branch"] == "feat/cleanup")
    );
    assert_eq!(
        client
            .delete(format!("{base}/workspaces/ws-wave1/branches/main"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        client
            .delete(format!("{base}/workspaces/ws-wave1/branches/feat/cleanup"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 9. Sessions & Audit endpoints.
    let _: serde_json::Value = client
        .post(format!("{base}/sessions/commit"))
        .json(&serde_json::json!({
            "session_id": "sess-1",
            "entry_id": "entry-1",
            "role": "user",
            "content": "hello",
            "workspace_id": "ws-wave1",
            "version_id": v_edit
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sessions: serde_json::Value = client
        .get(format!("{base}/sessions?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["session_id"] == "sess-1")
    );
    let audit: serde_json::Value = client
        .get(format!("{base}/audit?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!audit["records"].as_array().unwrap().is_empty());

    // 10. SSE watch replay with `Last-Event-ID`.
    let mut sse_resp = client
        .get(format!("{base}/workspaces/ws-wave1/fs/watch?branch=main"))
        .header("Last-Event-ID", "0")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !buf.contains("event: change") {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok(Some(chunk))) = tokio::time::timeout(rem, sse_resp.chunk()).await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
        } else {
            break;
        }
    }
    assert!(buf.contains("id:"), "expected SSE id field, got: {buf}");
    assert!(
        buf.contains("event: change"),
        "expected replayed change events, got: {buf}"
    );
    drop(sse_resp);

    // 11. Delete workspace cleans up cleanly.
    assert_eq!(
        client
            .delete(format!("{base}/workspaces/ws-wave1"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let after_del: serde_json::Value = client
        .get(format!("{base}/workspaces"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(after_del["workspaces"].as_array().unwrap().is_empty());

    server.abort();
}

#[tokio::test]
async fn bearer_auth_and_secret_scrubbing_work() {
    let dir = tempfile::tempdir().unwrap();
    let (base, _state, server) =
        spawn_http_server(dir.path(), Some("super-secret-token-123".to_string()), 0).await;
    let client = reqwest::Client::new();

    // /health is exempt from auth, reports auth_enabled: true, and hides internal metadata when unauthenticated.
    let health: serde_json::Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["auth_enabled"], true);
    assert!(health.get("compute_backend").is_none());

    let health_authed: serde_json::Value = client
        .get(format!("{base}/health"))
        .bearer_auth("super-secret-token-123")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_authed["auth_enabled"], true);
    assert!(health_authed.get("compute_backend").is_some());

    // Missing or wrong token -> 401 unauthorized with WWW-Authenticate challenge.
    let r_missing = client
        .get(format!("{base}/workspaces"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status(), 401);
    assert!(
        r_missing
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("Bearer"))
    );
    let r_wrong = client
        .get(format!("{base}/workspaces"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong.status(), 401);

    // Valid token -> 200.
    let r_ok = client
        .get(format!("{base}/workspaces"))
        .bearer_auth("super-secret-token-123")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    server.abort();

    // Subprocess secret-scrubbing verification against real `kelson serve` binary.
    let probe_dir = tempfile::tempdir().unwrap();
    let kelson_bin = env!("CARGO_BIN_EXE_kelson");
    let port_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = port_probe.local_addr().unwrap().port();
    drop(port_probe);

    let mut child = Command::new(kelson_bin)
        .args([
            "serve",
            "--data-dir",
            probe_dir.path().to_str().unwrap(),
            "--addr",
            &format!("127.0.0.1:{port}"),
            "--api-key",
            "api-secret-xyz",
        ])
        .env_remove("KELSON_S3_ENDPOINT")
        .env_remove("KELSON_S3_BUCKET")
        .env_remove("KELSON_S3_REGION")
        .env_remove("KELSON_S3_ACCESS_KEY")
        .env_remove("KELSON_S3_CACHE_DIR")
        .env_remove("KELSON_S3_CACHE_MB")
        .env_remove("KELSON_PG_URL")
        .env_remove("KELSON_COMPUTE_BACKEND")
        .env_remove("KELSON_DOCKER_IMAGE")
        .env("KELSON_S3_SECRET_KEY", "s3-top-secret")
        .env("KELSON_PG_PASSWORD", "pg-top-secret")
        .env("KELSON_API_KEY", "api-secret-xyz")
        .spawn()
        .unwrap();

    let s_base = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..50 {
        if client
            .get(format!("{s_base}/health"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "kelson serve did not become ready");

    let ws_json: serde_json::Value = client
        .post(format!("{s_base}/workspaces"))
        .bearer_auth("api-secret-xyz")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = ws_json["workspace_id"].as_str().unwrap();

    for payload in [
        serde_json::json!({
            "workspace_id": ws_id,
            "command": "printf '%s|%s|%s' \"${KELSON_S3_SECRET_KEY:-}\" \"${KELSON_PG_PASSWORD:-}\" \"${KELSON_API_KEY:-}\""
        }),
        serde_json::json!({
            "workspace_id": ws_id,
            "inherit_env": true,
            "command": "printf '%s|%s|%s' \"${KELSON_S3_SECRET_KEY:-}\" \"${KELSON_PG_PASSWORD:-}\" \"${KELSON_API_KEY:-}\""
        }),
    ] {
        let exec_json: serde_json::Value = client
            .post(format!("{s_base}/compute/exec"))
            .bearer_auth("api-secret-xyz")
            .json(&payload)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let stdout_b64 = exec_json["chunks"][0]["data_b64"].as_str().unwrap();
        let stdout_str = String::from_utf8(BASE64.decode(stdout_b64).unwrap()).unwrap();
        assert_eq!(stdout_str, "||", "server secrets leaked into child env!");
    }

    let _ = child.kill();
    let _ = child.wait();
}
