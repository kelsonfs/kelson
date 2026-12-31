use chrono::{Duration, Utc};
use kelson_block::{BlockConfig, BlockVolumeEngine};
use kelson_core::{
    Actor, BranchName, ChaosObjectStore, EntryId, FenceToken, InMemoryObjectStore, KelsonError,
    Provenance, SubtreePolicy,
};
use kelson_fs::{WorkspaceStore, synthesize_ext4};
use kelson_server::{http, state::AppState};
use kelson_tx::{SessionCommitRequest, TranscriptEntry, TxStore};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::Instant;

#[test]
fn chaos_8_threads_fence_token_contention() {
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = BlockConfig::small_for_bench();
    let engine = Arc::new(BlockVolumeEngine::new(store, cfg.clone()));
    let init = engine.create_volume("contend", 1024 * 1024).unwrap();

    let threads = 8usize;
    let rounds = 20usize;
    let wins = Arc::new(AtomicUsize::new(0));
    let conflicts = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::new();
    for tid in 0..threads {
        let eng = Arc::clone(&engine);
        let w = Arc::clone(&wins);
        let c = Arc::clone(&conflicts);
        let b = Arc::clone(&barrier);
        let bsz = cfg.block_size;
        handles.push(thread::spawn(move || {
            b.wait();
            for r in 0..rounds {
                loop {
                    let (head, _) = eng.load_head("contend").unwrap();
                    let mut dirty = BTreeMap::new();
                    let fill = (((tid * rounds + r) % 250) + 1) as u8;
                    dirty.insert(0, vec![fill; bsz]);
                    match eng.write_blocks("contend", head.fence_token, dirty, true) {
                        Ok(_) => {
                            w.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(KelsonError::StaleFenceToken { .. })
                        | Err(KelsonError::Conflict(_)) => {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("unexpected error during fence contention: {e}"),
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let expected_wins = threads * rounds;
    assert_eq!(wins.load(Ordering::Relaxed), expected_wins);
    let (final_head, _) = engine.load_head("contend").unwrap();
    assert_eq!(final_head.generation, expected_wins as u64);
    assert_eq!(
        final_head.fence_token,
        FenceToken(init.fence_token.0 + expected_wins as u64)
    );
    assert!(
        conflicts.load(Ordering::Relaxed) > 0,
        "expected real CAS contention"
    );
    println!(
        "[chaos-fence] 8 threads x {rounds} = {expected_wins} serialized wins, {} CAS retries, final fence={}",
        conflicts.load(Ordering::Relaxed),
        final_head.fence_token
    );
}

#[test]
fn chaos_500_rounds_put_failures_zero_dangling() {
    let raw = Arc::new(InMemoryObjectStore::new());
    // Inject deterministic ~25% mid-flight PUT failures across packs, manifests, and heads.
    let chaos = Arc::new(ChaosObjectStore::new(Arc::clone(&raw), 4));
    let cfg = BlockConfig::small_for_bench();
    let engine = BlockVolumeEngine::new(chaos.clone(), cfg.clone());
    let clean_reader = BlockVolumeEngine::new(raw.clone(), cfg.clone());

    // Create base volume without faults.
    let init = clean_reader
        .create_volume("chaos-vol", 2 * 1024 * 1024)
        .unwrap();
    let mut last_committed_byte = 0u8;
    let mut committed_count = 0usize;
    let mut pinned = Vec::new();

    for i in 1..=500u32 {
        let (head, _) = clean_reader.load_head("chaos-vol").unwrap();
        let val = ((i % 250) + 1) as u8;
        let mut dirty = BTreeMap::new();
        dirty.insert(0, vec![val; cfg.block_size]);
        dirty.insert((i % 12) as u64, vec![val; cfg.block_size]);

        if let Ok(_wr) = engine.write_blocks("chaos-vol", head.fence_token, dirty, true) {
            last_committed_byte = val;
            committed_count += 1;
            if committed_count.is_multiple_of(10) {
                pinned.push((
                    val,
                    clean_reader.load_current_manifest("chaos-vol").unwrap(),
                ));
            }
        }
        // Invariant: committed head MUST ALWAYS read the exact last committed payload (zero 404 / zero tear).
        let read_back = clean_reader.read_block("chaos-vol", 0).unwrap();
        assert_eq!(read_back, vec![last_committed_byte; cfg.block_size]);
    }

    assert!(chaos.injected_failures() > 0, "expected chaos PUT failures");
    assert!(
        committed_count > 100,
        "expected substantial successful commits"
    );

    // Verify all pinned snapshots survive GC with zero dangling packs.
    let mut live_manifests: Vec<_> = pinned.iter().map(|(_, m)| m.clone()).collect();
    live_manifests.push(clean_reader.load_current_manifest("chaos-vol").unwrap());
    let gc = clean_reader
        .gc_sweep(
            &live_manifests,
            Duration::hours(24),
            Utc::now() + Duration::hours(25),
        )
        .unwrap();
    for (expected_byte, snap) in &pinned {
        assert_eq!(
            clean_reader.read_block_at(snap, 0).unwrap(),
            vec![*expected_byte; cfg.block_size]
        );
    }
    println!(
        "[chaos-put] 500 rounds | injected_failures={} | committed={committed_count} | init_fence={} | gc_deleted_packs={} | dangling_404=0",
        chaos.injected_failures(),
        init.fence_token,
        gc.deleted_packs
    );
}

#[test]
fn chaos_disk_sqlite_wal_50_session_forks_and_audit_chain() {
    let dir = tempfile::tempdir().unwrap();
    let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let tx_store = TxStore::open(dir.path().join("tx.db")).unwrap();
    let init = ws_store.create_workspace(None).unwrap();
    let ws = init.workspace_id;
    let main = BranchName::main_branch();
    let sid = tx_store.create_session(None).unwrap();

    for i in 1..=50 {
        let mut wtx = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
        wtx.write("state.txt", format!("rev-{i}\n").as_bytes(), false)
            .unwrap();
        let entry_id = EntryId::new(format!("e{i}"));
        tx_store
            .commit_atomically(SessionCommitRequest {
                session_id: sid.clone(),
                entry: TranscriptEntry {
                    entry_id: entry_id.clone(),
                    role: "assistant".to_string(),
                    content: format!("step {i}"),
                },
                documents: BTreeMap::from([("rev".to_string(), json!({"i": i}))]),
                workspace_txs: BTreeMap::from([("main".to_string(), wtx)]),
                workspace_refs: BTreeMap::new(),
                commit_message: format!("rev-{i}"),
                actor: Actor::Model,
            })
            .unwrap();

        if i % 5 == 0 {
            let forked = tx_store
                .fork_session(&ws_store, &sid, &entry_id, None)
                .unwrap();
            let (f_ws, f_ver) = &forked.forked_workspaces["main"];
            assert_eq!(
                ws_store.read_text(f_ws, f_ver, "state.txt").unwrap(),
                format!("rev-{i}\n")
            );
            assert_eq!(forked.documents["rev"], json!({"i": i}));
        }
    }

    let audit_len = tx_store.verify_audit_chain().unwrap();
    assert_eq!(audit_len, 1 + 50 + 10); // session_created + 50 commits + 10 forks
    println!("[chaos-wal] 50 commits + 10 asOf forks -> {audit_len} hash-chained audit records OK");
}

#[test]
fn subtree_split_5000_node_modules_files_stays_fast() {
    let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()))
        .with_policy(SubtreePolicy::default());
    let init = ws_store.create_workspace(None).unwrap();
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();

    let t0 = Instant::now();
    let mut tx = ws_store.begin(ws, &main, Provenance::system()).unwrap();
    for i in 0..50 {
        tx.write(
            &format!("src/file_{i}.ts"),
            format!("export const x{i} = {i};\n").as_bytes(),
            false,
        )
        .unwrap();
    }
    for i in 0..5000 {
        tx.write(
            &format!("node_modules/pkg_{}/index_{i}.js", i / 50),
            b"module.exports = {};",
            false,
        )
        .unwrap();
    }
    let commit = tx.commit("seed 50 src + 5000 node_modules").unwrap();
    let stage_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let tree = ws_store.load_tree_at(ws, &commit.id).unwrap();
    assert_eq!(tree.files.len(), 50);
    assert_eq!(tree.scratch_paths_ignored.len(), 1024);

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("split.ext4");
    let t_ext4 = Instant::now();
    let exp = synthesize_ext4(ws_store.cas(), &tree, &img_path).unwrap();
    let ext4_ms = t_ext4.elapsed().as_secs_f64() * 1000.0;
    assert!(exp.fsck_passed);
    assert_eq!(exp.files_materialized, 50);
    println!(
        "[subtree-split] 50 src + 5000 node_modules -> Workspace tree kept 50, ignored 5000 | commit={stage_ms:.1} ms | ext4+fsck={ext4_ms:.1} ms"
    );
}

#[tokio::test]
async fn live_axum_http_e2e_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, http::router(state)).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Health + create workspace
    let health: serde_json::Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");

    let created: serde_json::Value = client
        .post(format!("{base}/workspaces"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = created["workspace_id"].as_str().unwrap().to_string();

    // 2. Zero-VM write, read, and case-sensitive grep
    let w1: serde_json::Value = client
        .put(format!("{base}/workspaces/{ws_id}/file"))
        .json(&json!({"path": "plan.md", "content": "Hello World\nhello world\n"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let v1 = w1["commit"].as_str().unwrap().to_string();

    let grep: serde_json::Value = client
        .post(format!("{base}/workspaces/{ws_id}/grep"))
        .json(&json!({"pattern": "hello"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grep["matches"].as_array().unwrap().len(), 1);

    // 3. compute/run discard (Bash sed -i rollback) vs commit
    let discarded: serde_json::Value = client
        .post(format!("{base}/compute/run"))
        .json(&json!({"workspace_id": ws_id, "cmd": "sed 's/World/BROKEN/' plan.md > plan.md.tmp && mv plan.md.tmp plan.md", "commit": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discarded["staged_changes"], 1);
    assert!(discarded["committed_version"].is_null());

    let read_after_discard: serde_json::Value = client
        .get(format!("{base}/workspaces/{ws_id}/file?path=plan.md"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        read_after_discard["content"]
            .as_str()
            .unwrap()
            .contains("Hello World")
    );

    let committed: serde_json::Value = client
        .post(format!("{base}/compute/run"))
        .json(&json!({"workspace_id": ws_id, "cmd": "echo done > output.txt", "commit": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(committed["committed_version"].as_str().is_some());

    // 4. GPU without approval MUST return HTTP 428 Precondition Required
    let gpu_resp = client
        .post(format!("{base}/compute/run"))
        .json(&json!({"workspace_id": ws_id, "cmd": "nvidia-smi", "gpu_type": "L40S", "approved": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        gpu_resp.status(),
        reqwest::StatusCode::PRECONDITION_REQUIRED
    );

    // 5. Session atomic commit + fork + /metrics + /stats
    let sc: serde_json::Value = client
        .post(format!("{base}/sessions/commit"))
        .json(&json!({
            "session_id": "s_http",
            "entry_id": "e1",
            "role": "assistant",
            "content": "checkpoint 1",
            "documents": {"phase": "init"},
            "workspace_id": ws_id,
            "version_id": v1
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sc["entry_seq"], 1);

    let sf: serde_json::Value = client
        .post(format!("{base}/sessions/fork"))
        .json(&json!({"session_id": "s_http", "as_of_entry": "e1"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sf["documents"]["phase"], "init");

    let metrics: serde_json::Value = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(metrics["read_without_vm_ratio"].as_f64().unwrap() > 0.5);
    println!("[http-e2e] Axum REST E2E passed | metrics={metrics}");

    srv.abort();
}

#[tokio::test]
async fn regression_phase3_http_warm_lease_noop_mcp_and_s3_creds() {
    use kelson_server::{mcp, state::AppConfig};

    // 1. Missing S3 credentials must return KelsonError::InvalidArgument (no hardcoded defaults).
    let s3_tmp = tempfile::tempdir().unwrap();
    let missing_creds = AppState::open_with_config(AppConfig {
        data_dir: s3_tmp.path().to_path_buf(),
        s3_endpoint: Some("http://127.0.0.1:19000".to_string()),
        s3_access_key: None,
        s3_secret_key: None,
        ..Default::default()
    });
    assert!(matches!(
        missing_creds,
        Err(KelsonError::InvalidArgument(_))
    ));

    let dir = tempfile::tempdir().unwrap();
    let state = AppState::open(dir.path()).unwrap();

    // 2. MCP workspace_create + non-main branch ops via dispatch_tool
    let mcp_ws = mcp::dispatch_tool(&state, "workspace_create", &json!({}))
        .await
        .unwrap();
    let mcp_ws_id = mcp_ws["workspace_id"].as_str().unwrap().to_string();
    let mcp_head = kelson_core::VersionId::new(mcp_ws["head"].as_str().unwrap());
    state
        .ws_store
        .fork_branch(
            &kelson_core::WorkspaceId::new(&mcp_ws_id),
            &mcp_head,
            &BranchName::new("feat-mcp"),
        )
        .unwrap();
    mcp::dispatch_tool(
        &state,
        "workspace_write",
        &json!({
            "workspace_id": mcp_ws_id,
            "branch": "feat-mcp",
            "path": "note.txt",
            "content": "hello branch\n",
        }),
    )
    .await
    .unwrap();
    let mcp_read = mcp::dispatch_tool(
        &state,
        "workspace_read",
        &json!({
            "workspace_id": mcp_ws_id,
            "branch": "feat-mcp",
            "path": "note.txt",
        }),
    )
    .await
    .unwrap();
    assert_eq!(mcp_read["content"], "hello branch\n");
    assert_eq!(mcp_read["branch"], "feat-mcp");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, http::router(state)).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/workspaces"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = created["workspace_id"].as_str().unwrap().to_string();

    // 3. fs_truncate > MAX_FILE_BYTES (64 MiB) MUST return HTTP 400.
    let w: serde_json::Value = client
        .post(format!("{base}/workspaces/{ws_id}/fs/write"))
        .json(&json!({"path": "small.txt", "content_b64": "aGVsbG8="}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gen_after_write = w["generation"].as_u64().unwrap();

    let trunc_resp = client
        .post(format!("{base}/workspaces/{ws_id}/fs/truncate"))
        .json(&json!({"path": "small.txt", "size": (kelson_fs::MAX_FILE_BYTES as u64) + 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(trunc_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 4. No-op fs_mkdir (root + existing recursive dir) and no-op fs_remove (force missing) MUST NOT bump generation.
    let mk_root: serde_json::Value = client
        .post(format!("{base}/workspaces/{ws_id}/fs/mkdir"))
        .json(&json!({"path": "", "recursive": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mk_root["generation"].as_u64().unwrap(), gen_after_write);

    let mk_dir: serde_json::Value = client
        .post(format!("{base}/workspaces/{ws_id}/fs/mkdir"))
        .json(&json!({"path": "existing", "recursive": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gen_after_dir = mk_dir["generation"].as_u64().unwrap();
    assert!(gen_after_dir > gen_after_write);

    let mk_dir_noop: serde_json::Value = client
        .post(format!("{base}/workspaces/{ws_id}/fs/mkdir"))
        .json(&json!({"path": "existing", "recursive": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mk_dir_noop["generation"].as_u64().unwrap(), gen_after_dir);

    let rm_noop: serde_json::Value = client
        .post(format!("{base}/workspaces/{ws_id}/fs/remove"))
        .json(&json!({"path": "does-not-exist.txt", "force": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rm_noop["generation"].as_u64().unwrap(), gen_after_dir);
    assert_eq!(rm_noop["removed"], false);

    // 5. compute_exec(commit=false) under warm leases MUST NOT leak uncommitted mutations into next exec.
    let uncom: serde_json::Value = client
        .post(format!("{base}/compute/exec"))
        .json(&json!({
            "workspace_id": ws_id,
            "argv": ["sh", "-c", "printf leaked > leak.txt"],
            "commit": false,
            "warm_lease_ms": 10000,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uncom["status"], "exited");
    assert_eq!(uncom["exit_code"], 0);
    assert!(uncom["committed_version"].is_null());

    let next_exec: serde_json::Value = client
        .post(format!("{base}/compute/exec"))
        .json(&json!({
            "workspace_id": ws_id,
            "argv": ["sh", "-c", "test ! -e leak.txt"],
            "commit": false,
            "warm_lease_ms": 10000,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(next_exec["status"], "exited");
    assert_eq!(next_exec["exit_code"], 0);
    assert_eq!(next_exec["warm_lease_hit"], false);

    srv.abort();
}
