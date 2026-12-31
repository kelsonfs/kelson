use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{Duration, Utc};
use kelson_block::{BlockConfig, BlockVolumeEngine};
use kelson_compute::{ComputeBackend, DockerSandboxBackend, has_docker};
use kelson_core::{
    BranchName, CacheConfig, CachedObjectStore, ComputeSpec, InMemoryObjectStore, KelsonError,
    ObjectStore, Provenance, S3Config, S3ObjectStore, WorkspaceId,
};
use kelson_fs::{PostgresHeadStore, TextEdit, WorkspaceStore};
use kelson_server::{http, state::AppConfig, state::AppState};
use kelson_tx::TxStore;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::Instant;

fn pct(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    s[((s.len() - 1) as f64 * p).round() as usize]
}

#[test]
#[ignore = "requires live RustFS S3 container at 127.0.0.1:19000 (run via scripts/verify_live.sh)"]
fn live_s3_rustfs_block_and_workspace_e2e() {
    let endpoint =
        std::env::var("KELSON_S3_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".into());
    let bucket = std::env::var("KELSON_S3_BUCKET").unwrap_or_else(|_| "kelson-dev".into());
    let s3_raw =
        Arc::new(S3ObjectStore::connect(S3Config::local_rustfs(endpoint, bucket)).unwrap());

    // 1. Verify real S3 conditional write semantics (If-None-Match: *, If-Match: <etag>)
    let probe_key = format!("_cas_probe/{}", uuid_lite());
    let m1 = s3_raw.put_if_absent(&probe_key, b"v1".to_vec()).unwrap();
    assert!(!m1.etag.is_empty(), "S3 must return non-empty ETag");
    assert!(matches!(
        s3_raw.put_if_absent(&probe_key, b"v2".to_vec()),
        Err(KelsonError::AlreadyExists(_)) | Err(KelsonError::Conflict(_))
    ));
    assert!(matches!(
        s3_raw.put_if_match(&probe_key, "\"wrong-etag\"", b"v2".to_vec()),
        Err(KelsonError::Conflict(_))
    ));
    let m2 = s3_raw
        .put_if_match(&probe_key, &m1.etag, b"v2".to_vec())
        .unwrap();
    assert_ne!(m1.etag, m2.etag);
    s3_raw.delete(&probe_key).unwrap();

    // Wrap S3 with two-tier immutable-key CachedObjectStore (RAM + disk).
    let cache_dir = tempfile::tempdir().unwrap();
    let s3 = Arc::new(
        CachedObjectStore::new(
            s3_raw.clone(),
            CacheConfig {
                disk_dir: Some(cache_dir.path().to_path_buf()),
                max_mem_bytes: 32 * 1024 * 1024,
                max_disk_bytes: 512 * 1024 * 1024,
            },
        )
        .unwrap(),
    );

    // 2. Real S3 BlockVolumeEngine: 30-gen overwrites + compaction + 100x concurrent forks + GC
    let cfg = BlockConfig::small_for_bench();
    let engine = BlockVolumeEngine::new(s3.clone(), cfg.clone());
    let vol = format!("live-s3-{}", uuid_lite());
    let init = engine.create_volume(&vol, 4 * 1024 * 1024).unwrap();
    let mut fence = init.fence_token;
    let mut pinned = None;
    let mut compactions = 0usize;
    let mut write_ms = Vec::new();
    for g in 1u8..=30 {
        let mut dirty = BTreeMap::new();
        dirty.insert(0, vec![g; cfg.block_size]);
        let t = Instant::now();
        let res = engine.write_blocks(&vol, fence, dirty, true).unwrap();
        write_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        fence = res.fence_token;
        compactions += res.compacted_chunks.len();
        if g == 10 {
            pinned = Some(engine.load_current_manifest(&vol).unwrap());
        }
    }
    let latest = engine.load_current_manifest(&vol).unwrap();
    let snap = pinned.unwrap();
    assert!(compactions > 0);
    assert_eq!(
        engine.read_block(&vol, 0).unwrap(),
        vec![30u8; cfg.block_size]
    );
    assert_eq!(
        engine.read_block_at(&snap, 0).unwrap(),
        vec![10u8; cfg.block_size]
    );
    let blk_cache_stats = s3.cache_stats();

    s3.reset_stats();
    let dsts: Vec<String> = (0..100).map(|i| format!("{vol}-fk-{i}")).collect();
    let t_fork = Instant::now();
    let children = engine.fork_from_manifest_many(&latest, &dsts, 16).unwrap();
    let fork_total_ms = t_fork.elapsed().as_secs_f64() * 1000.0;
    let fork_puts = s3_raw.stats().puts;
    assert_eq!(children.len(), 100);
    assert_eq!(fork_puts, 200);

    let gc = engine
        .gc_sweep(
            &[latest, snap.clone()],
            Duration::hours(0),
            Utc::now() + Duration::seconds(5),
        )
        .unwrap();
    assert!(gc.deleted_packs > 0);
    assert_eq!(
        engine.read_block_at(&snap, 0).unwrap(),
        vec![10u8; cfg.block_size]
    );

    // 3. Real S3 zero-VM WorkspaceStore API (N=20 cold vs cached reads)
    let ws_store = WorkspaceStore::new(s3.clone());
    let winit = ws_store.create_workspace(None).unwrap();
    let ws = &winit.workspace_id;
    let main = BranchName::main_branch();
    let mut tx = ws_store.begin(ws, &main, Provenance::system()).unwrap();
    tx.write("plan.md", b"# S3 Live Plan\nstep 1\n", false)
        .unwrap();
    let c1 = tx.commit("seed s3").unwrap();

    // Cold uncached reader straight against raw S3 (N=20)
    let ws_raw = WorkspaceStore::new(s3_raw.clone());
    let mut cold_ms = Vec::with_capacity(20);
    for _ in 0..20 {
        let t_cold = Instant::now();
        let txt_cold = ws_raw.read_text(ws, &c1.id, "plan.md").unwrap();
        cold_ms.push(t_cold.elapsed().as_secs_f64() * 1000.0);
        assert!(txt_cold.contains("S3 Live Plan"));
    }

    // Warm RAM-cached reads (prime once, then measure N=20)
    let _ = ws_store.read_text(ws, &c1.id, "plan.md").unwrap();
    let mut hot_ms = Vec::with_capacity(20);
    for _ in 0..20 {
        let t_hot = Instant::now();
        let txt_hot = ws_store.read_text(ws, &c1.id, "plan.md").unwrap();
        hot_ms.push(t_hot.elapsed().as_secs_f64() * 1000.0);
        assert!(txt_hot.contains("S3 Live Plan"));
    }
    let cold_max = cold_ms.iter().copied().fold(0.0_f64, f64::max);
    let hot_max = hot_ms.iter().copied().fold(0.0_f64, f64::max);

    println!(
        "| Live RustFS S3 (Cached) | Write P50/P99 (block+compaction) | **{:.2} ms / {:.2} ms** | {compactions} compactions, ram_hits={}, exists_hits={}, GC deleted {} packs |",
        pct(&write_ms, 0.50),
        pct(&write_ms, 0.99),
        blk_cache_stats.ram_hits,
        blk_cache_stats.exists_hits,
        gc.deleted_packs
    );
    println!(
        "| Live RustFS S3 (16-way) | 100× concurrent O(1) forks | **{fork_total_ms:.2} ms ({:.2} ms/fork)** | {fork_puts} real S3 PUTs, 0 pack copies |",
        fork_total_ms / 100.0
    );
    println!(
        "| Live RustFS S3 | Zero-VM read N=20 (cold P50/max · cached P50/max) | **{:.2}/{cold_max:.2} ms · {:.3}/{hot_max:.3} ms** | Direct S3 GET vs CachedObjectStore |",
        pct(&cold_ms, 0.50),
        pct(&hot_ms, 0.50),
    );
}

#[test]
#[ignore = "requires live PostgreSQL 17 container at 127.0.0.1:15432 (run via scripts/verify_live.sh)"]
fn live_postgres_head_cas_concurrency() {
    let url = std::env::var("KELSON_PG_URL").unwrap_or_else(|_| {
        "host=127.0.0.1 port=15432 user=postgres password=kelsonpass dbname=kelson_dev".into()
    });

    let pg_heads = Arc::new(PostgresHeadStore::connect(&url, 8).unwrap());
    let ws_store = WorkspaceStore::with_head_store(Arc::new(InMemoryObjectStore::new()), pg_heads);
    assert_eq!(ws_store.head_store_name(), "postgres");

    let ws = WorkspaceId::new(format!("ws_pg_{}", uuid_lite()));
    let main = BranchName::main_branch();
    let init = ws_store.create_workspace(Some(ws.clone())).unwrap();
    assert_eq!(init.workspace_id, ws);

    let threads = 8usize;
    let per_thread = 20usize;
    let barrier = Arc::new(Barrier::new(threads));
    let wins = Arc::new(AtomicUsize::new(0));
    let retries = Arc::new(AtomicUsize::new(0));
    let all_latencies = Arc::new(std::sync::Mutex::new(Vec::<f64>::new()));

    let mut handles = Vec::new();
    for tid in 0..threads {
        let store = ws_store.clone();
        let ws_id = ws.clone();
        let branch = main.clone();
        let b = Arc::clone(&barrier);
        let w = Arc::clone(&wins);
        let r = Arc::clone(&retries);
        let lats = Arc::clone(&all_latencies);
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..per_thread {
                let path = format!("t{tid}/r{i}.txt");
                let payload = format!("writer={tid} round={i}\n");
                loop {
                    let t = Instant::now();
                    let mut tx = store.begin(&ws_id, &branch, Provenance::system()).unwrap();
                    tx.write(&path, payload.as_bytes(), false).unwrap();
                    match tx.commit(format!("t{tid}-r{i}")) {
                        Ok(_) => {
                            lats.lock()
                                .unwrap()
                                .push(t.elapsed().as_secs_f64() * 1000.0);
                            w.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(KelsonError::Conflict(_)) => {
                            r.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("unexpected WorkspaceStore PG CAS error: {e}"),
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let expected = (threads * per_thread) as u64;
    let (final_ref, _) = ws_store.get_branch(&ws, &main).unwrap();
    assert_eq!(final_ref.generation, expected);
    assert_eq!(final_ref.fence_token, expected + 1);
    assert_eq!(wins.load(Ordering::Relaxed) as u64, expected);
    assert!(
        retries.load(Ordering::Relaxed) > 0,
        "expected real PostgresHeadStore CAS contention"
    );

    // Every single one of the 160 committed files must exist (zero lost commits).
    for tid in 0..threads {
        for i in 0..per_thread {
            let path = format!("t{tid}/r{i}.txt");
            let text = ws_store.read_text(&ws, &final_ref.head, &path).unwrap();
            assert_eq!(text, format!("writer={tid} round={i}\n"));
        }
    }

    // Verify fork_branch, list_branches, merge_branches, and fork_workspace on PostgresHeadStore.
    let base_ver = final_ref.head.clone();
    let branch_a = BranchName::new("feat-a");
    let branch_b = BranchName::new("feat-b");
    ws_store.fork_branch(&ws, &base_ver, &branch_a).unwrap();
    ws_store.fork_branch(&ws, &base_ver, &branch_b).unwrap();
    let branches = ws_store.list_branches(&ws).unwrap();
    let names: Vec<_> = branches.iter().map(|b| b.branch.as_str()).collect();
    assert_eq!(names, vec!["feat-a", "feat-b", "main"]);

    let mut txa = ws_store
        .begin(&ws, &branch_a, Provenance::system())
        .unwrap();
    txa.write("a.txt", b"from a\n", false).unwrap();
    txa.commit("add a").unwrap();

    let mut txb = ws_store
        .begin(&ws, &branch_b, Provenance::system())
        .unwrap();
    txb.write("b.txt", b"from b\n", false).unwrap();
    txb.commit("add b").unwrap();

    let (merged, outcome) = ws_store
        .merge_branches(&ws, &base_ver, &branch_a, &branch_b, Provenance::system())
        .unwrap();
    assert!(outcome.is_clean());
    assert_eq!(
        ws_store.read_text(&ws, &merged.id, "a.txt").unwrap(),
        "from a\n"
    );
    assert_eq!(
        ws_store.read_text(&ws, &merged.id, "b.txt").unwrap(),
        "from b\n"
    );

    let (forked_ws, forked_commit) = ws_store.fork_workspace(&ws, &merged.id, None).unwrap();
    assert_eq!(
        ws_store
            .read_text(&forked_ws, &forked_commit.id, "b.txt")
            .unwrap(),
        "from b\n"
    );

    let lats = all_latencies.lock().unwrap();
    println!(
        "| Live PostgreSQL 17 | `WorkspaceStore` 8-thread Head CAS P50 / P99 | **{:.2} ms / {:.2} ms** | {expected} serialized commits, {} CAS retries, 0 lost writes |",
        pct(&lats, 0.50),
        pct(&lats, 0.99),
        retries.load(Ordering::Relaxed)
    );
}

#[tokio::test]
#[ignore = "requires live RustFS S3 + PostgreSQL 17 (run via scripts/verify_live.sh)"]
async fn live_postgres_s3_http_e2e() {
    let pg_url = std::env::var("KELSON_PG_URL").unwrap_or_else(|_| {
        "host=127.0.0.1 port=15432 user=postgres password=kelsonpass dbname=kelson_dev".into()
    });
    let s3_endpoint =
        std::env::var("KELSON_S3_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:19000".into());
    let s3_bucket = std::env::var("KELSON_S3_BUCKET").unwrap_or_else(|_| "kelson-dev".into());

    let s3_access_key =
        std::env::var("KELSON_S3_ACCESS_KEY").unwrap_or_else(|_| "kelsonadmin".into());
    let s3_secret_key =
        std::env::var("KELSON_S3_SECRET_KEY").unwrap_or_else(|_| "kelsonsecret123".into());

    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::open_with_config(AppConfig {
        data_dir: tmp.path().to_path_buf(),
        pg_url: Some(pg_url),
        pg_pool_size: Some(8),
        s3_endpoint: Some(s3_endpoint),
        s3_bucket: Some(s3_bucket),
        s3_region: Some("us-east-1".into()),
        s3_access_key: Some(s3_access_key),
        s3_secret_key: Some(s3_secret_key),
        ..Default::default()
    })
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, http::router(state)).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let health: serde_json::Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["head_store"], "postgres");
    assert_eq!(health["object_store"], "s3");

    let ws_id = format!("ws_http_pg_{}", uuid_lite());
    let created: serde_json::Value = client
        .post(format!("{base}/workspaces"))
        .json(&json!({ "workspace_id": ws_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["workspace_id"], ws_id);

    // Concurrent HTTP writes against Tokio + Axum + PostgresHeadStore + RustFS S3
    let mut futs = Vec::new();
    for i in 0..8 {
        let c = client.clone();
        let b = base.clone();
        let w = ws_id.clone();
        futs.push(tokio::spawn(async move {
            let res = c
                .post(format!("{b}/workspaces/{w}/fs/write"))
                .json(&json!({
                    "path": format!("concurrent/f{i}.txt"),
                    "content_b64": BASE64.encode(format!("hello-{i}")),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), 200);
        }));
    }
    for f in futs {
        f.await.unwrap();
    }

    for i in 0..8 {
        let bytes = client
            .get(format!(
                "{base}/workspaces/{ws_id}/fs/read?path=concurrent/f{i}.txt"
            ))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), format!("hello-{i}").as_bytes());
    }

    let flush_dir_ok = client
        .post(format!("{base}/workspaces/{ws_id}/fs/flush"))
        .json(&json!({ "path": "concurrent", "kind": "dir" }))
        .send()
        .await
        .unwrap();
    assert_eq!(flush_dir_ok.status(), 200);
    let flush_json: serde_json::Value = flush_dir_ok.json().await.unwrap();
    assert_eq!(flush_json["head_store"], "postgres");

    let flush_file_as_dir = client
        .post(format!("{base}/workspaces/{ws_id}/fs/flush"))
        .json(&json!({ "path": "concurrent/f0.txt", "kind": "dir" }))
        .send()
        .await
        .unwrap();
    assert_eq!(flush_file_as_dir.status(), 400);
    let err_json: serde_json::Value = flush_file_as_dir.json().await.unwrap();
    assert_eq!(err_json["code"], "not_directory");

    let exec_res: serde_json::Value = client
        .post(format!("{base}/compute/exec"))
        .json(&json!({
            "workspace_id": ws_id,
            "argv": ["sh", "-c", "cat concurrent/f3.txt && printf done > result.txt"],
            "commit": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_res["status"], "exited");
    assert_eq!(exec_res["exit_code"], 0);
    assert!(exec_res["committed_version"].is_string());

    let result_bytes = client
        .get(format!("{base}/workspaces/{ws_id}/fs/read?path=result.txt"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(result_bytes.as_ref(), b"done");

    println!(
        "| Live PG17 + RustFS S3 | Axum HTTP E2E | **PASS** | 8 concurrent HTTP writes + flushDir + /compute/exec (zero Tokio panic) |"
    );

    server.abort();
}

#[tokio::test]
#[ignore = "requires Docker daemon and alpine:3.21 image (run via scripts/verify_live.sh)"]
async fn live_docker_sandbox_workload_e2e() {
    assert!(has_docker(), "docker daemon must be reachable");
    let ws_store = WorkspaceStore::new(Arc::new(kelson_core::InMemoryObjectStore::new()));
    let tx_store = Arc::new(TxStore::open_in_memory().unwrap());
    let backend = DockerSandboxBackend::new(ws_store.clone(), tx_store, "alpine:3.21");

    let init = ws_store.create_workspace(None).unwrap();
    let ws = init.workspace_id;
    let main = BranchName::main_branch();

    let mut tx0 = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
    tx0.write(
        "config.json",
        b"{\"services\": [\"indexer\", \"api\"]}\n",
        false,
    )
    .unwrap();
    let v1 = tx0.commit("v1").unwrap();

    // Measure 3 attach + exec + commit/release cycles
    let mut attach_ms = Vec::new();
    let mut h1_ms = Vec::new();
    let mut h2_ms = Vec::new();
    let mut cp_a = None;

    for i in 0..3 {
        let att = backend
            .attach(&ws, &main, ComputeSpec::small_cpu(), false)
            .await
            .unwrap();
        attach_ms.push(att.attach_ms);
        if i == 0 {
            cp_a = Some(
                backend
                    .checkpoint(&att.attachment_id, "mem://docker-a.snap")
                    .await
                    .unwrap(),
            );
            // Verify Bash sed -i discard inside real container
            backend
                .exec(&att.attachment_id, "sed -i 's/api/BAD/' config.json")
                .await
                .unwrap();
            backend.discard_staged(&att.attachment_id).await.unwrap();
            let check = backend
                .exec(&att.attachment_id, "cat config.json")
                .await
                .unwrap();
            assert!(check.stdout.contains("api"));
        }
        let cmd = format!("echo container-run-{i} >> out.log");
        let exec_res = backend.exec(&att.attachment_id, &cmd).await.unwrap();
        assert_eq!(exec_res.exit_code, 0);
        let cr = backend
            .commit_staged(&att.attachment_id, "docker run commit")
            .await
            .unwrap();
        h1_ms.push(cr.metrics.handoff_h1_ms);
        h2_ms.push(cr.metrics.handoff_h2_ms);
        backend.release(&att.attachment_id).await.unwrap();
    }

    // Offline edit advances main to v2+, then resume(A) MUST isolate on v1
    let mut tx_off = ws_store.begin(&ws, &main, Provenance::system()).unwrap();
    tx_off
        .edit(
            "config.json",
            &[TextEdit {
                old_text: "\"indexer\", ".to_string(),
                new_text: String::new(),
            }],
        )
        .unwrap();
    let _v2 = tx_off.commit("offline remove indexer").unwrap();

    let resumed = backend.resume(&cp_a.unwrap()).await.unwrap();
    assert!(resumed.main_diverged);
    assert_eq!(resumed.base_version, v1.id);
    let r_cat = backend
        .exec(&resumed.attachment_id, "cat config.json")
        .await
        .unwrap();
    assert!(r_cat.stdout.contains("indexer"));
    backend.release(&resumed.attachment_id).await.unwrap();

    println!(
        "| Live Docker (`alpine:3.21`) | Attach P50 · H1 P50 · H2 P50 | **{:.1} ms · {:.2} ms · {:.2} ms** | `--network none` container, Bash rollback + Divergent Checkpoint Isolation resume verified |",
        pct(&attach_ms, 0.50),
        pct(&h1_ms, 0.50),
        pct(&h2_ms, 0.50),
    );
}

fn uuid_lite() -> String {
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    format!("{nanos:x}")
}
