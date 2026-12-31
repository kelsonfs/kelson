use chrono::{Duration, Utc};
use kelson_block::{BlockConfig, BlockVolumeEngine};
use kelson_compute::{ComputeBackend, LocalSandboxBackend};
use kelson_core::{BranchName, ComputeSpec, InMemoryObjectStore, ObjectStore, Provenance, Result};
use kelson_fs::{
    GrepOptions, WorkspaceStore, build_sidecar_index, read_file_from_ext4, synthesize_ext4,
};
use kelson_tx::TxStore;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

fn pct(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    s[((s.len() - 1) as f64 * p).round() as usize]
}

pub async fn run_bench() -> Result<()> {
    println!("## Kelson — Local Microbenchmark Report");
    println!();
    println!(
        "> Host: Linux x86_64 | `/dev/kvm`: {} | Backend: `InMemoryObjectStore` (storage math) + real `mke2fs`/`e2fsck`/`ext4-view` + `LocalSandboxBackend`",
        kelson_compute::has_kvm()
    );
    println!(
        "> Note: These are local Kelson microbenchmarks, **not** bare-metal Firecracker/S3 numbers."
    );
    println!();
    println!("| Benchmark | Metric | Measured Result | Notes |");
    println!("|---|---|---|---|");

    // 1. Flat-Manifest Block Engine: 1,000 O(1) forks
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = BlockConfig::small_for_bench();
    let engine = BlockVolumeEngine::new(store.clone(), cfg.clone());
    let base_m = engine.create_volume("rl-base", 16 * 1024 * 1024)?;
    let mut seed_blocks = BTreeMap::new();
    for b in 0..8u64 {
        seed_blocks.insert(b, vec![(b + 1) as u8; cfg.block_size]);
    }
    let w_base = engine.write_blocks("rl-base", base_m.fence_token, seed_blocks, true)?;
    let pinned = engine.load_manifest("rl-base", &w_base.manifest_version)?;

    let bytes_before_forks = store.stats().total_bytes_stored;
    store.reset_stats();
    let t_fork = Instant::now();
    for i in 0..1000 {
        engine.fork_from_manifest(&pinned, &format!("rollout-{i}"))?;
    }
    let fork_total_ms = t_fork.elapsed().as_secs_f64() * 1000.0;
    let fork_puts = store.stats().puts;
    let delta_bytes = store.stats().total_bytes_stored - bytes_before_forks;
    println!(
        "| Block Flat-Manifest Fork | 1,000× O(1) forks | **{fork_total_ms:.2} ms total ({:.1} µs/fork)** | {fork_puts} PUTs (2/fork), {delta_bytes} B manifest delta, 0 pack copies |",
        fork_total_ms * 1000.0 / 1000.0
    );

    // 2. Chain-Depth-100 Overwrite + Per-Chunk Compaction + GC
    let c_store = Arc::new(InMemoryObjectStore::new());
    let c_engine = BlockVolumeEngine::new(c_store.clone(), cfg.clone());
    let cm0 = c_engine.create_volume("depth-100", 1024 * 1024)?;
    let mut fence = cm0.fence_token;
    let mut compactions = 0usize;
    let t_depth = Instant::now();
    for generation in 1u8..=100 {
        let mut d = BTreeMap::new();
        d.insert(0, vec![generation; cfg.block_size]);
        let r = c_engine.write_blocks("depth-100", fence, d, true)?;
        fence = r.fence_token;
        compactions += r.compacted_chunks.len();
    }
    let depth_write_ms = t_depth.elapsed().as_secs_f64() * 1000.0;
    let latest = c_engine.load_current_manifest("depth-100")?;

    let mut read_samples_us = Vec::new();
    for _ in 0..200 {
        let tr = Instant::now();
        let _ = c_engine.read_block_at(&latest, 0)?;
        read_samples_us.push(tr.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let gc = c_engine.gc_sweep(
        std::slice::from_ref(&latest),
        Duration::hours(24),
        Utc::now() + Duration::hours(25),
    )?;
    println!(
        "| Block 100-Gen Overwrite | Read after compaction P50 / P99 | **{:.1} µs / {:.1} µs** | {depth_write_ms:.1} ms writes, {compactions} compactions, max {} pack(s)/chunk, GC deleted {} dead packs ({} B) |",
        pct(&read_samples_us, 0.50),
        pct(&read_samples_us, 0.99),
        latest.max_chunk_packs(),
        gc.deleted_packs,
        gc.reclaimed_bytes
    );

    // 3. Workspace Offline API (zero VM)
    let ws_store = WorkspaceStore::new(Arc::new(InMemoryObjectStore::new()));
    let init = ws_store.create_workspace(None)?;
    let ws = &init.workspace_id;
    let main = BranchName::main_branch();
    let mut write_samples_ms = Vec::new();
    let mut head = init.id.clone();
    for i in 0..50 {
        let tw = Instant::now();
        let mut tx = ws_store.begin(ws, &main, Provenance::system())?;
        tx.write(
            &format!("src/mod_{i}.rs"),
            format!("pub fn f_{i}() -> usize {{ {} }}\n// Needle_{i}\n", i * 2).as_bytes(),
            false,
        )?;
        head = tx.commit("bench write")?.id;
        write_samples_ms.push(tw.elapsed().as_secs_f64() * 1000.0);
    }
    let mut read_samples_ms = Vec::new();
    let mut grep_samples_ms = Vec::new();
    for i in 0..50 {
        let tr = Instant::now();
        let _ = ws_store.read_text(ws, &head, &format!("src/mod_{i}.rs"))?;
        read_samples_ms.push(tr.elapsed().as_secs_f64() * 1000.0);

        let tg = Instant::now();
        let m = ws_store.grep(ws, &head, "Needle_42", GrepOptions::default())?;
        assert_eq!(m.len(), 1);
        grep_samples_ms.push(tg.elapsed().as_secs_f64() * 1000.0);
    }
    println!(
        "| Workspace Offline R/W (zero VM) | read P50/P99, write P50/P99 | **R {:.3}/{:.3} ms · W {:.3}/{:.3} ms** | 50-file workspace, CAS + commit DAG |",
        pct(&read_samples_ms, 0.50),
        pct(&read_samples_ms, 0.99),
        pct(&write_samples_ms, 0.50),
        pct(&write_samples_ms, 0.99),
    );
    println!(
        "| Workspace Offline grep (rg-exact) | grep P50 / P99 | **{:.3} ms / {:.3} ms** | Strictly case-sensitive default across 50 files |",
        pct(&grep_samples_ms, 0.50),
        pct(&grep_samples_ms, 0.99),
    );

    // 4. Versioned ext4 synthesis + e2fsck + ext4-view sidecar indexing & offline read
    let tree = ws_store.load_tree_at(ws, &head)?;
    let tmp = tempfile::tempdir()?;
    let img_path = tmp.path().join("bench.ext4");
    let t_syn = Instant::now();
    let exp = synthesize_ext4(ws_store.cas(), &tree, &img_path)?;
    let syn_ms = t_syn.elapsed().as_secs_f64() * 1000.0;

    let t_idx = Instant::now();
    let idx = build_sidecar_index(&img_path)?;
    let idx_ms = t_idx.elapsed().as_secs_f64() * 1000.0;

    let t_er = Instant::now();
    let _bytes = read_file_from_ext4(&img_path, "src/mod_42.rs")?;
    let ext4_read_ms = t_er.elapsed().as_secs_f64() * 1000.0;

    println!(
        "| Versioned ext4 Synthesis | mke2fs -d + e2fsck -fn | **{syn_ms:.2} ms** | {} files, {:.2} MiB image, fsck_passed={} |",
        exp.files_materialized,
        exp.image_bytes as f64 / (1024.0 * 1024.0),
        exp.fsck_passed
    );
    println!(
        "| Pure-Rust ext4-view Offline | Index build / single read | **{idx_ms:.2} ms / {ext4_read_ms:.2} ms** | {} indexed entries, zero mount, zero root, zero VM |",
        idx.entries.len()
    );

    // 5. LocalSandboxBackend Attach -> Exec -> Staged Handoff H1 / H2
    let tx_store = Arc::new(TxStore::open_in_memory()?);
    let backend = LocalSandboxBackend::new(ws_store.clone(), tx_store);
    let mut attach_ms = Vec::new();
    let mut h1_ms = Vec::new();
    let mut h2_ms = Vec::new();
    for i in 0..10 {
        let att = backend
            .attach(ws, &main, ComputeSpec::small_cpu(), false)
            .await?;
        attach_ms.push(att.attach_ms);
        let cmd = format!("echo run-{i} >> out.log");
        let _ = backend.exec(&att.attachment_id, &cmd).await?;
        let cr = backend
            .commit_staged(&att.attachment_id, "bench handoff")
            .await?;
        h1_ms.push(cr.metrics.handoff_h1_ms);
        h2_ms.push(cr.metrics.handoff_h2_ms);
        backend.release(&att.attachment_id).await?;
    }
    println!(
        "| LocalSandbox Attach / Handoff | Attach P50 · H1 P50 · H2 P50 | **{:.2} ms · {:.2} ms · {:.2} ms** | Host-process baseline (replace with Firecracker + ublk on KVM) |",
        pct(&attach_ms, 0.50),
        pct(&h1_ms, 0.50),
        pct(&h2_ms, 0.50),
    );

    Ok(())
}
