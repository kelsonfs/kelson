# Kelson Real GCP Nested-KVM + Real GCS Hardware Verification & Benchmark Report

- **Date**: 2026-12-30 (UTC)
- **Raw Measured Data**: [`docs/kvm_benchmark_results.json`](kvm_benchmark_results.json)
- **Reproducible Runner & Scripts**: [`crates/kelson-server/src/bin/kelson-bench.rs`](../crates/kelson-server/src/bin/kelson-bench.rs) · [`scripts/bench_gcp_kvm.sh`](../scripts/bench_gcp_kvm.sh) · [`crates/kelson-ublkd`](../crates/kelson-ublkd) · [`crates/kelson-guest-agent`](../crates/kelson-guest-agent)

> **Methodology Rule (Zero Hidden Timers, Zero Synthetic Substitutions):** Every number in this report comes from live execution on real GCP `c3-standard-4` Spot Nested-KVM hosts (two physically separate VMs: **Host A** and **Clean Cold Host B**) backed by a **real GCS regional bucket** (`us-central1`) authenticated via GCE Metadata ADC. One-time base ingestion, template warming, cold demand-paged attach, repeat attach, H1 handoff, H2 GCS commit, Zero-VM ops, and cross-node GCS Spot resume are all reported separately. An **Honest Docker bind-mount + host `rg` baseline** was executed on the exact same Host A over the exact same 10,000-file tree.

---

## 1. Test Environment, VM Lifecycles & Actual Total Cost

| Item | Value |
|---|---|
| GCP Project / Region / Zone | `<gcp-project-id>` · `us-central1` · `us-central1-a` (nested virtualization enabled) |
| GCS Bucket (Real) | Regional GCS bucket (`us-central1`, uniform bucket-level access, 1-day auto-delete lifecycle, 0d soft-delete, `1.80 GiB` peak including base artifacts; deleted after run) |
| Host A (`kelson-host-a`) | `c3-standard-4` **Spot** (4 vCPU, 16 GiB RAM, 100 GB `pd-ssd`, `--max-run-duration=60m --instance-termination-action=DELETE`) · Internal IP `10.128.0.10` |
| Host B (`kelson-host-b`) | **Separate** `c3-standard-4` **Spot** (4 vCPU, 16 GiB RAM, 100 GB `pd-ssd`, ZERO shared disk/NVMe/cache/template with Host A) · Internal IP `10.128.0.11` |
| CPU Platform | `Intel(R) Xeon(R) Platinum 8481C CPU @ 2.70GHz` (**Sapphire Rapids**) |
| Host Kernel | `7.0.0-1022-gcp` (`ublk_drv` loaded, `kernel.io_uring_disabled = 0`, `/dev/kvm` + `/dev/ublk-control`) |
| Hypervisor | **Firecracker `v1.19.0`** (`drive_overrides` for dual `/dev/ublkb*` Source + Scratch + `rootfs`, `cache_type: "Writeback"`, `io_engine: "Sync"`) |
| Guest Kernel & Rootfs | `firecracker-ci/v1.15/x86_64/vmlinux-6.1.155` (`sha256: e20e46d0...`) + `ubuntu-24.04.squashfs` with `kelson-guest-agent` PID 1 (`/sbin/kelson-init`), `rustc 1.75.0`, `cargo 1.75.0`, `gcc`, `python3 3.12.3`, `python3-venv`, `sqlite3 3.45.1`, `iproute2` (`sha256: ea8e7447...`, bit-identical on Host A & Host B) |
| Dual Thin-Provisioned Volumes | **Source** `/dev/vdb` (`/dev/ublkb<2*i>`): **16 GiB** (`17,179,869,184 B`) · **Scratch** `/dev/vdc` (`/dev/ublkb<2*i+1>`): **32 GiB** (`34,359,738,368 B`) · 64 KiB CoW chunks, zstd-1 range-indexed segments |
| Host A (Live GCS E1–E5 + E6-Save + Docker) | `04:00:31Z` → `04:09:00Z` (**8m 29s**) · deleted cleanly · est. **~\$0.011 USD** |
| Host B (Clean Cold GCS E6-Resume) | `04:09:01Z` → `04:10:14Z` (**1m 13s**) · deleted cleanly · est. **~\$0.002 USD** |
| Prior Bug-Hunt Host A (Local-store + Clock Fix) | `00:34:44Z` → auto-deleted cleanly at 60m · est. **~\$0.08 USD** |
| GCS Storage & API Ops (24h TTL) | `1.80 GiB` × 1 day + Class A/B ops · est. **< \$0.005 USD** |
| **Grand Total Actual Cost** | **~\$0.10 USD total** across all runs (**< \$0.02 USD** for the live 2-node GCS run) |

---

## 2. Real Hardware Bugs Uncovered & Fixed Live on GCP

Running real workloads (`cargo build`/`cargo check`, `npm` `node_modules`, `python3 -m venv`, SQLite WAL, live GCS) on real GCP Nested-KVM uncovered **two real production bugs** that unit tests and mocks never caught:

1. **Firecracker Snapshot `CLOCK_REALTIME` Backwards-Time Skew Silently Broke Incremental `cargo check` (`crates/kelson-guest-agent` + `crates/kelson-compute`)**:
   - **Symptom**: On the first live E1 run with real `BurntSushi/ripgrep 14.1.1`, VM 1 spent ~82 seconds compiling `target/` (`mtime = T_tpl + 82s`). VM 2 then restored the same warm Firecracker template snapshot and appended a line to `/workspace/crates/core/main.rs`, yet `cargo check --offline` exited in `287 ms` with **`0` crates recompiled**!
   - **Root Cause**: Firecracker's `/snapshot/load` `"clock_realtime": true` updates the KVM monotonic/TSC clock offset, **not** Linux guest `CLOCK_REALTIME` (`xtime` wallclock). Every restored template VM jumped **82 seconds backwards in time** to `T_tpl`. Newly edited source files received `mtime = T_tpl < T_tpl + 82s`, fooling Cargo's mtime fingerprinting into treating edited source as older than cached `.rmeta`/`.rlib` artifacts. (This silently breaks `cargo`, `make`, `tsc --incremental`, `ninja`, and TLS cert validity checks in any snapshot-restored microVM.)
   - **Fix**: Added backward-compatible `host_unix_time_ns: Option<i64>` (`#[serde(default)]`) to `GuestRequest::PrepareDualWorkspace` and `GuestRequest::ThawWorkspace` ([`protocol.rs`](../crates/kelson-guest-agent/src/protocol.rs)), stepped the guest kernel wallclock via `libc::clock_settime(libc::CLOCK_REALTIME, &ts)` inside PID 1 [`sync_guest_clock_realtime`](../crates/kelson-guest-agent/src/server.rs) before mounting or thawing, and passed host UTC nanoseconds from [`FirecrackerTieredEngine`](../crates/kelson-compute/src/firecracker_runtime.rs) on every attach, remount, and cross-node resume.
   - **Verification**: Re-tested live on GCP KVM + GCS: VM 2 immediately detected the 1-line edit and recompiled **exactly 1 crate (`ripgrep v14.1.1`) in `1,199 ms`** (vs `95,115 ms` cold build — **79.3× faster**), while preserving all untouched `mtime`s.
2. **Root-Owned `mke2fs -d` Staging Ownership Under `sudo` (`crates/kelson-server/src/bin/kelson-bench.rs`)**:
   - Running the host daemon/bench under `sudo` created staged fixture directories owned by `0:0`, while `mke2fs -E root_owner=1000:1000` only sets `/` and preserves host UIDs on nested files — causing non-root guest exec (`1000:1000`) to hit `EACCES`. Fixed by invoking `kelson_fs::lchown_tree_if_root` on staged directories prior to `mke2fs -d` ingestion, ensuring uniform `1000:1000` ownership alignment.

---

## 3. Full E1–E6 Live GCP + Real GCS Results (6/6 PASS — Zero Hidden Timers)

### E1 — Real Rust Repo (`BurntSushi/ripgrep 14.1.1`) + 644 MiB `target/` on `/dev/vdc` Scratch

| Metric | Live Real GCS Measurement | Verdict |
|---|---|---|
| Repository & Artifact Fixture | Real `BurntSushi/ripgrep 14.1.1` (vendored crates, 2,639 files) + `100 MiB` binary (`assets/model_100m.bin`) | Real multi-crate Rust |
| One-Time Base Ingest (16 GiB thin Source -> GCS) | **`2,807.98 ms`** | Explicitly accounted |
| O(1) Empty 32 GiB Scratch Creation | **`275.88 ms`** | Cached empty ext4 |
| Cold Attach VM 1 (Real GCS) | **`433.60 ms`** | Zero `mke2fs` |
| Cold `cargo check + build + test --no-run` inside Firecracker | **`95,115.36 ms`** (`95.1 s`) | Populated **`644 MiB` (`1,658` files)** on `/dev/vdc` |
| Guest Drive Split Verification | Source = `/dev/vdb`, `/workspace/target` = `/dev/vdc`, `CARGO_HOME=/run/kelson-scratch/env/cargo` | Verified inside guest |
| Build Commit H1 Handoff / H2 CoW Commit (Source + Scratch -> GCS) | **`340.58 ms`** H1 / **`5,251.98 ms`** H2 (uploaded **`191.17 MiB`** compressed Scratch vs **`9,679 B`** Source) | O(dirty chunks) |
| **Snapshot Storage Reduction vs Single-Vol** | **`99.99%`** byte reduction (**`99.93%`** dirty chunk reduction: `7` Source vs `10,348` Scratch chunks) | **PASS** (>> 75% target) |
| **`target/` Entries / Bytes in Source Manifest & Diff** | **`0` entries / `0 B`** | **PASS** (0 leakage) |
| Cold Re-Attach Brand-New VM 2 | **`368.45 ms`** | Preserves untouched `.rs` + `.rlib` `mtime` |
| **Incremental `cargo check --offline` (after 1-line edit in `crates/core/main.rs`)** | **`1,199 ms`** (**79.3× faster** than cold build; **only 1 crate recompiled**: `ripgrep v14.1.1`) | **PASS** (`CLOCK_REALTIME` synced) |
| Incremental `cargo test --offline -p grep-cli --lib` | **`11,302 ms`** (exit 0) | **PASS** |
| Incremental Edit Commit (H1 / H2 -> GCS) | **`574.65 ms`** H1 / **`1,839.16 ms`** H2 (`4` dirty Source chunks, **`18,353 B`** uploaded) | O(dirty chunks) |
| Zero-VM `ChunkMapExt4Reader` 100 MiB Binary Read | **`52.70 ms`** (exact BLAKE3 verified; streaming with no 64 MiB cap) | **PASS** |
| Zero-VM `ext4_fast_diff` (Cold / Warm `InodePathCache`) | **`8.45 ms`** cold / **`2.99 ms`** warm -> exact path `["crates/core/main.rs"]` | **PASS** |

---

### E2 — Real JS/TS `node_modules` (933 MiB, 30,161 Files) + `setsid` Stragglers + 1-Byte Edit + Crash Immutability

| Metric | Live Real GCS Measurement | Verdict |
|---|---|---|
| Real `node_modules` Scale on `/dev/vdc` Scratch | **`933 MiB`**, **`30,161` files** (435 real npm packages: `next`, `typescript`, `webpack`, `vite`, `vitest`, `eslint`, `aws-sdk`, `three`, `monaco-editor`, etc.) | >2.6× above 350 MiB target |
| One-Time Base Ingest (Source / 933 MiB Scratch -> GCS) | **`180.35 ms`** Source / **`18,996.67 ms`** Scratch | Explicitly accounted |
| **1-Byte Source Edit Dirty Chunks / Uploaded Bytes** | **`5` dirty chunks (`327,680 B` logical) / `4,658 B` compressed uploaded to GCS** | **PASS** (225× under `< 1 MiB`) |
| Detached `setsid` Stragglers (holding `cwd` + open fds in BOTH `/workspace` & `/workspace/node_modules`) | **`0` `EBUSY` errors** · PID-1 `HandoffDualWorkspace` reap + unmount = **`24.15 ms`** · H2 commit = **`753.75 ms`** | **PASS** |
| Offline `e2fsck -fn` on Committed Source Volume | **Clean (exit 0)** | **PASS** |
| Abrupt `kill -9` Mid-Write Crash Safety (overwrote file + wrote 8 MiB junk, dropped without commit) | Prior immutable `TieredVolumeManifest` **100% untouched** (`uncommitted_junk.bin` absent) | **PASS** |

---

### E3 — Real Python 3.12 `.venv` + 100 MiB Binary SHA-256 + SQLite WAL `mmap` (5,000 Rows)

| Metric | Live Real GCS Measurement | Verdict |
|---|---|---|
| Python Runtime & Real `python3 -m venv /workspace/.venv` | Python **`3.12.3`** · `.venv/bin/python3 -> /usr/bin/python3` (real absolute symlink) · `.venv/bin/python -> python3` | **PASS** |
| In-Guest Setup (`.venv` + 100 MiB SHA-256 + `flock` + SQLite WAL `mmap_size=64 MiB` + 5,000 rows + concurrent reader) | **`4,373.61 ms`** · H1 handoff = **`118.99 ms`** · H2 commit = **`853.91 ms`** (`15` Source / `347` Scratch dirty chunks) | **PASS** |
| Cold Re-Attach Brand-New Firecracker VM | **`326.74 ms`** (real GCS) · **`58.09 ms`** (local NVMe reference) | **PASS** |
| Post-Reattach Survival Checks | Runnable `/workspace/.venv/bin/python3`, exact symlink targets, exact 100 MiB SHA-256 (`1fd905d6...`), SQLite **`PRAGMA integrity_check == ok`**, **`5,000` rows**, exact `mtime` (`1705276800`) | **100% PASS** |

---

### E4 — 10,000-File Cold Demand-Paged `ublk` Attach + 10-Iter 1-File Edit + Zero-VM Ops + O(1) 8× CoW Fork Storm

| Metric | Real GCS (`gs://...`) | Local NVMe Reference (Same Host) | Notes |
|---|---:|---:|---|
| Fixture Scale | **10,004 files** + **100 MiB binary** | 10,004 files + 100 MiB binary | Exported verbatim for Docker baseline |
| One-Time Base Ingest (`mke2fs` + `SEEK_DATA` -> Store) | **`1,499.82 ms`** | — | Isolated no-NVMe store so `ublkd` starts 100% cold |
| **True Cold Demand-Paged `ublk` Attach (NO `mke2fs`, 0 local cache)** | **`511.54 ms`** | **`64.16 ms`** | Fetched ONLY **`7` chunks (`458,752 B` = `0.0027%` of 16 GiB Source)** on-demand from GCS! |
| 1-File Edit Attach Latency (10 iters: Min / **P50** / P95) | `304.77` / **`333.84`** / `419.85 ms` | **`61.57 ms`** P50 | See §6 for GCS RTT breakdown |
| 1-File Edit H1 Handoff Latency (10 iters: Min / **P50** / P95) | `22.56` / **`23.80`** / `112.49 ms` | **`23.14 ms`** P50 | Pure guest `syncfs` + descending `umount2` |
| 1-File Edit H2 CoW Commit (10 iters: Min / **P50** / P95) | `660.37` / **`698.30`** / `757.25 ms` | **`22.95 ms`** P50 | Mean **`8.0` dirty chunks**, **`3,499 B`** uploaded/iter |
| Zero-VM `ChunkMapExt4Reader` Small File Read | **`0.16 ms`** | **`0.16 ms`** | RAM/NVMe hot chunk |
| Zero-VM `ChunkMapExt4Reader` 100 MiB Binary Read | **`3,264.27 ms`** (cold from GCS) | **`64.74 ms`** (E4 NVMe; E1 warm = `52.70 ms`) | Cold GCS range fetches vs cached |
| Zero-VM `ext4_fast_diff` (Cold / Warm `InodePathCache`) | **`21.53 ms`** / **`9.23 ms`** | — | `InodePathCache` build = `12.48 ms` |
| Zero-VM Parallel `grep` Across All 10,000 Files (`20` matches) | **`5,194.29 ms`** (cold from GCS) | **`185.85 ms`** (warm cache) | Zero VM booted |
| **O(1) 8× Parallel CoW Fork Creation (8 Source + 8 Scratch manifests)** | **`1,029.73 ms`** (`128.72 ms`/fork) | **`41.44 ms`** (`5.18 ms`/fork) | 16 GCS manifest PUTs vs local FS |
| **8× Concurrent Firecracker MicroVMs Storm (16 ublk slots)** | **`5,802.20 ms`** wall (`785.67 ms` attach P50, `1,922.95 ms` commit P50, `440` shared `ublkd` RAM hits) | **`626.83 ms`** wall | **0 cross-slot `BLKFLSBUF` bleed** |

---

### E5 — Live Firecracker Zero-TAP `AF_VSOCK` 20 MiB Real HTTPS POST + Split-Boundary DLP + Receipt

| Metric | Live Real GCS Measurement | Verdict |
|---|---|---|
| Guest Network Interfaces (`ip -o addr`) | **`["lo"]` ONLY** (0 `eth0`, 0 `tap*`, 0 guest routable IP) | **PASS** (Zero-TAP verified) |
| Live Upstream Endpoint & TLS Upgrade | Real **`https://storage.googleapis.com:443`** (`upgrade_tls: true`, WebPKI TLS) | Real production HTTPS |
| Secret Injection Proof | Guest held only fake placeholder `kelson_ph_bench_secret_0001`; host `BenchE5DlpHook` swapped in real GCE metadata OAuth Bearer token (`2` injections) | **PASS** (GCS rejects unauthenticated with `401`) |
| **20 MiB (`20,971,520 B`) Clean Streaming HTTPS POST** | **`HTTP 200 OK`** · Verified landed in GCS with exact size **`20,971,520 B`** (bounded 64 KiB streaming window, no 4 MiB buffer cap) | **PASS** |
| **Host Process RSS During 20 MiB Streaming Upload** | Before: `741,664 KiB` → Peak: `742,036 KiB` → **Delta = `+372 KiB` (`0.36 MiB`)** | **PASS** (55× smaller RSS than payload!) |
| **Split-Boundary Prompt-Injection DLP Attack** | 32-byte forbidden placeholder split across 64 KiB boundary at offset `20,316,144` → aborted **`HTTP 403`** (`dlp_blocked_count = 1`) BEFORE leaving host NIC · **Verified ABSENT in GCS (`0 B` leaked)** | **PASS** |
| Unauthorized Host (`http://evil.invalid/steal`) | **`HTTP 403 Forbidden`** | **PASS** |
| Offline-Verified Ed25519 + BLAKE3 `SignedExecutionReceipt` | `rcpt_01a2c52260e67379` · `egress_blocked_count = 1` · offline verification = **`true`** | **PASS** |

---

### E6 — Real Two-Node Cross-Host Spot Evacuation (Host A → Real GCS → Clean Cold Host B)

| Phase / Metric | Live 2-Node Real GCS Measurement | Verdict |
|---|---|---|
| **Host A (`10.128.0.10`) Pre-Checkpoint Live Process** | Stateful Python daemon **`PID 303`** writing monotonic ticks to `/workspace/e6_ticks.log` (`PRE_LAST=303:6`) + `/workspace/node_modules/e6_scratch_marker.txt` | Live in-RAM + open fd |
| **Host A `checkpoint_to_store` → Real GCS** | **`3,779.57 ms`** total (`mem_scan = 51.81 ms`, `mem_upload = 443.20 ms`) · **`fs_quiesced = true`** (`FIFREEZE` succeeded!) · **`59.11%` template RAM dedup** (`584` template chunks skipped, `7,204` zero chunks skipped) · **`5,004,226 B` (`4.77 MiB`)** compressed dirty RAM uploaded (`403` chunks) · `11` Source / `10` Scratch dirty chunks | **PASS** |
| Host A Teardown | Powered off (`TERMINATED`) before Host B resumed | Zero shared state |
| **Clean Cold Host B (`10.128.0.11`) Preconditions** | `warm_template_on_start = false`, `use_local_template = false`, empty NVMe cache, 0 local checkpoints, bit-identical `rootfs_sha256` & `vmlinux_sha256` verified | Pure cold host |
| Cold Host B `FirecrackerTieredEngine::start` (1 ublk pair) | **`447.84 ms`** | |
| **Cold Host B TTFC (`resume_from_store_with_options`)** | **`1,978.04 ms`** (`1.98 s` total; `1,216.21 ms` `restore.mem` materialization of `988` non-zero chunks via `8` batched GCS `get_ranges` calls) | **PASS** |
| First Guest Verification Exec + Post-Resume Commit | `first_exec = 360.64 ms` · `post_resume_commit = 709.47 ms` | |
| **Live Process & Dual-Mount Continuity Proof** | **`POST_PID=303 BEFORE=303:9 AFTER=303:15 SCR=scratch-alive-303`** — identical PID alive in RAM, counter advanced monotonically, BOTH `/workspace` & `/run/kelson-scratch` intact! | **100% PASS** |
| **On-Demand Disk Volume Bytes Fetched from GCS** | **`131,072 B` (`128 KiB` = 1 Source chunk + 1 Scratch chunk = `0.0003%` of `48 GiB` logical volumes!)** | **PASS** (16,000× under `< 5%`) |
| **Total Host B NIC RX Bytes (incl. full `vm.mem` + `vmstate` + TLS + manifests + disks)** | **`19,434,168 B` (`18.53 MiB` = `0.0377%` of `48 GiB` logical volumes!)** | **PASS** (132× under `< 5%`) |

---

## 4. Honest Side-by-Side Comparison: Kelson vs Honest Docker (`bind-mount` + Host `rg`)

All Host A measurements below ran on the **exact same `c3-standard-4` Sapphire Rapids VM** over the **exact same 10,000-file + 100 MiB tree**:

| Workload / Capability | **Honest Docker (`bind-mount` + host `rg`)** | **Kelson (Local NVMe Store)** | **Kelson (Live Real GCS)** |
|---|---:|---:|---:|
| Isolation Boundary | Shared host kernel + bridge net | Hardware KVM + Zero-TAP vsock | Hardware KVM + Zero-TAP vsock |
| Max Workspace / File Size | Host disk | **16 GiB Source + 32 GiB Scratch** (100 MiB+ files) | **16 GiB Source + 32 GiB Scratch** (100 MiB+ files) |
| Cold Attach (10,000-file repo) | `224.0 ms` (`docker run --rm`, **no isolation / already on disk**) | **`64.16 ms`** (0 `mke2fs`, 7 chunks) | **`511.54 ms`** (0 `mke2fs`, **7 chunks = 0.0027% of 16 GiB** from GCS) |
| 1-File Edit + Durable Snapshot Commit (P50) | `224.0 ms` (**mutates host in place, no CoW snapshot**) | **`61.57 ms` attach + `23.14 ms` H1 + `22.95 ms` H2** | **`333.84 ms` attach + `23.80 ms` H1 + `698.30 ms` H2** |
| Read 100 MiB Binary File (Zero-VM / Host) | **`52.78 ms`** (host hot page cache) | **`64.74 ms`** (E4 NVMe; E1 warm = `52.70 ms`) | `3,264.27 ms` (E4 cold GCS) |
| Search (`grep` / `rg`) Across 10,000 Files | **`20.77 ms`** (`rg` on local host disk) | `185.85 ms` (Zero-VM warm NVMe) | `5,194.29 ms` (Zero-VM cold GCS) |
| **8× Parallel Isolated Writable Forks** | `7,461.11 ms` wall (`1,914.57 ms` `cp -a` = `239.32 ms`/fork + `5,546.54 ms` 8 containers) | **`626.83 ms` wall** (**11.9× faster**; `5.18 ms`/fork = **46.2× faster**) | **`5,802.20 ms` wall** (**1.29× faster** even over GCS; `128.72 ms`/fork) |
| Build Cache Isolation (`target/` 644 MiB, `node_modules` 933 MiB) | Manual volumes (not snapshot-split) | **99.99% storage reduction, 0 B in Source diff** | **99.99% storage reduction, 0 B in Source diff** |
| 20 MiB Streaming HTTPS Upload + Split-Boundary DLP | No built-in DLP / host secret injection | Streaming `64 KiB` window | **`200 OK`, `+372 KiB` RSS, `403` DLP (`0 B` leaked)** |
| Cross-Node Spot Evacuation (Live PID) | **Not supported** | `343.58 ms` (local engine swap) | **`1,978.04 ms` TTFC across 2 GCP hosts (`0.0003%` disks fetched)** |

**Honest Verdict on Docker vs Kelson:**
- If you are running a single trusted local agent on a repo that already lives on host disk and you don't need KVM isolation, branchable CoW snapshots, secret-isolated egress, or Spot evacuation, **host `rg` (`20.8 ms`) beats Zero-VM `grep` (`185.8 ms` warm / `5.19 s` cold GCS)** and **`docker run --rm -v` (`224 ms`) is simpler and faster than uncached GCS attach+commit (`~1.06 s`)**.
- The moment you need **untrusted agent hardware isolation (KVM)**, **parallel multi-branch CoW forks (8× isolated writers without copying gigabytes)**, **clean build-cache separation (`target/` / `node_modules` preserved across VMs with 0 B in Source diffs)**, **host-injected secret egress with streaming DLP**, or **cross-node Spot preemption survival**, Kelson delivers capabilities Docker bind-mounts simply do not have — and beats `cp -a` + Docker 8× forks by **1.29× over real GCS** and **11.9× with warm local NVMe**.

---

## 5. Honest Duty-Cycle Fleet Cost Model (1,000 Agent Workspaces)

Model assumptions (explicit & verifiable):
- **Fleet**: 1,000 concurrent agent workspaces (each 16 GiB thin Source + 32 GiB thin Scratch, average 1.5 GiB real compressed chunks stored in GCS = `1.5 TiB` total at `$0.020/GiB-mo` = `$30/mo`; active VM shape = `2 vCPU, 512 MiB–2 GiB RAM` packed ~2 active VMs per `c3-standard-4` host at peak, or ~8 on `c3-standard-16`).
- **Compute Pricing (`us-central1`)**: `c3-standard-4` On-Demand ≈ `$0.209/hr` (~`$152.6/mo` per host); `c3-standard-4` Spot ≈ `$0.068/hr` (~`$49.6/mo` per host, ~67% Spot discount) + `$17/mo` for 100 GB `pd-ssd` NVMe cache.
- **Warm-Pool Standby Floor (Explicitly Included!)**: To absorb bursts without cold-booting GCP hosts, Kelson maintains a **warm-pool floor** of `max(10 hosts, 15% of active hosts)` running continuously. Always-on On-Demand baseline keeps 500 `c3-standard-4` hosts (2 pinned VMs/host) online 24/7 = **`$84,800/mo`** (compute + disk).

| Active Duty Cycle | Avg Active Workspaces (of 1,000) | Kelson Spot Hosts (Active + Warm Floor) | Kelson Monthly Cost (Spot + NVMe + GCS + Evac Ops) | Always-On On-Demand Baseline (500 Hosts) | Honest Savings |
|---:|---:|---:|---:|---:|---:|
| **1%** *(async PR/issue agents)* | 10 | 5 active + 10 floor = **15 hosts** | **~\$1,060 / mo** (`$1.06/ws`) | \$84,800 / mo | **98.7% (80×)** |
| **8%** *(interactive coding sessions)* | 80 | 40 active + 10 floor = **50 hosts** | **~\$3,410 / mo** (`$3.41/ws`) | \$84,800 / mo | **96.0% (24.9×)** |
| **25%** *(heavy CI / eval sweeps)* | 250 | 125 active + 19 floor = **144 hosts** | **~\$9,680 / mo** (`$9.68/ws`) | \$84,800 / mo | **88.6% (8.8×)** |
| **60%** *(saturated continuous RL/build farm)* | 600 | 300 active + 45 floor = **345 hosts** | **~\$23,120 / mo** (`$23.12/ws`) | \$84,800 / mo | **72.7% (3.7×)** |

*Honest caveat on the 60% row*: At high continuous duty cycles (`>= 60%`), scale-to-zero savings shrink — nearly all remaining savings come from **GCP Spot pricing (~67% off On-Demand)** made safe by E6's **1.98 s cross-node GCS Spot Evacuation** (instead of losing 20-minute builds or agent sessions on preemption). At 100% continuous saturation without Spot, Kelson adds ~10–15% warm-headroom + GCS overhead over raw bare-metal VMs.

---

## 6. Ruthlessly Honest Caveats & Observed Bottlenecks on Live Hardware

1. **GCS Metadata RTT Amplification on `attach_tiered` & `commit_cow` (`334 ms` / `698 ms` vs `61.6 ms` / `23.0 ms` Local)**:
   - Comparing the exact same binary on real GCS vs local `file://` store reveals that **>80% of real-GCS attach latency** (`~272 ms`) and **>96% of real-GCS 1-file commit latency** (`~675 ms`) is synchronous sequential GCS REST round-trips (~35–75 ms each): `attach_tiered` unconditionally re-PUTs both Source & Scratch manifests before `bind_pair_tiered` re-GETs them from GCS inside `kelson-ublkd`, and `commit_and_handoff` sequentially commits Source then Scratch (each doing segment PUT + manifest PUT + head CAS + `load_manifest` GET).
   - **Next optimization target**: Skip `save_manifest` on already-persisted versions, pass manifest bytes inline over the `ublkd` UDS socket on `bind_tiered`, and parallelize Source+Scratch `commit_cow` (and skip Scratch commit when `scratch_dirty_chunks == 0`). That eliminates 6–8 sequential GCS RTTs without changing the on-GCS format, dropping live GCS attach from `~334 ms → ~75 ms` and 1-file commit from `~698 ms → ~160 ms`.
2. **Cold Zero-VM `grep` Across 10,000 Uncached Files Over GCS (`5.19 s` vs `185.8 ms` NVMe-Warm)**:
   - E4 deliberately ingested `e4-10k-source` via an isolated no-NVMe store so Zero-VM `grep` had to demand-page ext4 chunks cold over GCS. Individual 64 KiB `get_range` requests across hundreds of chunks add up to `5.19 s` (and `3.26 s` for a cold 100 MiB read vs `52.7 ms` once cached). Coalescing adjacent chunk ranges into batched `get_ranges` / segment prefetching for directory traversals is the next obvious optimization.
3. **Homogeneous CPU Architecture in E6 (`cpu_template: null`)**:
   - E6 evacuated cleanly across two physically distinct `c3-standard-4` Sapphire Rapids VMs (`10.128.0.10` → `10.128.0.11`) without a restrictive CPU template. Cross-generation Spot evacuation (e.g., Cascade Lake / Ice Lake ↔ Sapphire Rapids) requires configuring a portable Firecracker `--cpu-template` (e.g., `T2S` or custom CPUID mask) and verifying identical `rootfs.ext4` + `vmlinux` digests across hosts.
4. **Cold Host B `vm.mem` Wire Transfer (`18.53 MiB` NIC RX, `1,216 ms` Restore)**:
   - On a truly cold Host B (`use_local_template = false`), all `988` non-zero 64 KiB guest RAM chunks (`61.75 MiB` uncompressed, `~18.5 MiB` compressed over TLS) are downloaded from GCS in `8` batched `get_ranges` calls. In a real production warm-receiver pool where the base template `tpl-tiered.mem` is already cached on NVMe (`use_local_template = true`), `59.1%` (`584` chunks) copy locally and only `4.77 MiB` of dirty RAM crosses GCS.
5. **GCS Bucket & VM Cleanup State**:
   - Both Spot VMs and the temporary regional GCS benchmark bucket were permanently deleted after collecting the verbatim results in [`docs/kvm_benchmark_results.json`](kvm_benchmark_results.json).
