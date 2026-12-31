# Kelson Architecture: Dual-Volume PruneFS, Zero-VM Inspection, Zero-TAP Secret Brokering & Spot Evacuation

AI agent workloads are bursty and stateful: real repositories accumulate hundreds of megabytes of `target/`, `node_modules/`, and `.venv/` artifacts, spawn background daemons, stream multi-megabyte uploads, and fork speculative parallel branches. Keeping always-on VMs idle burns compute, while sharing your host kernel via local `git worktree` or bind-mounted Docker exposes credentials and makes clean rollback brittle.

[**Kelson**](../README.md) (`github.com/kelsonfs/kelson`) is a single-node open-source Rust runtime (**MIT OR Apache-2.0**, zero GPL/AGPL/SSPL/BUSL dependencies). Transitive weak file-level copyleft dependencies are disclosed transparently in [`SECURITY.md`](../SECURITY.md) and [`README.md`](../README.md): **`bitmaps 3.2.1`** (`MPL-2.0+`, via `libublk 0.5.1`), **`option-ext 0.2.0`** (`MPL-2.0`), and **`lightningcss 1.33.0`** (`MPL-2.0`, 12 platform packages in `packages/pi-durable-env` dev/test tooling).

> **Runtime Wiring Status (`v0.1.0`):** In `v0.1.0`, the **dual-volume `FirecrackerTieredEngine`**, Zero-VM `ChunkMapExt4Reader` + `ext4_fast_diff`, and **2-node GCS Spot RAM checkpoint/resume** (`VmCheckpointManifest`) are implemented in the engine crates (`kelson-block`, `kelson-fs`, `kelson-compute`, `kelson-ublkd`, `kelson-guest-agent`) and exercised end-to-end by **`kelson-bench`** (reproducing E1–E6 below). The **`kelson serve`** HTTP/MCP daemon (`kelson-server`) currently wires the single-volume `FirecrackerComputeBackend` (512 MiB `/dev/vdb` + local-disk checkpoints), `DockerSandboxBackend` (including single-node NVIDIA CDI GPU burst), and `LocalSandboxBackend` over the content-addressed `WorkspaceStore`. Likewise, in `kelson-enterprise` `v0.1.0`, automated Spot evacuation on current server backends (`local`, `docker`, local-disk `firecracker-ublk`) operates in **`disk_only` drain mode** rather than `live_memory` GCS RAM migration.

---

## 1. Architecture Overview

Kelson separates durable versioned state from ephemeral hardware-isolated execution:

### 1.1 Dual-Volume PruneFS & CoW Block Plane (`kelson-core`, `kelson-block`, `kelson-fs`, `kelson-tx`)

- **Object Storage Abstraction (`kelson-core`):** Strong IDs, `FenceToken`, `SubtreePolicy`, zstd + BLAKE3 `CasStore`, and `ObjectStore` implementations for `Memory`, `LocalFs`, S3-compatible (`S3ObjectStore` with conditional CAS puts), and GCS ADC (`GcsObjectStore`), wrapped in `CachedObjectStore` (caches immutable content-addressed keys only; mutable branch heads always bypass cache).
- **Dual Thin-Provisioned Volumes (`kelson-block`):** `TieredVolumeManifest` manages two sparse 64 KiB copy-on-write volumes packed into range-indexed zstd-1 segments:
  - **Source (`/dev/vdb`):** `16 GiB` thin volume holding tracked repository files.
  - **PruneFS Scratch (`/dev/vdc`):** `32 GiB` thin volume holding regenerable build caches (`target/`, `node_modules/`, `.venv/`, `.next/`).
  - Separately committing Source and Scratch eliminates build-cache bloat (`99.99%` snapshot byte reduction in E1) and keeps `0 B` of `target/`/`node_modules` noise in Source diffs. Parallel O(1) forks copy only manifest pointers (`0` pack copies).
- **Zero-VM State Inspection (`kelson-fs`):**
  - `ChunkMapExt4Reader` reads files directly from 64 KiB CoW chunk maps without booting a VM or copying full disk images (streaming 100 MiB+ binaries with no 64 MiB cap).
  - `ext4_fast_diff` + `InodePathCache` computes changed paths directly over modified chunk deltas (`2.99 ms` warm in E1).
  - Commit DAG, 3-way line-level merge, and `PostgresHeadStore` (pure-Rust `rustls` TLS) for branch-head CAS.
- **Data-First Atomic Commits & Audit Chain (`kelson-tx`):** Single-node SQLite WAL records transcript state and workspace pointers after workspace commits land, alongside an append-only BLAKE3 hash-chained local provenance log (`kelson-audit-v1`, forwarded optionally via `AuditSink`).

### 1.2 On-Demand Compute & `ublk` Plane (`kelson-compute`, `kelson-ublkd`, `kelson-guest-agent`)

- **Engine Crates / `kelson-bench` (`FirecrackerTieredEngine`):**
  - Attaches dual `/dev/ublkb*` devices backed by persistent multi-slot `kelson-ublkd` (`libublk 0.5`, `cache_type: "Writeback"`, `io_engine: "Sync"`, shared RAM/NVMe LRU cache, `BLKFLSBUF` slot isolation).
  - Zero `mke2fs` resynthesis on demand-paged cold attach (E4 fetched only `7` chunks = `448 KiB` = `0.0027%` of `16 GiB` from real GCS).
  - Minimal PID-1 `kelson-guest-agent` (`/sbin/kelson-init` over `AF_VSOCK`): steps guest `CLOCK_REALTIME` via `libc::clock_settime` from `host_unix_time_ns` on every attach/remount/resume (fixing Firecracker `/snapshot/load` backwards-time skew), mounts Source & Scratch, executes `FIFREEZE`/`FITHAW`, and reaps detached `setsid` stragglers (`0 EBUSY`).
  - Clean **H1/H2 durability split:** H1 persists dirty `Writeback` blocks locally across `syncfs` + descending `umount2`; H2 compresses and commits dirty chunks + manifests to object storage.
  - **2-Node Cross-Host Spot Checkpoint/Resume (`VmCheckpointManifest`):** `FIFREEZE`-quiesced snapshot with template RAM deduplication (`59.11%` dedup of non-zero RAM in E6) and batched `get_ranges` restore on a clean zero-cache host.
- **`kelson serve` Compute Backends (`ComputeBackend`):**
  - `local`: zero-overhead host execution for trusted local iteration (fails closed when explicit `network: "none"` / `"egress_allowlist"` or MCP `net_policy` restrictions are requested).
  - `docker`: OCI container isolation with `--internal` network egress filtering, optional `KELSON_DOCKER_ALLOWED_REGISTRIES` / `KELSON_DOCKER_ALLOWED_IMAGES` operator allowlists, and single-node NVIDIA CDI GPU burst (`spec_hint="gpu"` + `approved=true`, `--device=nvidia.com/gpu=...`; no VRAM checkpointing).
  - `firecracker-ublk`: hardware KVM microVM backend (single-volume `/dev/vdb` + local-disk checkpoints in `v0.1.0`, `jailer` support, virtio-rng + VMGenID reseeding, `WarmLeaseManager`).

### 1.3 Zero-TAP `AF_VSOCK` Security Broker, DLP & Verifiable Receipts

- **Zero-TAP Network Isolation:** Firecracker guests boot with **`["lo"]` only** (`ip -o addr` — zero `eth0`, zero `tap*`, zero routable IP). All outbound traffic traverses `VsockEgressBridge` over `AF_VSOCK` to the host `EgressProxy`.
- **Host-Edge Secret Injection & Streaming DLP:** Pure-Rust RFC 5280 ECDSA P-256 ephemeral MITM CA swaps opaque placeholders (`kelson_ph_...`) passed via CLI `--secret ENV@host` solely for allowlisted destination hosts. Outbound bodies pass through a bounded-memory `64 KiB` sliding-window streaming DLP scanner (`+372 KiB` host RSS during a `20 MiB` HTTPS POST; split-boundary exfiltration aborted with `HTTP 403` and `0 B` leaked).
- **Verifiable Execution Receipts (`kelson-exec-receipt/v1`):** `ReceiptStore` signs execution metadata (`pre_commit`, `post_commit`, command digest, exit code, changed files, `egress_blocked_count`) with Ed25519 + BLAKE3 for offline verification via `kelson receipt verify`.

### 1.4 Edge, MCP 2026 & Extension Hooks (`kelson-server`)

- **CLI & Daemon:** 5 core zero-ceremony verbs (`run`, `fork -n N`, `diff`, `apply`, `rollback`) plus `receipt`, `up`, `status`, `down`, `doctor`, `demo`, `shell`, `ws`, `exec`, and `mcp`.
- **MCP 2026 (`rmcp`):** Defaults to the **4-tool Code-Mode profile** (`~650 tokens`: `sandbox_exec`, `workspace_branch`, `workspace_diff`, `workspace_policy`) across 11 coding clients to avoid shadowing native file tools; `--mcp-profile legacy` exposes all 34 granular tools.
- **HTTP Surface:** Axum REST + OpenAPI 3.1 (`docs/openapi.json`), `/healthz` & `/readyz`, opt-in REST JSON `/sandboxes` + `/envd` compatibility (`--e2b-compat` / `KELSON_E2B_COMPAT=1`, default off), Git Smart HTTP (`/git/{ws_id}.git`), WebSocket Preview Proxy, embedded VT100 Web Console, and Prometheus metrics (`/metrics/prometheus`).
- **Open-Core Traits (`AppExtensions`):** `AuthProvider`, `QuotaEnforcer`, `EgressRequestHook`, and `AuditSink` compose cleanly with `kelson-enterprise` without forking OSS (enforced by `scripts/check_oss_boundary.py`).

---

## 2. Verified Live GCP Nested-KVM + Real GCS Benchmarks (E1–E6)

All E1–E6 measurements were collected via `kelson-bench` on two physically separate GCP `c3-standard-4` Spot hosts (**Host A** & clean zero-cache **Host B**, Sapphire Rapids `Xeon Platinum 8481C @ 2.70 GHz`, Linux `7.0.0-1022-gcp` with `ublk_drv`, Firecracker `v1.19.0`, `vmlinux-6.1.155`, Ubuntu 24.04) against a **real GCS regional bucket** (`us-central1`). Raw verbatim measurements live in [`docs/kvm_benchmark_results.json`](kvm_benchmark_results.json), and the full narrative including the Honest Docker bind-mount baseline and duty-cycle cost model lives in [`docs/kvm_benchmark_report.md`](kvm_benchmark_report.md).

| Experiment | Real Workload | Live Real GCS Result | Local NVMe Ref | Verdict |
|---|---|---|---:|---|
| **E1 · Rust PruneFS Incremental** | `BurntSushi/ripgrep 14.1.1` (2,639 files) + `644 MiB` `target/` on `/dev/vdc` + `100 MiB` binary | **`99.99%`** snapshot byte reduction · **`0 B`** `target/` in Source diff · `cargo check` recompiles **1 crate in `1,199 ms` (`79.3×` faster)** · 100 MiB Zero-VM read **`52.70 ms`** · warm `ext4_fast_diff` **`2.99 ms`** | `66.53 ms` attach · `1,157 ms` `cargo check` | **PASS** |
| **E2 · `node_modules` + `setsid` + Crash** | `933 MiB` / `30,161`-file `node_modules` on `/dev/vdc` + detached `setsid` stragglers + `kill -9` | 1-byte Source edit = **`5` dirty chunks (`4,658 B` compressed)** · `0 EBUSY` (`24.15 ms` H1) · `e2fsck -fn` clean · `kill -9` leaves prior manifest untouched | `24.93 ms` H1 · `40.76 ms` H2 | **PASS** |
| **E3 · Python `.venv` + SQLite WAL** | Python `3.12.3` `.venv` (abs symlink) + `100 MiB` SHA-256 + SQLite WAL `mmap` (`5,000` rows) | Cold re-attach **`326.74 ms`** · 100% symlink, SHA-256, `mtime`, and `PRAGMA integrity_check == ok` survival | **`58.09 ms`** cold re-attach | **PASS** |
| **E4 · 10k-File Cold Attach & 8× Fork** | `10,004` files + `100 MiB` binary · 0 `mke2fs` · 10-iter edits · 8 concurrent VMs (16 `ublk` slots) | Cold attach **`511.54 ms`** (**`7` chunks = `448 KiB` = `0.0027%` of `16 GiB`**) · P50 edit `333.84 ms` / `23.80 ms` H1 / `698.30 ms` H2 · **8× fork = `5,802.20 ms`** (`0` cross-slot bleed) | **`64.16 ms`** cold · **`61.57 ms`** P50 · **`23.14 ms`** H1 · **`22.95 ms`** H2 · **`626.83 ms`** 8× fork | **PASS** |
| **E5 · Zero-TAP `AF_VSOCK` 20 MiB + DLP** | Live `https://storage.googleapis.com:443` POST + split-boundary prompt-injection attack | `["lo"]` only · **20 MiB POST `200 OK`**, **`+372 KiB` host RSS** · split-boundary DLP **`403` (`0 B` leaked)** · offline Ed25519+BLAKE3 receipt verified | `64 KiB` streaming window | **PASS** |
| **E6 · 2-Node Cross-Host Spot Evacuation** | Stateful Python `PID 303` on Host A → GCS → Host A `TERMINATED` → cold Host B | Checkpoint **`3,779.57 ms`** (`FIFREEZE`, **`59.11%`** template RAM dedup, **`4.77 MiB`** dirty RAM) → Cold Host B **`1,978.04 ms` TTFC**, **`PID 303`** intact, **`128 KiB` (`0.0003%` of `48 GiB`)** disk fetched (`18.53 MiB` total NIC RX) | `343.58 ms` local engine swap | **PASS** |

*Comparison highlights on the same Host A `c3-standard-4` hardware:* Honest `docker run --rm -v` (`224.0 ms`) and host `rg` (`20.77 ms`) remain faster for a single trusted local agent already on host disk. Kelson outperforms `cp -a` + Docker on **8× parallel isolated writable forks** (`626.83 ms` local / `5,802.20 ms` GCS vs `7,461.11 ms` Docker — **`11.9×` local / `1.29×` GCS**), while adding hardware KVM isolation, Zero-TAP secret injection with streaming DLP, cryptographic receipts, and cross-node Spot survival.

---

## 3. Reproducing Benchmarks & Live Verification

```bash
# Reproduce E1–E6 GCP Nested-KVM + real GCS suite (on a Nested-KVM Linux host)
./scripts/bench_gcp_kvm.sh

# Run live RustFS S3 + PostgreSQL 17 + Docker verification
./scripts/verify_live.sh

# Run license & OSS boundary checks
python3 scripts/audit_licenses.py --self-test && python3 scripts/audit_licenses.py
python3 scripts/check_oss_boundary.py
```

See [`COMMERCIAL.md`](../COMMERCIAL.md) for the Community OSS vs. `kelson-enterprise` feature matrix and [`SECURITY.md`](../SECURITY.md) for deployment hardening guidance.
