<p align="left">
  <img src="docs/kelson-mark.svg" alt="Kelson" width="48" height="48" />
</p>

# Kelson

**English** | [简体中文](README_zh.md)

> **Dual-volume CoW microVMs, Zero-TAP host-edge secret brokering, and verifiable execution receipts for AI agents** — written in **Rust** (**MIT OR Apache-2.0**, zero GPL/AGPL dependencies).
>
> *Naming:* The product is **Kelson** (`kelson` CLI binary, `kelson-sdk` & `kelson-harbor` on PyPI); `kelsonfs` is the GitHub/npm/container namespace (`github.com/kelsonfs/kelson`, `@kelsonfs/sdk`, `ghcr.io/kelsonfs`).

AI agent workloads are bursty and messy: real repositories ship hundreds of megabytes of `target/`, `node_modules/`, and `.venv/` artifacts, spawn background daemons, stream multi-megabyte uploads, and run parallel speculative branches. Keeping always-on VMs burns idle compute, while local `git worktree` shares your host kernel and `~/.ssh`/`~/.aws` keys with untrusted tool calls.

**Kelson** is built on **5 systems pillars** verified end-to-end on real GCP Nested-KVM (`c3-standard-4` Spot) + real GCS:

1. **Dual-Volume Demand-Paged CoW `ublk` + PruneFS Scratch:** Every microVM mounts a thin-provisioned **16 GiB Source** volume (`/dev/vdb`) and a **32 GiB PruneFS Scratch** volume (`/dev/vdc`, holding `target/`, `node_modules/`, `.venv/`) backed by 64 KiB CoW chunks in object storage — zero `mke2fs` resynthesis on attach, real `mtime` & absolute symlinks preserved, `CLOCK_REALTIME` synced across snapshot restores, and PID-1 straggler reaping (`0 EBUSY`).
2. **Zero-VM State Inspection & O(1) Parallel CoW Fork:** Inspect diffs (`ext4_fast_diff` warm in **`2.99 ms`**), read 100 MiB+ binaries directly from chunk maps (`ChunkMapExt4Reader` in **`52.70 ms`**), and fan out **8× isolated writable CoW forks** in **`626.8 ms`** (local NVMe) / **`5.80 s`** (real GCS) without copying gigabytes of dependencies.
3. **Zero-TAP `AF_VSOCK` Secret Broker + Streaming Split-Boundary DLP:** Guest VMs have **`["lo"]` only** (zero `eth0`, zero `tap*`, zero routable IP). Real credentials never enter the VM — the host swaps opaque placeholders on outbound TLS and enforces a streaming 64 KiB DLP window (`+372 KiB` host RSS on a **20 MiB** HTTPS POST, **`HTTP 403`** / **`0 B` leaked** on split-boundary prompt-injection exfiltration).
4. **Verifiable Ed25519 + BLAKE3 Execution Receipts (`kelson-exec-receipt/v1`):** Every command emits an offline-verifiable cryptographic receipt (`rcpt_...`) binding inputs, changed files, exit code, and egress blocks — ideal for regulated auditing and tamper-proof RL/eval grading (`kelson receipt verify`).
5. **True Cross-Node GCS Spot Evacuation:** Live stateful processes (`FIFREEZE` quiesced + **`59.11%`** template RAM dedup) evacuate from a dying Spot host through real GCS to a clean zero-cache host in **`1,978 ms` TTFC**, fetching only **`128 KiB` (`0.0003%` of `48 GiB`)** of logical disk on demand while the exact live PID continues running in RAM.

> **Runtime Wiring Status (`v0.1.0`):** In `v0.1.0`, the dual-volume `FirecrackerTieredEngine` (`/dev/vdb` + `/dev/vdc`), Zero-VM `ChunkMapExt4Reader` + `ext4_fast_diff`, and 2-node GCS Spot RAM checkpoint/resume pipeline are implemented in the engine crates and exercised end-to-end by **`kelson-bench`**. The **`kelson serve`** daemon currently wires the single-volume `FirecrackerComputeBackend` (with local-disk checkpoints), `DockerSandboxBackend` (including NVIDIA CDI GPU burst), and `LocalSandboxBackend` over the CAS `WorkspaceStore`. In `kelson-enterprise` `v0.1.0`, Spot evacuation on current server backends operates in **`disk_only` drain mode** rather than `live_memory` RAM migration. See [`docs/architecture.md`](docs/architecture.md) and [`COMMERCIAL.md`](COMMERCIAL.md).

---

## 60-Second Zero-Ceremony Quickstart

No `.kelson.json` repo pollution. Point Kelson at any directory and run the **5 Golden CLI Verbs**:

```bash
# Install release binary or build from source
curl -fsSL https://kelsonfs.dev/install.sh | sh
# or: kelson.rb Homebrew formula (attached to each GitHub Release)  |  cargo build --release -p kelson-server --bin kelson

# 1. Run any command in an isolated branch (zero .kelson.json created; prints signed receipt ID)
kelson run -- cargo test

# 2. Fan out N parallel O(1) CoW lanes and compare results side by side
kelson fork -n 4 -- pytest -q

# 3. Inspect Zero-VM unified diff (or --stat) against the latest run branch or receipt
kelson diff

# 4. Atomically apply verified Source changes back to host cwd (aborts on local edits; --dry-run / --patch)
kelson apply

# 5. Instant rollback by commit or receipt ID — and offline cryptographic verification
kelson rollback
kelson receipt verify rcpt_<id> --json
```

Start the background daemon (REST + OpenAPI 3.1 + `/mcp` + embedded VT100 Web Console + optional opt-in REST JSON E2B `/sandboxes` + `/envd` HTTP compatibility — off by default, enable with `kelson up --e2b-compat` or `KELSON_E2B_COMPAT=1` for `POST /sandboxes`, `POST /sandboxes/{id}/fork`, `DELETE /sandboxes/{id}` with `X-Kelson-Receipt-Id`):

```bash
kelson up --addr 127.0.0.1:8080
kelson status
kelson doctor
kelson demo   # 15-second self-contained interactive showcase
```

---

## Verified Live GCP Nested-KVM + Real GCS Benchmarks (E1–E6)

> **Methodology Rule (Zero Hidden Timers, Zero Synthetic Substitutions):** Every number below comes from live execution on two physically separate GCP `c3-standard-4` Spot Nested-KVM hosts (**Host A** `10.128.0.10` and clean zero-cache **Host B** `10.128.0.11`, Sapphire Rapids `Xeon Platinum 8481C @ 2.70 GHz`, Linux `7.0.0-1022-gcp` + `ublk_drv`, Firecracker `v1.19.0`, `vmlinux-6.1.155`, Ubuntu 24.04) backed by a **real GCS regional bucket** (`us-central1`). Total actual cloud cost for the live 2-node GCS run: **`< $0.02 USD`** (`~$0.10 USD` including bug-hunt).
>
> Full report & raw measured JSON: [`docs/kvm_benchmark_report.md`](docs/kvm_benchmark_report.md) · [`docs/kvm_benchmark_results.json`](docs/kvm_benchmark_results.json).

### Summary of E1–E6 Real-Workload Proofs (6/6 PASS)

| Experiment | Real Workload & Scale | Live Real GCS Measurement | Local NVMe Ref | Verdict |
|---|---|---|---:|---|
| **E1 · Rust PruneFS Incremental** | Real `BurntSushi/ripgrep 14.1.1` (2,639 files) + `644 MiB` `target/` (1,658 files) on `/dev/vdc` + `100 MiB` binary | **`99.99%`** snapshot byte reduction vs single-vol · **`0 B`** `target/` in Source diff · incremental `cargo check` recompiles **1 crate in `1,199 ms` (`79.3×` faster** vs `95.1 s` cold) with real `mtime` · 100 MiB Zero-VM read **`52.70 ms`** · warm `ext4_fast_diff` **`2.99 ms`** | `66.53 ms` cold attach · `1,157 ms` `cargo check` | **PASS** |
| **E2 · `node_modules` + `setsid` + Crash** | Real **`933 MiB`** / **`30,161`-file** `node_modules` (435 npm pkgs) on `/dev/vdc` + detached `setsid` stragglers + `kill -9` | 1-byte Source edit = **`5` dirty chunks (`4,658 B` compressed)** · straggler reap **`0 EBUSY`** (`24.15 ms` H1 handoff) · `e2fsck -fn` clean · abrupt `kill -9` leaves prior manifest 100% untouched | `24.93 ms` H1 · `40.76 ms` H2 | **PASS** |
| **E3 · Python `.venv` + SQLite WAL** | Python `3.12.3` `.venv` (absolute symlink `/usr/bin/python3`) + `100 MiB` SHA-256 + SQLite WAL `mmap` (`5,000` rows) | Cold re-attach brand-new VM **`326.74 ms`** · 100% symlink, SHA-256, `mtime`, and SQLite `PRAGMA integrity_check == ok` (`5,000` rows) survival | **`58.09 ms`** cold re-attach | **PASS** |
| **E4 · 10k-File Cold Attach & 8× Fork Storm** | `10,004` files + `100 MiB` binary · 0 `mke2fs` · 10-iter edits · 8 concurrent microVMs (16 `ublk` slots) | Cold GCS attach **`511.54 ms`** fetching ONLY **`7` chunks (`458,752 B` = `448 KiB` = `0.0027%` of `16 GiB`)** · 1-file edit P50 `333.84 ms` attach / `23.80 ms` H1 / `698.30 ms` H2 · **8× parallel CoW fork = `5.80 s` (`5,802.2 ms`)** wall (`0` cross-slot `BLKFLSBUF` bleed) | **`61.57 ms`** P50 attach · **`22.95 ms`** H2 · **8× fork = `626.8 ms`** (`5.18 ms`/fork) | **PASS** |
| **E5 · Zero-TAP `AF_VSOCK` 20 MiB + DLP** | Live `https://storage.googleapis.com:443` POST with host-injected OAuth token + split-boundary prompt-injection attack | Guest `ip addr` = **`["lo"]` ONLY** · **20 MiB POST `200 OK`** with **`+372 KiB` host RSS** (55× smaller than payload) · split-boundary DLP exfil **`403`** (**`0 B` leaked**) · offline Ed25519+BLAKE3 receipt verified | Streaming `64 KiB` window | **PASS** |
| **E6 · 2-Node Cross-Host Spot Evacuation** | Live stateful Python **`PID 303`** on Host A → Real GCS → Host A `TERMINATED` → Clean zero-cache Host B | Checkpoint **`3.78 s`** (`FIFREEZE`, **`59.11%`** template RAM dedup, **`4.77 MiB`** dirty RAM) → Cold Host B **`1,978 ms` TTFC**, **`PID 303`** & monotonic counter intact, fetching ONLY **`128 KiB` (`131,072 B` = `0.0003%` of `48 GiB`)** of disk from GCS (`18.53 MiB` total NIC RX incl. RAM) | `343.58 ms` local engine swap | **PASS** |

### Honest Side-by-Side: Kelson vs. Honest Docker (`bind-mount` + Host `rg`)

Executed on the **exact same `c3-standard-4` Sapphire Rapids VM (Host A)** over the **exact same 10,004-file + 100 MiB tree**:

| Workload / Capability | Honest Docker (`bind-mount` + host `rg`) | Kelson (Local NVMe Store) | Kelson (Live Real GCS) |
|---|---:|---:|---:|
| Isolation Boundary | Shared host kernel + bridge net | Hardware KVM + Zero-TAP `vsock` | Hardware KVM + Zero-TAP `vsock` |
| Max Workspace Volume | Host disk | **16 GiB Source + 32 GiB Scratch** | **16 GiB Source + 32 GiB Scratch** |
| Cold Attach (10,004 files) | `224.0 ms` (`docker run --rm`, already on disk) | **`64.16 ms`** (0 `mke2fs`, 7 chunks) | **`511.54 ms`** (**7 chunks = `0.0027%` of 16 GiB**) |
| 1-File Edit + Durable CoW Commit (P50) | `224.0 ms` *(mutates host in place, no CoW snapshot)* | **`61.57 ms` attach + `23.14 ms` H1 + `22.95 ms` H2** | **`333.84 ms` attach + `23.80 ms` H1 + `698.30 ms` H2** |
| Read 100 MiB Binary File | **`52.78 ms`** (host hot page cache) | **`64.74 ms`** (E4 NVMe; E1 warm **`52.70 ms`**) | `3,264.27 ms` (cold uncached GCS) |
| Search (`grep`/`rg`) Across 10,000 Files | **`20.77 ms`** (`rg` on local host disk) | `185.85 ms` (Zero-VM warm NVMe) | `5,194.29 ms` (Zero-VM cold uncached GCS) |
| **8× Parallel Isolated Writable Forks** | `7,461.11 ms` (`1,914.6 ms` `cp -a` + `5,546.5 ms` containers) | **`626.83 ms` wall (`11.9×` faster**; `5.18 ms`/fork) | **`5,802.20 ms` wall (`1.29×` faster**; `128.7 ms`/fork) |
| Build Cache Isolation (`target/` 644 MiB, `node_modules` 933 MiB) | Manual volumes (not snapshot-split) | **`99.99%` byte reduction, `0 B` in Source diff** | **`99.99%` byte reduction, `0 B` in Source diff** |
| 20 MiB HTTPS Upload + Split-Boundary DLP | No built-in DLP / host secret injection | Streaming `64 KiB` window | **`200 OK`, `+372 KiB` RSS, `403` DLP (`0 B` leaked)** |
| Cross-Node Spot Evacuation (Live PID) | Not supported | `343.58 ms` (local engine swap) | **`1,978.04 ms` TTFC across 2 GCP hosts (`0.0003%` disk)** |

**Honest verdict:** If you are running a single trusted local agent on a repo already on host disk without needing KVM isolation, branchable CoW snapshots, secret-isolated egress, or Spot evacuation, **local host `rg` (`20.77 ms`) beats Zero-VM 10k `grep` (`185.8 ms` warm / `5.19 s` uncached GCS)** and **`docker run --rm -v` (`224 ms`) is simpler and faster than uncached GCS attach+commit (`~1.06 s`)**. Kelson wins the moment you need untrusted hardware isolation (KVM), O(1) multi-branch CoW forks (beating `cp -a` + Docker 8× forks by **11.9×** local / **1.29×** over real GCS), zero-bloat build-cache isolation, host-injected zero-plaintext egress with streaming DLP, cryptographic receipts, or cross-node Spot preemption survival.

### Honest Duty-Cycle Fleet Cost Model (1,000 Workspaces, Warm-Pool Floor Included)

Modeled transparently on `us-central1` `c3-standard-4` (2 active VMs/host peak; On-Demand `~$152.6/mo` + `$17/mo` disk; Spot `~$49.6/mo` + `$17/mo` disk; `1.5 TiB` GCS chunks = `$30/mo`), **explicitly including a continuous warm-pool floor of `max(10 hosts, 15% of active hosts)`** vs. an always-on On-Demand baseline of 500 hosts (`$84,800/mo`):

| Active Duty Cycle | Avg Active Workspaces | Kelson Spot Hosts (Active + Warm Floor) | Kelson Monthly Cost | Always-On On-Demand (500 Hosts) | Honest Savings |
|---:|---:|---:|---:|---:|---:|
| **1%** *(async PR/issue agents)* | 10 | 5 active + 10 floor = **15 hosts** | **~$1,060 / mo** (`$1.06/ws`) | $84,800 / mo | **98.7% (80×)** |
| **8%** *(interactive coding sessions)* | 80 | 40 active + 10 floor = **50 hosts** | **~$3,410 / mo** (`$3.41/ws`) | $84,800 / mo | **96.0% (24.9×)** |
| **25%** *(heavy CI / eval sweeps)* | 250 | 125 active + 19 floor = **144 hosts** | **~$9,680 / mo** (`$9.68/ws`) | $84,800 / mo | **88.6% (8.8×)** |
| **60%** *(saturated continuous RL/build farm)* | 600 | 300 active + 45 floor = **345 hosts** | **~$23,120 / mo** (`$23.12/ws`) | $84,800 / mo | **72.7% (3.7×)** |

*Honest caveat:* At high continuous duty cycles (`>= 60%`), scale-to-zero savings shrink and nearly all remaining savings come from **GCP Spot pricing (~67% off On-Demand)** made safe by E6's `1.98 s` cross-node Spot evacuation. At 100% continuous saturation without Spot, Kelson adds ~10–15% warm-headroom + GCS overhead over raw bare-metal VMs.

### Real Hardware Bugs Caught Live & Known Bottlenecks

- **Real Hardware Bug Caught & Fixed Live on GCP (`CLOCK_REALTIME` Snapshot Skew):** Firecracker's `/snapshot/load` `"clock_realtime": true` updates KVM TSC/monotonic offset, *not* Linux guest wallclock (`CLOCK_REALTIME`), causing restored VMs to jump 82s backwards and fool `cargo check` into recompiling `0` crates. Fixed by passing `host_unix_time_ns` to PID-1 `kelson-guest-agent` (`libc::clock_settime(CLOCK_REALTIME)`) on every attach, remount, and cross-node resume (verified: VM 2 recompiles exactly `1` crate in `1,199 ms`). Also fixed `sudo` staging ownership via `lchown_tree_if_root` before `mke2fs -d`.
- **Observed Live Bottlenecks (Next Optimization Targets):**
  1. **GCS Sequential Metadata RTTs (`333.8 ms` attach / `698.3 ms` commit vs `61.6 ms` / `23.0 ms` local NVMe):** >80% of live GCS attach and >96% of 1-file commit is synchronous sequential GCS REST calls. Passing manifest bytes inline over the `ublkd` UDS socket and parallelizing Source+Scratch commit (skipping clean Scratch) targets `~75 ms` GCS attach and `~160 ms` commit without changing the on-GCS format.
  2. **Cold Uncached 10k Zero-VM `grep` (`5.19 s` vs `185.8 ms` warm):** Batched `get_ranges` / segment prefetching for directory scans is next.
  3. **Homogeneous CPU Template in E6:** E6 resumed cleanly across two Sapphire Rapids `c3-standard-4` hosts (`cpu_template: null`); cross-generation Spot evacuation requires configuring a portable Firecracker `--cpu-template` (e.g., `T2S`) with matching `rootfs`/`vmlinux` digests.
  4. **Single-Node GPU Burst Scope:** Phase 1 GPU burst (`spec_hint="gpu"` + `approved=true`) runs on the **Docker** backend via NVIDIA CDI (`--device=nvidia.com/gpu=<uuid|mig-id>`); Firecracker does not attach GPUs and Docker checkpoints do not snapshot GPU VRAM.

---

## Architecture Overview

```mermaid
flowchart TB
  subgraph Edge["Entry Layer (Zero-Ceremony CLI · 4-Tool MCP · Harbor · SDKs)"]
    CLI["5 Golden CLI Verbs: run / fork -n N / diff / apply / rollback / receipt verify (+ up / demo / shell)"]
    MCP["MCP 2026 (rmcp 3.17): 4-Tool Code-Mode Default (~650 tokens) · --mcp-profile legacy (34 tools) · 11 clients"]
    HTTP["Axum REST + OpenAPI 3.1 + /sandboxes Compat + Ed25519 Receipts + Git Smart HTTP + Preview Proxy + VT100 UI"]
    SDK["SDKs (Rust / Python / TS / Go) · kelson-harbor (RL/Eval) · 8 Framework Adapters"]
  end

  subgraph State["Zero-VM State & Dual-Volume CoW Plane"]
    TX["kelson-tx: SQLite WAL data-first commits + BLAKE3 audit chain + Ed25519 ReceiptStore"]
    FS["kelson-fs + ChunkMapExt4Reader + ext4_fast_diff (InodePathCache): 0-VM diff, 100 MiB+ read, O(1) fork"]
    BLK["kelson-block: Dual Thin Volumes (16 GiB Source + 32 GiB PruneFS Scratch), 64 KiB zstd segments, O(1) fork"]
    OBJ["kelson-core: ObjectStore (Memory / LocalFs / S3 / GCS ADC + CachedObjectStore) & PostgresHeadStore"]
  end

  subgraph Compute["On-Demand Compute & Zero-TAP Security Plane"]
    FC["Firecracker v1.19 + kelson-ublkd (dual /dev/ublkb* Writeback) + PID-1 Guest Agent (CLOCK_REALTIME + setsid reap)"]
    EG["Zero-TAP AF_VSOCK Host-Edge Egress Broker: RFC 5280 MITM CA + Secret Injection + 64 KiB Streaming DLP"]
    EVAC["Cross-Node GCS Spot Evacuation: FIFREEZE + 59.11% Template RAM Dedup + Batched Cold-Host Restore"]
    ALT["DockerSandboxBackend (NVIDIA CDI GPU Burst Phase 1) & LocalSandboxBackend"]
  end

  Edge --> TX
  Edge --> FS
  Edge --> BLK
  Edge --> Compute
  TX --> FS
  FS --> BLK
  BLK --> OBJ
  FC --> BLK
  FC --> EG
  FC --> EVAC
```

---

## 4-Tool Code-Mode Default MCP (~650 Tokens) & 11 Clients

Most coding harnesses already have native file read/edit tools. Exposing 34 overlapping POSIX tools bloats context windows and causes tool shadowing. **Kelson defaults to `--mcp-profile minimal` (Code-Mode): 4 orthogonal tools totaling ~650 tokens:**

| Tool | Role | Key Actions / Modes |
|---|---|---|
| `sandbox_exec` | Isolated POSIX execution in a workspace branch | Auto-creates workspace/branch, runs `cmd`/`argv`, enforces `net_policy` (`none` / `full` / `allow:...`), auto-commits Source, returns `changed_files` + signed `receipt_id` |
| `workspace_branch` | O(1) CoW branch lifecycle (Zero VM) | `action`: `fork` \| `fanout` (1–64 lanes) \| `rollback` (by commit or `rcpt_...`) \| `merge` \| `list` \| `delete` |
| `workspace_diff` | Zero-VM host-side workspace inspection | `mode`: `stat` \| `patch` \| `read` \| `grep` (supports `from_ref`/`to_ref` by branch, commit, or receipt ID) |
| `workspace_policy` | Scratch routing & cryptographic verification | `action`: `get` \| `set` (`scratch_prefixes`) \| `verify_receipt` (offline Ed25519+BLAKE3 verification) |

Need all **34 granular tools** for legacy harnesses? Pass `--mcp-profile legacy` (or `KELSON_MCP_PROFILE=legacy`).

One-command install across **11 verified coding clients** (`--with-skill` also installs [`skills/kelson/SKILL.md`](skills/kelson/SKILL.md)):

```bash
kelson mcp install all --with-skill          # auto-detect all installed clients + SKILL.md
kelson mcp install claude-code --with-skill  # ~/.claude.json
kelson mcp install codex --with-skill        # ~/.codex/config.toml (600s timeout)
kelson mcp install cursor --with-skill       # ~/.cursor/mcp.json
kelson mcp install antigravity --with-skill  # ~/.gemini/config/mcp_config.json (workspace: .agents/mcp_config.json; alias: agy)
# All 11 targets: claude-code | codex | grok-build | cursor | antigravity
#                 gemini-cli | vscode | claude-desktop | windsurf (Devin Desktop; alias: devin; .devin/mcp_config.json) | cline | zed
```

For remote, reverse-proxy, or Ingress deployments, set `KELSON_MCP_ALLOWED_HOSTS` (comma-separated) so `/mcp` accepts non-loopback `Host` headers (by default `rmcp` allows `localhost`, `127.0.0.1`, and `::1`).

---

## `kelson-harbor` (RL & Eval Runners), SDKs & Framework Adapters

### Drop-in Harbor / Terminal-Bench / SWE-bench Runner (`sdks/harbor/`)

Pre-ingest a benchmark workspace once (`base_workspace_id`), O(1)-fork hundreds of isolated trials, grade Zero-VM, and persist offline-verifiable Ed25519+BLAKE3 execution receipts per trial to close grader-tampering loopholes:

```bash
pip install kelson-harbor
harbor run --dataset terminal-bench@2.0 -a codex -m openai/gpt-5.6-sol \
  -e kelson_harbor:KelsonEnvironment \
  --ek url=http://127.0.0.1:8080 \
  --ek receipt_dir=./receipts
```

See [`sdks/harbor/README.md`](sdks/harbor/README.md) for all `--ek` options (`base_workspace_id`, `network`, `allowed_hosts`, `warm_lease_ms`, `receipt_dir`, `verify_receipts`).

### Multi-Language SDKs & 2026 Agent Framework Adapters

```bash
pip install kelson-sdk                 # zero-dep sync + async client (`import kelson`)
pip install "kelson-sdk[async]"        # optional native httpx.AsyncClient transport
npm install @kelsonfs/sdk              # zero-dep TS SDK + /ai + /mastra adapters
```

| Package | Path | Highlights |
|---|---|---|
| **Harbor RL/Eval** (`kelson-harbor`) | `sdks/harbor` | Drop-in `BaseEnvironment` for Harbor / Terminal-Bench / SWE-bench with O(1) trial forks & signed receipts |
| **Python** (`kelson-sdk`) | `sdks/python` | Zero-dep sync `KelsonClient` + `AsyncKelsonClient` (`py.typed`) + 5 adapters (`deepagents`, `openai_agents`, `pydantic_ai`, `google_adk`, `mini_swe_agent`) |
| **TypeScript** (`@kelsonfs/sdk`) | `sdks/typescript` | Zero-dep SDK + `@kelsonfs/sdk/ai` (Vercel AI SDK) + `@kelsonfs/sdk/mastra` (Mastra 1.x) |
| **Go** (`github.com/kelsonfs/kelson/sdks/go`) | `sdks/go` | Zero-dep Go client + SSE watcher |
| **Rust** (`kelson-client`) | `crates/kelson-client` | Native async REST + streaming client over `kelson-api-types` |
| **TS `ExecutionEnv`** (`@kelsonfs/pi-durable-env`) | `packages/pi-durable-env` | Durable env adapter (`KelsonSseWatcher`, 30/30 PASS on live PG17 + RustFS S3) |

### Reproducing Benchmarks & Running Tests

```bash
# Reproduce Kelson E1–E6 GCP Nested-KVM + GCS suite (on a Nested-KVM Linux host)
./scripts/bench_gcp_kvm.sh

# Run live RustFS S3 + PostgreSQL 17 + Docker verification
./scripts/verify_live.sh

# SDK & Harbor test suites
(cd sdks/harbor && pytest -q)
(cd sdks/python && pytest -q)
(cd sdks/typescript && npm test)
(cd sdks/go && go test ./...)
(cd packages/pi-durable-env && npx vitest run)
```

---

## Self-Hosting & Open-Core Boundaries

This repository is the **single-node open-source core engine (`MIT OR Apache-2.0`)** — zero license checks, zero telemetry, zero hidden expiration. Non-loopback binds require `KELSON_API_KEY` unless `--allow-insecure-no-auth` is passed.

- **Container image ([`Dockerfile`](Dockerfile)):** Multi-stage build bundling `kelson`, `kelson-ublkd`, and `kelson-guest-agent` on Ubuntu 24.04 (`ghcr.io/kelsonfs/kelson`).
- **Docker Compose ([`examples/docker_compose_quickstart.yml`](examples/docker_compose_quickstart.yml)):** Single-node `kelson` wired to RustFS S3 + PostgreSQL 17.
- **systemd ([`deploy/systemd/kelson.service`](deploy/systemd/kelson.service)):** Hardened Linux service unit.

Four minimal trait hooks enable downstream composition without forking OSS: `AuthProvider`, `QuotaEnforcer`, `EgressRequestHook`, and `AuditSink`.

- **Community OSS (this repo, `$0`, `MIT OR Apache-2.0`):** Single-node Kelson engine (dual-volume 16/32 GiB `ublk` CoW + PruneFS Scratch & Zero-VM `ChunkMapExt4Reader` + `ext4_fast_diff` in engine crates/`kelson-bench`, Zero-TAP `AF_VSOCK` egress proxy + CLI `--secret ENV@host` + 64 KiB streaming DLP, local-disk Ed25519+BLAKE3 receipts, opt-in REST JSON `/sandboxes` + `/envd` E2B compat, 5 core CLI verbs, 4-tool Code-Mode MCP + 34 legacy tools across 11 clients, `kelson-harbor`, 4 SDKs & 8 adapters, Git Smart HTTP, Preview Proxy, VT100 Web UI, Docker + single-node NVIDIA CDI GPU burst).
- **Kelson Enterprise (`kelson-enterprise`, commercial — see [`COMMERCIAL.md`](COMMERCIAL.md)):**
  - **Team BYOC (`$399/mo`, 2 CPU / up to 16 active VM slots incl., `+$125/CPU` to 18 CPU = `$2,399/mo`, `+$399/GPU node`):** Multi-node BLAKE3 affinity + GPU-aware Docker CDI scheduling, automated Spot preemption watch (`disk_only` drain on current `v0.1.0` server backends), Managed Secret Vault (AES-256-GCM DEK/KEK envelope encryption, zero-re-encrypt KEK rotation, global/workspace scope, host rules & streaming DLP), HA PostgreSQL 17 `kelson-tx` + `LISTEN/NOTIFY` cache sync, OIDC/RBAC, and HA Helm chart.
  - **Enterprise VPC (`$2,500/mo`, 18 CPU incl., `+$125/CPU`, `+$399/GPU node`) & Air-Gap (`From $60,000/yr`, ≤24 nodes):** Multi-tenant quotas/rate limits/CSV chargeback, revocable tenant keys, Enterprise RFC 5280 MITM TLS CA + dry-run + SIEM DLP alerting, SIEM TLS + S3/GCS WORM + signed Evidence Packs, automated hot/cold tiering & GC, Terraform modules & K8s Agent Sandbox CRD, SLA, and offline Ed25519 `KELSON-LIC-V1` air-gap kits.

---

## Workspace Crate Layout

| Path | Responsibility |
|---|---|
| `crates/kelson-core` | Strong IDs, `FenceToken`, `SubtreePolicy`, `ObjectStore` (Memory, LocalFs, S3, GCS ADC, `CachedObjectStore`), zstd + BLAKE3 `CasStore` |
| `crates/kelson-api-types` | Shared REST & OpenAPI 3.1 DTOs (`utoipa`) |
| `crates/kelson-client` | Typed async Rust client SDK |
| `crates/kelson-block` | `TieredVolumeManifest` 64 KiB CoW chunk engine: dual thin volumes (16 GiB Source / 32 GiB Scratch), range-indexed zstd segments, O(1) fork, compaction, GC |
| `crates/kelson-fs` | Commit DAG, `ChunkMapExt4Reader` (Zero-VM 100 MiB+ read), `ext4_fast_diff` + `InodePathCache`, `HeadStore` (`PostgresHeadStore` with `rustls`), 3-way merge |
| `crates/kelson-tx` | Single-node SQLite WAL data-first session commits, `fork_session(asOf)`, immutable checkpoint registry, BLAKE3 audit chain, `AuditSink` hook |
| `crates/kelson-compute` | `FirecrackerTieredEngine` (dual `ublk` + `CLOCK_REALTIME` sync + GCS Spot checkpoint/resume), Zero-TAP `AF_VSOCK` `EgressProxy` + 64 KiB streaming DLP + RFC 5280 MITM CA, Docker (CDI GPU Phase 1) & Local backends |
| `crates/kelson-guest-agent` | Minimal guest PID 1 (`/sbin/kelson-init`, `AF_VSOCK`): `CLOCK_REALTIME` sync, dual Source/Scratch mount, `FIFREEZE`/`FITHAW`, `setsid` straggler reaping (`0 EBUSY`), vsock `ExecStream` & `VsockEgressBridge` |
| `crates/kelson-ublkd` | Persistent multi-slot demand-paged `ublk` daemon (`libublk 0.5`, 64 KiB CoW chunks, shared RAM/NVMe cache, `BLKFLSBUF` isolation, H1 flush / H2 CoW commit) |
| `crates/kelson-server` | `kelson` CLI (`run`/`fork`/`diff`/`apply`/`rollback`/`receipt`/`up`/`demo`/`ws`/`exec`/`mcp`/`shell`), Ed25519+BLAKE3 `ReceiptStore`, Axum REST + `/sandboxes` compat + Git Smart HTTP + Preview Proxy + VT100 UI, MCP 2026 (4-tool default + 34 legacy), `kelson-bench` |
| `sdks/harbor` | `kelson-harbor` drop-in Harbor / Terminal-Bench / SWE-bench `BaseEnvironment` with signed receipts |
| `sdks/{python,typescript,go}` | Zero-dependency Python, TypeScript, and Go SDKs + 2026 agent framework adapters |
| `packages/pi-durable-env` | Optional TypeScript `ExecutionEnv` adapter (`KelsonSseWatcher`, 30/30 PASS live PG17 + S3) |

## Further Reading

- [`docs/kvm_benchmark_report.md`](docs/kvm_benchmark_report.md) — Full Kelson GCP Nested-KVM + Real GCS E1–E6 report & honest Docker comparison
- [`docs/kvm_benchmark_results.json`](docs/kvm_benchmark_results.json) — Raw verbatim E1–E6 & Honest Docker JSON measurements
- [`docs/architecture.md`](docs/architecture.md) · [`docs/openapi.json`](docs/openapi.json) · [`docs/live_verify_results.md`](docs/live_verify_results.md)
- [`COMMERCIAL.md`](COMMERCIAL.md) · [`TRADEMARKS.md`](TRADEMARKS.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

## License

First-party code is dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) at your option.

Run `python3 scripts/audit_licenses.py --self-test && python3 scripts/audit_licenses.py` to verify **`0 GPL / 0 AGPL / 0 SSPL / 0 BUSL`**. Transitive weak file-level copyleft dependencies are disclosed transparently: **`bitmaps 3.2.1`** (`MPL-2.0+`, via `libublk 0.5.1`) and **`option-ext 0.2.0`** (`MPL-2.0`) in Rust, and **`lightningcss 1.33.0`** (`MPL-2.0`, 12 platform packages) in `packages/pi-durable-env` dev/test tooling.
