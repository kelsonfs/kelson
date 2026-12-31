# Changelog

All notable changes to Kelson are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

Initial open-source release of **Kelson** (`MIT OR Apache-2.0`, zero GPL/AGPL/SSPL/BUSL dependencies).

### Added

- **Dual-Volume CoW `ublk` + PruneFS Engine (`kelson-block`, `kelson-ublkd`, `kelson-guest-agent`, `kelson-compute`, `kelson-bench`):**
  - Thin-provisioned 16 GiB Source (`/dev/vdb`) + 32 GiB PruneFS Scratch (`/dev/vdc`) volumes backed by 64 KiB zstd-1 range-indexed CoW segments over Local FS, S3-compatible, or GCS ADC object stores.
  - Zero `mke2fs` resynthesis on cold attach, `CLOCK_REALTIME` sync on snapshot restore, `setsid` straggler reaping (`0 EBUSY`), `FIFREEZE`/`FITHAW` quiescing, and 2-node GCS Spot RAM checkpoint/resume verified end-to-end in `kelson-bench` (E1–E6).
- **Zero-VM State Inspection (`kelson-fs`):**
  - `ChunkMapExt4Reader` for streaming 100 MiB+ file reads directly from CoW chunk maps.
  - `ext4_fast_diff` with `InodePathCache` for sub-10 ms warm unified diffs with zero VM boot.
  - `PostgresHeadStore` (pure-Rust `rustls` TLS) and 3-way line-level merge.
- **Zero-TAP `AF_VSOCK` Egress Proxy & Streaming DLP (`kelson-compute`):**
  - Guest VMs expose `lo` only (`ip -o addr`).
  - Host-edge pure-Rust RFC 5280 ECDSA P-256 MITM CA, ephemeral `--secret ENV@host` placeholder swapping, and bounded-memory 64 KiB streaming split-boundary DLP (`+372 KiB` RSS during a 20 MiB HTTPS POST; `403` / `0 B` leaked).
- **Verifiable Execution Receipts (`kelson-server`):**
  - Offline-verifiable Ed25519 + BLAKE3 `kelson-exec-receipt/v1` receipts (`kelson receipt list` / `verify`).
- **Zero-Ceremony CLI, Server & MCP 2026 (`kelson-server`):**
  - Core CLI verbs: `run`, `fork -n N`, `diff`, `apply`, `rollback`, `receipt`, plus `up`, `status`, `down`, `doctor`, `demo`, `shell`, `ws`, `exec`, and `mcp`.
  - Default 4-tool Code-Mode MCP surface (~650 tokens: `sandbox_exec`, `workspace_branch`, `workspace_diff`, `workspace_policy`) across 11 coding clients, plus `--mcp-profile legacy` (34 tools).
  - Axum REST API with OpenAPI 3.1 (`docs/openapi.json`), opt-in REST JSON `/sandboxes` compatibility (`--e2b-compat`), Git Smart HTTP, Preview Proxy, and embedded VT100 Web Console.
  - Single-node `local`, `docker` (with `--internal` egress filtering and NVIDIA CDI GPU burst), and `firecracker-ublk` compute backends.
- **RL/Eval Runner, SDKs & Framework Adapters:**
  - `kelson-harbor` (`sdks/harbor`): drop-in Harbor / Terminal-Bench / SWE-bench `BaseEnvironment` with signed execution receipts.
  - Zero-dependency SDKs: `kelson-sdk` (Python sync + async + 5 framework adapters), `@kelsonfs/sdk` (TypeScript + `/ai` + `/mastra`), `github.com/kelsonfs/kelson/sdks/go`, and `kelson-client` (Rust).
  - `@kelsonfs/pi-durable-env`: optional TypeScript `ExecutionEnv` adapter with `KelsonSseWatcher`.
- **Distribution & Supply Chain:**
  - Release binaries for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`), multi-arch Docker image (`ghcr.io/kelsonfs/kelson`), POSIX/PowerShell installers, `@kelsonfs/cli` npm launcher, SPDX 2.3 SBOM, `SHA256SUMS.txt`, and SLSA provenance attestations.
  - Automated license audit (`scripts/audit_licenses.py`) and open-core boundary guard (`scripts/check_oss_boundary.py`).
  - Transparent disclosure of weak file-level copyleft transitive deps: `bitmaps 3.2.1` (`MPL-2.0+`), `option-ext 0.2.0` (`MPL-2.0`), and dev/test `lightningcss 1.33.0` (`MPL-2.0`).

### Notes

- In `v0.1.0`, the dual-volume `FirecrackerTieredEngine` / Zero-VM `ChunkMapExt4Reader` / `ext4_fast_diff` / 2-node GCS RAM checkpoint pipeline is complete and benchmarked in the engine crates and `kelson-bench`, while `kelson serve` wires the single-volume `FirecrackerComputeBackend` / `DockerSandboxBackend` / `LocalSandboxBackend` with the CAS `WorkspaceStore`. See [docs/architecture.md](docs/architecture.md) for details.
