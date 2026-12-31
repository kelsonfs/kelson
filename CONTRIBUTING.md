# Contributing to Kelson

Thank you for contributing to Kelson! This guide covers local setup, repository layout, verification gates, and licensing rules.

## Prerequisites

- **Rust** (stable toolchain with `rustfmt` and `clippy`)
- **e2fsprogs** (`mke2fs`, `e2fsck`) on Linux/macOS for offline ext4 synthesis tests
- **Python 3.12+**, **Go 1.26+** (CI uses Go 1.27), and **Node.js 22+** for SDK and adapter tests
- **Docker** (optional) for container backend, PostgreSQL 17, and RustFS S3 integration tests

When working in environments with a shared Cargo cache, set `CARGO_HOME` accordingly.

## Repository Layout

- `crates/kelson-core` — shared identifiers, validation, errors, subtree policies, `ObjectStore` (`Memory` / `LocalFs` / `S3` / `GCS` ADC / `CachedObjectStore`), and zstd + BLAKE3 `CasStore`
- `crates/kelson-api-types` — OpenAPI/HTTP DTOs shared by server and Rust client
- `crates/kelson-block` — dual thin copy-on-write block volume engine (`TieredVolumeManifest`, 64 KiB chunks, range-indexed zstd segments, O(1) forks, compaction, and grace-period GC)
- `crates/kelson-fs` — versioned workspace trees, `ChunkMapExt4Reader`, `ext4_fast_diff`, 3-way merge, grep, diff, deterministic ext4 synthesis
- `crates/kelson-tx` — session transcripts, joint atomic commits, and tamper-evident audit chain
- `crates/kelson-compute` — compute backend traits (`local`, `docker`, `firecracker-ublk`), egress proxy, staging
- `crates/kelson-ublkd` — Linux `ublk` userspace block server with per-slot COW overlays
- `crates/kelson-guest-agent` — minimal PID 1 / vsock guest agent for Firecracker microVMs
- `crates/kelson-client` — Rust async HTTP/SSE client library
- `crates/kelson-server` — `kelson` CLI, Axum REST API, embedded Web Console (`src/ui.html`), official MCP server, `kelson-bench`, and `kelson-kvm-bench`
- `sdks/harbor` — `kelson-harbor` Harbor / Terminal-Bench / SWE-bench `BaseEnvironment` adapter
- `sdks/python`, `sdks/typescript`, `sdks/go` — language SDKs and agent framework adapters
- `packages/pi-durable-env` — TypeScript durable execution environment adapter and conformance suite

## Development Workflow

1. Format and lint:
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   ```
2. Run Rust tests:
   ```bash
   cargo test --workspace
   ```
3. Build `kelson` and verify OpenAPI spec consistency:
   ```bash
   cargo build -p kelson-server --bin kelson
   diff -u docs/openapi.json <(target/debug/kelson openapi)
   ```
   If you intentionally change HTTP routes or DTOs in `kelson-api-types` / `http.rs`, regenerate `docs/openapi.json`:
   ```bash
   target/debug/kelson openapi --output docs/openapi.json
   ```
4. Run SDK and adapter suites:
   ```bash
   PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -v
   (cd sdks/harbor && pytest -q)
   (cd sdks/go && go vet ./... && go test -v ./...)
   ./packages/pi-durable-env/node_modules/.bin/tsc -p sdks/typescript/tsconfig.json
   node --test sdks/typescript/test/sdk.test.mjs sdks/typescript/test/unit_r2.test.mjs sdks/typescript/test/unit_w2.test.mjs
   (cd packages/pi-durable-env && npm run typecheck && npm run build && npm test)
   ```
5. Check shell and launcher scripts:
   ```bash
   sh -n scripts/install.sh
   bash -n scripts/verify_live.sh scripts/verify_kvm_gcp.sh scripts/bench_gcp_kvm.sh
   node --check packaging/npm/kelson-cli/bin/kelson.js
   ```
6. Full live infrastructure suite (starts temporary RustFS S3 + PostgreSQL 17 containers and cleans them up on exit):
   ```bash
   bash scripts/verify_live.sh
   ```

## License Policy

All first-party code in Kelson is dual-licensed under **`MIT OR Apache-2.0`**. Contributions must be compatible with these terms and must not introduce GPL, AGPL, SSPL, or BUSL dependencies. Run the license audit before opening a PR:

```bash
python3 scripts/audit_licenses.py --self-test
python3 scripts/audit_licenses.py
```

### Developer Certificate of Origin (DCO) & Contribution License

By submitting a pull request or patch to this repository, you certify that you agree to the [Developer Certificate of Origin (DCO) 1.1](https://developercertificate.org/). Sign off each commit using `git commit -s`:

```text
Signed-off-by: Your Name <you@example.com>
```

Consistent with **Apache License 2.0, Section 5 (Submission of Contributions)** (*inbound = outbound*), any contribution intentionally submitted for inclusion in Kelson is licensed under the same **`MIT OR Apache-2.0`** dual license as the project, without any additional terms or conditions.

Trademark rights are separate from code licensing and are governed by [`TRADEMARKS.md`](TRADEMARKS.md).

## Open-Core Boundary Guideline

Kelson maintains a strict separation between the open-source single-node core and the proprietary multi-node control plane (`kelson-enterprise`). Before opening a feature PR, review [`COMMERCIAL.md`](COMMERCIAL.md):

- **Welcome in OSS `kelson`**: single-node core engines, storage/compute backends, SDKs, MCP and framework adapters, Web Console, single-node packaging (`Dockerfile`, Compose, systemd), documentation, bug fixes, security hardening, and clean, minimal extension traits.
- **Exclusive to `kelson-enterprise`**: multi-node scheduling and affinity routing, spot preemption evacuation, distributed HA PostgreSQL `kelson-tx` / cross-node cache sync / automated tiering, transparent egress secret injection, multi-tenant RBAC/OIDC/SAML/quotas/chargeback, SIEM/WORM compliance archiving and visual audit replay console, multi-node HA Helm charts, Kubernetes Agent Sandbox CRDs, and air-gapped offline kits.

CI enforces this boundary automatically via `scripts/check_oss_boundary.py`. Run it locally before submitting a PR:

```bash
python3 scripts/check_oss_boundary.py
```

## Pull Request Checklist

- Include focused regression tests for bug fixes or security hardening.
- Sign off commits with DCO (`git commit -s`) and ensure contributions comply with `MIT OR Apache-2.0` (Apache-2.0 §5 inbound = outbound).
- Keep `docs/openapi.json` synchronized with server route definitions.
- Do not overwrite historical benchmark files in `docs/kvm_benchmark_results*.json` unless running an approved benchmark refresh.
- Ensure CI passes formatting, clippy, Rust, SDK, license, OSS boundary, and syntax checks.
