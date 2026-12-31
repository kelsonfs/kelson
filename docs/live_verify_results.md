# Live Verification Results (`./scripts/verify_live.sh`)

- **Date (UTC)**: 2026-12-26
- **Host**: Linux `6.18.65` · `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz` (4 vCPU) · `/dev/kvm: false`
- **Services**: Docker `rustfs/rustfs:latest` (S3 on `127.0.0.1:19000`), `postgres:17-alpine` (`127.0.0.1:15432`), `alpine:3.21` sandbox image
- **Command**: `bash -o pipefail -c './scripts/verify_live.sh'` → **exit 0**

## Live Infrastructure Integration (`crates/kelson-server/tests/live_infra.rs`)

| Suite | Metric | Measured Result | Notes |
|---|---|---|---|
| **Live PG17 + RustFS S3** | Axum HTTP E2E | **PASS** | 8 concurrent HTTP writes + `flushDir` + `/compute/exec` (zero Tokio panic) |
| **Live Docker (`alpine:3.21`)** | Attach P50 · H1 P50 · H2 P50 | **797.5 ms · 1.31 ms · 1.48 ms** | `--network none`, Bash `sed -i` rollback + Divergent Checkpoint Isolation resume verified |
| **Live PostgreSQL 17** | `WorkspaceStore` 8-thread Head CAS P50 / P99 | **32.50 ms / 179.50 ms** | 160 serialized commits, 685 CAS retries, 0 lost writes |
| **Live RustFS S3 (Cached)** | Write P50 / P99 (block + compaction) | **213.21 ms / 497.83 ms** | 14 compactions, `ram_hits=63`, `exists_hits=0`, GC deleted 26 packs |
| **Live RustFS S3 (16-way)** | 100× concurrent O(1) forks | **1,015.74 ms (10.16 ms/fork)** | 200 real S3 PUTs, 0 pack copies |
| **Live RustFS S3** | Zero-VM read N=20 (cold P50/max · cached P50/max) | **7.70 / 14.08 ms · 0.095 / 0.187 ms** | Direct S3 GET vs `CachedObjectStore` (**81.1×** P50 speedup) |

## Python SDK & Optional TypeScript Adapter Suites

| Suite | Result | Duration | Notes |
|---|---:|---:|---|
| `sdks/python/tests/test_sdk_e2e.py` | **6/6 PASS** | **2.480 s** | Zero-VM ops + `rg`-exact grep, warm lease + offline invalidation, Bash rollback + 428 GPU gate, `fork_many` + 3-way merge, SSE watch, `commit=False` warm-lease isolation + `KelsonApiError` |
| `packages/pi-durable-env` `test/conformance.test.ts` | **24/24 PASS** | **11.20 s** | Official `@earendil-works/pi-durable/testing` (`v1.12.0`) against live PG17 + RustFS S3 (`kvm=false`, `compute_backend=local`, `warm_lease_ms=10000`) |
| `packages/pi-durable-env` `test/durable_integration.test.ts` | **6/6 PASS** | **3.67 s** | `flushFile`/`flushDir`, zero-VM invariant, time-travel branch fork, custom `create({ branch })`, SSE native watch (`watchPollMs: 60_000` on watcher), warm lease reuse/invalidation/eviction |
| **TS Adapter Total (`vitest run`)** | **30/30 PASS** | **15.51 s** | Live PG17 + RustFS S3 (earlier GCP nested-KVM Phase 5 run recorded 29/29 in `8.38 s` prior to adding the custom-branch test) |

## Workspace Regression Checks (Same Run)

- `kelson-block`: 5/5 passed
- `kelson-compute`: 1/1 passed (`consistency`)
- `kelson-core`: 10/10 passed (incl. immutable-key cache boundary, disk cache eviction, corrupt cache auto-eviction, `validate_identifier`, UTF-8 short IDs, CAS error propagation)
- `kelson-fs`: 3/3 unit + 6/6 `fs_ext4` passed (incl. 400 small-file inodes, `0o600` mode round-trip, nested `lost+found`)
- `kelson-guest-agent`: 1/1 passed
- `kelson-server`: 1/1 unit + 6/6 `chaos_and_http` passed (incl. `regression_phase3_http_warm_lease_noop_mcp_and_s3_creds`)
- `kelson-tx`: 2/2 passed (incl. actor tampering & delimiter collision audit-chain checks)
- `kelson-ublkd`: 1/1 passed
