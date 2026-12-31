# AttachBench v0.1

**AttachBench** is a reproducible, zero-dependency benchmark harness comparing **Kelson versioned workspaces** against persistent container sandboxes.

> **Honest Benchmarks Rule**: AttachBench never hardcodes or fabricates third-party numbers; every reported figure is measured live by the runnable drivers (`kelson-local`, `kelson-docker`, `kelson-remote`, `docker-baseline`).

## Standardized Workloads

| ID | Workload | What It Measures |
|---|---|---|
| **W1** | **Offline State Ops (50 files)** | `read` P50/P99, `write` P50/P99, `grep` P50/P99, `zero_vm_offline_ops`, and strict `ripgrep`-compatible case sensitivity (`rg_exact_case_sensitive`) |
| **W2** | **Parallel Fork Fanout** | Wall time and ms/fork for `N` concurrent workspace forks (`o1_cow_fork` vs `cp -a` copy) |
| **W3** | **Compute Attach, Warm Lease & Rollback** | Both `kelson-*` and `docker-baseline` operate on a 50-file workspace (plus `app.txt` for `kelson-*` rollback checks). Reports both **`cold_exec_e2e`** (primary apples-to-apples column) and **`cold_attach`** (`n/a` for `docker-baseline`), warm repeat exec (`warm_lease_hit == true`, `attach_ms == 0` using `commit=True`), H1/H2 handoff latency on mutating exec, and native Bash side-effect rollback (`sed -i` discarded) |
| **W4** | **Burst Compute Session *(model)*** | 25 workspace ops + 3 spaced short shell commands across a modeled 600 s session window. For `kelson-*`, `compute_active_seconds` is modeled as `sum(attach + exec) + 3 * warm_lease_ms` (assuming each spaced command pays an idle warm-lease tail), compared against a persistent 600 s container |
| **W5** | **KVM Crash Consistency *(hardware suite)*** | Live Firecracker `v1.19.0` + `ublk_drv`: verifies `cache_type: "Writeback"` triggers `FLUSH` barriers and passes `e2fsck -fn` + `ext4-view` after H1, whereas default `Unsafe` drops files (`flushes=0`). Run via [`scripts/verify_kvm_gcp.sh`](../../scripts/verify_kvm_gcp.sh) (see [`docs/kvm_benchmark_report.md`](../../docs/kvm_benchmark_report.md)). |

## Reproduce in One Command

### Local (`kelson-local`, `kelson-docker`, and `docker-baseline`)

```bash
cargo build --release -p kelson-server --bin kelson
python3 benchmarks/attachbench/attachbench.py \
  --kelson-bin target/release/kelson \
  --drivers kelson-local,kelson-docker,docker-baseline \
  --iterations 10 \
  --forks 50 \
  --json benchmarks/attachbench/sample_local_results.json
```

### Remote Firecracker KVM Node (`kelson-remote`)

```bash
python3 benchmarks/attachbench/attachbench.py \
  --drivers kelson-remote \
  --kelson-url http://<your-kvm-host>:8080 \
  --iterations 20 \
  --forks 50
```

### Sample Output

See [`sample_local_results.json`](sample_local_results.json) for an untouched local run captured on a non-KVM machine (`kvm_available: false`). For bare-metal/nested-KVM Firecracker `v1.19.0` + `ublk_drv` Phase 1–5 raw numbers, see [`docs/kvm_benchmark_report.md`](../../docs/kvm_benchmark_report.md) and [`docs/kvm_benchmark_results.json`](../../docs/kvm_benchmark_results.json).
