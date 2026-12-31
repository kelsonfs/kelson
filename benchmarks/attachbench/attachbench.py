#!/usr/bin/env python3
"""AttachBench v0.1 — Reproducible benchmark harness for Agent Workspace & Sandboxes.

Standardized workloads:
- W1: State read / write / case-sensitive grep (50-file workspace; zero-VM vs container-exec)
- W2: Parallel fork fanout (O(1) CoW branch fork vs directory copy)
- W3: Cold attach vs warm lease/exec, H1/H2 handoff, and native Bash rollback check
- W4: Burst compute turn model (600 s session window, 25 workspace ops + 3 short shell commands)

Usage:
    python3 benchmarks/attachbench/attachbench.py \
      --kelson-bin target/release/kelson \
      --drivers kelson-local,kelson-docker,docker-baseline \
      --iterations 10 --forks 50 \
      --json benchmarks/attachbench/sample_local_results.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdks" / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapters import BenchConfig, run_driver  # noqa: E402


def _cmd_out(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return "unknown"


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or "unknown"


def collect_host_metadata() -> dict[str, Any]:
    return {
        "platform": platform.platform(),
        "kernel": platform.release(),
        "cpu": _cpu_model(),
        "vcpus": os.cpu_count() or 0,
        "kvm_available": Path("/dev/kvm").exists(),
        "docker_version": _cmd_out(["docker", "--version"]),
        "git_sha": _cmd_out(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"]),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "attachbench_version": "0.1.0",
    }


def _find_kelson_bin(explicit: str | None) -> str:
    if explicit:
        return explicit
    for candidate in (REPO_ROOT / "target" / "release" / "kelson", REPO_ROOT / "target" / "debug" / "kelson"):
        if candidate.exists():
            return str(candidate)
    return "kelson"


def _fmt_ms(block: dict[str, Any] | None) -> str:
    if not block:
        return "n/a"
    return f"{block['p50_ms']:.2f} / {block['p99_ms']:.2f} ms"


def print_markdown(report: dict[str, Any]) -> None:
    meta = report["host"]
    print("## AttachBench v0.1 Results")
    print()
    print(
        f"> Host: `{meta['kernel']}` · `{meta['cpu']}` ({meta['vcpus']} vCPU) · "
        f"`/dev/kvm`: `{meta['kvm_available']}` · git `{meta['git_sha']}`"
    )
    print()
    print(
        "| Driver | Zero-VM | W1 Read P50/P99 | W1 Write P50/P99 | W1 Grep P50/P99 | "
        "W2 Fork (ms/fork) | W3 Cold Exec E2E P50/P99 | W3 Cold Attach P50/P99 | W3 Warm E2E P50/P99 | Bash Rollback | W4 Active Compute (model) |"
    )
    print("|---|:---:|---:|---:|---:|---:|---:|---:|---:|:---:|---:|")
    for res in report["results"]:
        if res["status"] != "ok":
            print(f"| `{res['driver']}` | skipped | — | — | — | — | — | — | — | — | {res.get('reason', '')} |")
            continue
        w1 = res["w1_offline_state"]
        w2 = res["w2_fork_fanout"]
        w3 = res["w3_compute"]
        w4 = res["w4_cost_model_10min_turn"]
        zero_vm = "yes" if w1["zero_vm_offline_ops"] else "no"
        rollback = "yes" if w3["bash_rollback_native"] else "no"
        fork_label = f"{w2['total_ms']:.1f} ms ({w2['ms_per_fork']:.2f})"
        active_label = f"{w4['compute_active_seconds']:.1f} s / 600 s"
        print(
            f"| `{res['driver']}` | {zero_vm} | {_fmt_ms(w1['read'])} | {_fmt_ms(w1['write'])} | "
            f"{_fmt_ms(w1['grep'])} | {fork_label} | {_fmt_ms(w3['cold_exec_e2e'])} | "
            f"{_fmt_ms(w3['cold_attach'])} | {_fmt_ms(w3['warm_exec_e2e'])} | {rollback} | {active_label} |"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="AttachBench v0.1 harness")
    parser.add_argument(
        "--drivers",
        default="kelson-local,docker-baseline",
        help="Comma-separated drivers: kelson-local,kelson-docker,kelson-remote,docker-baseline",
    )
    parser.add_argument("--kelson-bin", default=None, help="Path to `kelson` binary")
    parser.add_argument("--kelson-url", default=None, help="URL for `kelson-remote` driver")
    parser.add_argument("--docker-image", default="alpine:3.21", help="Container image for docker drivers")
    parser.add_argument("--iterations", type=int, default=10, help="W3 cold/warm/handoff iterations")
    parser.add_argument("--forks", type=int, default=50, help="W2 parallel fork fanout count")
    parser.add_argument(
        "--max-workers",
        type=int,
        default=0,
        help="W2 parallel fork worker threads (0 = auto: min(16, max(4, 2 * vCPUs)))",
    )
    parser.add_argument("--timeout", type=float, default=60.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument("--json", default=None, help="Write raw JSON results to this path")
    args = parser.parse_args()

    cfg = BenchConfig(
        iterations=args.iterations,
        forks=args.forks,
        kelson_bin=_find_kelson_bin(args.kelson_bin),
        kelson_url=args.kelson_url,
        docker_image=args.docker_image,
        max_workers=args.max_workers,
        timeout=args.timeout,
    )
    drivers = [d.strip() for d in args.drivers.split(",") if d.strip()]
    results = [run_driver(name, cfg) for name in drivers]
    report = {"host": collect_host_metadata(), "config": vars(args), "results": results}

    print_markdown(report)
    if args.json:
        out_path = Path(args.json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nSaved raw JSON to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
