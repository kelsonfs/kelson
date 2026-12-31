#!/usr/bin/env python3
"""Minimal AI Coding Agent loop using the zero-dependency Kelson Python SDK.

Run against an existing server:
    PYTHONPATH=sdks/python python3 examples/python_quickstart.py --url http://127.0.0.1:8080

Or spawn an ephemeral local `kelson serve` automatically:
    PYTHONPATH=sdks/python python3 examples/python_quickstart.py --spawn
"""

from __future__ import annotations

import argparse
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from kelson import KelsonClient


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_kelson(explicit: str | None) -> str:
    if explicit:
        return explicit
    root = Path(__file__).resolve().parents[1]
    for candidate in (root / "target" / "release" / "kelson", root / "target" / "debug" / "kelson"):
        if candidate.exists():
            return str(candidate)
    return "kelson"


def run_demo(base_url: str, api_key: str | None = None) -> None:
    client = KelsonClient(base_url, api_key=api_key)
    h = client.health()
    backend = h.get("compute_backend") or "redacted"
    print(f"Connected to {base_url} -> status={h.get('status')} backend={backend} auth={h.get('auth_enabled')}")

    # 1. Create a versioned workspace (zero VM started).
    ws = client.create_workspace()
    ws.write("src/calc.py", "def add(a, b):\n    return a - b  # intentional bug\n")
    ws.write("tests/test_calc.py", "from src.calc import add\nassert add(2, 3) == 5\n")
    base_rev = ws.head()["head"]
    print(f"[zero-vm] Created workspace {ws.workspace_id} at {base_rev[:12]}")

    # 2. Agent searches & reads code with zero VM and zero compute spend.
    hits = ws.grep("intentional bug")
    print(f"[zero-vm] Case-sensitive grep hits: {len(hits)}")

    # 3. Preview a risky shell mutation with Bash side-effect rollback (discard staged diff).
    preview = ws.run_staged("sed 's/a - b/BROKEN/' src/calc.py > src/calc.py.tmp && mv src/calc.py.tmp src/calc.py", commit=False)
    assert "BROKEN" not in ws.read("src/calc.py")
    print(f"[rollback] Discarded {preview['staged_changes']} staged Bash change(s); state untouched")

    # 4. Fork 8 parallel candidate branches in O(1) without copying files or booting VMs.
    branches = ws.fork_many(8, prefix="candidate", as_of=base_rev, mode="branch")
    winner = branches[3]
    winner.write("src/calc.py", "def add(a, b):\n    return a + b\n")
    print(f"[fork] Spawned {len(branches)} branches; patching {winner.branch}")

    # 5. Attach on-demand compute only when executing tests; second call hits the warm lease.
    r1 = winner.exec("python3 -m tests.test_calc", image="python:3.12-slim")
    r2 = winner.exec("echo tests-verified", image="python:3.12-slim")
    assert r1.ok and r2.ok
    print(
        f"[compute] Cold exec: attach={r1.attach_ms:.2f} ms (warm={r1.warm_lease_hit}) | "
        f"Repeat exec: attach={r2.attach_ms:.2f} ms (warm={r2.warm_lease_hit})"
    )

    # 6. Merge the winning branch back into main cleanly.
    merged = ws.merge(base=base_rev, theirs=winner.branch)
    assert merged["clean"]
    print(f"[merge] Merged {winner.branch} -> main at {merged['commit'][:12]}")


def main() -> int:
    import os

    parser = argparse.ArgumentParser(description="Kelson Python Quickstart")
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="Running kelson serve URL")
    parser.add_argument("--api-key", default=os.environ.get("KELSON_API_KEY"), help="Bearer API key (or KELSON_API_KEY env)")
    parser.add_argument("--spawn", action="store_true", help="Spawn a temporary local kelson serve")
    parser.add_argument("--kelson-bin", default=None, help="Path to kelson binary when using --spawn")
    args = parser.parse_args()

    if not args.spawn:
        run_demo(args.url, api_key=args.api_key)
        return 0

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    kelson_bin = _find_kelson(args.kelson_bin)
    with tempfile.TemporaryDirectory(prefix="kelson-quickstart-") as tmpdir:
        proc = subprocess.Popen(
            [kelson_bin, "--data-dir", tmpdir, "serve", "--addr", f"127.0.0.1:{port}", "--warm-lease-ms", "10000"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            client = KelsonClient(url, timeout=10.0, api_key=args.api_key)
            deadline = time.monotonic() + 15.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read() if proc.stderr else "kelson serve failed")
                try:
                    if client.health().get("status") == "ok":
                        ready = True
                        break
                except Exception:
                    time.sleep(0.05)
            if not ready:
                raise TimeoutError(f"Timed out waiting for kelson serve /health at {url}")
            run_demo(url, api_key=args.api_key)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
