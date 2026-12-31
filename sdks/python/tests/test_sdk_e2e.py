"""End-to-end tests for the zero-dependency Python SDK against live `kelson serve`."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from kelson import KelsonClient, KelsonApiError


def _find_kelson_binary() -> str:
    env_bin = os.environ.get("KELSON_BIN")
    if env_bin:
        return env_bin
    repo_root = Path(__file__).resolve().parents[3]
    for candidate in (
        repo_root / "target" / "debug" / "kelson",
        repo_root / "target" / "release" / "kelson",
    ):
        if candidate.exists():
            return str(candidate)
    raise FileNotFoundError(
        "Could not locate `kelson` binary; run `cargo build -p kelson-server --bin kelson` or set KELSON_BIN."
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestPythonSdkE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.kelson_bin = _find_kelson_binary()
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="kelson-py-sdk-test-")
        cls.port = _free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.proc = subprocess.Popen(
            [
                cls.kelson_bin,
                "--data-dir",
                cls.tmpdir.name,
                "serve",
                "--addr",
                f"127.0.0.1:{cls.port}",
                "--warm-lease-ms",
                "5000",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        cls.client = KelsonClient(cls.base_url, timeout=15.0)
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                stderr = cls.proc.stderr.read() if cls.proc.stderr else ""
                raise RuntimeError(f"kelson serve exited early ({cls.proc.returncode}): {stderr}")
            try:
                health = cls.client.health()
                if health.get("status") == "ok":
                    return
            except Exception:
                time.sleep(0.05)
        raise TimeoutError("Timed out waiting for kelson serve /health")

    @classmethod
    def tearDownClass(cls) -> None:
        proc = getattr(cls, "proc", None)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait(timeout=5)
            # Verify graceful SIGTERM shutdown returned exit code 0.
            if rc != 0:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise AssertionError(f"Expected SIGTERM exit code 0, got {rc}: {stderr}")
        tmpdir = getattr(cls, "tmpdir", None)
        if tmpdir is not None:
            tmpdir.cleanup()

    def test_01_zero_vm_ops_and_rg_exact_grep(self) -> None:
        ws = self.client.create_workspace()
        w1 = ws.write("src/app.py", "def greet():\n    return 'Needle'\n", message="init")
        self.assertEqual(ws.read("src/app.py"), "def greet():\n    return 'Needle'\n")
        self.assertIn("src/app.py", ws.list(dir="src"))

        exact_hits = ws.grep("Needle")
        lower_hits = ws.grep("needle")
        insensitive_hits = ws.grep("needle", case_insensitive=True)
        self.assertEqual(len(exact_hits), 1)
        self.assertEqual(len(lower_hits), 0)
        self.assertEqual(len(insensitive_hits), 1)

        w2 = ws.write("src/app.py", "def greet():\n    return 'Updated'\n", message="update")
        diff_text = ws.diff(w1["commit"], w2["commit"])
        self.assertIn("-    return 'Needle'", diff_text)
        self.assertIn("+    return 'Updated'", diff_text)

    def test_02_warm_lease_and_offline_invalidation(self) -> None:
        ws = self.client.create_workspace()
        ws.write("data.txt", "alpha\n")

        r1 = ws.exec("cat data.txt")
        self.assertTrue(r1.ok, msg=r1.stderr)
        self.assertEqual(r1.stdout.strip(), "alpha")
        self.assertFalse(r1.warm_lease_hit)

        r2 = ws.exec("cat data.txt")
        self.assertTrue(r2.ok, msg=r2.stderr)
        self.assertEqual(r2.stdout.strip(), "alpha")
        self.assertTrue(r2.warm_lease_hit)
        self.assertEqual(r2.attach_ms, 0.0)

        leases = self.client.list_leases()
        matching = [
            item for item in leases.get("leases", []) if item.get("workspace_id") == ws.workspace_id
        ]
        self.assertEqual(len(matching), 1)

        # Offline write must invalidate the warm lease so compute sees fresh state.
        ws.write("data.txt", "beta\n")
        r3 = ws.exec("cat data.txt")
        self.assertTrue(r3.ok, msg=r3.stderr)
        self.assertEqual(r3.stdout.strip(), "beta")
        self.assertFalse(r3.warm_lease_hit)

        evicted = self.client.evict_lease(ws.workspace_id, ws.branch)
        self.assertGreaterEqual(evicted, 1)

    def test_03_bash_staged_rollback_and_gpu_approval_gate(self) -> None:
        ws = self.client.create_workspace()
        ws.write("app.txt", "v1\n")

        staged = ws.run_staged("sed 's/v1/MUTATED/' app.txt > app.txt.tmp && mv app.txt.tmp app.txt", commit=False)
        self.assertGreaterEqual(staged["staged_changes"], 1)
        self.assertIn("MUTATED", staged["unified_diff"])
        self.assertEqual(ws.read("app.txt"), "v1\n")

        with self.assertRaises(KelsonApiError) as ctx:
            ws.run_staged("nvidia-smi", gpu_type="L40S", approved=False)
        self.assertEqual(ctx.exception.status_code, 428)

    def test_04_fork_many_and_three_way_merge(self) -> None:
        ws = self.client.create_workspace()
        base_commit = ws.write("base.txt", "base\n")["commit"]
        forks = ws.fork_many(10, prefix="trial", as_of=base_commit, mode="branch", max_workers=8)
        self.assertEqual(len(forks), 10)
        self.assertEqual([f.branch for f in forks], [f"trial-{i}" for i in range(10)])

        winner = forks[7]
        winner.write("winner.txt", "passed\n")
        ws.write("main_note.txt", "kept\n")

        merged = ws.merge(base=base_commit, theirs=winner.branch)
        self.assertTrue(merged["clean"])
        self.assertEqual(ws.read("winner.txt"), "passed\n")
        self.assertEqual(ws.read("main_note.txt"), "kept\n")

    def test_05_sse_watch_stream(self) -> None:
        ws = self.client.create_workspace()
        ws.write("watch.txt", "start\n")

        events = []
        ready_ev = threading.Event()
        err_box: list[BaseException] = []

        def _consume() -> None:
            try:
                for ev in ws.watch(timeout=10.0):
                    events.append(ev)
                    if ev.event == "ready":
                        ready_ev.set()
                    if ev.event == "change":
                        break
            except BaseException as exc:  # pragma: no cover - surfaced in assertion
                err_box.append(exc)

        t = threading.Thread(target=_consume, daemon=True)
        t.start()
        self.assertTrue(ready_ev.wait(timeout=5.0), "SSE watch did not emit ready event")
        committed = ws.write("watch.txt", "updated\n")["commit"]
        t.join(timeout=5.0)
        self.assertFalse(t.is_alive(), "SSE watch thread did not receive change event")
        self.assertEqual(err_box, [])
        self.assertGreaterEqual(len(events), 2)
        self.assertEqual(events[0].event, "ready")
        self.assertEqual(events[-1].event, "change")
        self.assertEqual(events[-1].head, committed)

    def test_06_commit_false_warm_lease_isolation_and_api_errors(self) -> None:
        ws = self.client.create_workspace()
        r1 = ws.exec("printf secret > uncommitted.txt", commit=False, warm_lease_ms=10000)
        self.assertTrue(r1.ok, msg=r1.stderr)
        self.assertIsNone(r1.committed_version)

        # Next exec must NOT reuse the uncommitted attachment or see uncommitted.txt.
        r2 = ws.exec("test ! -e uncommitted.txt", commit=False, warm_lease_ms=10000)
        self.assertTrue(r2.ok, msg=r2.stderr)
        self.assertFalse(r2.warm_lease_hit)

        # Missing file raises structured KelsonApiError (404).
        with self.assertRaises(KelsonApiError) as ctx_404:
            ws.read("does-not-exist.txt")
        self.assertEqual(ctx_404.exception.status_code, 404)

        # Invalid workspace identifier is rejected client-side before sending a request.
        with self.assertRaises(ValueError):
            self.client.workspace("../evil")


if __name__ == "__main__":
    unittest.main()
