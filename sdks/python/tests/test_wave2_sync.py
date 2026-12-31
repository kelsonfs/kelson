"""Unit tests verifying Wave 2D sync & async Python SDK payloads (rollback, staged, GPU Phase 1)."""

from __future__ import annotations

import asyncio
import http.server
import json
import threading
import unittest
from typing import Any

from kelson import AsyncKelsonClient, KelsonClient


class _Recorded:
    def __init__(self, method: str, path: str, body: Any) -> None:
        self.method = method
        self.path = path
        self.body = body


class _MockServer:
    def __init__(self) -> None:
        self.records: list[_Recorded] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                parent.records.append(_Recorded(method=method, path=self.path, body=body))

                if method == "POST" and self.path == "/workspaces/ws-w2/rollback":
                    resp: dict[str, Any] = {
                        "workspace_id": "ws-w2",
                        "branch": (body or {}).get("branch", "main"),
                        "previous_head": (body or {}).get("expected_head") or "v2",
                        "new_head": (body or {})["target_commit"],
                    }
                elif method == "GET" and self.path == "/compute/staged/att-42":
                    resp = {
                        "changes": [{"path": "train.py", "kind": "modified"}],
                        "unified_diff": "--- a/train.py\n+++ b/train.py\n",
                    }
                elif method == "POST" and self.path == "/compute/staged/att-42/commit":
                    resp = {"commit": "c-staged-42", "changed_files": 1}
                elif method == "POST" and self.path == "/compute/staged/att-42/discard":
                    resp = {"discarded": True, "attachment_id": "att-42"}
                elif method == "POST" and self.path == "/compute/run":
                    resp = {
                        "attachment_id": "att-42",
                        "attach_ms": 15.0,
                        "exit_code": 0,
                        "stdout": "trained\n",
                        "stderr": "",
                        "staged_changes": 1,
                        "unified_diff": "--- a/train.py\n+++ b/train.py\n",
                        "committed_version": None,
                        "handoff_h1_ms": 2.0,
                        "handoff_h2_ms": None,
                        "scratch_warning": "scratch overflow skipped",
                    }
                elif method == "POST" and self.path == "/compute/exec":
                    resp = {
                        "status": "exited",
                        "exit_code": 0,
                        "chunks": [],
                        "duration_ms": 4.0,
                        "attach_ms": 1.0,
                        "warm_lease_hit": False,
                        "unified_diff": "--- a/x.py\n+++ b/x.py\n",
                        "scratch_warning": "scratch cap exceeded",
                    }
                elif method == "POST" and self.path == "/compute/processes":
                    resp = {
                        "proc_id": "proc-1",
                        "workspace_id": "ws-w2",
                        "branch": "main",
                        "attachment_id": "att-p1",
                        "command": "vllm serve",
                        "pid": 123,
                        "status": "running",
                        "exit_code": None,
                        "expose_ports": [8000],
                        "preview_urls": {},
                        "started_at": "2026-12-29T00:00:00Z",
                        "ended_at": None,
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return

                payload = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestWave2SyncPythonSdk(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_srv = _MockServer()

    def tearDown(self) -> None:
        self.mock_srv.close()

    def test_sync_rollback_staged_and_gpu_payloads(self) -> None:
        with KelsonClient(self.mock_srv.url, api_key="") as client:
            rb = client.rollback("ws-w2", "v1", branch="main", expected_head="v2")
            self.assertEqual(rb["previous_head"], "v2")
            self.assertEqual(rb["new_head"], "v1")

            ws = client.workspace("ws-w2", "main")
            rb_ws = ws.rollback("v0")
            self.assertEqual(rb_ws["new_head"], "v0")

            staged = ws.run_staged(
                "python3 train.py",
                commit=False,
                attachment_id="att-42",
                image="pytorch/pytorch:2.6.0-cuda12.6-cudnn9-runtime",
                network="egress_allowlist",
                allowed_hosts=["huggingface"],
                gpu_type="L40S",
                gpu_count=2,
                shm_size_mib=8192,
                cache_mounts=[{"host_path": "/models", "guest_path": "/mnt/models"}],
                approved=True,
            )
            self.assertEqual(staged["staged_changes"], 1)
            self.assertEqual(staged["scratch_warning"], "scratch overflow skipped")

            diff = client.staged_diff("att-42")
            self.assertEqual(len(diff["changes"]), 1)
            committed = client.staged_commit("att-42", message="save run")
            self.assertEqual(committed["commit"], "c-staged-42")
            discarded = client.staged_discard("att-42")
            self.assertTrue(discarded["discarded"])

            exec_res = ws.exec(
                "nvidia-smi",
                spec_hint="gpu",
                approved=True,
                gpu_count=1,
                shm_size_mib=4096,
                cache_mounts=[{"host_path": "/hf", "guest_path": "/cache/hf"}],
            )
            self.assertEqual(exec_res.unified_diff, "--- a/x.py\n+++ b/x.py\n")
            self.assertEqual(exec_res.scratch_warning, "scratch cap exceeded")

            proc = ws.start_process(
                "vllm serve",
                expose_ports=[8000],
                spec_hint="gpu",
                image="vllm/vllm-openai:latest",
                vcpu=8,
                memory_mib=32768,
                gpu_type="H100",
                gpu_count=1,
                shm_size_mib=8192,
                approved=True,
            )
            self.assertEqual(proc["proc_id"], "proc-1")

            with self.assertRaises(ValueError):
                client.rollback("../bad", "v1")
            with self.assertRaises(ValueError):
                client.rollback("ws-w2", "  ")
            with self.assertRaises(ValueError):
                client.staged_diff("../bad")

        recs = self.mock_srv.records
        self.assertEqual(recs[0].body, {"branch": "main", "target_commit": "v1", "expected_head": "v2"})
        self.assertEqual(recs[1].body, {"branch": "main", "target_commit": "v0"})
        self.assertEqual(recs[2].body["attachment_id"], "att-42")
        self.assertEqual(recs[2].body["allowed_hosts"], ["huggingface"])
        self.assertEqual(recs[2].body["gpu_count"], 2)
        self.assertEqual(recs[2].body["shm_size_mib"], 8192)
        self.assertEqual(recs[4].body, {"message": "save run"})
        self.assertEqual(recs[5].body, {})
        self.assertEqual(recs[6].body["gpu_count"], 1)
        self.assertEqual(recs[6].body["shm_size_mib"], 4096)
        self.assertEqual(recs[6].body["cache_mounts"], [{"host_path": "/hf", "guest_path": "/cache/hf"}])
        self.assertEqual(recs[7].body["gpu_type"], "H100")
        self.assertEqual(recs[7].body["vcpu"], 8)
        self.assertEqual(recs[7].body["memory_mib"], 32768)
        self.assertEqual(recs[7].body["shm_size_mib"], 8192)
        self.assertTrue(recs[7].body["approved"])

    def test_async_rollback_staged_and_gpu_payloads(self) -> None:
        async def _run() -> None:
            async with AsyncKelsonClient(self.mock_srv.url, api_key="") as client:
                rb = await client.rollback("ws-w2", "v1", expected_head="v2")
                self.assertEqual(rb["new_head"], "v1")
                ws = client.workspace("ws-w2", "main")
                staged = await ws.run_staged(
                    "pytest -q",
                    image="python:3.12-slim",
                    network="egress_allowlist",
                    allowed_hosts=["pypi"],
                    gpu_count=1,
                    shm_size_mib=2048,
                )
                self.assertEqual(staged["attachment_id"], "att-42")
                diff = await client.staged_diff("att-42")
                self.assertIn("train.py", diff["unified_diff"])
                committed = await client.staged_commit("att-42")
                self.assertEqual(committed["commit"], "c-staged-42")
                discarded = await client.staged_discard("att-42")
                self.assertTrue(discarded["discarded"])
                exec_res = await ws.exec("echo hi", gpu_count=1, shm_size_mib=1024)
                self.assertEqual(exec_res.scratch_warning, "scratch cap exceeded")
                proc = await ws.start_process(
                    "python3 -m http.server 8000",
                    image="python:3.12-slim",
                    vcpu=2,
                    memory_mib=4096,
                    gpu_count=1,
                    shm_size_mib=1024,
                    spec_hint="gpu",
                    approved=True,
                )
                self.assertEqual(proc["proc_id"], "proc-1")

        asyncio.run(_run())
        self.assertEqual(self.mock_srv.records[0].body, {"branch": "main", "target_commit": "v1", "expected_head": "v2"})
        self.assertEqual(self.mock_srv.records[1].body["image"], "python:3.12-slim")
        self.assertEqual(self.mock_srv.records[1].body["shm_size_mib"], 2048)
        self.assertEqual(self.mock_srv.records[3].body, {})
        self.assertEqual(self.mock_srv.records[5].body["gpu_count"], 1)
        self.assertEqual(self.mock_srv.records[6].body["spec_hint"], "gpu")

    def test_attach_release_and_keep_staged(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import json as _json
        import threading

        seen: list[tuple[str, dict]] = []

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                body = _json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
                seen.append((self.path, body))
                if self.path == "/compute/attach":
                    payload = {
                        "attachment_id": "att-py-1",
                        "workspace_id": body["workspace_id"],
                        "branch": body["branch"],
                        "base_version": "v1",
                        "attach_ms": 1.0,
                    }
                elif self.path == "/compute/run":
                    payload = {
                        "attachment_id": "att-py-2",
                        "attach_ms": 1.0,
                        "exit_code": 0,
                        "stdout": "ok",
                        "stderr": "",
                        "staged_changes": 1,
                        "unified_diff": "+hi",
                        "committed_version": None,
                    }
                elif self.path == "/compute/release":
                    payload = {"released": True, "attachment_id": body["attachment_id"]}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = _json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with KelsonClient(base) as c:
                ws = c.workspace("ws-py", "main")
                att = ws.attach(image="python:3.12-slim", network="egress_allowlist", allowed_hosts=["pypi.org"])
                self.assertEqual(att["attachment_id"], "att-py-1")
                run = ws.run_staged("echo ok", commit=False, keep_staged=True)
                self.assertEqual(run["attachment_id"], "att-py-2")
                rel = ws.release("att-py-1")
                self.assertTrue(rel["released"])

            async def _async_check() -> None:
                async with AsyncKelsonClient(base) as ac:
                    aws = ac.workspace("ws-py-async", "main")
                    a_att = await aws.attach(image="python:3.12-slim")
                    self.assertEqual(a_att["attachment_id"], "att-py-1")
                    a_run = await aws.run_staged("echo ok", commit=False, keep_staged=True)
                    self.assertEqual(a_run["attachment_id"], "att-py-2")
                    a_rel = await aws.release("att-py-2")
                    self.assertTrue(a_rel["released"])

            asyncio.run(_async_check())
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(seen[0][0], "/compute/attach")
        self.assertEqual(seen[0][1]["image"], "python:3.12-slim")
        self.assertEqual(seen[1][0], "/compute/run")
        self.assertTrue(seen[1][1]["keep_staged"])
        self.assertEqual(seen[2][0], "/compute/release")
        self.assertEqual(seen[2][1]["attachment_id"], "att-py-1")
        self.assertEqual(seen[3][0], "/compute/attach")
        self.assertTrue(seen[4][1]["keep_staged"])
        self.assertEqual(seen[5][0], "/compute/release")
