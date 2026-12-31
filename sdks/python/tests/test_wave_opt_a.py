"""Unit tests for Wave A SDK improvements (PTY ticket scoping, exec timeout, env discovery, audit_verify, context manager, async run_staged)."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import threading
import unittest
from typing import Any
from unittest import mock

from kelson import AsyncKelsonClient, KelsonClient
from kelson.client import _exec_request_timeout


class _RecordedRequest:
    def __init__(self, method: str, path: str, auth: str | None, body: Any) -> None:
        self.method = method
        self.path = path
        self.auth = auth
        self.body = body


class _MockServer:
    def __init__(self) -> None:
        self.records: list[_RecordedRequest] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                parent.records.append(
                    _RecordedRequest(
                        method=method,
                        path=self.path,
                        auth=self.headers.get("Authorization"),
                        body=body,
                    )
                )
                if method == "POST" and self.path == "/compute/pty/ticket":
                    resp = {
                        "ticket": "tk-1",
                        "subprotocol": "kelson-ticket.tk-1",
                        "expires_in_secs": 60,
                    }
                elif method == "GET" and self.path == "/audit/verify":
                    resp = {
                        "valid": True,
                        "count": 4,
                        "last_hash": "blake3-deadbeef",
                    }
                elif method == "POST" and self.path == "/compute/exec":
                    resp = {
                        "status": "exited",
                        "exit_code": 0,
                        "chunks": [],
                        "duration_ms": 1.0,
                        "attach_ms": 0.5,
                        "warm_lease_hit": True,
                    }
                elif method == "POST" and self.path == "/compute/run":
                    resp = {
                        "exit_code": 0,
                        "staged_changes": [{"path": "a.txt", "kind": "modified"}],
                    }
                elif method == "POST" and self.path.endswith("/fanout"):
                    prefix = str((body or {}).get("prefix", "exp"))
                    count = int((body or {}).get("count", 1))
                    src = str((body or {}).get("source_branch", "main"))
                    resp = {
                        "workspace_id": "ws-r2",
                        "source_branch": src,
                        "source_version_id": (body or {}).get("as_of") or "ver-1",
                        "branches": [
                            {"branch": f"{prefix}-{i}", "head_version_id": "ver-1"}
                            for i in range(1, count + 1)
                        ],
                    }
                elif method == "GET" and "/compare?" in self.path:
                    resp = {
                        "workspace_id": "ws-r2",
                        "base_branch": "main",
                        "head_branch": "exp-1",
                        "base_version_id": "ver-1",
                        "head_version_id": "ver-2",
                        "lca_version_id": "ver-1",
                        "added": ["new.py"],
                        "modified": ["app.py"],
                        "deleted": [],
                        "unified_diff": "--- a/app.py\n+++ b/app.py\n",
                        "total_changed_files": 2,
                        "can_fast_forward": True,
                    }
                elif method == "GET" and self.path.endswith("/policy"):
                    resp = {
                        "workspace_id": "ws-r2",
                        "scratch_prefixes": ["node_modules", ".venv", "target"],
                        "is_default": True,
                    }
                elif method == "PATCH" and self.path.endswith("/policy"):
                    resp = {
                        "workspace_id": "ws-r2",
                        "scratch_prefixes": list((body or {}).get("scratch_prefixes", [])),
                        "is_default": False,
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

            def do_PATCH(self) -> None:
                self._handle("PATCH")

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestWaveAPythonSdk(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_srv = _MockServer()

    def tearDown(self) -> None:
        self.mock_srv.close()

    def test_env_auto_discovery_sync_and_async(self) -> None:
        clean = {k: v for k, v in os.environ.items() if k not in ("KELSON_URL", "KELSON_API_KEY")}
        with mock.patch.dict(os.environ, clean, clear=True):
            c_default = KelsonClient()
            self.assertEqual(c_default.base_url, "http://127.0.0.1:8080")
            self.assertIsNone(c_default.api_key)

            a_default = AsyncKelsonClient()
            self.assertEqual(a_default.base_url, "http://127.0.0.1:8080")
            self.assertIsNone(a_default.api_key)
            asyncio.run(a_default.aclose())

        env_vars = {
            **clean,
            "KELSON_URL": f"{self.mock_srv.url}/",
            "KELSON_API_KEY": "env-py-token",
        }
        with mock.patch.dict(os.environ, env_vars, clear=True):
            with KelsonClient() as c_env:
                self.assertEqual(c_env.base_url, self.mock_srv.url)
                self.assertEqual(c_env.api_key, "env-py-token")
                res = c_env.audit_verify()
                self.assertTrue(res["valid"])
                self.assertEqual(res["count"], 4)
            self.assertEqual(self.mock_srv.records[-1].auth, "Bearer env-py-token")

            # Explicit empty api_key disables env key.
            c_noauth = KelsonClient(api_key="")
            self.assertIsNone(c_noauth.api_key)

            async def _check_async() -> None:
                async with AsyncKelsonClient.from_env() as a_env:
                    self.assertEqual(a_env.base_url, self.mock_srv.url)
                    self.assertEqual(a_env.api_key, "env-py-token")
                    v = await a_env.audit_verify()
                    self.assertTrue(v["valid"])
                    self.assertEqual(v["last_hash"], "blake3-deadbeef")

            asyncio.run(_check_async())
            self.assertEqual(self.mock_srv.records[-1].auth, "Bearer env-py-token")

    def test_pty_ticket_scoping_sync_and_async(self) -> None:
        with KelsonClient(self.mock_srv.url, api_key="") as client:
            t0 = client.create_pty_ticket()
            self.assertEqual(t0["ticket"], "tk-1")
            t1 = client.create_pty_ticket(workspace_id="ws-a", branch="feat/pty")
            self.assertEqual(t1["subprotocol"], "kelson-ticket.tk-1")
            ws = client.workspace("ws-b", "dev/main")
            t2 = ws.create_pty_ticket()
            self.assertEqual(t2["ticket"], "tk-1")

        self.assertEqual(
            [r.body for r in self.mock_srv.records],
            [
                {},
                {"workspace_id": "ws-a", "branch": "feat/pty"},
                {"workspace_id": "ws-b", "branch": "dev/main"},
            ],
        )

        self.mock_srv.records.clear()

        async def _check_async() -> None:
            async with AsyncKelsonClient(self.mock_srv.url, api_key="") as aclient:
                await aclient.create_pty_ticket()
                await aclient.create_pty_ticket(workspace_id="ws-async", branch="main")
                aws = aclient.workspace("ws-async-2", "exp/1")
                await aws.create_pty_ticket()

        asyncio.run(_check_async())
        self.assertEqual(
            [r.body for r in self.mock_srv.records],
            [
                {},
                {"workspace_id": "ws-async", "branch": "main"},
                {"workspace_id": "ws-async-2", "branch": "exp/1"},
            ],
        )

    def test_exec_and_run_staged_timeout_exceeds_server_default(self) -> None:
        self.assertEqual(_exec_request_timeout(30.0, None), 135.0)
        self.assertEqual(_exec_request_timeout(30.0, 200_000), 215.0)
        self.assertEqual(_exec_request_timeout(200.0, None), 200.0)
        self.assertEqual(_exec_request_timeout(30.0, 5_000), 30.0)

        captured_timeouts: list[float | None] = []
        with KelsonClient(self.mock_srv.url, timeout=30.0, api_key="") as client:
            orig_req = client._request_json

            def spy_req(
                method: str,
                path: str,
                *,
                params: dict[str, Any] | None = None,
                body: dict[str, Any] | None = None,
                timeout: float | None = None,
            ) -> Any:
                captured_timeouts.append(timeout)
                return orig_req(method, path, params=params, body=body, timeout=timeout)

            client._request_json = spy_req  # type: ignore[method-assign]
            ws = client.workspace("ws-to", "main")
            res = ws.exec("echo hi")
            self.assertTrue(res.ok)
            staged = ws.run_staged("pytest -q", commit=False)
            self.assertEqual(staged["exit_code"], 0)

        self.assertEqual(len(captured_timeouts), 2)
        self.assertIsNotNone(captured_timeouts[0])
        self.assertGreaterEqual(captured_timeouts[0] or 0.0, 135.0)
        self.assertIsNotNone(captured_timeouts[1])
        self.assertGreaterEqual(captured_timeouts[1] or 0.0, 135.0)

        async_timeouts: list[float | None] = []

        async def _check_async() -> None:
            async with AsyncKelsonClient(self.mock_srv.url, timeout=30.0, api_key="") as aclient:
                orig_areq = aclient._request_json

                async def spy_areq(
                    method: str,
                    path: str,
                    *,
                    params: dict[str, Any] | None = None,
                    body: dict[str, Any] | None = None,
                    timeout: float | None = None,
                ) -> Any:
                    async_timeouts.append(timeout)
                    return await orig_areq(method, path, params=params, body=body, timeout=timeout)

                aclient._request_json = spy_areq  # type: ignore[method-assign]
                aws = aclient.workspace("ws-ato", "feat/async")
                ares = await aws.exec("echo hi")
                self.assertTrue(ares.ok)
                astaged = await aws.run_staged("pytest -q", commit=False, gpu_type="T4", approved=True)
                self.assertEqual(astaged["exit_code"], 0)

        asyncio.run(_check_async())
        self.assertEqual(len(async_timeouts), 2)
        self.assertGreaterEqual(async_timeouts[0] or 0.0, 135.0)
        self.assertGreaterEqual(async_timeouts[1] or 0.0, 135.0)
        last_run = self.mock_srv.records[-1]
        self.assertEqual(last_run.path, "/compute/run")
        self.assertEqual(
            last_run.body,
            {
                "workspace_id": "ws-ato",
                "branch": "feat/async",
                "cmd": "pytest -q",
                "commit": False,
                "approved": True,
                "gpu_type": "T4",
            },
        )

    def test_fanout_compare_and_policy_sync_and_async(self) -> None:
        with KelsonClient(self.mock_srv.url, api_key="") as client:
            ws = client.workspace("ws-r2", "main")
            with self.assertRaises(ValueError):
                ws.fanout(0, "exp")
            with self.assertRaises(ValueError):
                ws.fanout(2, "../bad")

            fan = ws.fanout(3, "exp", as_of="ver-0")
            self.assertEqual(len(fan["branches"]), 3)
            self.assertEqual(fan["branches"][0]["branch"], "exp-1")
            self.assertEqual(self.mock_srv.records[-1].method, "POST")
            self.assertEqual(self.mock_srv.records[-1].path, "/workspaces/ws-r2/fanout")
            self.assertEqual(
                self.mock_srv.records[-1].body,
                {"source_branch": "main", "count": 3, "prefix": "exp", "as_of": "ver-0"},
            )

            cmp_res = ws.compare("exp-1")
            self.assertEqual(cmp_res["total_changed_files"], 2)
            self.assertTrue(cmp_res["can_fast_forward"])
            self.assertEqual(self.mock_srv.records[-1].path, "/workspaces/ws-r2/compare?base=main&head=exp-1")

            pol = ws.get_policy()
            self.assertTrue(pol["is_default"])
            self.assertEqual(self.mock_srv.records[-1].path, "/workspaces/ws-r2/policy")

            updated = ws.set_policy(["node_modules", ".next", "dist"])
            self.assertFalse(updated["is_default"])
            self.assertEqual(updated["scratch_prefixes"], ["node_modules", ".next", "dist"])
            self.assertEqual(self.mock_srv.records[-1].method, "PATCH")
            self.assertEqual(
                self.mock_srv.records[-1].body,
                {"scratch_prefixes": ["node_modules", ".next", "dist"]},
            )

        self.mock_srv.records.clear()

        async def _check_async() -> None:
            async with AsyncKelsonClient(self.mock_srv.url, api_key="") as aclient:
                aws = aclient.workspace("ws-r2", "dev")
                afan = await aws.fanout(2, "try", source_branch="main")
                self.assertEqual(len(afan["branches"]), 2)
                acmp = await aws.compare("try-1", base="main")
                self.assertEqual(acmp["added"], ["new.py"])
                apol = await aws.get_policy()
                self.assertIn("node_modules", apol["scratch_prefixes"])
                aset = await aws.set_policy(["target", "bazel-out"])
                self.assertEqual(aset["scratch_prefixes"], ["target", "bazel-out"])

        asyncio.run(_check_async())
        self.assertEqual(
            [(r.method, r.path) for r in self.mock_srv.records],
            [
                ("POST", "/workspaces/ws-r2/fanout"),
                ("GET", "/workspaces/ws-r2/compare?base=main&head=try-1"),
                ("GET", "/workspaces/ws-r2/policy"),
                ("PATCH", "/workspaces/ws-r2/policy"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
