"""Regression tests for Round J Python SDK and adapter fixes (#1, #18, #19, #21, #22)."""

from __future__ import annotations

import asyncio
import http.server
import json
import threading
import time
from typing import Any
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import urllib.parse

import kelson.async_client as async_mod
from kelson import AsyncKelsonClient, KelsonClient
from kelson.adapters import (
    KelsonDeepAgentsBackend,
    KelsonEnvironment,
    KelsonSandboxClient,
    KelsonSandboxClientOptions,
    KelsonSandboxSession,
)


class TestRoundJPythonSdkRegressions(unittest.TestCase):
    def test_01_zero_dep_sse_cancel_and_aclose_do_not_deadlock_event_loop(self) -> None:
        """#1: Cancelling or aclose()ing an idle stalled zero-dep SSE stream completes promptly (<500ms)."""
        release_server = threading.Event()
        stream_entered = threading.Event()

        class _StalledSseHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/workspaces/ws/fs/watch"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.write(b'event: ready\nid: 1\ndata: {"generation":1}\n\n')
                    self.wfile.flush()
                    stream_entered.set()
                    # Hold the connection open silently for up to 10s unless released.
                    release_server.wait(timeout=10.0)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return None

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StalledSseHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        async def _run() -> None:
            url = f"http://127.0.0.1:{port}"
            with patch.object(async_mod, "_httpx", None):
                async with AsyncKelsonClient(url, timeout=10.0, api_key="") as client:
                    self.assertFalse(client.using_httpx)
                    ws = client.workspace("ws")

                    # Subcase A: cancel a pending __anext__() while _pump is blocked in resp.readline().
                    agen = ws.watch(timeout=10.0)
                    first = await agen.__anext__()
                    self.assertEqual(first.event, "ready")

                    task = asyncio.create_task(agen.__anext__())
                    await asyncio.sleep(0.05)
                    self.assertFalse(task.done())

                    ticks = 0

                    async def _heartbeat() -> None:
                        nonlocal ticks
                        for _ in range(5):
                            await asyncio.sleep(0.01)
                            ticks += 1

                    hb = asyncio.create_task(_heartbeat())
                    t0 = time.monotonic()
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    await agen.aclose()
                    elapsed_a = time.monotonic() - t0
                    await hb
                    self.assertLess(
                        elapsed_a,
                        0.5,
                        f"SSE task cancellation + aclose stalled event loop for {elapsed_a:.3f}s",
                    )
                    self.assertEqual(ticks, 5)

                    # Subcase B: breaking out of async for / direct aclose() on an idle stalled stream.
                    stream_entered.clear()
                    agen2 = ws.watch(timeout=10.0)
                    first2 = await agen2.__anext__()
                    self.assertEqual(first2.event, "ready")
                    await asyncio.sleep(0.05)
                    t1 = time.monotonic()
                    await agen2.aclose()
                    elapsed_b = time.monotonic() - t1
                    self.assertLess(
                        elapsed_b,
                        0.5,
                        f"Direct SSE aclose stalled event loop for {elapsed_b:.3f}s",
                    )

        try:
            asyncio.run(_run())
        finally:
            release_server.set()
            server.shutdown()
            server.server_close()

    def test_02_deepagents_grep_single_file_and_empty_dirs(self) -> None:
        """#18: DeepAgents grep() matches single-file path and excludes trailing-slash empty dirs."""
        grep_calls: list[dict[str, Any]] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/workspaces/ws-da/list":
                    d = qs.get("dir", [""])[0]
                    if d == "src/app.py":
                        payload: Any = []
                    elif d == "src/missing.py":
                        payload = []
                    elif d == "src":
                        payload = ["src/empty/", "src/app.py", "src/sub/"]
                    elif d == "":
                        payload = ["empty/", "src/empty/", "src/app.py", "README.md"]
                    else:
                        payload = []
                    self._send_json(200, payload)
                    return
                if parsed.path == "/workspaces/ws-da/fs/stat":
                    p = qs.get("path", [""])[0]
                    if p == "src/app.py":
                        self._send_json(200, {"kind": "file", "size": 24, "resolved_path": p})
                        return
                    self._send_json(404, {"code": "not_found", "error": "not found"})
                    return
                self._send_json(404, {"code": "not_found", "error": f"unhandled {parsed.path}"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if self.path == "/workspaces/ws-da/grep":
                    grep_calls.append(body)
                    paths = body.get("paths") or []
                    matches = [
                        {"path": p, "line": 1, "text": "needle = 42"}
                        for p in paths
                        if p == "src/app.py"
                    ]
                    self._send_json(200, {"matches": matches})
                    return
                self._send_json(404, {"code": "not_found", "error": f"unhandled {self.path}"})

            def _send_json(self, status: int, data: Any) -> None:
                raw = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return None

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ws = KelsonClient(url, api_key="").workspace("ws-da")
            backend = KelsonDeepAgentsBackend(ws)

            # 1. Single-file path target finds match via stat fallback.
            res = backend.grep("needle", path="/src/app.py")
            self.assertIsNone(res.error)
            self.assertEqual(len(res.matches or []), 1)
            self.assertEqual((res.matches or [])[0]["path"], "/src/app.py")
            self.assertEqual(grep_calls[-1]["paths"], ["src/app.py"])

            # 2. Single-file path with non-matching glob returns empty without calling /grep.
            count_before = len(grep_calls)
            res_nomatch = backend.grep("needle", path="/src/app.py", glob="*.rs")
            self.assertIsNone(res_nomatch.error)
            self.assertEqual(res_nomatch.matches, [])
            self.assertEqual(len(grep_calls), count_before)

            # 3. Missing path returns empty result without error.
            res_missing = backend.grep("needle", path="/src/missing.py")
            self.assertIsNone(res_missing.error)
            self.assertEqual(res_missing.matches, [])

            # 4. Directory path excludes trailing-slash empty dir entries.
            res_dir = backend.grep("needle", path="/src")
            self.assertIsNone(res_dir.error)
            self.assertEqual(grep_calls[-1]["paths"], ["src/app.py"])

            # 5. Root glob excludes trailing-slash empty dir entries.
            res_glob = backend.grep("needle", glob="*")
            self.assertIsNone(res_glob.error)
            self.assertEqual(grep_calls[-1]["paths"], ["src/app.py", "README.md"])
        finally:
            server.shutdown()
            server.server_close()

    def test_03_mini_swe_agent_forks_custom_branch_on_autocreate(self) -> None:
        """#19: mini-swe-agent KelsonEnvironment forks custom branch when auto-creating workspace."""
        requests: list[tuple[str, str, Any]] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                requests.append((method, self.path, body))

                if method == "POST" and self.path == "/workspaces":
                    self._send_json(201, {"workspace_id": "ws-auto-1", "branch": "main", "head": "c0"})
                    return
                if method == "GET" and self.path.startswith("/workspaces/ws-auto-1/head"):
                    self._send_json(200, {"workspace_id": "ws-auto-1", "branch": "main", "head": "c0"})
                    return
                if method == "POST" and self.path == "/workspaces/ws-auto-1/fork":
                    self._send_json(
                        200,
                        {"workspace_id": "ws-auto-1", "branch": body["new_branch"], "head": "c0"},
                    )
                    return
                if method == "POST" and self.path == "/compute/exec":
                    self._send_json(
                        200,
                        {"status": "exited", "exit_code": 0, "chunks": []},
                    )
                    return
                self._send_json(404, {"code": "not_found", "error": f"unhandled {method} {self.path}"})

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def _send_json(self, status: int, data: Any) -> None:
                raw = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return None

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            env = KelsonEnvironment(base_url=url, api_key="", branch="exp/custom-1")
            self.assertEqual(env.workspace.workspace_id, "ws-auto-1")
            self.assertEqual(env.workspace.branch, "exp/custom-1")
            self.assertEqual(env.config.workspace_id, "ws-auto-1")
            self.assertEqual(env.config.branch, "exp/custom-1")
            ser = env.serialize()
            self.assertEqual(ser["info"]["config"]["environment"]["branch"], "exp/custom-1")

            fork_reqs = [r for r in requests if r[1] == "/workspaces/ws-auto-1/fork"]
            self.assertEqual(len(fork_reqs), 1)
            self.assertEqual(
                fork_reqs[0][2],
                {"branch": "main", "as_of": "c0", "new_branch": "exp/custom-1"},
            )

            env.execute({"command": "echo ok"})
            exec_reqs = [r for r in requests if r[1] == "/compute/exec"]
            self.assertEqual(len(exec_reqs), 1)
            self.assertEqual(exec_reqs[0][2]["branch"], "exp/custom-1")

            # Default branch="main" should NOT call /fork.
            requests.clear()
            env_main = KelsonEnvironment(base_url=url, api_key="")
            self.assertEqual(env_main.workspace.branch, "main")
            self.assertFalse(any(r[1].endswith("/fork") for r in requests))
        finally:
            server.shutdown()
            server.server_close()

    def test_04_openai_agents_delete_closes_client_when_delete_workspace_raises(self) -> None:
        """#21: KelsonSandboxClient.delete() always closes session/client in finally."""

        async def _run() -> None:
            sb_client = KelsonSandboxClient(
                KelsonSandboxClientOptions(base_url="http://127.0.0.1:1", api_key="")
            )
            for exc_cls in (RuntimeError, asyncio.CancelledError):
                ac = AsyncKelsonClient("http://127.0.0.1:1", api_key="")
                ws = ac.workspace("ws-leak", "main")
                session = KelsonSandboxSession(
                    ac,
                    ws,
                    KelsonSandboxClientOptions(base_url="http://127.0.0.1:1", api_key=""),
                    owns_client=True,
                )
                session._running = True
                with (
                    patch.object(
                        ac,
                        "delete_workspace",
                        new=AsyncMock(side_effect=exc_cls("delete failed")),
                    ),
                    patch.object(ac, "aclose", new=AsyncMock()) as mock_aclose,
                ):
                    with self.assertRaises(exc_cls):
                        await sb_client.delete(session)
                    mock_aclose.assert_awaited_once()
                    self.assertFalse(await session.running())

        asyncio.run(_run())

    def test_05_archive_timeout_respects_larger_client_timeout_sync_and_async(self) -> None:
        """#22: import_archive/export_archive use max(client.timeout, 120.0) in sync and async SDKs."""
        # Sync client
        for client_timeout, expected_timeout in ((30.0, 120.0), (120.0, 120.0), (300.0, 300.0)):
            client = KelsonClient("http://127.0.0.1:1", timeout=client_timeout, api_key="")
            ws = client.workspace("ws-arch", "main")
            with patch.object(client, "_request_raw", new=MagicMock(return_value=b"{}")) as spy:
                ws.import_archive(b"tar-data", message="imp")
                self.assertEqual(spy.call_args.kwargs["timeout"], expected_timeout)
            with patch.object(client, "_request_raw", new=MagicMock(return_value=b"tgz")) as spy:
                out = ws.export_archive(format="tar.gz")
                self.assertEqual(out, b"tgz")
                self.assertEqual(spy.call_args.kwargs["timeout"], expected_timeout)

        # Async client
        async def _run_async() -> None:
            for client_timeout, expected_timeout in (
                (30.0, 120.0),
                (120.0, 120.0),
                (300.0, 300.0),
            ):
                async with AsyncKelsonClient(
                    "http://127.0.0.1:1", timeout=client_timeout, api_key=""
                ) as aclient:
                    aws = aclient.workspace("ws-arch", "main")
                    with patch.object(
                        aclient, "_request_raw", new=AsyncMock(return_value=b"{}")
                    ) as spy:
                        await aws.import_archive(b"tar-data", message="imp")
                        self.assertEqual(spy.call_args.kwargs["timeout"], expected_timeout)
                    with patch.object(
                        aclient, "_request_raw", new=AsyncMock(return_value=b"tgz")
                    ) as spy:
                        out = await aws.export_archive(format="tar.gz")
                        self.assertEqual(out, b"tgz")
                        self.assertEqual(spy.call_args.kwargs["timeout"], expected_timeout)

        asyncio.run(_run_async())


if __name__ == "__main__":
    unittest.main()
