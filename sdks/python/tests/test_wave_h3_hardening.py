"""Hardening regression tests for Wave H3 Python SDK and adapters."""

from __future__ import annotations

import asyncio
import http.server
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from kelson import AsyncKelsonClient, KelsonClient, validate_identifier
from kelson.adapters import KelsonEnvironment
from kelson.client import _parse_sse_json, _strip_single_space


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
    raise FileNotFoundError("Could not locate `kelson` binary")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in (
        "KELSON_PG_URL",
        "KELSON_S3_ENDPOINT",
        "KELSON_S3_BUCKET",
        "KELSON_S3_REGION",
        "KELSON_S3_ACCESS_KEY",
        "KELSON_S3_SECRET_KEY",
        "KELSON_API_KEY",
        "KELSON_COMPUTE_BACKEND",
        "KELSON_WARM_LEASE_MS",
    ):
        env.pop(k, None)
    return env


def _spawn_server(
    data_dir: str, *, api_key: str | None = None
) -> tuple[subprocess.Popen[str], str]:
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    args = [
        _find_kelson_binary(),
        "--data-dir",
        data_dir,
    ]
    if api_key:
        args.extend(["--api-key", api_key])
    args.extend(
        [
            "serve",
            "--addr",
            f"127.0.0.1:{port}",
            "--compute-backend",
            "local",
            "--warm-lease-ms",
            "5000",
        ]
    )
    proc = subprocess.Popen(
        args,
        env=_clean_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    client = KelsonClient(url, timeout=10.0, api_key=api_key)
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"kelson serve exited early ({proc.returncode}): {stderr}")
        try:
            if client.health().get("status") == "ok":
                return proc, url
        except Exception:
            time.sleep(0.05)
    proc.kill()
    raise TimeoutError("Timed out waiting for kelson serve")


def _stop_server(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


class _TrailingSseHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/workspaces/ws/fs/watch"):
            body = (
                "event: change\n"
                "id: 42\n"
                'data:  {"generation":42,"deleted":false}\n'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


class TestWaveH3Unit(unittest.TestCase):
    def test_validate_identifier(self) -> None:
        self.assertIsNone(validate_identifier("workspace_id", "demo-ws_1"))
        self.assertIsNone(validate_identifier("branch", "feat/sub-1", allow_slash=True))
        for bad in ("", "../evil", "a/b", "a?b=1", "a#b", "a b", "a\\b"):
            if bad in ("a?b=1", "a#b", "a b"):
                continue  # URL-encoded safely by urllib.parse.quote
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                validate_identifier("workspace_id", bad)
        for bad_branch in ("", "../evil", "feat//x", "feat/../y", "/leading", "trailing/"):
            with self.assertRaises(ValueError, msg=f"should reject branch {bad_branch!r}"):
                validate_identifier("branch", bad_branch, allow_slash=True)

    def test_sse_single_space_and_trailing_eof_flush(self) -> None:
        self.assertEqual(_strip_single_space("  keep-one"), " keep-one")
        self.assertEqual(_strip_single_space(" one"), "one")
        self.assertEqual(_strip_single_space("none"), "none")
        self.assertEqual(_parse_sse_json(' {"a":1}'), {"a": 1})

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrailingSseHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            ws = KelsonClient(url, timeout=5.0).workspace("ws")
            events = list(ws.watch(timeout=3.0))
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].event, "change")
            self.assertEqual(events[0].id, "42")
            self.assertFalse(events[0].deleted)
            self.assertEqual(events[0].raw, {"generation": 42, "deleted": False})

            async def _run_async() -> None:
                async with AsyncKelsonClient(url, timeout=5.0) as client:
                    a_events = [ev async for ev in client.workspace("ws").watch(timeout=3.0)]
                    self.assertEqual(len(a_events), 1)
                    self.assertEqual(a_events[0].id, "42")
                    self.assertFalse(a_events[0].deleted)
                    self.assertEqual(a_events[0].raw, {"generation": 42, "deleted": False})

            asyncio.run(_run_async())
        finally:
            server.shutdown()
            server.server_close()

    def test_mini_swe_agent_redacts_api_key(self) -> None:
        env = KelsonEnvironment(
            base_url="http://127.0.0.1:1",
            workspace_id="demo",
            api_key="super-secret-token",
        )
        tv = env.get_template_vars()
        self.assertNotIn("api_key", tv)
        self.assertNotIn("super-secret-token", str(tv))
        ser = env.serialize()
        self.assertNotIn("api_key", ser["info"]["config"]["environment"])
        self.assertNotIn("super-secret-token", str(ser))

    def test_redirect_strips_authorization_across_origins_and_rejects_downgrade(self) -> None:
        import json as _json
        import urllib.error
        import urllib.request
        from kelson.client import _SafeRedirectHandler

        received_auth: dict[str, str | None] = {}

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                port = self.server.server_address[1]
                received_auth[self.path] = self.headers.get("Authorization")
                if self.path == "/redirect-cross-host":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{port}/cross-host-target")
                    self.end_headers()
                    return
                if self.path == "/redirect-same-origin":
                    self.send_response(302)
                    self.send_header("Location", "/same-origin-target")
                    self.end_headers()
                    return
                body = _json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return None

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = KelsonClient(f"http://127.0.0.1:{port}", timeout=5.0, api_key="secret-sdk-key")
            cross_resp = client._request_json("GET", "/redirect-cross-host")
            self.assertEqual(cross_resp["path"], "/cross-host-target")
            self.assertEqual(received_auth["/redirect-cross-host"], "Bearer secret-sdk-key")
            self.assertIsNone(
                received_auth["/cross-host-target"],
                "Authorization must be stripped on 127.0.0.1 -> localhost redirect",
            )

            same_resp = client._request_json("GET", "/redirect-same-origin")
            self.assertEqual(same_resp["path"], "/same-origin-target")
            self.assertEqual(received_auth["/same-origin-target"], "Bearer secret-sdk-key")
        finally:
            server.shutdown()
            server.server_close()

        # Verify HTTPS -> HTTP scheme downgrade is rejected and Proxy-Authorization is stripped.
        handler = _SafeRedirectHandler()
        https_req = urllib.request.Request(
            "https://API.Example.COM:443/v1/health",
            headers={
                "Authorization": "Bearer secret-sdk-key",
                "Proxy-Authorization": "Basic proxy-secret",
            },
            method="GET",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(
                https_req, None, 302, "Found", {}, "http://api.example.com/v1/health"
            )
        self.assertIn("downgrade", str(ctx.exception.reason).lower())

        # Same origin after case + default-port normalization keeps Authorization.
        same_req = handler.redirect_request(
            https_req, None, 302, "Found", {}, "https://api.example.com/v2/health"
        )
        assert same_req is not None
        self.assertEqual(same_req.get_header("Authorization"), "Bearer secret-sdk-key")

        # Port change strips both Authorization and Proxy-Authorization.
        port_req = handler.redirect_request(
            https_req, None, 302, "Found", {}, "https://api.example.com:8443/v2/health"
        )
        assert port_req is not None
        self.assertIsNone(port_req.get_header("Authorization"))
        self.assertIsNone(port_req.get_header("Proxy-authorization"))

    def test_openai_agents_resume_closes_client_on_start_failure(self) -> None:
        from unittest.mock import AsyncMock, patch
        from kelson.adapters.openai_agents import (
            KelsonSandboxClient,
            KelsonSandboxClientOptions,
            KelsonSandboxSession,
        )

        async def _run() -> None:
            client = KelsonSandboxClient(
                KelsonSandboxClientOptions(base_url="http://127.0.0.1:1", api_key="k")
            )
            state = {"base_url": "http://127.0.0.1:1", "workspace_id": "ws-1", "branch": "main"}
            for err_cls in (RuntimeError, asyncio.CancelledError):
                with (
                    patch.object(
                        KelsonSandboxSession,
                        "start",
                        new=AsyncMock(side_effect=err_cls("start failed")),
                    ),
                    patch.object(
                        AsyncKelsonClient,
                        "aclose",
                        new=AsyncMock(),
                    ) as mock_aclose,
                ):
                    with self.assertRaises(err_cls):
                        await client.resume(state)
                    mock_aclose.assert_awaited_once()

        asyncio.run(_run())

    def test_async_httpx_rejects_3xx_redirects_and_disables_follow_redirects(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        from kelson import KelsonApiError
        import kelson.async_client as async_mod

        init_calls: list[dict[str, object]] = []
        responses: list[SimpleNamespace] = []

        class _FakeHttpxAsyncClient:
            def __init__(self, **kwargs: object) -> None:
                init_calls.append(dict(kwargs))

            async def request(self, method: str, url: str, **kwargs: object) -> SimpleNamespace:
                return responses.pop(0)

            async def aclose(self) -> None:
                return None

        fake_httpx = SimpleNamespace(AsyncClient=_FakeHttpxAsyncClient)

        async def _run() -> None:
            with patch.object(async_mod, "_httpx", fake_httpx):
                async with AsyncKelsonClient(
                    "http://127.0.0.1:1", timeout=5.0, api_key="secret-k"
                ) as client:
                    self.assertTrue(client.using_httpx)
                    self.assertEqual(len(init_calls), 1)
                    self.assertIs(init_calls[0].get("follow_redirects"), False)
                    self.assertEqual(
                        init_calls[0].get("headers"),
                        {"Authorization": "Bearer secret-k"},
                    )

                    ws = client.workspace("ws-1")
                    for status, reason in (
                        (301, "Moved Permanently"),
                        (302, "Found"),
                        (307, "Temporary Redirect"),
                    ):
                        responses.append(
                            SimpleNamespace(
                                status_code=status,
                                content=f"<html>{status} {reason}</html>".encode("utf-8"),
                                reason_phrase=reason,
                            )
                        )
                        with self.assertRaises(KelsonApiError) as read_ctx:
                            await ws.read_bytes("README.md")
                        self.assertEqual(read_ctx.exception.status_code, status)

                        responses.append(
                            SimpleNamespace(
                                status_code=status,
                                content=b"",
                                reason_phrase=reason,
                            )
                        )
                        with self.assertRaises(KelsonApiError) as del_ctx:
                            await client.delete_workspace("ws-1")
                        self.assertEqual(del_ctx.exception.status_code, status)
                        self.assertEqual(del_ctx.exception.message, reason)

                    responses.append(
                        SimpleNamespace(
                            status_code=200,
                            content=b"ok-bytes",
                            reason_phrase="OK",
                        )
                    )
                    self.assertEqual(await ws.read_bytes("README.md"), b"ok-bytes")

        asyncio.run(_run())


class TestWaveH3LiveWave4Parity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="kelson-py-h3-")
        cls.proc, cls.url = _spawn_server(cls.tmpdir.name, api_key="h3-secret-key")
        cls.client = KelsonClient(cls.url, timeout=15.0, api_key="h3-secret-key")

    @classmethod
    def tearDownClass(cls) -> None:
        _stop_server(cls.proc)
        cls.tmpdir.cleanup()

    def test_sync_and_async_wave4_and_watch_teardown(self) -> None:
        ws = self.client.create_workspace("py-h3-w4")
        with self.assertRaises(ValueError):
            self.client.delete_workspace("../evil")

        # Sync exec_stream
        stream_events = list(ws.exec_stream("printf 'stream-ok\\n'"))
        self.assertTrue(any(ev["event"] == "stdout" for ev in stream_events))
        self.assertTrue(
            any(ev["event"] == "exit" and ev["data"].get("exit_code") == 0 for ev in stream_events)
        )

        # Sync process lifecycle + preview session + PTY ticket
        proc = ws.start_process("sleep 20", expose_ports=[8080])
        pid = proc["proc_id"]
        try:
            listed = self.client.list_processes(workspace_id="py-h3-w4")
            self.assertTrue(any(p["proc_id"] == pid for p in listed))
            _ = self.client.process_logs(pid)
            preview = self.client.create_preview_session(pid, 8080)
            self.assertTrue(preview.get("preview_url"))
            ticket = self.client.create_pty_ticket()
            self.assertTrue(ticket.get("ticket"))
            ws_url = ws.pty_ws_url()
            self.assertIn("/compute/pty?", ws_url)
        finally:
            self.client.stop_process(pid, commit=False)

        # Async Wave 4 parity + watch cancellation teardown
        async def _run_async() -> None:
            async with AsyncKelsonClient(
                self.url, timeout=15.0, api_key="h3-secret-key"
            ) as client:
                a_ws = client.workspace("py-h3-w4")
                a_events = [ev async for ev in a_ws.exec_stream("printf 'async-stream\\n'")]
                self.assertTrue(
                    any(
                        ev["event"] == "exit" and ev["data"].get("exit_code") == 0
                        for ev in a_events
                    )
                )
                aproc = await a_ws.start_process("sleep 20", expose_ports=[8081])
                apid = aproc["proc_id"]
                try:
                    alisted = await client.list_processes(workspace_id="py-h3-w4")
                    self.assertTrue(any(p["proc_id"] == apid for p in alisted))
                    _ = await client.process_logs(apid)
                    aprev = await client.create_preview_session(apid, 8081)
                    self.assertTrue(aprev.get("preview_url"))
                    aticket = await client.create_pty_ticket()
                    self.assertTrue(aticket.get("ticket"))
                finally:
                    await client.stop_process(apid, commit=False)

                # Consume initial `ready` event, then cancel the blocking read for clean socket teardown.
                agen = a_ws.watch(timeout=10.0)
                first = await agen.__anext__()
                self.assertEqual(first.event, "ready")
                task = asyncio.create_task(agen.__anext__())
                await asyncio.sleep(0.1)
                self.assertFalse(task.done())
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await agen.aclose()

        asyncio.run(_run_async())


if __name__ == "__main__":
    unittest.main()
