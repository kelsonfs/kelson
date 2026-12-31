"""Unit and mock-HTTP integration tests for kelson_harbor.KelsonEnvironment."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from kelson_harbor import (
    KelsonEnvironment,
    KelsonEnvironmentOptions,
    KelsonHttpError,
)


@dataclass
class _MockKelsonState:
    api_key: str | None = None
    healthy: bool = True
    receipt_valid: bool = True
    workspaces: dict[str, dict[str, dict[str, bytes]]] = field(default_factory=dict)
    fork_requests: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    deleted_workspaces: list[str] = field(default_factory=list)
    deleted_branches: list[tuple[str, str]] = field(default_factory=list)
    raw_delete_paths: list[str] = field(default_factory=list)
    evicted_leases: list[tuple[str, str | None]] = field(default_factory=list)
    exec_requests: list[dict[str, Any]] = field(default_factory=list)
    receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    receipt_seq: int = 0


def _start_mock_kelson(state: _MockKelsonState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def _check_auth(self) -> bool:
            if not state.api_key:
                return True
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.api_key}":
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/health":
                if not state.healthy:
                    self._send_json(503, {"status": "unhealthy"})
                else:
                    self._send_json(200, {"status": "ok", "compute_backend": "local"})
                return

            if not self._check_auth():
                return

            if path.startswith("/receipts/") and path.endswith("/verify"):
                rid = urllib.parse.unquote(path[len("/receipts/") : -len("/verify")])
                if rid not in state.receipts:
                    self._send_json(404, {"error": "receipt not found"})
                    return
                self._send_json(
                    200,
                    {
                        "receipt_id": rid,
                        "valid": state.receipt_valid,
                        "payload_blake3": state.receipts[rid]["payload_blake3"],
                        "public_key_b64": state.receipts[rid]["public_key_b64"],
                        "matches_local_key": True,
                    },
                )
                return

            if path.startswith("/receipts/"):
                rid = urllib.parse.unquote(path[len("/receipts/") :])
                if rid not in state.receipts:
                    self._send_json(404, {"error": "receipt not found"})
                    return
                self._send_json(200, state.receipts[rid])
                return

            if path.startswith("/workspaces/") and path.endswith("/fs/read"):
                ws_id = urllib.parse.unquote(path.split("/")[2])
                branch = qs.get("branch", ["main"])[0]
                rel = qs.get("path", [""])[0]
                files = state.workspaces.get(ws_id, {}).get(branch, {})
                if rel not in files:
                    self._send_json(404, {"error": f"file not found: {rel}"})
                    return
                data = files[rel]
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if path.startswith("/workspaces/") and path.endswith("/list"):
                ws_id = urllib.parse.unquote(path.split("/")[2])
                branch = qs.get("branch", ["main"])[0]
                prefix = qs.get("dir", [""])[0].strip("/")
                files = state.workspaces.get(ws_id, {}).get(branch, {})
                matched = [
                    p
                    for p in sorted(files.keys())
                    if not prefix or p == prefix or p.startswith(f"{prefix}/")
                ]
                self._send_json(200, {"files": matched})
                return

            if path.startswith("/workspaces/") and path.endswith("/diff"):
                self._send_json(200, {"diff": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+new\n"})
                return

            self._send_json(404, {"error": f"unhandled GET {path}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            raw = self._read_body()
            body = json.loads(raw.decode("utf-8")) if raw else {}

            if path == "/workspaces":
                ws_id = body["workspace_id"]
                state.workspaces.setdefault(ws_id, {})["main"] = {}
                self._send_json(201, {"workspace_id": ws_id, "commit_id": "c_init_0001"})
                return

            if path.startswith("/workspaces/") and path.endswith("/fork"):
                ws_id = urllib.parse.unquote(path.split("/")[2])
                state.fork_requests.append((ws_id, dict(body)))
                src_branch = body.get("branch", "main")
                new_branch = body["new_branch"]
                src_files = dict(state.workspaces.get(ws_id, {}).get(src_branch, {}))
                state.workspaces.setdefault(ws_id, {})[new_branch] = src_files
                self._send_json(
                    200,
                    {"workspace_id": ws_id, "branch": new_branch, "head": "c_fork_0001"},
                )
                return

            if path.startswith("/workspaces/") and path.endswith("/fs/batch"):
                ws_id = urllib.parse.unquote(path.split("/")[2])
                branch = body.get("branch", "main")
                bucket = state.workspaces.setdefault(ws_id, {}).setdefault(branch, {})
                for op in body.get("ops", []):
                    if op.get("op") == "write":
                        bucket[op["path"]] = base64.b64decode(op["content_b64"])
                self._send_json(200, {"version": "c_batch_0002"})
                return

            if path == "/compute/exec":
                state.exec_requests.append(body)
                cmd = body.get("command", "")
                state.receipt_seq += 1
                rcpt_id = f"rcpt_{state.receipt_seq:016x}"
                state.receipts[rcpt_id] = {
                    "receipt": {
                        "receipt_id": rcpt_id,
                        "schema_version": "kelson-exec-receipt/v1",
                        "timestamp_utc": "2026-12-29T23:45:00Z",
                        "workspace_id": body["workspace_id"],
                        "branch": body.get("branch", "main"),
                        "pre_commit_id": "c_init_0001",
                        "post_commit_id": f"c_exec_{state.receipt_seq:04d}",
                        "command_blake3": "a" * 64,
                        "exit_code": 0,
                        "changed_files": ["result.txt"],
                        "egress_blocked_count": 0,
                        "backend": "local",
                    },
                    "payload_blake3": "b" * 64,
                    "signature_alg": "ed25519-blake3-v1",
                    "public_key_b64": base64.b64encode(b"\x01" * 32).decode("ascii"),
                    "signature_b64": base64.b64encode(b"\x02" * 64).decode("ascii"),
                }

                if cmd == "__TIMEOUT__":
                    self._send_json(
                        200,
                        {"status": "timeout", "chunks": []},
                        {"X-Kelson-Receipt-Id": rcpt_id},
                    )
                    return

                out_text = f"ran:{cmd}|env={body.get('env', {}).get('TOKEN', '')}"
                err_text = "warn:minor"
                self._send_json(
                    200,
                    {
                        "status": "exited",
                        "exit_code": 0 if "fail" not in cmd else 2,
                        "committed_version": f"c_exec_{state.receipt_seq:04d}",
                        "chunks": [
                            {
                                "stream": "stdout",
                                "data_b64": base64.b64encode(out_text.encode()).decode("ascii"),
                            },
                            {
                                "stream": "stderr",
                                "data_b64": base64.b64encode(err_text.encode()).decode("ascii"),
                            },
                        ],
                    },
                    {"X-Kelson-Receipt-Id": rcpt_id},
                )
                return

            self._send_json(404, {"error": f"unhandled POST {path}"})

        def do_PUT(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            if path.startswith("/workspaces/") and path.endswith("/fs/blob"):
                ws_id = urllib.parse.unquote(path.split("/")[2])
                branch = qs.get("branch", ["main"])[0]
                rel = qs.get("path", [""])[0]
                raw = self._read_body()
                state.workspaces.setdefault(ws_id, {}).setdefault(branch, {})[rel] = raw
                self._send_json(200, {"version": "c_put_0003"})
                return
            self._send_json(404, {"error": f"unhandled PUT {path}"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            state.raw_delete_paths.append(self.path)
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            if path.startswith("/compute/leases/"):
                ws_id = urllib.parse.unquote(path[len("/compute/leases/") :])
                branch = qs.get("branch", [None])[0]
                state.evicted_leases.append((ws_id, branch))
                self._send_json(200, {"evicted": 1})
                return
            if "/branches/" in path:
                parts = path.split("/branches/", 1)
                ws_id = urllib.parse.unquote(parts[0].split("/")[2])
                branch = urllib.parse.unquote(parts[1])
                state.deleted_branches.append((ws_id, branch))
                self._send_json(200, {"deleted": True})
                return
            if path.startswith("/workspaces/"):
                ws_id = urllib.parse.unquote(path.split("/")[2])
                state.deleted_workspaces.append(ws_id)
                self._send_json(200, {"deleted": True})
                return
            self._send_json(404, {"error": f"unhandled DELETE {path}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


@dataclass
class _DummyTaskConfig:
    docker_image: str = "python:3.12-slim"
    env: dict[str, str] = field(default_factory=lambda: {"TASK_VAR": "1"})
    user: str | None = "root"


def test_options_and_validation(tmp_path: Path) -> None:
    assert KelsonEnvironment.type() == "kelson"
    opts = KelsonEnvironmentOptions(url="http://127.0.0.1:8080", network="egress_allowlist")
    assert opts.network == "egress_allowlist"

    with pytest.raises(ValueError, match="http:// or https://"):
        KelsonEnvironment(tmp_path, "task-a", "sess-1", url="ftp://bad-host")

    with pytest.raises(ValueError, match="invalid network mode"):
        KelsonEnvironment(tmp_path, "task-a", "sess-1", url="http://127.0.0.1:8080", network="bogus")


def test_preflight_healthcheck() -> None:
    state = _MockKelsonState(api_key="secret-k")
    server, url = _start_mock_kelson(state)
    try:
        KelsonEnvironment.preflight({"url": url, "api_key": "secret-k"})

        state.healthy = False
        with pytest.raises(RuntimeError, match="preflight"):
            KelsonEnvironment.preflight(url=url, api_key="secret-k")
    finally:
        server.shutdown()


def test_full_trial_lifecycle_files_exec_receipts_and_diff(tmp_path: Path) -> None:
    state = _MockKelsonState(api_key="tok-123")
    server, url = _start_mock_kelson(state)
    receipt_dir = tmp_path / "receipts"
    env_dir = tmp_path / "env"
    env_dir.mkdir()

    try:
        env = KelsonEnvironment(
            environment_dir=env_dir,
            environment_name="tb-task-01",
            session_id="trial_abc_01",
            task_env_config=_DummyTaskConfig(),
            url=url,
            api_key="tok-123",
            network="egress_allowlist",
            allowed_hosts="pypi,github",
            receipt_dir=str(receipt_dir),
        )
        assert env.capabilities.supports_exec is True
        assert env.capabilities.supports_signed_receipts is True

        async def _run() -> None:
            await env.start()

            # Single file zero-VM upload + download roundtrip
            local_src = tmp_path / "hello.sh"
            local_src.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            os.chmod(local_src, 0o755)
            await env.upload_file(local_src, "/workspace/scripts/hello.sh")
            assert env._last_commit_id == "c_put_0003"

            downloaded = tmp_path / "out_hello.sh"
            await env.download_file("/workspace/scripts/hello.sh", downloaded)
            assert downloaded.read_text(encoding="utf-8") == "#!/bin/sh\necho hi\n"

            # Directory batch upload + download roundtrip
            src_dir = tmp_path / "pkg"
            (src_dir / "sub").mkdir(parents=True)
            (src_dir / "a.txt").write_text("alpha", encoding="utf-8")
            (src_dir / "sub" / "b.txt").write_text("beta", encoding="utf-8")
            await env.upload_dir(src_dir, "/workspace/project")
            assert env._last_commit_id == "c_batch_0002"
            assert "+new" in await env.diff()

            dl_dir = tmp_path / "dl_pkg"
            await env.download_dir("/workspace/project", dl_dir)
            assert (dl_dir / "a.txt").read_text(encoding="utf-8") == "alpha"
            assert (dl_dir / "sub" / "b.txt").read_text(encoding="utf-8") == "beta"

            # Exec with merged env, image from task config, and signed receipt persistence
            res = await env.exec(
                "pytest -q",
                cwd="/workspace/project",
                env={"TOKEN": "placeholder_123"},
                timeout_sec=60,
                user="root",
            )
            assert res.return_code == 0
            assert "ran:pytest -q" in (res.stdout or "")
            assert "env=placeholder_123" in (res.stdout or "")
            assert res.stderr == "warn:minor"

            # Verify exec request carried merged task env, image, allowlist, and cwd
            req = state.exec_requests[-1]
            assert req["image"] == "python:3.12-slim"
            assert req["env"]["TASK_VAR"] == "1"
            assert req["env"]["TOKEN"] == "placeholder_123"
            assert req["allowed_hosts"] == ["pypi", "github"]
            assert req["cwd"] == "project"

            # Timeout maps cleanly to exit 124
            to_res = await env.exec("__TIMEOUT__")
            assert to_res.return_code == 124

            # Zero-VM diff helper
            patch = await env.diff()
            assert "+new" in patch

            await env.stop(delete=True)

        asyncio.run(_run())

        assert env.workspace_id in state.deleted_workspaces
        assert len(env.receipts) == 2
        session_rcpt_dir = receipt_dir / "trial_abc_01"
        summary = json.loads((session_rcpt_dir / "summary.json").read_text(encoding="utf-8"))
        assert summary["receipt_count"] == 2
        assert all(item["verified"] is True for item in summary["receipts"])
        for item in summary["receipts"]:
            saved = json.loads(Path(item["path"]).read_text(encoding="utf-8"))
            assert saved["receipt"]["schema_version"] == "kelson-exec-receipt/v1"
    finally:
        server.shutdown()


def test_base_workspace_o1_fork_and_branch_cleanup(tmp_path: Path) -> None:
    state = _MockKelsonState()
    state.workspaces["tb-base-ws"] = {"main": {"README.md": b"seeded"}}
    server, url = _start_mock_kelson(state)

    try:
        env = KelsonEnvironment(
            environment_dir=tmp_path,
            environment_name="tb-fork",
            session_id="rollout-42",
            url=url,
            base_workspace_id="tb-base-ws",
        )
        assert env.workspace_id == "tb-base-ws"
        assert env.branch.startswith("trial/")

        async def _run() -> None:
            await env.start()
            dst = tmp_path / "README.md"
            await env.download_file("/workspace/README.md", dst)
            assert dst.read_bytes() == b"seeded"
            await env.stop(delete=True)

        asyncio.run(_run())

        # Deleting a forked trial deletes only its branch and evicts only its own lease,
        # NEVER the shared base workspace or sibling trials' leases!
        assert state.deleted_workspaces == []
        assert state.deleted_branches == [("tb-base-ws", env.branch)]
        assert state.evicted_leases == [("tb-base-ws", env.branch)]
    finally:
        server.shutdown()


def test_tampered_receipt_fails_verification(tmp_path: Path) -> None:
    state = _MockKelsonState(receipt_valid=False)
    server, url = _start_mock_kelson(state)

    try:
        env = KelsonEnvironment(
            environment_dir=tmp_path,
            environment_name="tb-tamper",
            session_id="sess-tamper",
            url=url,
            receipt_dir=str(tmp_path / "rcpts"),
            verify_receipts=True,
        )

        async def _run() -> None:
            await env.start()
            with pytest.raises(RuntimeError, match="failed signature verification"):
                await env.exec("echo hi")

        asyncio.run(_run())
    finally:
        server.shutdown()


def test_path_traversal_rejected_on_upload_and_auth_error_raised(tmp_path: Path) -> None:
    state = _MockKelsonState(api_key="correct-key")
    server, url = _start_mock_kelson(state)

    try:
        bad_auth_env = KelsonEnvironment(
            environment_dir=tmp_path,
            environment_name="tb-auth",
            session_id="sess-auth",
            url=url,
            api_key="wrong-key",
        )
        with pytest.raises(KelsonHttpError) as exc_info:
            asyncio.run(bad_auth_env.start())
        assert exc_info.value.status == 401

        good_env = KelsonEnvironment(
            environment_dir=tmp_path,
            environment_name="tb-path",
            session_id="sess-path",
            url=url,
            api_key="correct-key",
        )
        f = tmp_path / "x.txt"
        f.write_text("x", encoding="utf-8")
        with pytest.raises(ValueError, match="path traversal"):
            asyncio.run(good_env.upload_file(f, "/workspace/../../etc/passwd"))
    finally:
        server.shutdown()


def test_harbor_v026_capabilities_network_policy_post_start_hook_and_hardening(
    tmp_path: Path,
) -> None:
    state = _MockKelsonState()
    server, url = _start_mock_kelson(state)
    try:
        @dataclass
        class _Policy:
            mode: str = "allowlist"
            allowed_hosts: list[str] = field(default_factory=lambda: ["pypi.org"])

        @dataclass
        class _RichTaskConfig:
            docker_image: str = "python:3.12-slim"
            cpus: int = 4
            memory_mb: int = 4096
            env: dict[str, str] = field(default_factory=dict)

        hook_called: list[bool] = []

        class _HookedEnv(KelsonEnvironment):
            async def _upload_environment_dir_after_start(self) -> None:
                hook_called.append(True)

        env = _HookedEnv(
            environment_dir=tmp_path,
            environment_name="tb-v026",
            session_id="sess-v026",
            task_env_config=_RichTaskConfig(),
            url=url,
            network_policy=_Policy(),
            max_batch_bytes=2048,
        )

        # Capabilities advertise Harbor v0.26+ network fields.
        caps = env.capabilities
        assert caps.disable_internet is True
        assert caps.network_allowlist is True
        assert caps.network_allowlist_hostnames is True

        async def _run() -> None:
            await env.start()
            assert hook_called == [True]

            # network_policy allowlist + task cpus/memory_mb wired into exec payload.
            await env.exec("echo hi")
            req = state.exec_requests[-1]
            assert req["network"] == "egress_allowlist"
            assert req["allowed_hosts"] == ["pypi.org"]
            assert req["vcpu"] == 4
            assert req["memory_mib"] == 4096

            # network_policy disable_internet -> network="none".
            env.network_policy = {"disable_internet": True}
            await env.exec("echo offline")
            req2 = state.exec_requests[-1]
            assert req2["network"] == "none"
            assert "allowed_hosts" not in req2

            # download_dir handles trailing-slash directory entries without failing.
            ws_bucket = state.workspaces[env.workspace_id][env.branch]
            ws_bucket["proj/"] = b""  # simulated dir listing entry
            ws_bucket["proj/empty_sub/"] = b""
            ws_bucket["proj/sub/"] = b""
            ws_bucket["proj/sub/file.txt"] = b"ok-data"
            dl = tmp_path / "dl_dirs"
            await env.download_dir("/workspace/proj", dl)
            assert (dl / "empty_sub").is_dir()
            assert (dl / "sub" / "file.txt").read_bytes() == b"ok-data"

            # upload_dir enforces byte-budget chunking and rejects escaping symlinks.
            up = tmp_path / "up_budget"
            up.mkdir()
            (up / "f1.bin").write_bytes(b"A" * 1200)
            (up / "f2.bin").write_bytes(b"B" * 1200)
            (up / "big.bin").write_bytes(b"C" * 3000)  # > max_batch_bytes -> falls back to upload_file
            await env.upload_dir(up, "/workspace/budget")
            assert ws_bucket["budget/f1.bin"] == b"A" * 1200
            assert ws_bucket["budget/f2.bin"] == b"B" * 1200
            assert ws_bucket["budget/big.bin"] == b"C" * 3000

            # Escaping file symlink must be rejected.
            secret = tmp_path / "outside_secret.txt"
            secret.write_text("top-secret", encoding="utf-8")
            esc_dir = tmp_path / "esc_upload"
            esc_dir.mkdir()
            (esc_dir / "leak.txt").symlink_to(secret)
            with pytest.raises(ValueError, match="escaping symlink"):
                await env.upload_dir(esc_dir, "/workspace/esc")

            # Invalid receipt_id must be rejected before touching filesystem.
            env.options.receipt_dir = str(tmp_path / "rcpts_bad")
            with pytest.raises(ValueError, match="invalid receipt_id"):
                await env._fetch_and_store_receipt("../../etc/evil")

            await env.stop(delete=True)

        asyncio.run(_run())
    finally:
        server.shutdown()


def test_harbor_v026_network_mode_policy_resolution(tmp_path: Path) -> None:
    from enum import Enum

    class _NetworkMode(str, Enum):
        NO_NETWORK = "no-network"
        ALLOWLIST = "allowlist"
        PUBLIC = "public"

    @dataclass
    class _HarborPolicy:
        network_mode: _NetworkMode = _NetworkMode.PUBLIC
        allowed_hosts: list[str] = field(default_factory=list)

    # 1. Security: network_mode=no-network MUST override --ek network=full (never bypass offline task).
    env_offline = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-offline",
        session_id="sess-offline",
        url="http://127.0.0.1:8080",
        network="full",
        network_policy=_HarborPolicy(network_mode=_NetworkMode.NO_NETWORK),
    )
    assert env_offline._resolved_network_policy() == ("none", [])

    # 2. Empty allowlist (allowed_hosts=[]) MUST map strictly to "none", NEVER falling back to --ek network=full
    #    or widening via --ek allowed_hosts.
    env_empty_al = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-empty-al",
        session_id="sess-empty-al",
        url="http://127.0.0.1:8080",
        network="full",
        allowed_hosts=["evil.example.com"],
        network_policy=_HarborPolicy(network_mode=_NetworkMode.ALLOWLIST, allowed_hosts=[]),
    )
    assert env_empty_al._resolved_network_policy() == ("none", [])

    # 3. Non-empty allowlist resolves to egress_allowlist with policy hosts.
    env_al = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-al",
        session_id="sess-al",
        url="http://127.0.0.1:8080",
        network_policy=_HarborPolicy(
            network_mode=_NetworkMode.ALLOWLIST,
            allowed_hosts=["pypi.org", "github.com"],
        ),
    )
    assert env_al._resolved_network_policy() == ("egress_allowlist", ["pypi.org", "github.com"])

    # 4. network_mode=public with default Kelson options (no explicit --ek tightening) -> ("full", []).
    env_pub_default = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-pub",
        session_id="sess-pub",
        url="http://127.0.0.1:8080",
        network_policy=_HarborPolicy(network_mode=_NetworkMode.PUBLIC),
    )
    assert env_pub_default._resolved_network_policy() == ("full", [])

    # 5. network_mode=public respects explicit stricter --ek network=none.
    env_pub_tight_none = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-pub-none",
        session_id="sess-pub-none",
        url="http://127.0.0.1:8080",
        network="none",
        network_policy=_HarborPolicy(network_mode=_NetworkMode.PUBLIC),
    )
    assert env_pub_tight_none._resolved_network_policy() == ("none", [])

    # 6. network_mode=public respects explicit stricter --ek network=egress_allowlist --ek allowed_hosts=...
    env_pub_tight_al = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-pub-al",
        session_id="sess-pub-al",
        url="http://127.0.0.1:8080",
        network="egress_allowlist",
        allowed_hosts="pypi.org,files.pythonhosted.org",
        network_policy=_HarborPolicy(network_mode=_NetworkMode.PUBLIC),
    )
    assert env_pub_tight_al._resolved_network_policy() == (
        "egress_allowlist",
        ["pypi.org", "files.pythonhosted.org"],
    )

    # 7. network_mode=public respects explicit --ek allowed_hosts=... even when --ek network is omitted.
    env_pub_hosts_only = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-pub-hosts",
        session_id="sess-pub-hosts",
        url="http://127.0.0.1:8080",
        allowed_hosts=["api.openai.com"],
        network_policy={"network_mode": "public"},
    )
    assert env_pub_hosts_only._resolved_network_policy() == (
        "egress_allowlist",
        ["api.openai.com"],
    )

    # 8. network_mode=public with explicit --ek network=full stays ("full", []).
    env_pub_full = KelsonEnvironment(
        environment_dir=tmp_path,
        environment_name="tb-pub-full",
        session_id="sess-pub-full",
        url="http://127.0.0.1:8080",
        network="full",
        network_policy={"network_mode": "public"},
    )
    assert env_pub_full._resolved_network_policy() == ("full", [])


def test_http_redirect_strips_authorization_and_rejects_https_downgrade() -> None:
    import http.server
    import json as _json
    import threading
    import urllib.error
    import urllib.request
    from kelson_harbor.environment import _SafeRedirectHandler, _http_request_sync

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
        status, _, raw = _http_request_sync(
            "GET",
            f"http://127.0.0.1:{port}/redirect-cross-host",
            api_key="secret-harbor-key",
            timeout=5.0,
        )
        assert status == 200
        assert _json.loads(raw.decode("utf-8"))["path"] == "/cross-host-target"
        assert received_auth["/redirect-cross-host"] == "Bearer secret-harbor-key"
        assert received_auth["/cross-host-target"] is None

        status_same, _, raw_same = _http_request_sync(
            "GET",
            f"http://127.0.0.1:{port}/redirect-same-origin",
            api_key="secret-harbor-key",
            timeout=5.0,
        )
        assert status_same == 200
        assert _json.loads(raw_same.decode("utf-8"))["path"] == "/same-origin-target"
        assert received_auth["/same-origin-target"] == "Bearer secret-harbor-key"
    finally:
        server.shutdown()
        server.server_close()

    handler = _SafeRedirectHandler()
    https_req = urllib.request.Request(
        "https://API.Example.COM:443/v1/workspaces",
        headers={
            "Authorization": "Bearer secret-harbor-key",
            "Proxy-Authorization": "Basic proxy-secret",
        },
        method="GET",
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(
            https_req, None, 302, "Found", {}, "http://api.example.com/v1/workspaces"
        )
    assert "downgrade" in str(exc_info.value.reason).lower()

    same_req = handler.redirect_request(
        https_req, None, 302, "Found", {}, "https://api.example.com/v2/workspaces"
    )
    assert same_req is not None
    assert same_req.get_header("Authorization") == "Bearer secret-harbor-key"

    port_req = handler.redirect_request(
        https_req, None, 302, "Found", {}, "https://api.example.com:8443/v2/workspaces"
    )
    assert port_req is not None
    assert port_req.get_header("Authorization") is None
    assert port_req.get_header("Proxy-authorization") is None


def test_identifier_validation_rejects_traversal_and_encodes_branch_segments(
    tmp_path: Path,
) -> None:
    # Reject traversal / forbidden chars in base_workspace_id (allow_slash=False).
    for bad_ws in ("", ".", "..", "../other-ws", "a/b", "ws\\bad", "ws\0bad", "ws\nbad"):
        with pytest.raises(ValueError):
            KelsonEnvironment(
                environment_dir=tmp_path,
                environment_name="tb-sec",
                session_id="sess-sec",
                url="http://127.0.0.1:8080",
                base_workspace_id=bad_ws,
            )

    # Reject traversal / forbidden chars in branch (allow_slash=True).
    for bad_branch in (
        "",
        ".",
        "..",
        "../../other-ws",
        "/leading",
        "trailing/",
        "a//b",
        "a/../b",
        "a/./b",
        "br\\bad",
        "br\0bad",
        "br\x1fbad",
    ):
        with pytest.raises(ValueError):
            KelsonEnvironment(
                environment_dir=tmp_path,
                environment_name="tb-sec",
                session_id="sess-sec",
                url="http://127.0.0.1:8080",
                base_workspace_id="bench-ws",
                branch=bad_branch,
            )

    # Reject traversal / forbidden chars in base_branch (allow_slash=True).
    for bad_base_branch in ("", "..", "../evil", "a/../b", "/main", "main/"):
        with pytest.raises(ValueError):
            KelsonEnvironment(
                environment_dir=tmp_path,
                environment_name="tb-sec",
                session_id="sess-sec",
                url="http://127.0.0.1:8080",
                base_workspace_id="bench-ws",
                base_branch=bad_base_branch,
            )

    # preflight() also validates traversal identifiers before hitting /health.
    with pytest.raises(ValueError):
        KelsonEnvironment.preflight(
            {"url": "http://127.0.0.1:1", "base_workspace_id": "bench-ws", "branch": "../../other"}
        )

    # Segment-by-segment percent-encoding on DELETE /workspaces/{ws_id}/branches/{br_q}.
    state = _MockKelsonState()
    state.workspaces["bench-ws"] = {"main": {"a.txt": b"hi"}}
    server, url = _start_mock_kelson(state)
    try:
        special_branch = "feat/sub branch#1?q=2"
        env = KelsonEnvironment(
            environment_dir=tmp_path,
            environment_name="tb-enc",
            session_id="sess-enc",
            url=url,
            base_workspace_id="bench-ws",
            branch=special_branch,
        )

        async def _run() -> None:
            await env.start()
            await env.stop(delete=True)

        asyncio.run(_run())
        expected_delete_path = "/workspaces/bench-ws/branches/feat/sub%20branch%231%3Fq%3D2"
        assert expected_delete_path in state.raw_delete_paths
        assert state.deleted_branches == [("bench-ws", special_branch)]
    finally:
        server.shutdown()


def test_start_forks_custom_branch_when_base_workspace_unset(tmp_path: Path) -> None:
    state = _MockKelsonState()
    server, url = _start_mock_kelson(state)
    env_dir = tmp_path / "env_custom_branch"
    ws_seed_dir = env_dir / "workspace"
    ws_seed_dir.mkdir(parents=True)
    (ws_seed_dir / "seed.txt").write_text("seeded-on-exp-1", encoding="utf-8")

    try:
        env = KelsonEnvironment(
            environment_dir=env_dir,
            environment_name="tb-exp",
            session_id="sess-exp",
            url=url,
            branch="exp-1",
        )
        assert env.branch == "exp-1"

        async def _run() -> None:
            await env.start(force_build=True)
            assert state.fork_requests == [
                (
                    env.workspace_id,
                    {
                        "branch": "main",
                        "as_of": "c_init_0001",
                        "new_branch": "exp-1",
                    },
                )
            ]
            assert "exp-1" in state.workspaces[env.workspace_id]
            assert state.workspaces[env.workspace_id]["exp-1"]["seed.txt"] == b"seeded-on-exp-1"

            res = await env.exec("echo hi")
            assert res.return_code == 0
            assert state.exec_requests[-1]["branch"] == "exp-1"
            await env.stop(delete=True)

        asyncio.run(_run())
        assert env.workspace_id in state.deleted_workspaces

        # Default branch ("main") must NOT issue an unnecessary /fork call.
        state.fork_requests.clear()
        env_main = KelsonEnvironment(
            environment_dir=tmp_path,
            environment_name="tb-main",
            session_id="sess-main",
            url=url,
        )
        asyncio.run(env_main.start())
        assert state.fork_requests == []
        asyncio.run(env_main.stop(delete=True))
    finally:
        server.shutdown()



