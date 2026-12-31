"""Live E2E tests for Wave 3 Python SDK upgrades, AsyncKelsonClient, and 5 framework adapters."""

from __future__ import annotations

import asyncio
import io
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest

from kelson import AsyncKelsonClient, KelsonApiError, KelsonClient
from kelson.adapters import (
    KelsonAdkCodeExecutor,
    KelsonAdkToolset,
    KelsonDeepAgentsBackend,
    KelsonEnvironment,
    KelsonPydanticToolset,
    KelsonSandboxClient,
    KelsonSandboxClientOptions,
    KelsonSubmitted,
)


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
    data_dir: str,
    *,
    api_key: str | None = None,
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


class TestWave3PythonSdkAndAdapters(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="kelson-py-wave3-")
        cls.auth_tmpdir = tempfile.TemporaryDirectory(prefix="kelson-py-wave3-auth-")
        cls.proc, cls.base_url = _spawn_server(cls.tmpdir.name)
        cls.auth_proc, cls.auth_url = _spawn_server(
            cls.auth_tmpdir.name, api_key="py-wave3-secret"
        )
        cls.client = KelsonClient(cls.base_url, timeout=15.0)

    @classmethod
    def tearDownClass(cls) -> None:
        _stop_server(cls.proc)
        _stop_server(cls.auth_proc)
        cls.tmpdir.cleanup()
        cls.auth_tmpdir.cleanup()

    def test_01_sync_client_wave1_wave2_and_bearer_auth(self) -> None:
        ws = self.client.create_workspace("py-w3-sync")
        self.assertEqual(self.client.openapi()["openapi"], "3.1.0")
        self.assertTrue(
            any(w["workspace_id"] == "py-w3-sync" for w in self.client.list_workspaces())
        )
        w1 = ws.write("src/mod.py", "def val():\n    return 10\n", message="init")
        e1 = ws.edit("src/mod.py", [("10", "20")], message="bump")
        patch_text = ws.patch(w1["commit"], e1["commit"])
        self.assertIn("-    return 10", patch_text)
        self.assertIn("+    return 20", patch_text)

        payload = b"\x00\x01kelson-py-bytes\xff"
        ws.write_bytes("bin/raw.bin", payload, message="blob")
        self.assertEqual(ws.read_bytes("bin/raw.bin"), payload)
        self.assertEqual(ws.stat("bin/raw.bin")["kind"], "file")

        ws.batch(
            [
                {"op": "mkdir", "path": "docs", "recursive": True},
                {"op": "write", "path": "docs/a.md", "content": "# alpha\n"},
            ],
            message="batch",
        )
        self.assertIn("docs/a.md", ws.glob("docs/*.md"))
        ws.rename("docs/a.md", "docs/b.md")
        self.assertEqual(ws.read("docs/b.md"), "# alpha\n")
        ws.mkdir("tmp", recursive=True)
        ws.remove("tmp", recursive=True, force=True)

        gen_before = int(ws.head()["generation"])
        feat = ws.fork_branch("feat/py")
        feat.write("feat.txt", "hello\n")
        self.assertEqual(len(ws.branches()), 2)
        self.assertGreaterEqual(len(ws.log(limit=10)), 3)
        ws.delete_branch("feat/py")
        self.assertEqual(len(ws.branches()), 1)

        # Archive export/import round-trip.
        archive = ws.export_archive(format="tar.gz")
        clone = self.client.create_workspace("py-w3-clone")
        imp = clone.import_archive(archive, message="restore")
        self.assertGreaterEqual(imp["files_imported"], 2)
        self.assertEqual(clone.read_bytes("bin/raw.bin"), payload)
        self.assertTrue(self.client.delete_workspace("py-w3-clone")["deleted"])

        # SSE Last-Event-ID replay.
        ws.write("trigger.txt", "ping\n")
        events = []
        for ev in ws.watch(timeout=3.0, last_event_id=str(gen_before)):
            events.append(ev)
            if ev.event == "change":
                break
        self.assertTrue(any(e.event == "change" for e in events))

        # Bearer auth check.
        unauth = KelsonClient(self.auth_url)
        with self.assertRaises(KelsonApiError) as ctx:
            unauth.list_workspaces()
        self.assertEqual(ctx.exception.status_code, 401)
        authed = KelsonClient(self.auth_url, api_key="py-wave3-secret")
        self.assertEqual(authed.list_workspaces(), [])
        _ = self.client.list_sessions()
        _ = self.client.list_audit()

    def test_02_async_client_parity(self) -> None:
        async def _run() -> None:
            async with AsyncKelsonClient(self.base_url) as client:
                ws = await client.create_workspace("py-w3-async")
                await ws.write("a.txt", "line1\nline2\n")
                forks = await ws.fork_many(3, prefix="exp")
                self.assertEqual(len(forks), 3)
                exec_res = await forks[0].exec("printf 'async-ok\\n' > out.txt")
                self.assertTrue(exec_res.ok)
                self.assertEqual(await forks[0].read("out.txt"), "async-ok\n")
                gen_before = int((await ws.head())["generation"])
                await ws.write("b.txt", "changed\n")
                got_change = False
                async for ev in ws.watch(timeout=3.0, last_event_id=str(gen_before)):
                    if ev.event == "change":
                        got_change = True
                        break
                self.assertTrue(got_change)
                blob = await ws.export_archive(format="tar.gz")
                self.assertGreater(len(blob), 20)

        asyncio.run(_run())

    def test_03_deepagents_backend_adapter(self) -> None:
        ws = self.client.create_workspace("py-w3-deepagents")
        backend = KelsonDeepAgentsBackend(ws)
        self.assertTrue(backend.id.startswith("kelson:py-w3-deepagents:"))

        self.assertIsNone(backend.write("/src/app.py", "a = 1\nb = 2\na = 3\n").error)
        self.assertEqual(backend.read("/src/app.py", offset=0, limit=0).no_lines_requested, True)
        r = backend.read("/src/app.py", offset=-5, limit=2)
        self.assertEqual(r.start_line, 1)
        self.assertEqual(r.end_line, 2)
        self.assertEqual(r.next_offset, 2)
        self.assertEqual(r.total_lines, 3)

        # Literal grep escapes regex metacharacters (`a.b` must NOT match `aXb`).
        backend.write("/src/lit.txt", "literal a.b\nnot aXb\n")
        lit_hits = backend.grep("a.b", path="/src")
        self.assertEqual(len(lit_hits.matches or []), 1)
        self.assertEqual((lit_hits.matches or [])[0]["path"], "/src/lit.txt")

        # Edit uniqueness guard + replace_all.
        dup_err = backend.edit("/src/app.py", "a = ", "x = ", replace_all=False)
        self.assertIsNotNone(dup_err.error)
        edit_ok = backend.edit("/src/app.py", "a = ", "x = ", replace_all=True)
        self.assertEqual(edit_ok.occurrences, 2)

        # Batch upload/download + missing/dir error normalization.
        up = backend.upload_files([("/data/x.bin", b"\x01\x02"), ("/data/y.txt", b"hi")])
        self.assertTrue(all(item.error is None for item in up))
        dl = backend.download_files(["/data/x.bin", "/missing.txt", "/data"])
        self.assertEqual(dl[0].content, b"\x01\x02")
        self.assertEqual(dl[1].error, "file_not_found")
        self.assertEqual(dl[2].error, "is_directory")

        ls_res = backend.ls("/")
        self.assertTrue(any(e["path"] == "/src" and e["is_dir"] for e in ls_res.entries or []))
        glob_res = backend.glob("*.py")
        self.assertTrue(any(m["path"] == "/src/app.py" for m in glob_res.matches or []))
        exec_res = backend.execute("printf 'da-ok\\n' > da.txt && cat da.txt")
        self.assertEqual(exec_res.exit_code, 0)
        self.assertIn("da-ok", exec_res.output)
        self.assertIsNone(backend.delete("/data").error)

    def test_04_openai_agents_sandbox_adapter(self) -> None:
        async def _run() -> None:
            client = KelsonSandboxClient(
                KelsonSandboxClientOptions(base_url=self.base_url, workspace_id="py-w3-oai")
            )
            session = await client.create()
            try:
                self.assertTrue(await session.running())
                await session.write("hello.txt", io.BytesIO(b"oai-world"))
                data = (await session.read("hello.txt")).read()
                self.assertEqual(data, b"oai-world")
                with self.assertRaises(FileNotFoundError):
                    await session.read("nope.txt")
                res = await session.exec("printf", "argv-ok")
                self.assertEqual(res.exit_code, 0)
                self.assertEqual(res.stdout, "argv-ok")

                tar_buf = await session.persist_workspace()
                state = client.serialize_session_state(session)

                child = await session.fork("exp-oai")
                await child.write("hello.txt", io.BytesIO(b"child-change"))
                self.assertEqual((await session.read("hello.txt")).read(), b"oai-world")
                await session.hydrate_workspace(tar_buf)

                resumed = await client.resume(state)
                try:
                    self.assertEqual((await resumed.read("hello.txt")).read(), b"oai-world")
                finally:
                    await resumed.aclose()
            finally:
                await client.delete(session)

        asyncio.run(_run())

    def test_05_pydantic_ai_google_adk_and_mini_swe_adapters(self) -> None:
        # Pydantic AI toolset
        p_ws = self.client.create_workspace("py-w3-pydantic")
        toolset = KelsonPydanticToolset(p_ws)
        funcs = {fn.__name__: fn for fn in toolset.as_functions()}
        self.assertEqual(len(funcs), 10)
        tools_meta = asyncio.run(toolset.get_tools())
        self.assertIn("workspace_patch", tools_meta)
        asyncio.run(
            toolset.call_tool("workspace_write", {"path": "x.txt", "content": "one\n"})
        )
        self.assertEqual(
            asyncio.run(toolset.call_tool("workspace_read", {"path": "x.txt"})), "one\n"
        )

        # Google ADK CodeExecutor + Toolset
        adk_ws = self.client.create_workspace("py-w3-adk")
        executor = KelsonAdkCodeExecutor(adk_ws)
        out = executor.execute_code(
            None,
            SimpleNamespace(
                code="print(open('in.txt').read().strip().upper())",
                input_files=[{"name": "in.txt", "content": "adk-input\n"}],
            ),
        )
        self.assertEqual(out.stdout.strip(), "ADK-INPUT")
        adk_tools = asyncio.run(
            KelsonAdkToolset(adk_ws, tool_name_prefix="k_", tool_filter=["k_read_file"]).get_tools()
        )
        self.assertEqual(len(adk_tools), 1)
        self.assertEqual(adk_tools[0]("in.txt"), "adk-input\n")

        # mini-swe-agent Environment protocol
        swe_ws = self.client.create_workspace("py-w3-swe")
        base_ver = swe_ws.write("calc.py", "print(1)\n")["commit"]
        env = KelsonEnvironment(workspace=swe_ws)
        r = env.execute({"command": "printf 'print(2)\\n' > calc.py && cat calc.py"})
        self.assertEqual(r["returncode"], 0)
        self.assertIn("print(2)", r["output"])
        self.assertIn("print(2)", env.git_patch(base_ver))
        ser = env.serialize()
        self.assertEqual(ser["info"]["config"]["environment"]["workspace_id"], "py-w3-swe")
        self.assertNotIn("api_key", ser["info"]["config"]["environment"])
        with self.assertRaises(KelsonSubmitted) as sub:
            env.execute(
                {"command": "printf 'COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT\\npatch ready\\n'"}
            )
        self.assertIn("patch ready", str(sub.exception))


if __name__ == "__main__":
    unittest.main()
