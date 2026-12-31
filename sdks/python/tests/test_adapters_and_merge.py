"""Unit & integration tests for adapter upstream base-class inheritance, ADK output_files/toolset parity, and optional merge base."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
from dataclasses import dataclass, field
import http.server
import importlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any
import unittest

from kelson import AsyncKelsonClient, KelsonClient
from kelson.adapters import (
    KelsonAdkCodeExecutor,
    KelsonAdkToolset,
    KelsonPydanticToolset,
    KelsonSandboxClient,
    KelsonSandboxClientOptions,
)


def _reload_with_fake_modules(
    module_name: str, fake_modules: dict[str, ModuleType]
) -> ModuleType:
    """Reload a Kelson adapter module with mocked upstream packages in sys.modules, then restore."""
    saved: dict[str, ModuleType | None] = {}
    for name, mod in fake_modules.items():
        saved[name] = sys.modules.get(name)
        sys.modules[name] = mod
    try:
        mod = importlib.import_module(module_name)
        return importlib.reload(mod)
    finally:
        for name, prev in saved.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev


class _CaptureMergeHandler(http.server.BaseHTTPRequestHandler):
    captured_bodies: list[dict[str, Any]] = []

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        body = json.loads(raw.decode("utf-8"))
        self.__class__.captured_bodies.append(body)
        resp = json.dumps({"commit": "c-merged", "clean": True, "conflicts": []}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format: str, *args: object) -> None:
        return


class TestUpstreamBaseClassInheritance(unittest.TestCase):
    def test_openai_agents_subclasses_upstream_bases(self) -> None:
        agents_pkg = ModuleType("agents")
        sandbox_pkg = ModuleType("agents.sandbox")

        class FakeBaseSandboxClient(ABC):
            @abstractmethod
            async def create(self, **kwargs: Any) -> Any:
                raise NotImplementedError

            @abstractmethod
            async def delete(self, session: Any) -> Any:
                raise NotImplementedError

        class FakeBaseSandboxSession(ABC):
            @abstractmethod
            async def start(self) -> None:
                raise NotImplementedError

            @abstractmethod
            async def stop(self) -> None:
                raise NotImplementedError

        sandbox_pkg.BaseSandboxClient = FakeBaseSandboxClient  # type: ignore[attr-defined]
        sandbox_pkg.BaseSandboxSession = FakeBaseSandboxSession  # type: ignore[attr-defined]
        agents_pkg.sandbox = sandbox_pkg  # type: ignore[attr-defined]

        mod = _reload_with_fake_modules(
            "kelson.adapters.openai_agents",
            {"agents": agents_pkg, "agents.sandbox": sandbox_pkg},
        )
        try:
            self.assertTrue(issubclass(mod.KelsonSandboxClient, FakeBaseSandboxClient))
            self.assertTrue(issubclass(mod.KelsonSandboxSession, FakeBaseSandboxSession))
            client_inst = mod.KelsonSandboxClient()
            self.assertIsInstance(client_inst, FakeBaseSandboxClient)
            async_client = AsyncKelsonClient("http://127.0.0.1:1")
            session_inst = mod.KelsonSandboxSession(
                async_client,
                async_client.workspace("demo"),
                mod.KelsonSandboxClientOptions(),
            )
            self.assertIsInstance(session_inst, FakeBaseSandboxSession)
        finally:
            importlib.reload(mod)

    def test_pydantic_ai_subclasses_abstract_toolset(self) -> None:
        pydantic_pkg = ModuleType("pydantic_ai")
        toolsets_pkg = ModuleType("pydantic_ai.toolsets")

        class FakeAbstractToolset(ABC):
            @property
            @abstractmethod
            def id(self) -> str:
                raise NotImplementedError

            @abstractmethod
            async def get_tools(self, ctx: Any = None) -> Any:
                raise NotImplementedError

            @abstractmethod
            async def call_tool(
                self, name: str, tool_args: dict[str, Any], ctx: Any = None, tool: Any = None
            ) -> Any:
                raise NotImplementedError

        toolsets_pkg.AbstractToolset = FakeAbstractToolset  # type: ignore[attr-defined]
        pydantic_pkg.toolsets = toolsets_pkg  # type: ignore[attr-defined]

        mod = _reload_with_fake_modules(
            "kelson.adapters.pydantic_ai",
            {"pydantic_ai": pydantic_pkg, "pydantic_ai.toolsets": toolsets_pkg},
        )
        try:
            self.assertTrue(issubclass(mod.KelsonPydanticToolset, FakeAbstractToolset))
            ws = KelsonClient("http://127.0.0.1:1").workspace("demo")
            ts = mod.KelsonPydanticToolset(ws)
            self.assertIsInstance(ts, FakeAbstractToolset)
            self.assertEqual(ts.id, "kelson:demo:main")
        finally:
            importlib.reload(mod)

    def test_google_adk_subclasses_executor_and_toolset(self) -> None:
        google_pkg = ModuleType("google")
        adk_pkg = ModuleType("google.adk")
        exec_pkg = ModuleType("google.adk.code_executors")
        tools_pkg = ModuleType("google.adk.tools")
        base_ts_pkg = ModuleType("google.adk.tools.base_toolset")

        class FakeBaseCodeExecutor(ABC):
            def __init__(self) -> None:
                self.stateful = False

            @abstractmethod
            def execute_code(self, invocation_context: Any, code_execution_input: Any) -> Any:
                raise NotImplementedError

        class FakeBaseToolset(ABC):
            def __init__(
                self,
                *,
                tool_filter: Any = None,
                tool_name_prefix: str | None = None,
            ) -> None:
                self.tool_filter = tool_filter
                self.tool_name_prefix = tool_name_prefix

            @abstractmethod
            async def get_tools(self, readonly_context: Any = None) -> Any:
                raise NotImplementedError

            @abstractmethod
            async def close(self) -> None:
                raise NotImplementedError

        exec_pkg.BaseCodeExecutor = FakeBaseCodeExecutor  # type: ignore[attr-defined]
        base_ts_pkg.BaseToolset = FakeBaseToolset  # type: ignore[attr-defined]
        tools_pkg.base_toolset = base_ts_pkg  # type: ignore[attr-defined]
        adk_pkg.code_executors = exec_pkg  # type: ignore[attr-defined]
        adk_pkg.tools = tools_pkg  # type: ignore[attr-defined]
        google_pkg.adk = adk_pkg  # type: ignore[attr-defined]

        mod = _reload_with_fake_modules(
            "kelson.adapters.google_adk",
            {
                "google": google_pkg,
                "google.adk": adk_pkg,
                "google.adk.code_executors": exec_pkg,
                "google.adk.tools": tools_pkg,
                "google.adk.tools.base_toolset": base_ts_pkg,
            },
        )
        try:
            self.assertTrue(issubclass(mod.KelsonAdkCodeExecutor, FakeBaseCodeExecutor))
            self.assertTrue(issubclass(mod.KelsonAdkToolset, FakeBaseToolset))
            ws = KelsonClient("http://127.0.0.1:1").workspace("demo")
            executor = mod.KelsonAdkCodeExecutor(ws)
            toolset = mod.KelsonAdkToolset(ws, tool_name_prefix="k_")
            self.assertIsInstance(executor, FakeBaseCodeExecutor)
            self.assertIsInstance(toolset, FakeBaseToolset)
            self.assertEqual(executor.timeout_seconds, 120)
            self.assertEqual(toolset.tool_name_prefix, "k_")
        finally:
            importlib.reload(mod)

    def test_pydantic_ai_get_tools_returns_upstream_toolset_tool_and_fallback(self) -> None:
        # 1. Verify local fallback when pydantic_ai is absent
        ws = KelsonClient("http://127.0.0.1:1").workspace("demo")
        fallback_ts = KelsonPydanticToolset(ws)
        fallback_tools = asyncio.run(fallback_ts.get_tools())
        self.assertEqual(len(fallback_tools), 10)
        self.assertEqual(fallback_tools["workspace_read"].name, "workspace_read")
        self.assertIn("path", fallback_tools["workspace_read"].parameters_json_schema["properties"])

        # 2. Verify upstream ToolsetTool + ToolDefinition + pydantic_core SchemaValidator path
        pydantic_pkg = ModuleType("pydantic_ai")
        toolsets_pkg = ModuleType("pydantic_ai.toolsets")
        tools_pkg = ModuleType("pydantic_ai.tools")
        pydantic_core_pkg = ModuleType("pydantic_core")

        class FakeAbstractToolset(ABC):
            @property
            @abstractmethod
            def id(self) -> str:
                raise NotImplementedError

            @abstractmethod
            async def get_tools(self, ctx: Any = None) -> Any:
                raise NotImplementedError

            @abstractmethod
            async def call_tool(
                self, name: str, tool_args: dict[str, Any], ctx: Any = None, tool: Any = None
            ) -> Any:
                raise NotImplementedError

        @dataclass
        class FakeToolDefinition:
            name: str
            parameters_json_schema: dict[str, Any] = field(default_factory=dict)
            description: str | None = None

        @dataclass(kw_only=True)
        class FakeToolsetTool:
            toolset: Any
            tool_def: FakeToolDefinition
            max_retries: int
            args_validator: Any
            args_validator_func: Any = None

        class FakeSchemaValidator:
            def __init__(self, schema: Any) -> None:
                self.schema = schema

            def validate_json(self, data: str | bytes, **kwargs: Any) -> Any:
                del kwargs
                return json.loads(data)

            def validate_python(self, data: Any, **kwargs: Any) -> Any:
                del kwargs
                return data

        class FakeCoreSchema:
            @staticmethod
            def any_schema() -> dict[str, str]:
                return {"type": "any"}

        toolsets_pkg.AbstractToolset = FakeAbstractToolset  # type: ignore[attr-defined]
        toolsets_pkg.ToolsetTool = FakeToolsetTool  # type: ignore[attr-defined]
        tools_pkg.ToolDefinition = FakeToolDefinition  # type: ignore[attr-defined]
        pydantic_pkg.toolsets = toolsets_pkg  # type: ignore[attr-defined]
        pydantic_pkg.tools = tools_pkg  # type: ignore[attr-defined]
        pydantic_core_pkg.SchemaValidator = FakeSchemaValidator  # type: ignore[attr-defined]
        pydantic_core_pkg.core_schema = FakeCoreSchema  # type: ignore[attr-defined]

        mod = _reload_with_fake_modules(
            "kelson.adapters.pydantic_ai",
            {
                "pydantic_ai": pydantic_pkg,
                "pydantic_ai.toolsets": toolsets_pkg,
                "pydantic_ai.tools": tools_pkg,
                "pydantic_core": pydantic_core_pkg,
            },
        )
        try:
            ts = mod.KelsonPydanticToolset(ws)
            ctx = SimpleNamespace(max_retries=4)
            tools = asyncio.run(ts.get_tools(ctx))
            self.assertEqual(len(tools), 10)
            read_tool = tools["workspace_read"]
            self.assertIsInstance(read_tool, FakeToolsetTool)
            self.assertIs(read_tool.toolset, ts)
            self.assertIsInstance(read_tool.tool_def, FakeToolDefinition)
            self.assertEqual(read_tool.tool_def.name, "workspace_read")
            self.assertIn("path", read_tool.tool_def.parameters_json_schema["properties"])
            self.assertEqual(read_tool.max_retries, 4)
            self.assertIsInstance(read_tool.args_validator, FakeSchemaValidator)
            self.assertEqual(read_tool.args_validator.schema, {"type": "any"})

            # Explicit max_retries overrides ctx.max_retries
            ts_override = mod.KelsonPydanticToolset(ws, max_retries=2)
            override_tools = asyncio.run(ts_override.get_tools(ctx))
            self.assertEqual(override_tools["compute_exec"].max_retries, 2)
        finally:
            importlib.reload(mod)

        # 3. Verify upstream ToolsetTool works even when pydantic_core is unavailable
        mod_no_core = _reload_with_fake_modules(
            "kelson.adapters.pydantic_ai",
            {
                "pydantic_ai": pydantic_pkg,
                "pydantic_ai.toolsets": toolsets_pkg,
                "pydantic_ai.tools": tools_pkg,
                "pydantic_core": ModuleType("pydantic_core"),
            },
        )
        try:
            ts_no_core = mod_no_core.KelsonPydanticToolset(ws)
            tools_no_core = asyncio.run(ts_no_core.get_tools())
            t = tools_no_core["workspace_read"]
            self.assertIsInstance(t, FakeToolsetTool)
            self.assertEqual(t.max_retries, 1)
            self.assertEqual(t.args_validator.validate_json(b'{"path": "a.py"}'), {"path": "a.py"})
            self.assertEqual(t.args_validator.validate_python({"path": "a.py"}), {"path": "a.py"})
        finally:
            importlib.reload(mod_no_core)

    def test_google_adk_wraps_function_tool_and_upstream_code_execution_result(self) -> None:
        google_pkg = ModuleType("google")
        adk_pkg = ModuleType("google.adk")
        exec_pkg = ModuleType("google.adk.code_executors")
        exec_utils_pkg = ModuleType("google.adk.code_executors.code_execution_utils")
        tools_pkg = ModuleType("google.adk.tools")
        base_ts_pkg = ModuleType("google.adk.tools.base_toolset")

        class FakeBaseTool:
            def __init__(self, *, name: str, description: str) -> None:
                self.name = name
                self.description = description

        class FakeFunctionTool(FakeBaseTool):
            def __init__(self, func: Any) -> None:
                super().__init__(name=func.__name__, description=(func.__doc__ or "").strip())
                self.func = func

        @dataclass(frozen=True)
        class FakeAdkFile:
            name: str
            content: str | bytes
            mime_type: str = "text/plain"

        @dataclass
        class FakeCodeExecutionResult:
            stdout: str = ""
            stderr: str = ""
            output_files: list[FakeAdkFile] = field(default_factory=list)
            exit_code: int | None = None

        class FakeBaseCodeExecutor(ABC):
            @abstractmethod
            def execute_code(self, invocation_context: Any, code_execution_input: Any) -> Any:
                raise NotImplementedError

        class FakeBaseToolset(ABC):
            def __init__(
                self,
                *,
                tool_filter: Any = None,
                tool_name_prefix: str | None = None,
            ) -> None:
                self.tool_filter = tool_filter
                self.tool_name_prefix = tool_name_prefix

            @abstractmethod
            async def get_tools(self, readonly_context: Any = None) -> list[FakeBaseTool]:
                raise NotImplementedError

            @abstractmethod
            async def close(self) -> None:
                raise NotImplementedError

        exec_pkg.BaseCodeExecutor = FakeBaseCodeExecutor  # type: ignore[attr-defined]
        exec_utils_pkg.CodeExecutionResult = FakeCodeExecutionResult  # type: ignore[attr-defined]
        exec_utils_pkg.File = FakeAdkFile  # type: ignore[attr-defined]
        exec_pkg.code_execution_utils = exec_utils_pkg  # type: ignore[attr-defined]
        base_ts_pkg.BaseToolset = FakeBaseToolset  # type: ignore[attr-defined]
        tools_pkg.base_toolset = base_ts_pkg  # type: ignore[attr-defined]
        tools_pkg.BaseToolset = FakeBaseToolset  # type: ignore[attr-defined]
        tools_pkg.FunctionTool = FakeFunctionTool  # type: ignore[attr-defined]
        adk_pkg.code_executors = exec_pkg  # type: ignore[attr-defined]
        adk_pkg.tools = tools_pkg  # type: ignore[attr-defined]
        google_pkg.adk = adk_pkg  # type: ignore[attr-defined]

        mod = _reload_with_fake_modules(
            "kelson.adapters.google_adk",
            {
                "google": google_pkg,
                "google.adk": adk_pkg,
                "google.adk.code_executors": exec_pkg,
                "google.adk.code_executors.code_execution_utils": exec_utils_pkg,
                "google.adk.tools": tools_pkg,
                "google.adk.tools.base_toolset": base_ts_pkg,
            },
        )
        try:
            # Verify KelsonAdkToolset wraps tools in FunctionTool (subclass of BaseTool)
            ws = KelsonClient("http://127.0.0.1:1").workspace("demo")
            ts_all = mod.KelsonAdkToolset(ws)
            wrapped_tools = asyncio.run(ts_all.get_tools())
            self.assertEqual(len(wrapped_tools), 13)
            self.assertTrue(all(isinstance(t, FakeFunctionTool) for t in wrapped_tools))
            self.assertTrue(all(isinstance(t, FakeBaseTool) for t in wrapped_tools))
            self.assertIn("read_file", {t.name for t in wrapped_tools})

            # String list filter + prefix work on wrapped FunctionTool.name
            ts_filtered = mod.KelsonAdkToolset(
                ws, tool_name_prefix="k_", tool_filter=["k_read_file", "k_run_shell"]
            )
            filtered_tools = asyncio.run(ts_filtered.get_tools())
            self.assertEqual([t.name for t in filtered_tools], ["k_read_file", "k_run_shell"])
            self.assertTrue(all(isinstance(t, FakeFunctionTool) for t in filtered_tools))

            # Predicate filter receives wrapped BaseTool instance and readonly_context
            seen_ctx: list[Any] = []
            ts_pred = mod.KelsonAdkToolset(
                ws,
                tool_filter=lambda tool, ctx: (
                    seen_ctx.append((isinstance(tool, FakeBaseTool), ctx)) or tool.name == "read_file"
                ),
            )
            pred_tools = asyncio.run(ts_pred.get_tools(readonly_context="ro-ctx"))
            self.assertEqual([t.name for t in pred_tools], ["read_file"])
            self.assertTrue(all(is_bt and ctx == "ro-ctx" for is_bt, ctx in seen_ctx))

            # Verify KelsonAdkCodeExecutor.execute_code returns upstream CodeExecutionResult + File
            class _FakeWorkspace:
                def __init__(self) -> None:
                    self.written: dict[str, bytes] = {}
                    self.removed: list[str] = []

                def head(self) -> dict[str, str]:
                    return {"head": "c0"}

                def write(self, path: str, content: str, message: str = "") -> dict[str, str]:
                    del message
                    self.written[path] = content.encode("utf-8")
                    return {"commit": "c1"}

                def write_bytes(self, path: str, content: bytes, message: str = "") -> dict[str, str]:
                    del message
                    self.written[path] = content
                    return {"commit": "c1"}

                def exec(self, **kwargs: Any) -> Any:
                    del kwargs
                    return SimpleNamespace(stdout="hello adk\n", stderr="", committed_version="c2")

                def remove(self, path: str, force: bool = False) -> dict[str, Any]:
                    del force
                    self.removed.append(path)
                    return {"deleted": True}

                def listdir(self, path: str = "", at: str | None = None) -> list[dict[str, Any]]:
                    del path
                    if at == "c0":
                        return []
                    return [{"kind": "file", "path": "out.csv", "blob_hash": "h1"}]

                def read_bytes(self, path: str, at: str | None = None) -> bytes:
                    del path, at
                    return b"a,b\n1,2\n"

            executor = mod.KelsonAdkCodeExecutor(_FakeWorkspace())
            res = executor.execute_code(None, SimpleNamespace(code="print('hello adk')", input_files=[]))
            self.assertIsInstance(res, FakeCodeExecutionResult)
            self.assertEqual(res.stdout, "hello adk\n")
            self.assertEqual(len(res.output_files), 1)
            self.assertIsInstance(res.output_files[0], FakeAdkFile)
            self.assertEqual(res.output_files[0].name, "out.csv")
            self.assertEqual(res.output_files[0].content, b"a,b\n1,2\n")
            self.assertEqual(res.output_files[0].mime_type, "text/csv")
        finally:
            importlib.reload(mod)


class TestOptionalMergeBaseWireFormat(unittest.TestCase):
    def test_sync_and_async_merge_optional_base(self) -> None:
        _CaptureMergeHandler.captured_bodies = []
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CaptureMergeHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            ws = KelsonClient(url, timeout=5.0).workspace("ws-merge")

            # Explicit base (positional and keyword)
            ws.merge("base-1", "feat-a")
            ws.merge(base="base-2", theirs="feat-b")
            # Omitted / None / empty base -> must NOT include "base" in JSON body
            ws.merge(None, "feat-c")
            ws.merge("", "feat-d")
            ws.merge(theirs="feat-e")
            ws.merge("feat-f")

            async def _run_async() -> None:
                async with AsyncKelsonClient(url, timeout=5.0) as client:
                    aws = client.workspace("ws-merge")
                    await aws.merge("base-async", "feat-g")
                    await aws.merge(None, "feat-h")
                    await aws.merge("", "feat-i")
                    await aws.merge(theirs="feat-j")
                    await aws.merge("feat-k")

            asyncio.run(_run_async())

            bodies = _CaptureMergeHandler.captured_bodies
            self.assertEqual(
                bodies,
                [
                    {"ours": "main", "theirs": "feat-a", "base": "base-1"},
                    {"ours": "main", "theirs": "feat-b", "base": "base-2"},
                    {"ours": "main", "theirs": "feat-c"},
                    {"ours": "main", "theirs": "feat-d"},
                    {"ours": "main", "theirs": "feat-e"},
                    {"ours": "main", "theirs": "feat-f"},
                    {"ours": "main", "theirs": "feat-g", "base": "base-async"},
                    {"ours": "main", "theirs": "feat-h"},
                    {"ours": "main", "theirs": "feat-i"},
                    {"ours": "main", "theirs": "feat-j"},
                    {"ours": "main", "theirs": "feat-k"},
                ],
            )
            with self.assertRaises(ValueError):
                ws.merge()
        finally:
            server.shutdown()
            server.server_close()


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


class TestAdkOutputFilesAndExpandedToolsetLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="kelson-py-adk-parity-")
        port = _free_port()
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.proc = subprocess.Popen(
            [
                _find_kelson_binary(),
                "--data-dir",
                cls.tmpdir.name,
                "serve",
                "--addr",
                f"127.0.0.1:{port}",
                "--compute-backend",
                "local",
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
            try:
                if cls.client.health().get("status") == "ok":
                    return
            except Exception:
                time.sleep(0.05)
        cls.proc.kill()
        raise TimeoutError("Timed out waiting for kelson serve")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.proc.poll() is None:
            cls.proc.terminate()
            cls.proc.wait(timeout=10)
        cls.tmpdir.cleanup()

    def test_adk_execute_code_collects_created_and_modified_output_files(self) -> None:
        ws = self.client.create_workspace("py-adk-outputs")
        ws.write("untouched.txt", "keep\n")
        executor = KelsonAdkCodeExecutor(ws)
        code = (
            "with open('in.txt', 'a') as f:\n"
            "    f.write('modified\\n')\n"
            "with open('report.json', 'w') as f:\n"
            "    f.write('{\"ok\":true}')\n"
            "with open('chart.png', 'wb') as f:\n"
            "    f.write(b'\\x89PNG\\r\\n\\x1a\\n')\n"
            "print('done')\n"
        )
        res = executor.execute_code(
            None,
            SimpleNamespace(
                code=code,
                input_files=[{"name": "in.txt", "content": "orig\n"}],
            ),
        )
        self.assertEqual(res.stdout.strip(), "done")
        by_name = {f.name: f for f in res.output_files}
        self.assertNotIn("untouched.txt", by_name)
        self.assertNotIn(".kelson_adk_exec.py", by_name)
        self.assertEqual(set(by_name.keys()), {"in.txt", "report.json", "chart.png"})
        self.assertEqual(by_name["in.txt"].content, b"orig\nmodified\n")
        self.assertEqual(by_name["report.json"].content, b'{"ok":true}')
        self.assertEqual(by_name["report.json"].mime_type, "application/json")
        self.assertEqual(by_name["chart.png"].content, b"\x89PNG\r\n\x1a\n")
        self.assertEqual(by_name["chart.png"].mime_type, "image/png")

    def test_adk_toolset_full_parity(self) -> None:
        ws = self.client.create_workspace("py-adk-toolset")
        toolset = KelsonAdkToolset(ws)
        tools = {fn.__name__: fn for fn in asyncio.run(toolset.get_tools())}
        expected = {
            "read_file",
            "write_file",
            "edit_file",
            "list_files",
            "glob_files",
            "grep_files",
            "remove_path",
            "rename_path",
            "diff_workspace",
            "patch_workspace",
            "fork_branch",
            "merge_branch",
            "run_shell",
        }
        self.assertEqual(set(tools.keys()), expected)

        c1 = tools["write_file"]("src/a.txt", "hello world\n")["commit"]
        c2 = tools["edit_file"]("src/a.txt", "world", "kelson")["commit"]
        self.assertEqual(tools["read_file"]("src/a.txt"), "hello kelson\n")
        self.assertIn("src/a.txt", tools["glob_files"]("src/*.txt"))
        self.assertIn("+hello kelson", tools["diff_workspace"](c1, c2))
        self.assertIn("+hello kelson", tools["patch_workspace"](c1, c2))

        fork_info = tools["fork_branch"]("feat/adk", as_of=c2)
        self.assertEqual(fork_info["branch"], "feat/adk")
        feat_ws = self.client.workspace(ws.workspace_id, branch="feat/adk")
        feat_ws.write("src/feat.txt", "from branch\n")

        merged = tools["merge_branch"]("feat/adk", base=c2)
        self.assertTrue(merged["clean"])
        self.assertEqual(tools["read_file"]("src/feat.txt"), "from branch\n")

        tools["rename_path"]("src/feat.txt", "src/renamed.txt")
        self.assertEqual(tools["read_file"]("src/renamed.txt"), "from branch\n")
        tools["remove_path"]("src/renamed.txt")
        self.assertNotIn("src/renamed.txt", tools["list_files"]("src"))

    def test_openai_agents_create_new_branch_on_existing_workspace(self) -> None:
        ws = self.client.create_workspace("py-oai-existing")
        ws.write("base.txt", "from-main\n")

        async def _run() -> None:
            oai_client = KelsonSandboxClient()
            # 1. Creating a session on a new branch of an existing workspace must fork from main (not HTTP 409)
            session = await oai_client.create(
                options=KelsonSandboxClientOptions(
                    base_url=self.base_url,
                    workspace_id="py-oai-existing",
                    branch="feat/new-branch",
                )
            )
            try:
                self.assertEqual(session.workspace_id, "py-oai-existing")
                self.assertEqual(session.branch, "feat/new-branch")
                self.assertEqual((await session.read("base.txt")).read(), b"from-main\n")
                await session.write("branch_only.txt", io.BytesIO(b"isolated\n"))
            finally:
                await session.aclose()

            # Main branch must not see branch-only writes
            self.assertEqual(ws.read("base.txt"), "from-main\n")
            self.assertNotIn("branch_only.txt", ws.list())

            # 2. Creating a session on a non-main branch of a brand-new workspace creates + forks it
            fresh_session = await oai_client.create(
                options=KelsonSandboxClientOptions(
                    base_url=self.base_url,
                    workspace_id="py-oai-brand-new",
                    branch="feat/init",
                )
            )
            try:
                self.assertEqual(fresh_session.workspace_id, "py-oai-brand-new")
                self.assertEqual(fresh_session.branch, "feat/init")
                await fresh_session.write("hello.txt", io.BytesIO(b"fresh-branch\n"))
                self.assertEqual((await fresh_session.read("hello.txt")).read(), b"fresh-branch\n")
            finally:
                await fresh_session.aclose()

            # 3. Creating a session with workspace_id=None and custom branch also forks that branch
            auto_session = await oai_client.create(
                options=KelsonSandboxClientOptions(
                    base_url=self.base_url,
                    workspace_id=None,
                    branch="feat/auto",
                )
            )
            try:
                self.assertEqual(auto_session.branch, "feat/auto")
            finally:
                await auto_session.aclose()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
