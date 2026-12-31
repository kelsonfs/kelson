"""Google ADK `BaseCodeExecutor` + `BaseToolset` adapters for Kelson workspaces."""

from __future__ import annotations

from dataclasses import dataclass, field
import mimetypes
from typing import Any, Callable

from ..client import Workspace

try:  # pragma: no cover - used when `google-adk` is installed
    from google.adk.code_executors import BaseCodeExecutor  # type: ignore[import-not-found]
except ImportError:
    try:  # pragma: no cover - alternate submodule path
        from google.adk.code_executors.base_code_executor import (  # type: ignore[import-not-found]
            BaseCodeExecutor,
        )
    except ImportError:
        BaseCodeExecutor = object  # type: ignore[assignment,misc]

try:  # pragma: no cover - used when `google-adk` is installed
    from google.adk.tools.base_toolset import BaseToolset  # type: ignore[import-not-found]
except ImportError:
    try:  # pragma: no cover - alternate top-level export
        from google.adk.tools import BaseToolset  # type: ignore[import-not-found]
    except ImportError:
        BaseToolset = object  # type: ignore[assignment,misc]

try:  # pragma: no cover - used when `google-adk` is installed
    from google.adk.tools import FunctionTool  # type: ignore[import-not-found]
except ImportError:
    try:  # pragma: no cover - alternate submodule path
        from google.adk.tools.function_tool import FunctionTool  # type: ignore[import-not-found]
    except ImportError:
        FunctionTool = None  # type: ignore[assignment,misc]

try:  # pragma: no cover - used when `google-adk` is installed
    from google.adk.code_executors.code_execution_utils import (  # type: ignore[import-not-found]
        CodeExecutionResult as _UpstreamCodeExecutionResult,
        File as _UpstreamCodeExecutionFile,
    )
except ImportError:
    try:  # pragma: no cover - partial upstream export
        from google.adk.code_executors.code_execution_utils import (  # type: ignore[import-not-found]
            CodeExecutionResult as _UpstreamCodeExecutionResult,
        )
    except ImportError:
        _UpstreamCodeExecutionResult = None  # type: ignore[assignment,misc]
    _UpstreamCodeExecutionFile = None  # type: ignore[assignment,misc]


@dataclass
class AdkCodeOutputFile:
    name: str
    content: bytes
    mime_type: str = "application/octet-stream"


@dataclass
class AdkCodeExecutionResult:
    stdout: str = ""
    stderr: str = ""
    output_files: list[AdkCodeOutputFile] = field(default_factory=list)


def _snapshot_tree_hashes(ws: Workspace, at: str) -> dict[str, str | None]:
    """Walk the workspace tree at commit `at` via `listdir` and map file paths to blob hashes."""
    hashes: dict[str, str | None] = {}
    stack = [""]
    while stack:
        cur = stack.pop()
        for entry in ws.listdir(cur, at=at):
            kind = entry.get("kind")
            entry_path = str(entry.get("path", "")).lstrip("/")
            if not entry_path:
                continue
            if kind == "directory":
                stack.append(entry_path)
            elif kind == "file":
                hashes[entry_path] = entry.get("blob_hash")
    return hashes


class KelsonAdkCodeExecutor(BaseCodeExecutor):  # type: ignore[misc]
    """Google ADK `BaseCodeExecutor`-compatible executor backed by Kelson compute."""

    def __init__(
        self,
        workspace: Workspace,
        *,
        timeout_seconds: int = 120,
        commit: bool = True,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
    ) -> None:
        if BaseCodeExecutor is not object:
            try:
                super().__init__()
            except TypeError:
                pass
        # Use object.__setattr__ so this works seamlessly even when BaseCodeExecutor is a Pydantic BaseModel.
        object.__setattr__(self, "_ws", workspace)
        object.__setattr__(self, "timeout_seconds", timeout_seconds)
        object.__setattr__(self, "commit", commit)
        object.__setattr__(self, "network", network)
        object.__setattr__(self, "allowed_hosts", allowed_hosts)

    def execute_code(
        self,
        invocation_context: Any,
        code_execution_input: Any,
    ) -> Any:
        del invocation_context
        code = getattr(code_execution_input, "code", "")
        input_files = getattr(code_execution_input, "input_files", None) or []
        for f in input_files:
            name = getattr(f, "name", None) or f["name"]
            raw = getattr(f, "content", None) if not isinstance(f, dict) else f["content"]
            if isinstance(raw, str):
                self._ws.write(name, raw, message="adk input file")
            else:
                self._ws.write_bytes(name, bytes(raw), message="adk input file")

        before_head = str(self._ws.head()["head"])
        script_path = ".kelson_adk_exec.py"
        self._ws.write(script_path, code, message="adk execute_code script")
        try:
            res = self._ws.exec(
                argv=["python3", script_path],
                timeout_ms=self.timeout_seconds * 1000,
                commit=self.commit,
                network=self.network,
                allowed_hosts=self.allowed_hosts,
            )
        finally:
            try:
                self._ws.remove(script_path, force=True)
            except Exception:
                pass

        file_cls: Any = _UpstreamCodeExecutionFile or AdkCodeOutputFile
        result_cls: Any = _UpstreamCodeExecutionResult or AdkCodeExecutionResult
        output_files: list[Any] = []
        if self.commit and res.committed_version:
            before_hashes = _snapshot_tree_hashes(self._ws, before_head)
            after_hashes = _snapshot_tree_hashes(self._ws, res.committed_version)
            for path in sorted(after_hashes):
                if path == script_path:
                    continue
                if path not in before_hashes or after_hashes[path] != before_hashes[path]:
                    data = self._ws.read_bytes(path, at=res.committed_version)
                    mime_type, _ = mimetypes.guess_type(path)
                    output_files.append(
                        file_cls(
                            name=path,
                            content=data,
                            mime_type=mime_type or "application/octet-stream",
                        )
                    )

        return result_cls(
            stdout=res.stdout,
            stderr=res.stderr,
            output_files=output_files,
        )


class KelsonAdkToolset(BaseToolset):  # type: ignore[misc]
    """Google ADK `BaseToolset`-compatible toolset exposing Kelson tools with optional filtering."""

    def __init__(
        self,
        workspace: Workspace,
        *,
        tool_filter: list[str] | Callable[[Any, Any], bool] | None = None,
        tool_name_prefix: str | None = None,
    ) -> None:
        if BaseToolset is not object:
            try:
                super().__init__(tool_filter=tool_filter, tool_name_prefix=tool_name_prefix)
            except TypeError:
                try:
                    super().__init__()
                except TypeError:
                    pass
        self._ws = workspace
        self.tool_filter = tool_filter
        self.tool_name_prefix = tool_name_prefix or ""

    def _build_tools(self) -> list[Callable[..., Any]]:
        ws = self._ws

        def read_file(path: str, at: str | None = None) -> str:
            """Read a workspace file without booting a VM."""
            return ws.read(path, at=at)

        def write_file(path: str, content: str, message: str = "adk write") -> dict[str, Any]:
            """Write and commit a workspace file without booting a VM."""
            return ws.write(path, content, message=message)

        def edit_file(
            path: str, old_text: str, new_text: str, message: str = "adk edit"
        ) -> dict[str, Any]:
            """Apply an exact text replacement commit without booting a VM."""
            return ws.edit(path, [(old_text, new_text)], message=message)

        def list_files(dir: str = "", recursive: bool = True) -> list[str]:
            """List files in a workspace directory without booting a VM."""
            return ws.list(dir=dir, recursive=recursive)

        def glob_files(pattern: str) -> list[str]:
            """Match workspace paths with a glob pattern without booting a VM."""
            return ws.glob(pattern)

        def grep_files(
            pattern: str, smart_case: bool = False, case_insensitive: bool = False
        ) -> list[dict[str, Any]]:
            """Search workspace files by regex without booting a VM."""
            return ws.grep(pattern, smart_case=smart_case, case_insensitive=case_insensitive)

        def remove_path(
            path: str, recursive: bool = False, force: bool = False
        ) -> dict[str, Any]:
            """Remove a file or directory from the workspace without booting a VM."""
            return ws.remove(path, recursive=recursive, force=force)

        def rename_path(source: str, destination: str) -> dict[str, Any]:
            """Rename or move a file or directory within the workspace without booting a VM."""
            return ws.rename(source, destination)

        def diff_workspace(from_version: str, to_version: str) -> str:
            """Return unified diff between two workspace commits without booting a VM."""
            return ws.diff(from_version, to_version)

        def patch_workspace(from_version: str, to_version: str) -> str:
            """Return a git-apply compatible patch between two workspace commits."""
            return ws.patch(from_version, to_version)

        def fork_branch(new_branch: str, as_of: str | None = None) -> dict[str, str]:
            """Create an O(1) forked branch inside the workspace."""
            child = ws.fork_branch(new_branch, as_of=as_of)
            return {"workspace_id": child.workspace_id, "branch": child.branch}

        def merge_branch(
            theirs: str, base: str | None = None, ours: str | None = None
        ) -> dict[str, Any]:
            """Three-way merge another branch into the workspace (auto-computes LCA when base is omitted)."""
            return ws.merge(base=base, theirs=theirs, ours=ours)

        def run_shell(command: str, commit: bool = True) -> dict[str, Any]:
            """Execute a shell command in Kelson compute."""
            r = ws.exec(command, commit=commit)
            return {
                "exit_code": r.exit_code,
                "stdout": r.stdout,
                "stderr": r.stderr,
                "committed_version": r.committed_version,
            }

        raw_tools = [
            read_file,
            write_file,
            edit_file,
            list_files,
            glob_files,
            grep_files,
            remove_path,
            rename_path,
            diff_workspace,
            patch_workspace,
            fork_branch,
            merge_branch,
            run_shell,
        ]
        result: list[Callable[..., Any]] = []
        for fn in raw_tools:
            if self.tool_name_prefix:
                fn.__name__ = f"{self.tool_name_prefix}{fn.__name__}"
            result.append(fn)
        return result

    async def get_tools(self, readonly_context: Any = None) -> list[Any]:
        raw_tools = self._build_tools()
        tools: list[Any] = (
            [FunctionTool(fn) for fn in raw_tools] if FunctionTool is not None else raw_tools
        )
        if self.tool_filter is None:
            return tools
        if callable(self.tool_filter):
            return [t for t in tools if self.tool_filter(t, readonly_context)]
        allowed = set(self.tool_filter)
        return [t for t in tools if getattr(t, "name", getattr(t, "__name__", "")) in allowed]

    async def close(self) -> None:
        return None
