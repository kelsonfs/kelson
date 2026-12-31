"""Pydantic AI `AbstractToolset` adapter for Kelson workspaces."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
from typing import Any, Callable

from ..client import Workspace

try:  # pragma: no cover - used when `pydantic-ai` is installed
    from pydantic_ai.toolsets import AbstractToolset  # type: ignore[import-not-found]
except ImportError:
    try:  # pragma: no cover - alternate submodule path
        from pydantic_ai.toolsets.abstract import AbstractToolset  # type: ignore[import-not-found]
    except ImportError:
        AbstractToolset = object  # type: ignore[assignment,misc]

try:  # pragma: no cover - used when `pydantic-ai` is installed
    from pydantic_ai.toolsets import ToolsetTool  # type: ignore[import-not-found]
except ImportError:
    try:  # pragma: no cover - alternate submodule path
        from pydantic_ai.toolsets.abstract import ToolsetTool  # type: ignore[import-not-found]
    except ImportError:
        ToolsetTool = None  # type: ignore[assignment,misc]

try:  # pragma: no cover - used when `pydantic-ai` is installed
    from pydantic_ai.tools import ToolDefinition  # type: ignore[import-not-found]
except ImportError:
    try:  # pragma: no cover - top-level re-export
        from pydantic_ai import ToolDefinition  # type: ignore[import-not-found]
    except ImportError:
        ToolDefinition = None  # type: ignore[assignment,misc]

try:  # pragma: no cover - used when `pydantic-core` is installed
    from pydantic_core import SchemaValidator as _SchemaValidator  # type: ignore[import-not-found]
    from pydantic_core import core_schema as _core_schema  # type: ignore[import-not-found]
except ImportError:
    _SchemaValidator = None  # type: ignore[assignment,misc]
    _core_schema = None  # type: ignore[assignment,misc]


class _PassthroughArgsValidator:
    """Minimal `pydantic_ai.toolsets.abstract.SchemaValidatorProt` fallback."""

    def validate_json(
        self,
        input: str | bytes | bytearray,
        *,
        allow_partial: bool | str = False,
        **kwargs: Any,
    ) -> Any:
        del allow_partial, kwargs
        raw = input.decode("utf-8") if isinstance(input, (bytes, bytearray)) else input
        return json.loads(raw)

    def validate_python(
        self,
        input: Any,
        *,
        allow_partial: bool | str = False,
        **kwargs: Any,
    ) -> Any:
        del allow_partial, kwargs
        return input


def _default_args_validator() -> Any:
    if _SchemaValidator is not None and _core_schema is not None:
        return _SchemaValidator(_core_schema.any_schema())
    return _PassthroughArgsValidator()


@dataclass
class KelsonToolDef:
    """Minimal tool definition matching `pydantic_ai.tools.ToolDefinition` fields."""

    name: str
    description: str
    parameters_json_schema: dict[str, Any]


class KelsonPydanticToolset(AbstractToolset):  # type: ignore[misc]
    """Pydantic AI toolset exposing Kelson zero-VM workspace tools + on-demand compute."""

    def __init__(
        self,
        workspace: Workspace,
        *,
        toolset_id: str | None = None,
        max_retries: int | None = None,
    ) -> None:
        self._ws = workspace
        self._id = toolset_id or f"kelson:{workspace.workspace_id}:{workspace.branch}"
        self._max_retries = max_retries

    @property
    def id(self) -> str:
        return self._id

    def as_functions(self) -> list[Callable[..., Any]]:
        """Return 10 typed callables usable directly as `Agent(..., tools=toolset.as_functions())`."""
        ws = self._ws

        def workspace_read(path: str, at: str | None = None) -> str:
            """Read a UTF-8 file from the workspace without booting a VM."""
            return ws.read(path, at=at)

        def workspace_write(path: str, content: str, message: str = "agent write") -> dict[str, Any]:
            """Write and commit a file without booting a VM."""
            return ws.write(path, content, message=message)

        def workspace_edit(
            path: str, old_text: str, new_text: str, message: str = "agent edit"
        ) -> dict[str, Any]:
            """Apply an exact text replacement commit without booting a VM."""
            return ws.edit(path, [(old_text, new_text)], message=message)

        def workspace_list(dir: str = "", recursive: bool = True) -> list[str]:
            """List files in the workspace without booting a VM."""
            return ws.list(dir=dir, recursive=recursive)

        def workspace_glob(pattern: str) -> list[str]:
            """Match workspace paths with a glob pattern without booting a VM."""
            return ws.glob(pattern)

        def workspace_grep(
            pattern: str, smart_case: bool = False, case_insensitive: bool = False
        ) -> list[dict[str, Any]]:
            """Search workspace files by regex without booting a VM."""
            return ws.grep(pattern, smart_case=smart_case, case_insensitive=case_insensitive)

        def workspace_diff(from_version: str, to_version: str) -> str:
            """Return unified diff between two commits."""
            return ws.diff(from_version, to_version)

        def workspace_patch(from_version: str, to_version: str) -> str:
            """Return git-apply compatible patch between two commits."""
            return ws.patch(from_version, to_version)

        def workspace_fork(new_branch: str, as_of: str | None = None) -> dict[str, str]:
            """Create an O(1) forked branch inside the workspace."""
            child = ws.fork_branch(new_branch, as_of=as_of)
            return {"workspace_id": child.workspace_id, "branch": child.branch}

        def compute_exec(command: str, commit: bool = True) -> dict[str, Any]:
            """Run a shell command in an attached sandbox (commits mutations by default)."""
            res = ws.exec(command, commit=commit)
            return {
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "committed_version": res.committed_version,
                "warm_lease_hit": res.warm_lease_hit,
            }

        return [
            workspace_read,
            workspace_write,
            workspace_edit,
            workspace_list,
            workspace_glob,
            workspace_grep,
            workspace_diff,
            workspace_patch,
            workspace_fork,
            compute_exec,
        ]

    def _tool_map(self) -> dict[str, tuple[KelsonToolDef, Callable[..., Any]]]:
        schemas: dict[str, dict[str, Any]] = {
            "workspace_read": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "at": {"type": "string"}},
                "required": ["path"],
            },
            "workspace_write": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "message": {"type": "string"},
                },
                "required": ["path", "content"],
            },
            "workspace_edit": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                    "message": {"type": "string"},
                },
                "required": ["path", "old_text", "new_text"],
            },
            "workspace_list": {
                "type": "object",
                "properties": {"dir": {"type": "string"}, "recursive": {"type": "boolean"}},
            },
            "workspace_glob": {
                "type": "object",
                "properties": {"pattern": {"type": "string"}},
                "required": ["pattern"],
            },
            "workspace_grep": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "smart_case": {"type": "boolean"},
                    "case_insensitive": {"type": "boolean"},
                },
                "required": ["pattern"],
            },
            "workspace_diff": {
                "type": "object",
                "properties": {
                    "from_version": {"type": "string"},
                    "to_version": {"type": "string"},
                },
                "required": ["from_version", "to_version"],
            },
            "workspace_patch": {
                "type": "object",
                "properties": {
                    "from_version": {"type": "string"},
                    "to_version": {"type": "string"},
                },
                "required": ["from_version", "to_version"],
            },
            "workspace_fork": {
                "type": "object",
                "properties": {"new_branch": {"type": "string"}, "as_of": {"type": "string"}},
                "required": ["new_branch"],
            },
            "compute_exec": {
                "type": "object",
                "properties": {"command": {"type": "string"}, "commit": {"type": "boolean"}},
                "required": ["command"],
            },
        }
        out: dict[str, tuple[KelsonToolDef, Callable[..., Any]]] = {}
        for fn in self.as_functions():
            name = fn.__name__
            out[name] = (
                KelsonToolDef(
                    name=name,
                    description=(fn.__doc__ or "").strip(),
                    parameters_json_schema=schemas[name],
                ),
                fn,
            )
        return out

    async def get_tools(self, ctx: Any = None) -> dict[str, Any]:
        tool_map = self._tool_map()
        if ToolsetTool is not None and ToolDefinition is not None:
            if self._max_retries is not None:
                max_retries = self._max_retries
            else:
                ctx_retries = getattr(ctx, "max_retries", None)
                max_retries = int(ctx_retries) if isinstance(ctx_retries, int) else 1
            validator = _default_args_validator()
            result: dict[str, Any] = {}
            for name, (meta, _) in tool_map.items():
                tool_def = ToolDefinition(
                    name=meta.name,
                    description=meta.description,
                    parameters_json_schema=meta.parameters_json_schema,
                )
                result[name] = ToolsetTool(
                    toolset=self,
                    tool_def=tool_def,
                    max_retries=max_retries,
                    args_validator=validator,
                )
            return result
        return {name: meta for name, (meta, _) in tool_map.items()}

    async def call_tool(
        self,
        name: str,
        tool_args: dict[str, Any],
        ctx: Any = None,
        tool: Any = None,
    ) -> Any:
        del ctx, tool
        tools = self._tool_map()
        if name not in tools:
            raise KeyError(f"unknown Kelson tool: {name}")
        _, fn = tools[name]
        return await asyncio.to_thread(fn, **tool_args)
