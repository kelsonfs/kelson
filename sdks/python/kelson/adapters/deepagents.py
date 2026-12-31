"""LangChain / LangGraph / DeepAgents `SandboxBackendProtocol` adapter for Kelson.

Matches `langchain-ai/deepagents` `libs/deepagents/deepagents/backends/protocol.py`:
- Zero-VM `ls`, `read`, `write`, `edit`, `delete`, `glob`, `grep`, `upload_files`, `download_files`
- On-demand compute `execute` (default `commit=True`)
- Absolute `/...` paths returned in `FileInfo`, strict literal substring `grep`, and
  validated `ReadResult` pagination windows (`next_offset == end_line`, `no_lines_requested`).
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import fnmatch
import re
from typing import Any

from ..client import KelsonApiError, Workspace

try:  # pragma: no cover - used when `deepagents` is installed
    from deepagents.backends.protocol import (  # type: ignore[import-not-found]
        DeleteResult,
        EditResult,
        ExecuteResponse,
        FileDownloadResponse,
        FileUploadResponse,
        GlobResult,
        GrepResult,
        LsResult,
        ReadResult,
        SandboxBackendProtocol,
        WriteResult,
    )
except ImportError:

    class SandboxBackendProtocol:  # type: ignore[no-redef]
        """Fallback protocol base class matching `deepagents.backends.protocol.SandboxBackendProtocol`."""

    @dataclass
    class FileDownloadResponse:  # type: ignore[no-redef]
        path: str
        content: bytes | None = None
        error: str | None = None

    @dataclass
    class FileUploadResponse:  # type: ignore[no-redef]
        path: str
        error: str | None = None

    @dataclass
    class ReadResult:  # type: ignore[no-redef]
        error: str | None = None
        file_data: dict[str, Any] | None = None
        total_lines: int | None = None
        start_line: int | None = None
        end_line: int | None = None
        next_offset: int | None = None
        no_lines_requested: bool = False

    @dataclass
    class WriteResult:  # type: ignore[no-redef]
        error: str | None = None
        path: str | None = None
        files_update: dict[str, Any] | None = None

    @dataclass
    class EditResult:  # type: ignore[no-redef]
        error: str | None = None
        path: str | None = None
        files_update: dict[str, Any] | None = None
        occurrences: int | None = None

    @dataclass
    class DeleteResult:  # type: ignore[no-redef]
        error: str | None = None
        path: str | None = None

    @dataclass
    class LsResult:  # type: ignore[no-redef]
        error: str | None = None
        entries: list[dict[str, Any]] | None = None

    @dataclass
    class GlobResult:  # type: ignore[no-redef]
        error: str | None = None
        matches: list[dict[str, Any]] | None = None
        truncated: bool = False
        truncation_reason: str | None = None

    @dataclass
    class GrepResult:  # type: ignore[no-redef]
        error: str | None = None
        matches: list[dict[str, Any]] | None = None
        truncated: bool = False

    @dataclass
    class ExecuteResponse:  # type: ignore[no-redef]
        output: str
        exit_code: int | None = None
        truncated: bool = False


def _to_rel(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    if cleaned in ("", "/"):
        return ""
    parts = cleaned.lstrip("/").split("/")
    if any(seg == ".." for seg in parts):
        raise ValueError(f"invalid_path: traversal rejected: {path!r}")
    return "/".join(seg for seg in parts if seg and seg != ".")


def _to_abs(rel: str) -> str:
    clean = rel.lstrip("/")
    return f"/{clean}" if clean else "/"


class KelsonDeepAgentsBackend(SandboxBackendProtocol):
    """DeepAgents / LangGraph `SandboxBackendProtocol` backed by a Kelson workspace."""

    def __init__(self, workspace: Workspace, *, commit: bool = True) -> None:
        self._ws = workspace
        self._commit = commit

    @property
    def id(self) -> str:
        return f"kelson:{self._ws.workspace_id}:{self._ws.branch}"

    @property
    def workspace(self) -> Workspace:
        return self._ws

    def ls(self, path: str = "/") -> LsResult:
        try:
            rel = _to_rel(path)
            raw_entries = self._ws.listdir(rel)
        except (KelsonApiError, ValueError) as exc:
            return LsResult(error=str(exc))
        entries: list[dict[str, Any]] = []
        for item in raw_entries:
            entries.append(
                {
                    "path": _to_abs(str(item.get("path", ""))),
                    "is_dir": item.get("kind") == "directory",
                    "size": int(item.get("size", 0)),
                }
            )
        return LsResult(entries=entries)

    async def als(self, path: str = "/") -> LsResult:
        return await asyncio.to_thread(self.ls, path)

    def read(self, file_path: str, offset: int = 0, limit: int = 2000) -> ReadResult:
        if limit <= 0:
            return ReadResult(
                file_data={"content": "", "encoding": "utf-8"},
                no_lines_requested=True,
            )
        try:
            rel = _to_rel(file_path)
            text = self._ws.read(rel)
        except (KelsonApiError, ValueError) as exc:
            return ReadResult(error=str(exc))

        lines = text.splitlines(keepends=True)
        total = len(lines)
        start_idx = max(0, offset)
        if total == 0 or start_idx >= total:
            return ReadResult(file_data={"content": "", "encoding": "utf-8"})
        sliced = lines[start_idx : start_idx + limit]
        end_line = start_idx + len(sliced)
        next_offset = end_line if end_line < total else None
        return ReadResult(
            file_data={"content": "".join(sliced), "encoding": "utf-8"},
            total_lines=total,
            start_line=start_idx + 1,
            end_line=end_line,
            next_offset=next_offset,
        )

    async def aread(self, file_path: str, offset: int = 0, limit: int = 2000) -> ReadResult:
        return await asyncio.to_thread(self.read, file_path, offset, limit)

    def glob(self, pattern: str, path: str | None = None) -> GlobResult:
        if ".." in pattern.replace("\\", "/").split("/"):
            return GlobResult(error=f"invalid_path: traversal rejected in pattern {pattern!r}")
        try:
            base_rel = _to_rel(path) if path else ""
            raw_pat = pattern.lstrip("/")
            full_pat = f"{base_rel}/{raw_pat}" if base_rel else raw_pat
            matched = self._ws.glob(full_pat)
            # Match DeepAgents semantics where `*.ext` also finds nested files.
            if "/" not in raw_pat:
                nested_pat = f"{base_rel}/**/{raw_pat}" if base_rel else f"**/{raw_pat}"
                extra = self._ws.glob(nested_pat)
                matched = sorted(set(matched) | set(extra))
        except (KelsonApiError, ValueError) as exc:
            return GlobResult(error=str(exc))
        return GlobResult(matches=[{"path": _to_abs(p), "is_dir": False} for p in matched])

    async def aglob(self, pattern: str, path: str | None = None) -> GlobResult:
        return await asyncio.to_thread(self.glob, pattern, path)

    def grep(
        self,
        pattern: str,
        path: str | None = None,
        glob: str | None = None,
        *,
        max_count: int | None = None,
        ignore_case: bool = False,
    ) -> GrepResult:
        try:
            # DeepAgents grep enforces literal substring matching (not regex).
            escaped = re.escape(pattern)
            prefix = _to_rel(path) if path else ""
            paths_filter: list[str] | None = None
            if prefix:
                listed = self._ws.list(dir=prefix, recursive=True)
                if not listed:
                    try:
                        st = self._ws.stat(prefix)
                    except KelsonApiError as exc:
                        if exc.status_code == 404 or exc.code == "not_found":
                            st = None
                        else:
                            raise
                    all_files = [prefix] if st is not None and st.get("kind") == "file" else []
                else:
                    all_files = [p for p in listed if p and not p.endswith("/")]
                paths_filter = [
                    p
                    for p in all_files
                    if glob is None
                    or fnmatch.fnmatch(p, glob)
                    or fnmatch.fnmatch(p.split("/")[-1], glob)
                ]
            elif glob:
                all_files = [
                    p for p in self._ws.list(dir="", recursive=True) if p and not p.endswith("/")
                ]
                paths_filter = [
                    p
                    for p in all_files
                    if fnmatch.fnmatch(p, glob) or fnmatch.fnmatch(p.split("/")[-1], glob)
                ]
            if paths_filter is not None and not paths_filter:
                return GrepResult(matches=[], truncated=False)
            fetch_cap = (max_count + 1) if max_count is not None else None
            raw_matches = self._ws.grep(
                escaped,
                case_insensitive=ignore_case,
                paths=paths_filter,
                max_matches=fetch_cap,
            )
        except (KelsonApiError, ValueError) as exc:
            return GrepResult(error=str(exc))

        truncated = False
        if max_count is not None and len(raw_matches) > max_count:
            raw_matches = raw_matches[:max_count]
            truncated = True
        matches = [
            {
                "path": _to_abs(str(m["path"])),
                "line": int(m["line"]),
                "text": str(m["text"]),
            }
            for m in raw_matches
        ]
        return GrepResult(matches=matches, truncated=truncated)

    async def agrep(
        self,
        pattern: str,
        path: str | None = None,
        glob: str | None = None,
        *,
        max_count: int | None = None,
        ignore_case: bool = False,
    ) -> GrepResult:
        return await asyncio.to_thread(
            self.grep, pattern, path, glob, max_count=max_count, ignore_case=ignore_case
        )

    def write(self, file_path: str, content: str) -> WriteResult:
        try:
            rel = _to_rel(file_path)
            self._ws.write(rel, content, message=f"deepagents write {rel}")
        except (KelsonApiError, ValueError) as exc:
            return WriteResult(error=str(exc), path=file_path)
        return WriteResult(path=_to_abs(rel))

    async def awrite(self, file_path: str, content: str) -> WriteResult:
        return await asyncio.to_thread(self.write, file_path, content)

    def edit(
        self,
        file_path: str,
        old_string: str,
        new_string: str,
        replace_all: bool = False,
    ) -> EditResult:
        if old_string == new_string:
            return EditResult(error="old_string and new_string must differ", path=file_path)
        try:
            rel = _to_rel(file_path)
            current = self._ws.read(rel)
            occurrences = current.count(old_string)
            if occurrences == 0:
                return EditResult(error=f"old_string not found in {file_path}", path=file_path)
            if not replace_all and occurrences > 1:
                return EditResult(
                    error=f"old_string appears {occurrences} times in {file_path}; pass replace_all=True",
                    path=file_path,
                )
            if replace_all:
                updated = current.replace(old_string, new_string)
                self._ws.write(rel, updated, message=f"deepagents edit {rel} (all)")
                return EditResult(path=_to_abs(rel), occurrences=occurrences)
            self._ws.edit(rel, [(old_string, new_string)], message=f"deepagents edit {rel}")
            return EditResult(path=_to_abs(rel), occurrences=1)
        except (KelsonApiError, ValueError) as exc:
            return EditResult(error=str(exc), path=file_path)

    async def aedit(
        self,
        file_path: str,
        old_string: str,
        new_string: str,
        replace_all: bool = False,
    ) -> EditResult:
        return await asyncio.to_thread(self.edit, file_path, old_string, new_string, replace_all)

    def delete(self, file_path: str) -> DeleteResult:
        try:
            rel = _to_rel(file_path)
            self._ws.remove(rel, recursive=True, force=False)
        except (KelsonApiError, ValueError) as exc:
            return DeleteResult(error=str(exc), path=file_path)
        return DeleteResult(path=_to_abs(rel))

    async def adelete(self, file_path: str) -> DeleteResult:
        return await asyncio.to_thread(self.delete, file_path)

    def upload_files(self, files: list[tuple[str, bytes]]) -> list[FileUploadResponse]:
        responses: list[FileUploadResponse | None] = [None] * len(files)
        ops: list[dict[str, Any]] = []
        ok_indices: list[int] = []
        for idx, (path, data) in enumerate(files):
            try:
                rel = _to_rel(path)
            except ValueError as exc:
                responses[idx] = FileUploadResponse(path=path, error=str(exc))
                continue
            ops.append(
                {
                    "op": "write",
                    "path": rel,
                    "content_b64": base64.b64encode(data).decode("ascii"),
                }
            )
            ok_indices.append(idx)
        if ops:
            try:
                self._ws.batch(ops, message="deepagents upload_files")
                for idx in ok_indices:
                    responses[idx] = FileUploadResponse(path=files[idx][0], error=None)
            except KelsonApiError as exc:
                for idx in ok_indices:
                    responses[idx] = FileUploadResponse(path=files[idx][0], error=str(exc))
        return [r for r in responses if r is not None]

    async def aupload_files(self, files: list[tuple[str, bytes]]) -> list[FileUploadResponse]:
        return await asyncio.to_thread(self.upload_files, files)

    def download_files(self, paths: list[str]) -> list[FileDownloadResponse]:
        out: list[FileDownloadResponse] = []
        for path in paths:
            try:
                rel = _to_rel(path)
                data = self._ws.read_bytes(rel)
                out.append(FileDownloadResponse(path=path, content=data, error=None))
            except ValueError:
                out.append(FileDownloadResponse(path=path, content=None, error="invalid_path"))
            except KelsonApiError as exc:
                if exc.status_code == 404 or exc.code == "not_found":
                    out.append(FileDownloadResponse(path=path, content=None, error="file_not_found"))
                elif exc.code == "is_directory":
                    out.append(FileDownloadResponse(path=path, content=None, error="is_directory"))
                else:
                    out.append(FileDownloadResponse(path=path, content=None, error=str(exc)))
        return out

    async def adownload_files(self, paths: list[str]) -> list[FileDownloadResponse]:
        return await asyncio.to_thread(self.download_files, paths)

    def execute(self, command: str, *, timeout: int | None = None) -> ExecuteResponse:
        timeout_ms = timeout * 1000 if timeout is not None else None
        res = self._ws.exec(command, timeout_ms=timeout_ms, commit=self._commit)
        combined = res.stdout
        if res.stderr:
            combined = f"{combined}{res.stderr}" if combined else res.stderr
        return ExecuteResponse(
            output=combined,
            exit_code=res.exit_code,
            truncated=False,
        )

    async def aexecute(self, command: str, *, timeout: int | None = None) -> ExecuteResponse:
        return await asyncio.to_thread(self.execute, command, timeout=timeout)
