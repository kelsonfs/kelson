"""Async HTTP + SSE client for `kelson serve`.

Uses `httpx.AsyncClient` natively when `httpx` is installed, and falls back
transparently to `asyncio.to_thread` over the zero-dependency stdlib client
otherwise.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from typing import Any, AsyncIterator, Mapping, Sequence
import urllib.parse

from .client import (
    ExecResult,
    KelsonClient,
    WatchEvent,
    _decode_chunks,
    _exec_request_timeout,
    _parse_api_error,
    _parse_sse_json,
    _resolve_api_key,
    _resolve_base_url,
    _strip_single_space,
    validate_identifier,
)

try:
    import httpx as _httpx
except ImportError:
    _httpx = None  # type: ignore[assignment]


class AsyncKelsonClient:
    """Asynchronous client for a running `kelson serve` server."""

    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = 30.0,
        *,
        api_key: str | None = None,
    ) -> None:
        self.base_url = _resolve_base_url(base_url)
        self.timeout = timeout
        self.api_key = _resolve_api_key(api_key)
        self._sync = KelsonClient(
            self.base_url,
            timeout=timeout,
            api_key=self.api_key if self.api_key is not None else "",
        )
        self._httpx_client: Any = None
        if _httpx is not None:
            headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
            self._httpx_client = _httpx.AsyncClient(
                timeout=timeout,
                headers=headers,
                follow_redirects=False,
            )

    @classmethod
    def from_env(cls, *, timeout: float = 30.0) -> AsyncKelsonClient:
        """Create an async client configured from `KELSON_URL` and `KELSON_API_KEY`."""
        return cls(timeout=timeout)

    @property
    def using_httpx(self) -> bool:
        return self._httpx_client is not None

    def _full_url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    async def __aenter__(self) -> AsyncKelsonClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._httpx_client is not None:
            client = self._httpx_client
            self._httpx_client = None
            await client.aclose()

    async def _request_raw(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: bytes | None = None,
        content_type: str | None = None,
        accept: str = "*/*",
        timeout: float | None = None,
    ) -> bytes:
        if self._httpx_client is None:
            return await asyncio.to_thread(
                self._sync._request_raw,
                method,
                path,
                params=params,
                data=data,
                content_type=content_type,
                accept=accept,
                timeout=timeout,
            )
        filtered = {
            k: ("true" if v is True else "false" if v is False else str(v))
            for k, v in (params or {}).items()
            if v is not None
        }
        headers = {"Accept": accept}
        if content_type is not None:
            headers["Content-Type"] = content_type
        resp = await self._httpx_client.request(
            method,
            self._full_url(path),
            params=filtered or None,
            content=data,
            headers=headers,
            timeout=self.timeout if timeout is None else timeout,
        )
        if not (200 <= resp.status_code < 300):
            raise _parse_api_error(resp.status_code, resp.content, resp.reason_phrase)
        return bytes(resp.content)

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        content_type = "application/json" if body is not None else None
        raw = await self._request_raw(
            method,
            path,
            params=params,
            data=data,
            content_type=content_type,
            accept="application/json",
            timeout=timeout,
        )
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    async def _open_sse(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> AsyncIterator[tuple[str, str | None, dict[str, Any]]]:
        if self._httpx_client is not None:
            filtered = {
                k: ("true" if v is True else "false" if v is False else str(v))
                for k, v in (params or {}).items()
                if v is not None
            }
            req_headers = {"Accept": "text/event-stream"}
            if headers:
                req_headers.update(headers)
            raw_body = json.dumps(body).encode("utf-8") if body is not None else None
            if raw_body is not None:
                req_headers["Content-Type"] = "application/json"
            async with self._httpx_client.stream(
                method,
                self._full_url(path),
                params=filtered or None,
                content=raw_body,
                headers=req_headers,
                timeout=timeout,
            ) as resp:
                if not (200 <= resp.status_code < 300):
                    content = await resp.aread()
                    raise _parse_api_error(resp.status_code, content, resp.reason_phrase)
                event_name = "message"
                event_id: str | None = None
                data_lines: list[str] = []
                async for line in resp.aiter_lines():
                    if line.startswith(":"):
                        continue
                    if line == "":
                        if data_lines:
                            yield (event_name, event_id, _parse_sse_json("\n".join(data_lines)))
                        event_name = "message"
                        event_id = None
                        data_lines = []
                        continue
                    if line.startswith("event:"):
                        event_name = line[6:].strip()
                    elif line.startswith("id:"):
                        event_id = line[3:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(_strip_single_space(line[5:]))
                if data_lines:
                    yield (event_name, event_id, _parse_sse_json("\n".join(data_lines)))
            return

        # Zero-dependency fallback with non-blocking socket shutdown on cancel/exit
        # so threads exit cleanly without deadlocking the event loop on BufferedReader's C lock.
        import http.client

        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[object] = asyncio.Queue()
        stop = threading.Event()
        sentinel = object()
        conn_holder: list[http.client.HTTPConnection | None] = [None]
        resp_holder: list[http.client.HTTPResponse | None] = [None]

        def _shutdown_active() -> None:
            # Invoked from the asyncio event-loop thread on cancellation/aclose.
            # Never call resp.close() here while _pump owns resp (holding BufferedReader's
            # C lock inside resp.readline()); shut down the raw socket to unblock recv().
            c = conn_holder[0]
            r = resp_holder[0]
            seen: set[int] = set()
            for sock in (
                getattr(c, "sock", None),
                getattr(getattr(getattr(r, "fp", None), "raw", None), "_sock", None),
            ):
                if sock is None or id(sock) in seen:
                    continue
                seen.add(id(sock))
                try:
                    if isinstance(sock, socket.socket):
                        socket.socket.shutdown(sock, socket.SHUT_RDWR)
                    else:
                        sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def _close_active() -> None:
            # Invoked exclusively from _pump's finally block after _pump stops reading.
            r = resp_holder[0]
            resp_holder[0] = None
            if r is not None:
                try:
                    r.close()
                except Exception:
                    pass
            c = conn_holder[0]
            conn_holder[0] = None
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass

        def _safe_put(item: object) -> None:
            if loop.is_closed():
                return
            try:
                loop.call_soon_threadsafe(queue.put_nowait, item)
            except RuntimeError:
                pass

        def _pump() -> None:
            parsed = urllib.parse.urlparse(self.base_url)
            conn_cls = (
                http.client.HTTPSConnection
                if parsed.scheme == "https"
                else http.client.HTTPConnection
            )
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            base_path = parsed.path.rstrip("/")
            filtered = {
                k: ("true" if v is True else "false" if v is False else str(v))
                for k, v in (params or {}).items()
                if v is not None
            }
            query = f"?{urllib.parse.urlencode(filtered)}" if filtered else ""
            target = f"{base_path}{path}{query}"
            req_headers = {"Accept": "text/event-stream", **self._sync._auth_headers()}
            if headers:
                req_headers.update(headers)
            raw_body = json.dumps(body).encode("utf-8") if body is not None else None
            if raw_body is not None:
                req_headers["Content-Type"] = "application/json"

            try:
                conn = conn_cls(host, port, timeout=timeout)
                conn_holder[0] = conn
                if stop.is_set():
                    return
                conn.connect()
                if stop.is_set():
                    return
                conn.request(method, target, body=raw_body, headers=req_headers)
                if stop.is_set():
                    return
                resp = conn.getresponse()
                resp_holder[0] = resp
                if stop.is_set():
                    return
                if not (200 <= resp.status < 300):
                    raise _parse_api_error(resp.status, resp.read(), str(resp.reason))
                event_name = "message"
                event_id: str | None = None
                data_lines: list[str] = []
                while not stop.is_set():
                    raw_line = resp.readline()
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if line.startswith(":"):
                        continue
                    if line == "":
                        if data_lines:
                            _safe_put(
                                (event_name, event_id, _parse_sse_json("\n".join(data_lines)))
                            )
                        event_name = "message"
                        event_id = None
                        data_lines = []
                        continue
                    if line.startswith("event:"):
                        event_name = line[6:].strip()
                    elif line.startswith("id:"):
                        event_id = line[3:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(_strip_single_space(line[5:]))
                if data_lines and not stop.is_set():
                    _safe_put((event_name, event_id, _parse_sse_json("\n".join(data_lines))))
            except Exception as exc:
                if not stop.is_set():
                    _safe_put(exc)
            finally:
                _close_active()
                _safe_put(sentinel)

        thread = threading.Thread(target=_pump, daemon=True)
        thread.start()
        try:
            while True:
                item = await queue.get()
                if item is sentinel:
                    break
                if isinstance(item, Exception):
                    raise item
                yield item  # type: ignore[misc]
        finally:
            stop.set()
            _shutdown_active()

    async def health(self) -> dict[str, Any]:
        return await self._request_json("GET", "/health")

    async def metrics(self) -> dict[str, Any]:
        return await self._request_json("GET", "/metrics")

    async def stats(self) -> dict[str, Any]:
        return await self._request_json("GET", "/stats")

    async def openapi(self) -> dict[str, Any]:
        return await self._request_json("GET", "/openapi.json")

    async def list_workspaces(self) -> list[dict[str, Any]]:
        data = await self._request_json("GET", "/workspaces")
        return list(data.get("workspaces", []))

    async def create_workspace(self, workspace_id: str | None = None) -> AsyncWorkspace:
        body: dict[str, Any] = {}
        if workspace_id is not None:
            validate_identifier("workspace_id", workspace_id, allow_slash=False)
            body["workspace_id"] = workspace_id
        data = await self._request_json("POST", "/workspaces", body=body)
        return AsyncWorkspace(
            self, str(data["workspace_id"]), branch=str(data.get("branch", "main"))
        )

    async def delete_workspace(self, workspace_id: str) -> dict[str, Any]:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        ws_enc = urllib.parse.quote(workspace_id, safe="")
        return await self._request_json("DELETE", f"/workspaces/{ws_enc}")

    def workspace(self, workspace_id: str, branch: str = "main") -> AsyncWorkspace:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        validate_identifier("branch", branch, allow_slash=True)
        return AsyncWorkspace(self, workspace_id, branch=branch)

    async def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        data = await self._request_json("GET", "/sessions", params={"limit": limit})
        return list(data.get("sessions", []))

    async def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        data = await self._request_json("GET", "/audit", params={"limit": limit})
        return list(data.get("records", []))

    async def audit_verify(self) -> dict[str, Any]:
        """Verify the append-only BLAKE3 audit hash chain (`GET /audit/verify`)."""
        return await self._request_json("GET", "/audit/verify")

    async def list_leases(self) -> dict[str, Any]:
        return await self._request_json("GET", "/compute/leases")

    async def evict_lease(self, workspace_id: str, branch: str | None = None) -> int:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        if branch is not None:
            validate_identifier("branch", branch, allow_slash=True)
        ws_enc = urllib.parse.quote(workspace_id, safe="")
        data = await self._request_json(
            "DELETE",
            f"/compute/leases/{ws_enc}",
            params={"branch": branch},
        )
        return int(data.get("evicted", 0))

    async def attach(
        self,
        ws_id: str,
        *,
        branch: str = "main",
        image: str | None = None,
        vcpu: int | None = None,
        memory_mib: int | None = None,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
        spec_hint: str | None = None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        cache_mounts: list[dict[str, str]] | None = None,
        approved: bool = False,
    ) -> dict[str, Any]:
        """Attach a manual compute handle (`POST /compute/attach`)."""
        validate_identifier("workspace_id", ws_id, allow_slash=False)
        validate_identifier("branch", branch, allow_slash=True)
        body: dict[str, Any] = {
            "workspace_id": ws_id,
            "branch": branch,
            "approved": approved,
        }
        if image is not None:
            body["image"] = image
        if vcpu is not None:
            body["vcpu"] = vcpu
        if memory_mib is not None:
            body["memory_mib"] = memory_mib
        if network is not None:
            body["network"] = network
        if allowed_hosts is not None:
            body["allowed_hosts"] = allowed_hosts
        if spec_hint is not None:
            body["spec_hint"] = spec_hint
        if gpu_count is not None:
            body["gpu_count"] = gpu_count
        if shm_size_mib is not None:
            body["shm_size_mib"] = shm_size_mib
        if cache_mounts is not None:
            body["cache_mounts"] = cache_mounts
        timeout = _exec_request_timeout(self.timeout, None)
        return await self._request_json(
            "POST", "/compute/attach", body=body, timeout=timeout
        )

    async def release_attachment(self, attachment_id: str) -> dict[str, Any]:
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        return await self._request_json(
            "POST", "/compute/release", body={"attachment_id": attachment_id}
        )

    async def release(self, attachment_id: str) -> dict[str, Any]:
        """Release a manual compute attachment (`POST /compute/release`)."""
        return await self.release_attachment(attachment_id)

    async def rollback(
        self,
        ws_id: str,
        target_commit: str,
        branch: str = "main",
        expected_head: str | None = None,
    ) -> dict[str, Any]:
        """Atomically roll back a branch head to `target_commit` (`POST /workspaces/{ws_id}/rollback`)."""
        validate_identifier("workspace_id", ws_id, allow_slash=False)
        validate_identifier("branch", branch, allow_slash=True)
        if not target_commit or not target_commit.strip():
            raise ValueError("target_commit cannot be empty")
        body: dict[str, Any] = {
            "branch": branch,
            "target_commit": target_commit,
        }
        if expected_head is not None:
            body["expected_head"] = expected_head
        ws_enc = urllib.parse.quote(ws_id, safe="")
        return await self._request_json("POST", f"/workspaces/{ws_enc}/rollback", body=body)

    async def staged_diff(self, attachment_id: str) -> dict[str, Any]:
        """Inspect staged changes and unified diff (`GET /compute/staged/{attachment_id}`)."""
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        enc = urllib.parse.quote(attachment_id, safe="")
        return await self._request_json("GET", f"/compute/staged/{enc}")

    async def staged_commit(
        self,
        attachment_id: str,
        message: str | None = None,
    ) -> dict[str, Any]:
        """Commit staged changes (`POST /compute/staged/{attachment_id}/commit`)."""
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        enc = urllib.parse.quote(attachment_id, safe="")
        body: dict[str, Any] = {"message": message} if message is not None else {}
        return await self._request_json("POST", f"/compute/staged/{enc}/commit", body=body)

    async def staged_discard(self, attachment_id: str) -> dict[str, Any]:
        """Discard staged changes (`POST /compute/staged/{attachment_id}/discard`)."""
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        enc = urllib.parse.quote(attachment_id, safe="")
        return await self._request_json("POST", f"/compute/staged/{enc}/discard", body={})

    async def list_processes(self, workspace_id: str | None = None) -> list[dict[str, Any]]:
        if workspace_id is not None:
            validate_identifier("workspace_id", workspace_id, allow_slash=False)
        data = await self._request_json(
            "GET",
            "/compute/processes",
            params={"workspace_id": workspace_id},
        )
        return list(data.get("processes", []))

    async def process_logs(self, proc_id: str) -> dict[str, Any]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        return await self._request_json("GET", f"/compute/processes/{enc}/logs")

    async def follow_process_logs(
        self,
        proc_id: str,
        *,
        timeout: float | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        async for event_name, event_id, payload in self._open_sse(
            "GET",
            f"/compute/processes/{enc}/logs",
            params={"follow": True},
            timeout=timeout,
        ):
            yield {"event": event_name, "id": event_id, "data": payload}

    async def stop_process(self, proc_id: str, *, commit: bool = True) -> dict[str, Any]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        return await self._request_json(
            "DELETE",
            f"/compute/processes/{enc}",
            params={"commit": commit},
        )

    async def create_preview_session(self, proc_id: str, port: int) -> dict[str, Any]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        return await self._request_json(
            "POST",
            f"/compute/processes/{enc}/preview-session",
            body={"port": int(port)},
        )

    async def create_pty_ticket(
        self,
        workspace_id: str | None = None,
        branch: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if workspace_id is not None and workspace_id.strip():
            ws = workspace_id.strip()
            validate_identifier("workspace_id", ws, allow_slash=False)
            body["workspace_id"] = ws
        if branch is not None and branch.strip():
            br = branch.strip()
            validate_identifier("branch", br, allow_slash=True)
            body["branch"] = br
        return await self._request_json("POST", "/compute/pty/ticket", body=body)


class AsyncWorkspace:
    """Async handle bound to a single `(workspace_id, branch)` workspace."""

    def __init__(
        self,
        client: AsyncKelsonClient,
        workspace_id: str,
        branch: str = "main",
    ) -> None:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        validate_identifier("branch", branch, allow_slash=True)
        self.client = client
        self.workspace_id = workspace_id
        self.branch = branch

    def _ws_path(self, suffix: str) -> str:
        validate_identifier("workspace_id", self.workspace_id, allow_slash=False)
        ws_enc = urllib.parse.quote(self.workspace_id, safe="")
        return f"/workspaces/{ws_enc}{suffix}"

    async def head(self) -> dict[str, Any]:
        return await self.client._request_json(
            "GET", self._ws_path("/head"), params={"branch": self.branch}
        )

    async def branches(self) -> list[dict[str, Any]]:
        data = await self.client._request_json("GET", self._ws_path("/branches"))
        return list(data.get("branches", []))

    async def delete_branch(self, branch: str) -> dict[str, Any]:
        validate_identifier("branch", branch, allow_slash=True)
        enc_branch = "/".join(urllib.parse.quote(seg, safe="") for seg in branch.split("/"))
        return await self.client._request_json(
            "DELETE", self._ws_path(f"/branches/{enc_branch}")
        )

    async def log(self, limit: int = 20, at: str | None = None) -> list[dict[str, Any]]:
        data = await self.client._request_json(
            "GET",
            self._ws_path("/log"),
            params={
                "branch": None if at is not None else self.branch,
                "at": at,
                "limit": limit,
            },
        )
        return list(data.get("commits", []))

    async def list(
        self,
        dir: str = "",
        recursive: bool = True,
        at: str | None = None,
    ) -> list[str]:
        return list(
            await self.client._request_json(
                "GET",
                self._ws_path("/list"),
                params={
                    "dir": dir,
                    "branch": None if at is not None else self.branch,
                    "at": at,
                    "recursive": recursive,
                },
            )
        )

    async def glob(self, pattern: str, at: str | None = None) -> list[str]:
        data = await self.client._request_json(
            "GET",
            self._ws_path("/glob"),
            params={
                "pattern": pattern,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
        )
        return list(data.get("matches", []))

    async def read(self, path: str, at: str | None = None) -> str:
        data = await self.client._request_json(
            "GET",
            self._ws_path("/file"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
        )
        return str(data["content"])

    async def read_bytes(
        self,
        path: str,
        at: str | None = None,
        *,
        offset: int | None = None,
        length: int | None = None,
    ) -> bytes:
        return await self.client._request_raw(
            "GET",
            self._ws_path("/fs/read"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
                "offset": offset,
                "length": length,
            },
            accept="application/octet-stream",
        )

    async def write(
        self,
        path: str,
        content: str,
        message: str | None = None,
        executable: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "path": path,
            "content": content,
            "branch": self.branch,
            "executable": executable,
        }
        if message is not None:
            body["message"] = message
        return await self.client._request_json("PUT", self._ws_path("/file"), body=body)

    async def write_bytes(
        self,
        path: str,
        data: bytes,
        *,
        executable: bool = False,
        message: str | None = None,
    ) -> dict[str, Any]:
        raw = await self.client._request_raw(
            "PUT",
            self._ws_path("/fs/blob"),
            params={
                "path": path,
                "branch": self.branch,
                "executable": executable,
                "message": message,
            },
            data=data,
            content_type="application/octet-stream",
            accept="application/json",
        )
        return json.loads(raw.decode("utf-8")) if raw else {}

    async def edit(
        self,
        path: str,
        edits: Sequence[tuple[str, str] | Mapping[str, str]],
        message: str | None = None,
    ) -> dict[str, Any]:
        normalized: list[dict[str, str]] = []
        for item in edits:
            if isinstance(item, tuple):
                normalized.append({"old_text": item[0], "new_text": item[1]})
            else:
                normalized.append(
                    {"old_text": str(item["old_text"]), "new_text": str(item["new_text"])}
                )
        body: dict[str, Any] = {"path": path, "edits": normalized, "branch": self.branch}
        if message is not None:
            body["message"] = message
        return await self.client._request_json("POST", self._ws_path("/edit"), body=body)

    async def stat(
        self,
        path: str,
        at: str | None = None,
        *,
        follow_symlinks: bool = False,
    ) -> dict[str, Any]:
        return await self.client._request_json(
            "GET",
            self._ws_path("/fs/stat"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
                "follow_symlinks": follow_symlinks,
            },
        )

    async def listdir(self, path: str = "", at: str | None = None) -> list[dict[str, Any]]:
        data = await self.client._request_json(
            "GET",
            self._ws_path("/fs/listdir"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
        )
        return list(data.get("entries", []))

    async def mkdir(self, path: str, *, recursive: bool = True) -> dict[str, Any]:
        return await self.client._request_json(
            "POST",
            self._ws_path("/fs/mkdir"),
            body={"path": path, "branch": self.branch, "recursive": recursive},
        )

    async def rename(self, source: str, destination: str) -> dict[str, Any]:
        return await self.client._request_json(
            "POST",
            self._ws_path("/fs/rename"),
            body={"source": source, "destination": destination, "branch": self.branch},
        )

    async def remove(
        self,
        path: str,
        *,
        recursive: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        return await self.client._request_json(
            "POST",
            self._ws_path("/fs/remove"),
            body={
                "path": path,
                "branch": self.branch,
                "recursive": recursive,
                "force": force,
            },
        )

    async def batch(
        self,
        ops: Sequence[dict[str, Any]],
        *,
        message: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"branch": self.branch, "ops": list(ops)}
        if message is not None:
            body["message"] = message
        return await self.client._request_json("POST", self._ws_path("/fs/batch"), body=body)

    async def grep(
        self,
        pattern: str,
        *,
        smart_case: bool = False,
        case_insensitive: bool = False,
        paths: list[str] | None = None,
        max_matches: int | None = None,
        at: str | None = None,
    ) -> list[dict[str, Any]]:
        body: dict[str, Any] = {
            "pattern": pattern,
            "smart_case": smart_case,
            "case_insensitive": case_insensitive,
        }
        if paths is not None:
            body["paths"] = paths
        if max_matches is not None:
            body["max_matches"] = max_matches
        if at is not None:
            body["at"] = at
        else:
            body["branch"] = self.branch
        data = await self.client._request_json("POST", self._ws_path("/grep"), body=body)
        return list(data.get("matches", []))

    async def diff(self, from_version: str, to_version: str) -> str:
        data = await self.client._request_json(
            "GET",
            self._ws_path("/diff"),
            params={"from": from_version, "to": to_version},
        )
        return str(data.get("unified_diff", ""))

    async def patch(self, from_version: str, to_version: str) -> str:
        raw = await self.client._request_raw(
            "GET",
            self._ws_path("/patch"),
            params={"from": from_version, "to": to_version},
            accept="text/x-diff, text/plain",
        )
        return raw.decode("utf-8", errors="replace")

    async def import_archive(
        self,
        tar_bytes: bytes,
        *,
        message: str | None = None,
    ) -> dict[str, Any]:
        raw = await self.client._request_raw(
            "POST",
            self._ws_path("/import"),
            params={"branch": self.branch, "message": message},
            data=tar_bytes,
            content_type="application/octet-stream",
            accept="application/json",
            timeout=max(self.client.timeout, 120.0),
        )
        return json.loads(raw.decode("utf-8")) if raw else {}

    async def export_archive(
        self,
        *,
        format: str = "tar.gz",
        at: str | None = None,
    ) -> bytes:
        return await self.client._request_raw(
            "GET",
            self._ws_path("/export"),
            params={
                "format": format,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
            accept="application/gzip, application/x-tar, application/octet-stream",
            timeout=max(self.client.timeout, 120.0),
        )

    async def fork_branch(self, new_branch: str, as_of: str | None = None) -> AsyncWorkspace:
        validate_identifier("new_branch", new_branch, allow_slash=True)
        version = as_of if as_of is not None else str((await self.head())["head"])
        await self.client._request_json(
            "POST",
            self._ws_path("/fork"),
            body={"branch": self.branch, "as_of": version, "new_branch": new_branch},
        )
        return AsyncWorkspace(self.client, self.workspace_id, branch=new_branch)

    async def fork_workspace(
        self,
        dst_workspace_id: str | None = None,
        as_of: str | None = None,
    ) -> AsyncWorkspace:
        if dst_workspace_id is not None:
            validate_identifier("dst_workspace_id", dst_workspace_id, allow_slash=False)
        version = as_of if as_of is not None else str((await self.head())["head"])
        body: dict[str, Any] = {"branch": self.branch, "as_of": version}
        if dst_workspace_id is not None:
            body["dst_workspace_id"] = dst_workspace_id
        data = await self.client._request_json("POST", self._ws_path("/fork"), body=body)
        return AsyncWorkspace(self.client, str(data["workspace_id"]), branch="main")

    async def fork_many(
        self,
        count: int,
        *,
        prefix: str = "rollout",
        as_of: str | None = None,
        mode: str = "branch",
    ) -> list[AsyncWorkspace]:
        if count < 0:
            raise ValueError("count must be >= 0")
        if mode not in ("branch", "workspace"):
            raise ValueError("mode must be 'branch' or 'workspace'")
        if count == 0:
            return []
        version = as_of if as_of is not None else str((await self.head())["head"])
        if mode == "branch":
            coros = [self.fork_branch(f"{prefix}-{i}", as_of=version) for i in range(count)]
        else:
            coros = [self.fork_workspace(dst_workspace_id=None, as_of=version) for _ in range(count)]
        return list(await asyncio.gather(*coros))

    async def merge(
        self,
        base: str | None = None,
        theirs: str | None = None,
        ours: str | None = None,
    ) -> dict[str, Any]:
        if theirs is None:
            if base:
                theirs = base
                base = None
            else:
                raise ValueError("theirs must be provided")
        validate_identifier("theirs", theirs, allow_slash=True)
        body: dict[str, Any] = {
            "ours": ours or self.branch,
            "theirs": theirs,
        }
        if base:
            body["base"] = base
        return await self.client._request_json(
            "POST",
            self._ws_path("/merge"),
            body=body,
        )

    async def fanout(
        self,
        count: int,
        prefix: str,
        source_branch: str | None = None,
        as_of: str | None = None,
    ) -> dict[str, Any]:
        """Atomically fan out `count` O(1) parallel branches (`{prefix}-1`..`{prefix}-{count}`)."""
        if count < 1:
            raise ValueError("count must be >= 1")
        validate_identifier("prefix", prefix, allow_slash=True)
        src = source_branch if source_branch is not None else self.branch
        validate_identifier("source_branch", src, allow_slash=True)
        body: dict[str, Any] = {
            "source_branch": src,
            "count": int(count),
            "prefix": prefix,
        }
        if as_of is not None:
            body["as_of"] = as_of
        return await self.client._request_json("POST", self._ws_path("/fanout"), body=body)

    async def compare(self, head: str, base: str | None = None) -> dict[str, Any]:
        """Compare `head` branch against `base` (defaults to this workspace's branch)."""
        validate_identifier("head", head, allow_slash=True)
        base_branch = base if base is not None else self.branch
        validate_identifier("base", base_branch, allow_slash=True)
        return await self.client._request_json(
            "GET",
            self._ws_path("/compare"),
            params={"base": base_branch, "head": head},
        )

    async def get_policy(self) -> dict[str, Any]:
        """Fetch the effective per-workspace `SubtreePolicy` (`GET /workspaces/{ws}/policy`)."""
        return await self.client._request_json("GET", self._ws_path("/policy"))

    async def set_policy(self, scratch_prefixes: Sequence[str]) -> dict[str, Any]:
        """Update per-workspace scratch subtree prefixes (`PATCH /workspaces/{ws}/policy`)."""
        return await self.client._request_json(
            "PATCH",
            self._ws_path("/policy"),
            body={"scratch_prefixes": [str(p) for p in scratch_prefixes]},
        )

    async def rollback(
        self,
        target_commit: str,
        expected_head: str | None = None,
    ) -> dict[str, Any]:
        """Atomically roll back this workspace's branch head to `target_commit`."""
        return await self.client.rollback(
            self.workspace_id,
            target_commit,
            branch=self.branch,
            expected_head=expected_head,
        )

    def _build_exec_body(
        self,
        command: str | None,
        *,
        argv: list[str] | None,
        cwd: str | None,
        env: dict[str, str] | None,
        inherit_env: bool,
        timeout_ms: int | None,
        commit: bool,
        approved: bool,
        warm_lease_ms: int | None,
        image: str | None,
        vcpu: int | None,
        memory_mib: int | None,
        network: str | None,
        allowed_hosts: list[str] | None,
        spec_hint: str | None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        cache_mounts: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        if command is None and argv is None:
            raise ValueError("either command or argv must be provided")
        body: dict[str, Any] = {
            "workspace_id": self.workspace_id,
            "branch": self.branch,
            "inherit_env": inherit_env,
            "commit": commit,
            "approved": approved,
        }
        if argv is not None:
            body["argv"] = argv
        elif command is not None:
            body["command"] = command
        if cwd is not None:
            body["cwd"] = cwd
        if env is not None:
            body["env"] = env
        if timeout_ms is not None:
            body["timeout_ms"] = timeout_ms
        if warm_lease_ms is not None:
            body["warm_lease_ms"] = warm_lease_ms
        if image is not None:
            body["image"] = image
        if vcpu is not None:
            body["vcpu"] = vcpu
        if memory_mib is not None:
            body["memory_mib"] = memory_mib
        if network is not None:
            body["network"] = network
        if allowed_hosts is not None:
            body["allowed_hosts"] = allowed_hosts
        if spec_hint is not None:
            body["spec_hint"] = spec_hint
        if gpu_count is not None:
            body["gpu_count"] = gpu_count
        if shm_size_mib is not None:
            body["shm_size_mib"] = shm_size_mib
        if cache_mounts is not None:
            body["cache_mounts"] = cache_mounts
        return body

    async def exec(
        self,
        command: str | None = None,
        *,
        argv: list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        inherit_env: bool = False,
        timeout_ms: int | None = None,
        commit: bool = True,
        approved: bool = False,
        warm_lease_ms: int | None = None,
        image: str | None = None,
        vcpu: int | None = None,
        memory_mib: int | None = None,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
        spec_hint: str | None = None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        cache_mounts: list[dict[str, str]] | None = None,
    ) -> ExecResult:
        body = self._build_exec_body(
            command,
            argv=argv,
            cwd=cwd,
            env=env,
            inherit_env=inherit_env,
            timeout_ms=timeout_ms,
            commit=commit,
            approved=approved,
            warm_lease_ms=warm_lease_ms,
            image=image,
            vcpu=vcpu,
            memory_mib=memory_mib,
            network=network,
            allowed_hosts=allowed_hosts,
            spec_hint=spec_hint,
            gpu_count=gpu_count,
            shm_size_mib=shm_size_mib,
            cache_mounts=cache_mounts,
        )
        timeout = _exec_request_timeout(self.client.timeout, timeout_ms)
        data = await self.client._request_json(
            "POST", "/compute/exec", body=body, timeout=timeout
        )
        stdout, stderr = _decode_chunks(list(data.get("chunks", [])))
        return ExecResult(
            status=str(data.get("status", "unknown")),
            exit_code=data.get("exit_code"),
            stdout=stdout,
            stderr=stderr,
            duration_ms=float(data.get("duration_ms", 0.0)),
            attach_ms=float(data.get("attach_ms", 0.0)),
            warm_lease_hit=bool(data.get("warm_lease_hit", False)),
            committed_version=data.get("committed_version"),
            handoff_h1_ms=data.get("handoff_h1_ms"),
            handoff_h2_ms=data.get("handoff_h2_ms"),
            error=data.get("error"),
            unified_diff=data.get("unified_diff"),
            scratch_warning=data.get("scratch_warning"),
            raw=data,
        )

    async def exec_stream(
        self,
        command: str | None = None,
        *,
        argv: list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        inherit_env: bool = False,
        timeout_ms: int | None = None,
        commit: bool = True,
        approved: bool = False,
        warm_lease_ms: int | None = None,
        image: str | None = None,
        vcpu: int | None = None,
        memory_mib: int | None = None,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
        spec_hint: str | None = None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        cache_mounts: list[dict[str, str]] | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        body = self._build_exec_body(
            command,
            argv=argv,
            cwd=cwd,
            env=env,
            inherit_env=inherit_env,
            timeout_ms=timeout_ms,
            commit=commit,
            approved=approved,
            warm_lease_ms=warm_lease_ms,
            image=image,
            vcpu=vcpu,
            memory_mib=memory_mib,
            network=network,
            allowed_hosts=allowed_hosts,
            spec_hint=spec_hint,
            gpu_count=gpu_count,
            shm_size_mib=shm_size_mib,
            cache_mounts=cache_mounts,
        )
        timeout = (timeout_ms / 1000.0 + 15.0) if timeout_ms is not None else None
        async for event_name, event_id, payload in self.client._open_sse(
            "POST",
            "/compute/exec/stream",
            body=body,
            timeout=timeout,
        ):
            yield {"event": event_name, "id": event_id, "data": payload}

    async def start_process(
        self,
        command: str | None = None,
        *,
        argv: list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        inherit_env: bool = False,
        expose_ports: list[int] | None = None,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
        spec_hint: str | None = None,
        image: str | None = None,
        vcpu: int | None = None,
        memory_mib: int | None = None,
        gpu_type: str | None = None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        approved: bool | None = None,
    ) -> dict[str, Any]:
        if command is None and argv is None:
            raise ValueError("either command or argv must be provided")
        body: dict[str, Any] = {
            "workspace_id": self.workspace_id,
            "branch": self.branch,
            "inherit_env": inherit_env,
        }
        if argv is not None:
            body["argv"] = argv
        elif command is not None:
            body["command"] = command
        if cwd is not None:
            body["cwd"] = cwd
        if env is not None:
            body["env"] = env
        if expose_ports is not None:
            body["expose_ports"] = [int(p) for p in expose_ports]
        if network is not None:
            body["network"] = network
        if allowed_hosts is not None:
            body["allowed_hosts"] = allowed_hosts
        if spec_hint is not None:
            body["spec_hint"] = spec_hint
        if image is not None:
            body["image"] = image
        if vcpu is not None:
            body["vcpu"] = vcpu
        if memory_mib is not None:
            body["memory_mib"] = memory_mib
        if gpu_type is not None:
            body["gpu_type"] = gpu_type
        if gpu_count is not None:
            body["gpu_count"] = gpu_count
        if shm_size_mib is not None:
            body["shm_size_mib"] = shm_size_mib
        if approved is not None:
            body["approved"] = approved
        return await self.client._request_json("POST", "/compute/processes", body=body)

    async def create_pty_ticket(self) -> dict[str, Any]:
        """Issue a single-use PTY ticket scoped to this workspace and branch."""
        return await self.client.create_pty_ticket(
            workspace_id=self.workspace_id,
            branch=self.branch,
        )

    def pty_ws_url(
        self,
        *,
        cols: int = 100,
        rows: int = 30,
        shell: str | None = None,
        commit: bool = True,
    ) -> str:
        return self.client._sync.workspace(self.workspace_id, branch=self.branch).pty_ws_url(
            cols=cols, rows=rows, shell=shell, commit=commit
        )

    async def attach(
        self,
        *,
        image: str | None = None,
        vcpu: int | None = None,
        memory_mib: int | None = None,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
        spec_hint: str | None = None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        cache_mounts: list[dict[str, str]] | None = None,
        approved: bool = False,
    ) -> dict[str, Any]:
        """Attach a manual compute handle for this workspace/branch (`POST /compute/attach`)."""
        return await self.client.attach(
            self.workspace_id,
            branch=self.branch,
            image=image,
            vcpu=vcpu,
            memory_mib=memory_mib,
            network=network,
            allowed_hosts=allowed_hosts,
            spec_hint=spec_hint,
            gpu_count=gpu_count,
            shm_size_mib=shm_size_mib,
            cache_mounts=cache_mounts,
            approved=approved,
        )

    async def release(self, attachment_id: str) -> dict[str, Any]:
        """Release a manual compute attachment (`POST /compute/release`)."""
        return await self.client.release(attachment_id)

    async def run_staged(
        self,
        cmd: str,
        *,
        commit: bool = False,
        keep_staged: bool | None = None,
        attachment_id: str | None = None,
        image: str | None = None,
        network: str | None = None,
        allowed_hosts: list[str] | None = None,
        gpu_type: str | None = None,
        gpu_count: int | None = None,
        shm_size_mib: int | None = None,
        cache_mounts: list[dict[str, str]] | None = None,
        approved: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "workspace_id": self.workspace_id,
            "branch": self.branch,
            "cmd": cmd,
            "commit": commit,
            "approved": approved,
        }
        if keep_staged is not None:
            body["keep_staged"] = keep_staged
        if attachment_id is not None:
            body["attachment_id"] = attachment_id
        if image is not None:
            body["image"] = image
        if network is not None:
            body["network"] = network
        if allowed_hosts is not None:
            body["allowed_hosts"] = allowed_hosts
        if gpu_type is not None:
            body["gpu_type"] = gpu_type
        if gpu_count is not None:
            body["gpu_count"] = gpu_count
        if shm_size_mib is not None:
            body["shm_size_mib"] = shm_size_mib
        if cache_mounts is not None:
            body["cache_mounts"] = cache_mounts
        timeout = _exec_request_timeout(self.client.timeout, None)
        return await self.client._request_json(
            "POST", "/compute/run", body=body, timeout=timeout
        )

    async def watch(
        self,
        timeout: float | None = None,
        *,
        last_event_id: str | None = None,
        since_generation: int | None = None,
    ) -> AsyncIterator[WatchEvent]:
        headers: dict[str, str] = {}
        if last_event_id is not None:
            headers["Last-Event-ID"] = str(last_event_id)
        async for event_name, event_id, payload in self.client._open_sse(
            "GET",
            self._ws_path("/fs/watch"),
            params={"branch": self.branch, "since_generation": since_generation},
            headers=headers,
            timeout=timeout,
        ):
            yield WatchEvent(
                event=event_name,
                workspace_id=payload.get("workspace_id"),
                branch=payload.get("branch"),
                head=payload.get("head"),
                generation=payload.get("generation"),
                skipped=payload.get("skipped"),
                deleted=payload.get("deleted"),
                id=event_id,
                raw=payload,
            )
