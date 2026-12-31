"""Zero-dependency HTTP + SSE client for `kelson serve`.

Uses only the Python 3.10+ standard library so it can be embedded directly in
any agent harness, eval runner, or benchmark script without extra installs.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import http.client
import json
import os
from typing import Any, Iterator, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request


DEFAULT_BASE_URL = "http://127.0.0.1:8080"
DEFAULT_EXEC_HTTP_TIMEOUT = 135.0


def _resolve_base_url(base_url: str | None) -> str:
    if base_url is not None and base_url.strip():
        return base_url.strip().rstrip("/")
    env_url = os.environ.get("KELSON_URL", "").strip()
    return (env_url or DEFAULT_BASE_URL).rstrip("/")


def _resolve_api_key(api_key: str | None) -> str | None:
    if api_key is not None:
        trimmed = api_key.strip()
        return trimmed or None
    env_key = os.environ.get("KELSON_API_KEY", "").strip()
    return env_key or None


def _exec_request_timeout(client_timeout: float, timeout_ms: int | None) -> float:
    min_timeout = (
        (timeout_ms / 1000.0 + 15.0)
        if timeout_ms is not None
        else DEFAULT_EXEC_HTTP_TIMEOUT
    )
    return max(client_timeout, min_timeout)


class KelsonApiError(RuntimeError):
    """Structured HTTP error returned by `kelson serve`."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(f"HTTP {status_code} ({code}): {message}")
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass
class ExecResult:
    """Result returned by `POST /compute/exec`."""

    status: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: float
    attach_ms: float
    warm_lease_hit: bool
    committed_version: str | None = None
    handoff_h1_ms: float | None = None
    handoff_h2_ms: float | None = None
    error: str | None = None
    unified_diff: str | None = None
    scratch_warning: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status == "exited" and self.exit_code == 0


def validate_identifier(field_name: str, raw: str, *, allow_slash: bool = False) -> None:
    """Validate a workspace ID, branch name, or resource ID before building request URLs."""
    if not raw:
        raise ValueError(f"{field_name} cannot be empty")
    if raw in (".", ".."):
        raise ValueError(f"{field_name} cannot be '.' or '..'")
    if any(ch == "\0" or ch == "\\" or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{field_name} contains forbidden characters")
    if raw.startswith("/") or raw.endswith("/"):
        raise ValueError(f"{field_name} cannot start or end with '/'")
    if allow_slash:
        for seg in raw.split("/"):
            if not seg or seg in (".", ".."):
                raise ValueError(f"{field_name} contains an invalid path segment")
    elif "/" in raw:
        raise ValueError(f"{field_name} cannot contain '/'")


@dataclass
class WatchEvent:
    """Server-sent event emitted by `GET /workspaces/{ws_id}/fs/watch`."""

    event: str
    workspace_id: str | None = None
    branch: str | None = None
    head: str | None = None
    generation: int | None = None
    skipped: int | None = None
    deleted: bool | None = None
    id: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


def _decode_chunks(chunks: list[dict[str, Any]]) -> tuple[str, str]:
    stdout_parts: list[bytes] = []
    stderr_parts: list[bytes] = []
    for chunk in chunks:
        raw_b64 = chunk.get("data_b64", "")
        data = base64.b64decode(raw_b64) if raw_b64 else b""
        if chunk.get("stream") == "stderr":
            stderr_parts.append(data)
        else:
            stdout_parts.append(data)
    return (
        b"".join(stdout_parts).decode("utf-8", errors="replace"),
        b"".join(stderr_parts).decode("utf-8", errors="replace"),
    )


def _build_url(base_url: str, path: str, params: dict[str, Any] | None = None) -> str:
    url = f"{base_url}{path}"
    if params:
        filtered = {
            k: ("true" if v is True else "false" if v is False else str(v))
            for k, v in params.items()
            if v is not None
        }
        if filtered:
            url = f"{url}?{urllib.parse.urlencode(filtered)}"
    return url


def _parse_api_error(status_code: int, raw_bytes: bytes, reason: str) -> KelsonApiError:
    raw_err = raw_bytes.decode("utf-8", errors="replace")
    code = "http_error"
    msg = raw_err or reason
    try:
        parsed = json.loads(raw_err)
        if isinstance(parsed, dict):
            code = str(parsed.get("code", code))
            msg = str(parsed.get("error", msg))
    except json.JSONDecodeError:
        pass
    return KelsonApiError(status_code, code, msg)


def _parse_sse_json(raw_data: str) -> dict[str, Any]:
    try:
        decoded = json.loads(raw_data)
        return decoded if isinstance(decoded, dict) else {"raw": decoded}
    except json.JSONDecodeError:
        return {"raw": raw_data}


def _strip_single_space(value: str) -> str:
    return value[1:] if value.startswith(" ") else value


def _normalized_origin(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        if scheme == "http":
            port = 80
        elif scheme == "https":
            port = 443
    return (scheme, host, port)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that rejects HTTPS->HTTP downgrades and strips auth across origins."""

    _SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization"})

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        try:
            old_origin = _normalized_origin(req.full_url)
            new_origin = _normalized_origin(newurl)
        except ValueError as exc:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"{msg} - invalid redirect target URL: {exc}",
                headers,
                fp,
            ) from exc

        old_scheme = old_origin[0]
        new_scheme = new_origin[0]
        if new_scheme not in ("http", "https"):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"{msg} - redirect to non-HTTP(S) scheme '{new_scheme}' is not allowed",
                headers,
                fp,
            )
        if old_scheme == "https" and new_scheme == "http":
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"{msg} - refusing HTTPS to HTTP redirect downgrade",
                headers,
                fp,
            )

        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None

        if old_origin != new_origin:
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_map.keys()):
                    if key.lower() in self._SENSITIVE_HEADERS:
                        del hdr_map[key]
        return new_req


class KelsonClient:
    """Client for a running `kelson serve` HTTP endpoint."""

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

    @classmethod
    def from_env(cls, *, timeout: float = 30.0) -> KelsonClient:
        """Create a client configured from `KELSON_URL` and `KELSON_API_KEY`."""
        return cls(timeout=timeout)

    def __enter__(self) -> KelsonClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close hook for parity with `AsyncKelsonClient`."""
        return None

    def _auth_headers(self) -> dict[str, str]:
        if self.api_key:
            return {"Authorization": f"Bearer {self.api_key}"}
        return {}

    def _request_raw(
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
        url = _build_url(self.base_url, path, params)
        headers: dict[str, str] = {"Accept": accept, **self._auth_headers()}
        if content_type is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(_SafeRedirectHandler())
        try:
            eff_timeout = self.timeout if timeout is None else timeout
            with opener.open(req, timeout=eff_timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            try:
                err_body = exc.read()
            finally:
                exc.close()
            raise _parse_api_error(exc.code, err_body, str(exc.reason)) from exc

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        data: bytes | None = None
        content_type: str | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            content_type = "application/json"
        raw = self._request_raw(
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

    def health(self) -> dict[str, Any]:
        return self._request_json("GET", "/health")

    def metrics(self) -> dict[str, Any]:
        return self._request_json("GET", "/metrics")

    def stats(self) -> dict[str, Any]:
        return self._request_json("GET", "/stats")

    def openapi(self) -> dict[str, Any]:
        return self._request_json("GET", "/openapi.json")

    def list_workspaces(self) -> list[dict[str, Any]]:
        data = self._request_json("GET", "/workspaces")
        return list(data.get("workspaces", []))

    def create_workspace(self, workspace_id: str | None = None) -> Workspace:
        body: dict[str, Any] = {}
        if workspace_id is not None:
            validate_identifier("workspace_id", workspace_id, allow_slash=False)
            body["workspace_id"] = workspace_id
        data = self._request_json("POST", "/workspaces", body=body)
        return Workspace(self, str(data["workspace_id"]), branch=str(data.get("branch", "main")))

    def delete_workspace(self, workspace_id: str) -> dict[str, Any]:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        ws_enc = urllib.parse.quote(workspace_id, safe="")
        return self._request_json("DELETE", f"/workspaces/{ws_enc}")

    def workspace(self, workspace_id: str, branch: str = "main") -> Workspace:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        validate_identifier("branch", branch, allow_slash=True)
        return Workspace(self, workspace_id, branch=branch)

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        data = self._request_json("GET", "/sessions", params={"limit": limit})
        return list(data.get("sessions", []))

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        data = self._request_json("GET", "/audit", params={"limit": limit})
        return list(data.get("records", []))

    def audit_verify(self) -> dict[str, Any]:
        """Verify the append-only BLAKE3 audit hash chain (`GET /audit/verify`)."""
        return self._request_json("GET", "/audit/verify")

    def list_leases(self) -> dict[str, Any]:
        return self._request_json("GET", "/compute/leases")

    def evict_lease(self, workspace_id: str, branch: str | None = None) -> int:
        validate_identifier("workspace_id", workspace_id, allow_slash=False)
        if branch is not None:
            validate_identifier("branch", branch, allow_slash=True)
        ws_enc = urllib.parse.quote(workspace_id, safe="")
        data = self._request_json(
            "DELETE",
            f"/compute/leases/{ws_enc}",
            params={"branch": branch},
        )
        return int(data.get("evicted", 0))

    def attach(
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
        return self._request_json("POST", "/compute/attach", body=body, timeout=timeout)

    def release_attachment(self, attachment_id: str) -> dict[str, Any]:
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        return self._request_json(
            "POST",
            "/compute/release",
            body={"attachment_id": attachment_id},
        )

    def release(self, attachment_id: str) -> dict[str, Any]:
        """Release a manual compute attachment (`POST /compute/release`)."""
        return self.release_attachment(attachment_id)

    def rollback(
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
        return self._request_json("POST", f"/workspaces/{ws_enc}/rollback", body=body)

    def staged_diff(self, attachment_id: str) -> dict[str, Any]:
        """Inspect staged changes and unified diff (`GET /compute/staged/{attachment_id}`)."""
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        enc = urllib.parse.quote(attachment_id, safe="")
        return self._request_json("GET", f"/compute/staged/{enc}")

    def staged_commit(
        self,
        attachment_id: str,
        message: str | None = None,
    ) -> dict[str, Any]:
        """Commit staged changes (`POST /compute/staged/{attachment_id}/commit`)."""
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        enc = urllib.parse.quote(attachment_id, safe="")
        body: dict[str, Any] = {"message": message} if message is not None else {}
        return self._request_json("POST", f"/compute/staged/{enc}/commit", body=body)

    def staged_discard(self, attachment_id: str) -> dict[str, Any]:
        """Discard staged changes (`POST /compute/staged/{attachment_id}/discard`)."""
        validate_identifier("attachment_id", attachment_id, allow_slash=False)
        enc = urllib.parse.quote(attachment_id, safe="")
        return self._request_json("POST", f"/compute/staged/{enc}/discard", body={})

    def list_processes(self, workspace_id: str | None = None) -> list[dict[str, Any]]:
        if workspace_id is not None:
            validate_identifier("workspace_id", workspace_id, allow_slash=False)
        data = self._request_json(
            "GET",
            "/compute/processes",
            params={"workspace_id": workspace_id},
        )
        return list(data.get("processes", []))

    def process_logs(self, proc_id: str) -> dict[str, Any]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        return self._request_json("GET", f"/compute/processes/{enc}/logs")

    def _open_sse(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Iterator[tuple[str, str | None, dict[str, Any]]]:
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
        req_headers: dict[str, str] = {"Accept": "text/event-stream", **self._auth_headers()}
        if headers:
            req_headers.update(headers)
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        conn = conn_cls(host, port, timeout=timeout)
        resp: http.client.HTTPResponse | None = None
        try:
            conn.request(method, target, body=raw_body, headers=req_headers)
            resp = conn.getresponse()
            if not (200 <= resp.status < 300):
                raise _parse_api_error(resp.status, resp.read(), str(resp.reason))

            event_name = "message"
            event_id: str | None = None
            data_lines: list[str] = []
            while True:
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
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
        finally:
            if resp is not None:
                resp.close()
            conn.close()

    def follow_process_logs(
        self,
        proc_id: str,
        *,
        timeout: float | None = None,
    ) -> Iterator[dict[str, Any]]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        for event_name, event_id, payload in self._open_sse(
            "GET",
            f"/compute/processes/{enc}/logs",
            params={"follow": True},
            timeout=timeout,
        ):
            yield {"event": event_name, "id": event_id, "data": payload}

    def stop_process(self, proc_id: str, *, commit: bool = True) -> dict[str, Any]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        return self._request_json(
            "DELETE",
            f"/compute/processes/{enc}",
            params={"commit": commit},
        )

    def create_preview_session(self, proc_id: str, port: int) -> dict[str, Any]:
        validate_identifier("proc_id", proc_id, allow_slash=False)
        enc = urllib.parse.quote(proc_id, safe="")
        return self._request_json(
            "POST",
            f"/compute/processes/{enc}/preview-session",
            body={"port": int(port)},
        )

    def create_pty_ticket(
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
        return self._request_json("POST", "/compute/pty/ticket", body=body)


class Workspace:
    """Handle to a single `(workspace_id, branch)` versioned workspace."""

    def __init__(
        self,
        client: KelsonClient,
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

    def head(self) -> dict[str, Any]:
        return self.client._request_json(
            "GET",
            self._ws_path("/head"),
            params={"branch": self.branch},
        )

    def branches(self) -> list[dict[str, Any]]:
        data = self.client._request_json("GET", self._ws_path("/branches"))
        return list(data.get("branches", []))

    def delete_branch(self, branch: str) -> dict[str, Any]:
        validate_identifier("branch", branch, allow_slash=True)
        enc_branch = "/".join(urllib.parse.quote(seg, safe="") for seg in branch.split("/"))
        return self.client._request_json("DELETE", self._ws_path(f"/branches/{enc_branch}"))

    def log(self, limit: int = 20, at: str | None = None) -> list[dict[str, Any]]:
        data = self.client._request_json(
            "GET",
            self._ws_path("/log"),
            params={
                "branch": None if at is not None else self.branch,
                "at": at,
                "limit": limit,
            },
        )
        return list(data.get("commits", []))

    def list(
        self,
        dir: str = "",
        recursive: bool = True,
        at: str | None = None,
    ) -> list[str]:
        return list(
            self.client._request_json(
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

    def glob(self, pattern: str, at: str | None = None) -> list[str]:
        data = self.client._request_json(
            "GET",
            self._ws_path("/glob"),
            params={
                "pattern": pattern,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
        )
        return list(data.get("matches", []))

    def read(self, path: str, at: str | None = None) -> str:
        data = self.client._request_json(
            "GET",
            self._ws_path("/file"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
        )
        return str(data["content"])

    def read_bytes(
        self,
        path: str,
        at: str | None = None,
        *,
        offset: int | None = None,
        length: int | None = None,
    ) -> bytes:
        return self.client._request_raw(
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

    def write(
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
        return self.client._request_json("PUT", self._ws_path("/file"), body=body)

    def write_bytes(
        self,
        path: str,
        data: bytes,
        *,
        executable: bool = False,
        message: str | None = None,
    ) -> dict[str, Any]:
        raw = self.client._request_raw(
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

    def edit(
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
        body: dict[str, Any] = {
            "path": path,
            "edits": normalized,
            "branch": self.branch,
        }
        if message is not None:
            body["message"] = message
        return self.client._request_json("POST", self._ws_path("/edit"), body=body)

    def stat(
        self,
        path: str,
        at: str | None = None,
        *,
        follow_symlinks: bool = False,
    ) -> dict[str, Any]:
        return self.client._request_json(
            "GET",
            self._ws_path("/fs/stat"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
                "follow_symlinks": follow_symlinks,
            },
        )

    def listdir(self, path: str = "", at: str | None = None) -> list[dict[str, Any]]:
        data = self.client._request_json(
            "GET",
            self._ws_path("/fs/listdir"),
            params={
                "path": path,
                "branch": None if at is not None else self.branch,
                "at": at,
            },
        )
        return list(data.get("entries", []))

    def mkdir(self, path: str, *, recursive: bool = True) -> dict[str, Any]:
        return self.client._request_json(
            "POST",
            self._ws_path("/fs/mkdir"),
            body={"path": path, "branch": self.branch, "recursive": recursive},
        )

    def rename(self, source: str, destination: str) -> dict[str, Any]:
        return self.client._request_json(
            "POST",
            self._ws_path("/fs/rename"),
            body={"source": source, "destination": destination, "branch": self.branch},
        )

    def remove(
        self,
        path: str,
        *,
        recursive: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        return self.client._request_json(
            "POST",
            self._ws_path("/fs/remove"),
            body={
                "path": path,
                "branch": self.branch,
                "recursive": recursive,
                "force": force,
            },
        )

    def batch(
        self,
        ops: Sequence[dict[str, Any]],
        *,
        message: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"branch": self.branch, "ops": list(ops)}
        if message is not None:
            body["message"] = message
        return self.client._request_json("POST", self._ws_path("/fs/batch"), body=body)

    def grep(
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
        data = self.client._request_json("POST", self._ws_path("/grep"), body=body)
        return list(data.get("matches", []))

    def diff(self, from_version: str, to_version: str) -> str:
        data = self.client._request_json(
            "GET",
            self._ws_path("/diff"),
            params={"from": from_version, "to": to_version},
        )
        return str(data.get("unified_diff", ""))

    def patch(self, from_version: str, to_version: str) -> str:
        raw = self.client._request_raw(
            "GET",
            self._ws_path("/patch"),
            params={"from": from_version, "to": to_version},
            accept="text/x-diff, text/plain",
        )
        return raw.decode("utf-8", errors="replace")

    def import_archive(
        self,
        tar_bytes: bytes,
        *,
        message: str | None = None,
    ) -> dict[str, Any]:
        raw = self.client._request_raw(
            "POST",
            self._ws_path("/import"),
            params={"branch": self.branch, "message": message},
            data=tar_bytes,
            content_type="application/octet-stream",
            accept="application/json",
            timeout=max(self.client.timeout, 120.0),
        )
        return json.loads(raw.decode("utf-8")) if raw else {}

    def export_archive(
        self,
        *,
        format: str = "tar.gz",
        at: str | None = None,
    ) -> bytes:
        return self.client._request_raw(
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

    def fork_branch(self, new_branch: str, as_of: str | None = None) -> Workspace:
        validate_identifier("new_branch", new_branch, allow_slash=True)
        version = as_of if as_of is not None else str(self.head()["head"])
        self.client._request_json(
            "POST",
            self._ws_path("/fork"),
            body={"branch": self.branch, "as_of": version, "new_branch": new_branch},
        )
        return Workspace(self.client, self.workspace_id, branch=new_branch)

    def fork_workspace(
        self,
        dst_workspace_id: str | None = None,
        as_of: str | None = None,
    ) -> Workspace:
        if dst_workspace_id is not None:
            validate_identifier("dst_workspace_id", dst_workspace_id, allow_slash=False)
        version = as_of if as_of is not None else str(self.head()["head"])
        body: dict[str, Any] = {"branch": self.branch, "as_of": version}
        if dst_workspace_id is not None:
            body["dst_workspace_id"] = dst_workspace_id
        data = self.client._request_json("POST", self._ws_path("/fork"), body=body)
        return Workspace(self.client, str(data["workspace_id"]), branch="main")

    def fork_many(
        self,
        count: int,
        *,
        prefix: str = "rollout",
        as_of: str | None = None,
        mode: str = "branch",
        max_workers: int = 16,
    ) -> list[Workspace]:
        if count < 0:
            raise ValueError("count must be >= 0")
        if mode not in ("branch", "workspace"):
            raise ValueError("mode must be 'branch' or 'workspace'")
        if count == 0:
            return []

        version = as_of if as_of is not None else str(self.head()["head"])

        def _fork_one(idx: int) -> Workspace:
            if mode == "branch":
                return self.fork_branch(f"{prefix}-{idx}", as_of=version)
            return self.fork_workspace(dst_workspace_id=None, as_of=version)

        workers = max(1, min(64, max_workers, count))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(_fork_one, range(count)))

    def merge(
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
        return self.client._request_json(
            "POST",
            self._ws_path("/merge"),
            body=body,
        )

    def fanout(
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
        return self.client._request_json("POST", self._ws_path("/fanout"), body=body)

    def compare(self, head: str, base: str | None = None) -> dict[str, Any]:
        """Compare `head` branch against `base` (defaults to this workspace's branch)."""
        validate_identifier("head", head, allow_slash=True)
        base_branch = base if base is not None else self.branch
        validate_identifier("base", base_branch, allow_slash=True)
        return self.client._request_json(
            "GET",
            self._ws_path("/compare"),
            params={"base": base_branch, "head": head},
        )

    def get_policy(self) -> dict[str, Any]:
        """Fetch the effective per-workspace `SubtreePolicy` (`GET /workspaces/{ws}/policy`)."""
        return self.client._request_json("GET", self._ws_path("/policy"))

    def set_policy(self, scratch_prefixes: Sequence[str]) -> dict[str, Any]:
        """Update per-workspace scratch subtree prefixes (`PATCH /workspaces/{ws}/policy`)."""
        return self.client._request_json(
            "PATCH",
            self._ws_path("/policy"),
            body={"scratch_prefixes": [str(p) for p in scratch_prefixes]},
        )

    def rollback(
        self,
        target_commit: str,
        expected_head: str | None = None,
    ) -> dict[str, Any]:
        """Atomically roll back this workspace's branch head to `target_commit`."""
        return self.client.rollback(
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

    def exec(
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
        data = self.client._request_json(
            "POST",
            "/compute/exec",
            body=body,
            timeout=timeout,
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

    def exec_stream(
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
    ) -> Iterator[dict[str, Any]]:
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
        for event_name, event_id, payload in self.client._open_sse(
            "POST",
            "/compute/exec/stream",
            body=body,
            timeout=timeout,
        ):
            yield {"event": event_name, "id": event_id, "data": payload}

    def start_process(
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
        return self.client._request_json("POST", "/compute/processes", body=body)

    def create_pty_ticket(self) -> dict[str, Any]:
        """Issue a single-use PTY ticket scoped to this workspace and branch."""
        return self.client.create_pty_ticket(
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
        validate_identifier("workspace_id", self.workspace_id, allow_slash=False)
        validate_identifier("branch", self.branch, allow_slash=True)
        parsed = urllib.parse.urlparse(self.client.base_url)
        ws_scheme = "wss" if parsed.scheme == "https" else "ws"
        base_path = parsed.path.rstrip("/")
        q: dict[str, Any] = {
            "workspace_id": self.workspace_id,
            "branch": self.branch,
            "cols": int(cols),
            "rows": int(rows),
            "commit": "true" if commit else "false",
        }
        if shell:
            q["shell"] = shell
        return f"{ws_scheme}://{parsed.netloc}{base_path}/compute/pty?{urllib.parse.urlencode(q)}"

    def attach(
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
        return self.client.attach(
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

    def release(self, attachment_id: str) -> dict[str, Any]:
        """Release a manual compute attachment (`POST /compute/release`)."""
        return self.client.release(attachment_id)

    def run_staged(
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
        return self.client._request_json("POST", "/compute/run", body=body, timeout=timeout)

    def watch(
        self,
        timeout: float | None = None,
        *,
        last_event_id: str | None = None,
        since_generation: int | None = None,
    ) -> Iterator[WatchEvent]:
        headers: dict[str, str] = {}
        if last_event_id is not None:
            headers["Last-Event-ID"] = str(last_event_id)
        for event_name, event_id, payload in self.client._open_sse(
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
