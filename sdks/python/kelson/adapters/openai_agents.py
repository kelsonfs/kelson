"""OpenAI Agents SDK `BaseSandboxClient` + `BaseSandboxSession` adapter for Kelson.

Matches `openai/openai-agents-python` `src/agents/sandbox/session/{sandbox_client,base_sandbox_session}.py`:
- Zero-VM `read`/`write`/`ls` directly against Kelson storage
- Portable `persist_workspace` / `hydrate_workspace` via tar archive streams
- Argv `_exec_internal` / `exec` routed through Kelson `/compute/exec`
- O(1) branch `fork()` and serializable resume state.
"""

from __future__ import annotations

from dataclasses import dataclass
import io
from pathlib import Path
from typing import Any, Mapping

from ..async_client import AsyncKelsonClient, AsyncWorkspace
from ..client import KelsonApiError

try:  # pragma: no cover - used when `openai-agents` is installed
    from agents.sandbox import (  # type: ignore[import-not-found]
        BaseSandboxClient,
        BaseSandboxSession,
    )
except ImportError:
    try:  # pragma: no cover - upstream submodule layout
        from agents.sandbox.session.base_sandbox_session import (  # type: ignore[import-not-found]
            BaseSandboxSession,
        )
        from agents.sandbox.session.sandbox_client import (  # type: ignore[import-not-found]
            BaseSandboxClient,
        )
    except ImportError:
        try:  # pragma: no cover - upstream session re-export layout
            from agents.sandbox.session import (  # type: ignore[import-not-found]
                BaseSandboxClient,
                BaseSandboxSession,
            )
        except ImportError:
            BaseSandboxClient = object  # type: ignore[assignment,misc]
            BaseSandboxSession = object  # type: ignore[assignment,misc]


@dataclass
class KelsonSandboxClientOptions:
    """Configuration options for creating a Kelson sandbox session."""

    base_url: str = "http://127.0.0.1:8080"
    workspace_id: str | None = None
    branch: str = "main"
    api_key: str | None = None
    image: str | None = None
    network: str | None = None
    allowed_hosts: list[str] | None = None
    commit: bool = True
    type: str = "kelson"


@dataclass
class SandboxExecResult:
    """Execution result matching OpenAI Agents SDK `ExecResult` semantics."""

    exit_code: int | None
    stdout: str
    stderr: str
    status: str = "exited"
    committed_version: str | None = None


def _rel_path(path: Path | str) -> str:
    raw = str(path).replace("\\", "/").strip()
    if raw in ("", "/", "."):
        return ""
    parts = raw.lstrip("/").split("/")
    if any(p == ".." for p in parts):
        raise ValueError(f"path traversal rejected: {path!r}")
    return "/".join(p for p in parts if p and p != ".")


class KelsonSandboxSession(BaseSandboxSession):  # type: ignore[misc]
    """Async sandbox session compatible with OpenAI Agents SDK `BaseSandboxSession`."""

    def __init__(
        self,
        client: AsyncKelsonClient,
        workspace: AsyncWorkspace,
        options: KelsonSandboxClientOptions,
        *,
        owns_client: bool = False,
    ) -> None:
        self._client = client
        self._ws = workspace
        self._options = options
        self._owns_client = owns_client
        self._running = False

    @property
    def workspace_id(self) -> str:
        return self._ws.workspace_id

    @property
    def branch(self) -> str:
        return self._ws.branch

    @property
    def workspace(self) -> AsyncWorkspace:
        return self._ws

    async def __aenter__(self) -> KelsonSandboxSession:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def start(self) -> None:
        await self._ws.head()
        self._running = True

    async def stop(self) -> None:
        self._running = False

    async def aclose(self) -> None:
        self._running = False
        if self._owns_client:
            await self._client.aclose()

    async def running(self) -> bool:
        return self._running

    async def _exec_internal(
        self,
        *command: str | Path,
        timeout: float | None = None,
    ) -> SandboxExecResult:
        argv = [str(part) for part in command]
        if not argv:
            raise ValueError("command argv cannot be empty")
        res = await self._ws.exec(
            argv=argv,
            timeout_ms=int(timeout * 1000) if timeout is not None else None,
            commit=self._options.commit,
            image=self._options.image,
            network=self._options.network,
            allowed_hosts=self._options.allowed_hosts,
        )
        return SandboxExecResult(
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
            status=res.status,
            committed_version=res.committed_version,
        )

    async def exec(
        self,
        *command: str | Path,
        timeout: float | None = None,
    ) -> SandboxExecResult:
        return await self._exec_internal(*command, timeout=timeout)

    async def read(self, path: Path | str, *, user: str | None = None) -> io.BytesIO:
        del user
        rel = _rel_path(path)
        try:
            data = await self._ws.read_bytes(rel)
        except KelsonApiError as exc:
            if exc.status_code == 404 or exc.code == "not_found":
                raise FileNotFoundError(str(path)) from exc
            raise
        return io.BytesIO(data)

    async def write(
        self,
        path: Path | str,
        data: io.IOBase | bytes,
        *,
        user: str | None = None,
    ) -> None:
        del user
        rel = _rel_path(path)
        payload = data if isinstance(data, (bytes, bytearray)) else data.read()
        await self._ws.write_bytes(rel, bytes(payload), message=f"openai-agents write {rel}")

    async def ls(self, path: Path | str = "", *, user: str | None = None) -> list[dict[str, Any]]:
        del user
        rel = _rel_path(path)
        return await self._ws.listdir(rel)

    async def persist_workspace(self) -> io.BytesIO:
        tar_bytes = await self._ws.export_archive(format="tar")
        return io.BytesIO(tar_bytes)

    async def hydrate_workspace(self, data: io.IOBase | bytes) -> None:
        payload = data if isinstance(data, (bytes, bytearray)) else data.read()
        await self._ws.import_archive(bytes(payload), message="openai-agents hydrate_workspace")

    async def fork(self, new_branch: str) -> KelsonSandboxSession:
        child_ws = await self._ws.fork_branch(new_branch)
        child = KelsonSandboxSession(self._client, child_ws, self._options, owns_client=False)
        child._running = True
        return child


class KelsonSandboxClient(BaseSandboxClient):  # type: ignore[misc]
    """Sandbox client compatible with OpenAI Agents SDK `BaseSandboxClient`."""

    backend_id = "kelson"
    supports_default_options = True

    def __init__(self, default_options: KelsonSandboxClientOptions | None = None) -> None:
        self._default_options = default_options or KelsonSandboxClientOptions()

    async def create(
        self,
        *,
        snapshot: Any = None,
        manifest: Any = None,
        options: KelsonSandboxClientOptions | None = None,
    ) -> KelsonSandboxSession:
        del snapshot, manifest
        opts = options or self._default_options
        client = AsyncKelsonClient(opts.base_url, api_key=opts.api_key)
        try:
            if opts.workspace_id:
                ws = client.workspace(opts.workspace_id, branch=opts.branch)
                try:
                    await ws.head()
                except KelsonApiError as exc:
                    if exc.status_code != 404 and exc.code != "not_found":
                        raise
                    if opts.branch == "main":
                        try:
                            ws = await client.create_workspace(opts.workspace_id)
                        except KelsonApiError as create_exc:
                            if create_exc.status_code != 409 and create_exc.code != "conflict":
                                raise
                            ws = client.workspace(opts.workspace_id, branch="main")
                    else:
                        # Either the workspace does not exist yet or only this branch is missing.
                        main_ws = client.workspace(opts.workspace_id, branch="main")
                        try:
                            await main_ws.head()
                        except KelsonApiError as main_exc:
                            if main_exc.status_code != 404 and main_exc.code != "not_found":
                                raise
                            try:
                                main_ws = await client.create_workspace(opts.workspace_id)
                            except KelsonApiError as create_exc:
                                if create_exc.status_code != 409 and create_exc.code != "conflict":
                                    raise
                                main_ws = client.workspace(opts.workspace_id, branch="main")
                        ws = await main_ws.fork_branch(opts.branch)
            else:
                ws = await client.create_workspace()
                if opts.branch and opts.branch != ws.branch:
                    ws = await ws.fork_branch(opts.branch)
            session = KelsonSandboxSession(client, ws, opts, owns_client=True)
            await session.start()
            return session
        except BaseException:
            await client.aclose()
            raise

    async def delete(self, session: KelsonSandboxSession) -> KelsonSandboxSession:
        try:
            await session.stop()
            await session._client.delete_workspace(session.workspace_id)
        finally:
            await session.aclose()
        return session

    def serialize_session_state(self, session: KelsonSandboxSession) -> dict[str, Any]:
        return {
            "backend_id": self.backend_id,
            "base_url": session._options.base_url,
            "workspace_id": session.workspace_id,
            "branch": session.branch,
            "image": session._options.image,
            "network": session._options.network,
            "allowed_hosts": session._options.allowed_hosts,
            "commit": session._options.commit,
        }

    async def resume(
        self,
        state: Mapping[str, Any],
        *,
        api_key: str | None = None,
    ) -> KelsonSandboxSession:
        opts = KelsonSandboxClientOptions(
            base_url=str(state["base_url"]),
            workspace_id=str(state["workspace_id"]),
            branch=str(state.get("branch", "main")),
            api_key=api_key or self._default_options.api_key,
            image=state.get("image"),
            network=state.get("network"),
            allowed_hosts=state.get("allowed_hosts"),
            commit=bool(state.get("commit", True)),
        )
        client = AsyncKelsonClient(opts.base_url, api_key=opts.api_key)
        try:
            ws = client.workspace(opts.workspace_id or "", branch=opts.branch)
            session = KelsonSandboxSession(client, ws, opts, owns_client=True)
            await session.start()
            return session
        except BaseException:
            await client.aclose()
            raise
