"""`mini-swe-agent` v2/v3 `Environment` protocol adapter for Kelson workspaces.

Matches `SWE-agent/mini-swe-agent` v3.1.0 `Environment` protocol:
- `execute(action: dict, cwd: str = "", *, timeout: int | None = None) -> dict`
- Detects `COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT` on line 0 when `returncode == 0`
  (raising `minisweagent.exceptions.Submitted` when installed, else `KelsonSubmitted`)
- Provides `get_template_vars`, `serialize`, plus `fork_branch` and `git_patch` helpers.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import platform
from typing import Any

from ..client import KelsonClient, Workspace

try:  # pragma: no cover - used when `mini-swe-agent` is installed
    from minisweagent.exceptions import Submitted as _UpstreamSubmitted  # type: ignore[import-not-found]
except ImportError:
    _UpstreamSubmitted = None


class KelsonSubmitted(Exception):
    """Fallback exception matching `minisweagent.exceptions.Submitted`."""

    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(payload.get("content", ""))
        self.messages = [payload]
        self.payload = payload


@dataclass
class KelsonEnvironmentConfig:
    """Configuration for `KelsonEnvironment`."""

    base_url: str = "http://127.0.0.1:8080"
    workspace_id: str | None = None
    branch: str = "main"
    api_key: str | None = None
    cwd: str = ""
    env: dict[str, str] = field(default_factory=dict)
    timeout: int = 120
    commit: bool = True
    image: str | None = None
    network: str | None = None
    allowed_hosts: list[str] | None = None


class KelsonEnvironment:
    """Execution environment implementing the `mini-swe-agent` `Environment` protocol."""

    def __init__(
        self,
        *,
        workspace: Workspace | None = None,
        config: KelsonEnvironmentConfig | None = None,
        **kwargs: Any,
    ) -> None:
        self.config = config or KelsonEnvironmentConfig(**kwargs)
        if workspace is not None:
            self._ws = workspace
            if not self.config.workspace_id:
                self.config.workspace_id = workspace.workspace_id
            self.config.branch = workspace.branch
            self.config.base_url = workspace.client.base_url
        else:
            client = KelsonClient(self.config.base_url, api_key=self.config.api_key)
            if self.config.workspace_id:
                self._ws = client.workspace(self.config.workspace_id, branch=self.config.branch)
            else:
                self._ws = client.create_workspace()
                if self.config.branch and self.config.branch != self._ws.branch:
                    self._ws = self._ws.fork_branch(self.config.branch)
                self.config.workspace_id = self._ws.workspace_id
                self.config.branch = self._ws.branch

    @property
    def workspace(self) -> Workspace:
        return self._ws

    def execute(
        self,
        action: dict[str, Any],
        cwd: str = "",
        *,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        command = str(action.get("command", ""))
        eff_cwd = cwd or self.config.cwd or None
        eff_timeout = timeout if timeout is not None else self.config.timeout
        try:
            res = self._ws.exec(
                command,
                cwd=eff_cwd,
                env=self.config.env or None,
                timeout_ms=eff_timeout * 1000,
                commit=self.config.commit,
                image=self.config.image,
                network=self.config.network,
                allowed_hosts=self.config.allowed_hosts,
            )
            combined = res.stdout
            if res.stderr:
                combined = f"{combined}{res.stderr}" if combined else res.stderr
            output: dict[str, Any] = {
                "output": combined,
                "returncode": res.exit_code if res.exit_code is not None else -1,
                "exception_info": res.error or "",
            }
        except Exception as exc:
            output = {
                "output": "",
                "returncode": -1,
                "exception_info": f"An error occurred while executing the command: {exc}",
                "extra": {"exception_type": type(exc).__name__, "exception": str(exc)},
            }
        self._check_finished(output)
        return output

    def _check_finished(self, output: dict[str, Any]) -> None:
        lines = str(output.get("output", "")).lstrip().splitlines(keepends=True)
        if (
            lines
            and lines[0].strip() == "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT"
            and output["returncode"] == 0
        ):
            submission = "".join(lines[1:])
            payload = {
                "role": "exit",
                "content": submission,
                "extra": {"exit_status": "Submitted", "submission": submission},
            }
            if _UpstreamSubmitted is not None:
                raise _UpstreamSubmitted(payload)
            raise KelsonSubmitted(payload)

    def fork_branch(self, new_branch: str, as_of: str | None = None) -> KelsonEnvironment:
        child_ws = self._ws.fork_branch(new_branch, as_of=as_of)
        child_cfg = KelsonEnvironmentConfig(**asdict(self.config))
        child_cfg.branch = new_branch
        return KelsonEnvironment(workspace=child_ws, config=child_cfg)

    def git_patch(self, base_version: str, target_version: str | None = None) -> str:
        to_ver = target_version if target_version is not None else str(self._ws.head()["head"])
        return self._ws.patch(base_version, to_ver)

    def get_template_vars(self, **kwargs: Any) -> dict[str, Any]:
        cfg = asdict(self.config)
        cfg.pop("api_key", None)
        merged = {
            **cfg,
            **platform.uname()._asdict(),
            "workspace_id": self._ws.workspace_id,
            "branch": self._ws.branch,
        }
        merged.update(kwargs)
        return merged

    def serialize(self) -> dict[str, Any]:
        cfg = asdict(self.config)
        cfg.pop("api_key", None)
        return {
            "info": {
                "config": {
                    "environment": cfg,
                    "environment_type": f"{self.__class__.__module__}.{self.__class__.__name__}",
                }
            }
        }
