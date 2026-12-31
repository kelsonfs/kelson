"""Harbor BaseEnvironment adapter backed by Kelson."""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import logging
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, fields as dataclass_fields, is_dataclass
from pathlib import Path
from typing import Any, ClassVar

try:
    from pydantic import BaseModel, Field, field_validator

    _PYDANTIC_AVAILABLE = True
except ImportError:  # pragma: no cover
    _PYDANTIC_AVAILABLE = False

try:
    from harbor.environments.base import (  # type: ignore[import-not-found]
        BaseEnvironment as _HarborBaseEnvironment,
        ExecResult as _HarborExecResult,
    )

    _HARBOR_AVAILABLE = True
except ImportError:
    _HARBOR_AVAILABLE = False

_HarborCapabilities: Any = None
if _HARBOR_AVAILABLE:
    try:
        from harbor.environments.capabilities import (  # type: ignore[import-not-found]
            EnvironmentCapabilities as _HarborCapabilities,
        )
    except ImportError:
        try:
            from harbor.environments.base import (  # type: ignore[import-not-found]
                EnvironmentCapabilities as _HarborCapabilities,
            )
        except ImportError:
            _HarborCapabilities = None

_HarborEnvironmentOptions: Any = None
if _HARBOR_AVAILABLE:
    try:
        from harbor.environments.options import (  # type: ignore[import-not-found]
            EnvironmentOptions as _HarborEnvironmentOptions,
        )
    except ImportError:
        _HarborEnvironmentOptions = None


if _HARBOR_AVAILABLE:
    BaseEnvironment = _HarborBaseEnvironment
    ExecResult = _HarborExecResult
else:

    @dataclass
    class ExecResult:
        """Standalone fallback matching Harbor's ExecResult contract."""

        return_code: int
        stdout: str | None = None
        stderr: str | None = None

    class BaseEnvironment:
        """Lightweight fallback mirroring Harbor's BaseEnvironment when harbor is not installed."""

        is_mounted: bool = False
        options_model: ClassVar[type[Any] | None] = None

        def __init__(
            self,
            environment_dir: Path | str,
            environment_name: str,
            session_id: str,
            trial_paths: Any = None,
            task_env_config: Any = None,
            logger: logging.Logger | None = None,
            **kwargs: Any,
        ) -> None:
            self.environment_dir = Path(environment_dir)
            self.environment_name = environment_name
            self.session_id = session_id
            self.trial_paths = trial_paths
            self.task_env_config = task_env_config
            self.logger = logger or logging.getLogger(f"kelson_harbor.{session_id}")
            self.network_policy: Any = kwargs.get("network_policy") or getattr(
                task_env_config, "network_policy", None
            )
            self._extra_kwargs = kwargs
            self._validate_definition()

        @classmethod
        def preflight(cls, kwargs: dict[str, Any] | None = None) -> None:
            model = getattr(cls, "options_model", None)
            if model is not None and kwargs:
                _parse_options(kwargs)

        def _validate_definition(self) -> None:
            return None

        def _merge_env(self, env: dict[str, str] | None = None) -> dict[str, str]:
            merged: dict[str, str] = {}
            cfg_env = getattr(self.task_env_config, "env", None)
            if isinstance(cfg_env, dict):
                merged.update({str(k): str(v) for k, v in cfg_env.items()})
            if env:
                merged.update({str(k): str(v) for k, v in env.items()})
            return merged

        def _resolve_user(self, user: str | int | None = None) -> str | None:
            if user is None:
                return getattr(self.task_env_config, "user", None)
            return str(user)


if _HARBOR_AVAILABLE and _HarborCapabilities is not None:
    EnvironmentCapabilities = _HarborCapabilities
else:

    @dataclass
    class EnvironmentCapabilities:
        """Standalone fallback matching Harbor v0.26+ EnvironmentCapabilities contract."""

        disable_internet: bool = True
        network_allowlist: bool = True
        network_allowlist_hostnames: bool = True
        supports_exec: bool = True
        supports_upload: bool = True
        supports_download: bool = True
        supports_mounts: bool = False
        supports_gpus: bool = False
        supports_snapshot: bool = True
        supports_fork: bool = True
        supports_zero_vm_fs: bool = True
        supports_signed_receipts: bool = True


_OptionsBase: type[Any] | None = (
    _HarborEnvironmentOptions
    if _HarborEnvironmentOptions is not None
    else (BaseModel if _PYDANTIC_AVAILABLE else None)
)

if _OptionsBase is not None:

    class KelsonEnvironmentOptions(_OptionsBase):  # type: ignore[valid-type, misc]
        """Configuration options for KelsonEnvironment (passed via Harbor `--ek key=value`)."""

        url: str = Field(
            default_factory=lambda: os.environ.get("KELSON_URL", "http://127.0.0.1:8080")
        )
        api_key: str | None = Field(
            default_factory=lambda: os.environ.get("KELSON_API_KEY")
        )
        image: str | None = None
        base_workspace_id: str | None = None
        base_branch: str = "main"
        branch: str | None = None
        network: str = "none"
        allowed_hosts: list[str] = Field(default_factory=list)
        vcpu: int | None = None
        memory_mib: int | None = None
        warm_lease_ms: int | None = 30_000
        timeout_sec: int = 300
        receipt_dir: str | None = None
        verify_receipts: bool = True
        default_workdir: str = "/workspace"
        batch_size: int = 64
        max_batch_bytes: int = 32 * 1024 * 1024

        if _PYDANTIC_AVAILABLE:

            @field_validator("allowed_hosts", mode="before")
            @classmethod
            def _coerce_allowed_hosts(cls, v: Any) -> list[str]:
                if v is None:
                    return []
                if isinstance(v, str):
                    return [h.strip() for h in v.split(",") if h.strip()]
                return [str(h).strip() for h in v if str(h).strip()]

else:

    @dataclass
    class KelsonEnvironmentOptions:  # type: ignore[no-redef]
        """Dataclass fallback when Pydantic and Harbor EnvironmentOptions are not installed."""

        url: str = field(
            default_factory=lambda: os.environ.get("KELSON_URL", "http://127.0.0.1:8080")
        )
        api_key: str | None = field(
            default_factory=lambda: os.environ.get("KELSON_API_KEY")
        )
        image: str | None = None
        base_workspace_id: str | None = None
        base_branch: str = "main"
        branch: str | None = None
        network: str = "none"
        allowed_hosts: list[str] = field(default_factory=list)
        vcpu: int | None = None
        memory_mib: int | None = None
        warm_lease_ms: int | None = 30_000
        timeout_sec: int = 300
        receipt_dir: str | None = None
        verify_receipts: bool = True
        default_workdir: str = "/workspace"
        batch_size: int = 64
        max_batch_bytes: int = 32 * 1024 * 1024


class KelsonHttpError(RuntimeError):
    """Raised when the Kelson server returns a non-2xx HTTP response."""

    def __init__(self, status: int, message: str, body: str = "") -> None:
        super().__init__(f"Kelson HTTP {status}: {message}")
        self.status = status
        self.message = message
        self.body = body


_VALID_NETWORKS = {"none", "egress_allowlist", "full"}
_ID_CLEAN_RE = re.compile(r"[^A-Za-z0-9._-]+")
_RECEIPT_ID_RE = re.compile(r"^rcpt_[A-Za-z0-9_-]{1,123}$")
_MAX_BATCH_JSON_BYTES = 32 * 1024 * 1024


def _validate_receipt_id(receipt_id: str) -> str:
    cleaned = str(receipt_id).strip()
    if not _RECEIPT_ID_RE.match(cleaned):
        raise ValueError(
            f"invalid receipt_id {receipt_id!r}: must match ^rcpt_[A-Za-z0-9_-]{{1,123}}$"
        )
    return cleaned


def _validate_identifier(field_name: str, raw: str, *, allow_slash: bool = False) -> None:
    """Validate a workspace ID or branch name before building request URLs."""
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


def _sanitize_identifier(raw: str, prefix: str, max_len: int = 96) -> str:
    cleaned = _ID_CLEAN_RE.sub("-", raw.strip()).strip("-.")
    if not cleaned:
        cleaned = "default"
    result = f"{prefix}-{cleaned}" if prefix else cleaned
    return result[:max_len]


def _normalize_workspace_path(path: str, allow_root: bool = False) -> str:
    trimmed = path.strip()
    if trimmed in ("", "/", "/workspace", "/workspace/", "."):
        if allow_root:
            return ""
        raise ValueError(f"path must refer to a file inside /workspace, got {path!r}")
    if trimmed.startswith("/workspace/"):
        rel = trimmed[len("/workspace/") :]
    elif trimmed.startswith("/"):
        rel = trimmed[1:]
    else:
        rel = trimmed
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"path traversal ('..') is not allowed: {path!r}")
    return "/".join(parts)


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


def _http_request_sync(
    method: str,
    url: str,
    *,
    api_key: str | None = None,
    json_body: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    content_type: str | None = None,
    timeout: float = 150.0,
) -> tuple[int, dict[str, str], bytes]:
    headers: dict[str, str] = {"Accept": "application/json, application/octet-stream"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif raw_body is not None:
        data = raw_body
        headers["Content-Type"] = content_type or "application/octet-stream"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(status), resp_headers, resp.read()
    except urllib.error.HTTPError as exc:
        try:
            body_bytes = exc.read()
        finally:
            exc.close()
        body_text = body_bytes.decode("utf-8", errors="replace")
        msg = body_text or str(exc.reason)
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                msg = str(parsed.get("message") or parsed.get("error") or msg)
        except Exception:
            pass
        raise KelsonHttpError(int(exc.code), msg, body_text) from exc
    except urllib.error.URLError as exc:
        raise KelsonHttpError(0, f"connection failed to {url}: {exc.reason}") from exc


def _parse_options(kwargs: dict[str, Any]) -> KelsonEnvironmentOptions:
    # Support both direct kwargs and Harbor's nested `options` or comma-separated `allowed_hosts`.
    data = dict(kwargs)
    if "allowed_hosts" in data and isinstance(data["allowed_hosts"], str):
        data["allowed_hosts"] = [
            h.strip() for h in data["allowed_hosts"].split(",") if h.strip()
        ]
    if hasattr(KelsonEnvironmentOptions, "model_fields"):
        valid_fields = set(KelsonEnvironmentOptions.model_fields.keys())
    else:
        valid_fields = {f for f in KelsonEnvironmentOptions.__dataclass_fields__}
    filtered = {k: v for k, v in data.items() if k in valid_fields and v is not None}
    return KelsonEnvironmentOptions(**filtered)


def _build_capabilities() -> EnvironmentCapabilities:
    desired = {
        "disable_internet": True,
        "network_allowlist": True,
        "network_allowlist_hostnames": True,
        "supports_exec": True,
        "supports_upload": True,
        "supports_download": True,
        "supports_mounts": False,
        "supports_gpus": False,
        "supports_snapshot": True,
        "supports_fork": True,
        "supports_zero_vm_fs": True,
        "supports_signed_receipts": True,
    }
    if hasattr(EnvironmentCapabilities, "model_fields"):
        allowed = set(EnvironmentCapabilities.model_fields.keys())
        return EnvironmentCapabilities(**{k: v for k, v in desired.items() if k in allowed})
    if is_dataclass(EnvironmentCapabilities):
        allowed = {f.name for f in dataclass_fields(EnvironmentCapabilities)}
        return EnvironmentCapabilities(**{k: v for k, v in desired.items() if k in allowed})
    try:
        sig = inspect.signature(EnvironmentCapabilities)
        params = set(sig.parameters.keys())
        return EnvironmentCapabilities(**{k: v for k, v in desired.items() if k in params})
    except Exception:
        return EnvironmentCapabilities()


class KelsonEnvironment(BaseEnvironment):
    """Drop-in Harbor BaseEnvironment implementation backed by Kelson."""

    options_model: ClassVar[type[KelsonEnvironmentOptions]] = KelsonEnvironmentOptions

    def __init__(
        self,
        environment_dir: Path | str,
        environment_name: str,
        session_id: str,
        trial_paths: Any = None,
        task_env_config: Any = None,
        logger: logging.Logger | None = None,
        **kwargs: Any,
    ) -> None:
        self.options = _parse_options(kwargs)
        self._explicit_option_fields: set[str] = set(
            getattr(self.options, "model_fields_set", set())
        ) | {k for k, v in kwargs.items() if v is not None}
        self._base_url = self.options.url.rstrip("/")
        self._workspace_id: str = (
            self.options.base_workspace_id
            if self.options.base_workspace_id is not None
            else _sanitize_identifier(session_id, "harbor")
        )
        self._owns_workspace: bool = self.options.base_workspace_id is None
        if self.options.branch is not None:
            self._branch = self.options.branch
        elif self.options.base_workspace_id is not None:
            self._branch = f"trial/{_sanitize_identifier(session_id, 't', max_len=64)}"
        else:
            self._branch = "main"
        self._started: bool = False
        self._initial_commit_id: str | None = None
        self._last_commit_id: str | None = None
        self.receipts: list[dict[str, Any]] = []
        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config,
            logger=logger,
            **kwargs,
        )

    @staticmethod
    def type() -> str:
        return "kelson"

    @classmethod
    def preflight(
        cls,
        kwargs: dict[str, Any] | None = None,
        **extra: Any,
    ) -> None:
        """Verify Harbor options_model validation and Kelson server health before starting trials."""
        merged = dict(kwargs or {})
        merged.update(extra)
        parent_preflight = getattr(super(), "preflight", None)
        if callable(parent_preflight):
            parent_preflight(merged)
        opts = _parse_options(merged)
        base_url = opts.url.rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            raise ValueError(f"invalid Kelson url {opts.url!r}: expected http:// or https://")
        if opts.base_workspace_id is not None:
            _validate_identifier("workspace_id", opts.base_workspace_id, allow_slash=False)
        if opts.branch is not None:
            _validate_identifier("branch", opts.branch, allow_slash=True)
        _validate_identifier("base_branch", opts.base_branch, allow_slash=True)
        try:
            status, _, body = _http_request_sync(
                "GET",
                f"{base_url}/health",
                api_key=opts.api_key,
                timeout=10.0,
            )
        except KelsonHttpError as exc:
            raise RuntimeError(
                f"Kelson preflight healthcheck failed at {base_url}/health: {exc}"
            ) from exc
        if status != 200:
            raise RuntimeError(
                f"Kelson preflight returned unexpected status {status} from {base_url}/health"
            )
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Kelson preflight returned invalid JSON: {exc}") from exc
        if payload.get("status") != "ok":
            raise RuntimeError(f"Kelson daemon unhealthy: {payload!r}")

    @property
    def capabilities(self) -> EnvironmentCapabilities:
        return _build_capabilities()

    @property
    def workspace_id(self) -> str:
        return self._workspace_id

    @property
    def branch(self) -> str:
        return self._branch

    def _validate_definition(self) -> None:
        if not self._base_url.startswith(("http://", "https://")):
            raise ValueError(
                f"invalid Kelson url {self.options.url!r}: expected http:// or https://"
            )
        _validate_identifier("workspace_id", self._workspace_id, allow_slash=False)
        _validate_identifier("branch", self._branch, allow_slash=True)
        _validate_identifier("base_branch", self.options.base_branch, allow_slash=True)
        if self.options.network not in _VALID_NETWORKS:
            raise ValueError(
                f"invalid network mode {self.options.network!r}: expected one of {sorted(_VALID_NETWORKS)}"
            )
        if self.options.timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive")
        if self.options.vcpu is not None and self.options.vcpu <= 0:
            raise ValueError("vcpu must be positive")
        if self.options.memory_mib is not None and self.options.memory_mib < 128:
            raise ValueError("memory_mib must be >= 128")

    def _resolved_image(self) -> str | None:
        if self.options.image:
            return self.options.image
        if self.task_env_config is not None:
            for attr in ("docker_image", "image"):
                val = getattr(self.task_env_config, attr, None)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return None

    def _resolved_resources(self) -> tuple[int | None, int | None]:
        vcpu = self.options.vcpu
        memory_mib = self.options.memory_mib
        if self.task_env_config is not None:
            if vcpu is None:
                raw_cpus = getattr(self.task_env_config, "cpus", None)
                if raw_cpus is None:
                    raw_cpus = getattr(self.task_env_config, "vcpu", None)
                if isinstance(raw_cpus, (int, float)) and int(raw_cpus) > 0:
                    vcpu = int(raw_cpus)
            if memory_mib is None:
                raw_mem = getattr(self.task_env_config, "memory_mib", None)
                if raw_mem is None:
                    raw_mem = getattr(self.task_env_config, "memory_mb", None)
                if isinstance(raw_mem, (int, float)) and int(raw_mem) >= 128:
                    memory_mib = int(raw_mem)
        return vcpu, memory_mib

    def _resolved_network_policy(self) -> tuple[str, list[str]]:
        """Translate Harbor v0.26+ `self.network_policy` (or task config) to Kelson network + allowed_hosts."""
        explicit_fields: set[str] = set(getattr(self.options, "model_fields_set", set())) | set(
            getattr(self, "_explicit_option_fields", set())
        )
        policy = getattr(self, "network_policy", None)
        if policy is None and self.task_env_config is not None:
            policy = getattr(self.task_env_config, "network_policy", None)

        if policy is not None:
            def _get(attr: str) -> Any:
                if isinstance(policy, dict):
                    return policy.get(attr)
                return getattr(policy, attr, None)

            raw_mode = _get("network_mode")
            if raw_mode is None:
                raw_mode = _get("mode")
            if raw_mode is not None and hasattr(raw_mode, "value"):
                raw_mode = raw_mode.value
            mode_str = str(raw_mode).strip().lower() if raw_mode is not None else ""

            disable_internet = _get("disable_internet")
            allow_internet = _get("allow_internet")
            raw_hosts: Any = None
            for host_attr in ("allowed_hosts", "allowlist", "allow_hosts", "hostnames", "hosts"):
                candidate = _get(host_attr)
                if candidate is not None:
                    raw_hosts = candidate
                    break
            hosts: list[str] = []
            if isinstance(raw_hosts, str):
                hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]
            elif isinstance(raw_hosts, (list, tuple, set)):
                hosts = [str(h).strip() for h in raw_hosts if str(h).strip()]

            if (
                disable_internet is True
                or allow_internet is False
                or mode_str in ("none", "disabled", "no-network", "no_network", "offline")
            ):
                return "none", []
            if mode_str in ("allowlist", "egress_allowlist", "egress-allowlist"):
                if not hosts:
                    # Explicit empty allowlist permits zero egress; never fall back to self.options.network.
                    return "none", []
                merged = list(dict.fromkeys([*hosts, *self.options.allowed_hosts]))
                return "egress_allowlist", merged
            if hosts:
                merged = list(dict.fromkeys([*hosts, *self.options.allowed_hosts]))
                return "egress_allowlist", merged
            if mode_str in ("public", "full", "open", "unrestricted", "allow_all", "allow-all"):
                # Respect explicit stricter CLI overrides (`--ek network=...` / `--ek allowed_hosts=...`)
                # so Harbor's default `NetworkPolicy(network_mode=NetworkMode.PUBLIC)` does not
                # silently override operator tightening.
                if "network" in explicit_fields:
                    if self.options.network == "none":
                        return "none", []
                    if self.options.network == "egress_allowlist":
                        opts_hosts = list(self.options.allowed_hosts)
                        return ("egress_allowlist", opts_hosts) if opts_hosts else ("none", [])
                if "allowed_hosts" in explicit_fields:
                    opts_hosts = list(self.options.allowed_hosts)
                    return ("egress_allowlist", opts_hosts) if opts_hosts else ("none", [])
                return "full", []

        if self.task_env_config is not None:
            task_allow_internet = getattr(self.task_env_config, "allow_internet", None)
            if task_allow_internet is False:
                return "none", []

        if self.options.network == "egress_allowlist" and not self.options.allowed_hosts:
            return "none", []
        return self.options.network, list(self.options.allowed_hosts)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"{self._base_url}{path}"
        eff_timeout = timeout if timeout is not None else float(self.options.timeout_sec + 30)
        return await asyncio.to_thread(
            _http_request_sync,
            method,
            url,
            api_key=self.options.api_key,
            json_body=json_body,
            raw_body=raw_body,
            content_type=content_type,
            timeout=eff_timeout,
        )

    async def start(self, force_build: bool = False) -> None:
        """Provision or O(1)-fork the trial workspace on Kelson."""
        if self._owns_workspace:
            _, _, body = await self._request(
                "POST",
                "/workspaces",
                json_body={"workspace_id": self._workspace_id},
            )
            created = json.loads(body.decode("utf-8"))
            self._initial_commit_id = created.get("commit_id") or created.get("head")
            self._last_commit_id = self._initial_commit_id
            if self._branch != "main":
                ws_q = urllib.parse.quote(self._workspace_id, safe="")
                _, _, fbody = await self._request(
                    "POST",
                    f"/workspaces/{ws_q}/fork",
                    json_body={
                        "branch": "main",
                        "as_of": self._initial_commit_id,
                        "new_branch": self._branch,
                    },
                )
                forked = json.loads(fbody.decode("utf-8"))
                self._initial_commit_id = (
                    forked.get("head") or forked.get("commit_id") or self._initial_commit_id
                )
                self._last_commit_id = self._initial_commit_id
        else:
            # O(1) CoW branch fork from pre-ingested benchmark base workspace.
            ws_q = urllib.parse.quote(self._workspace_id, safe="")
            _, _, body = await self._request(
                "POST",
                f"/workspaces/{ws_q}/fork",
                json_body={
                    "branch": self.options.base_branch,
                    "new_branch": self._branch,
                },
            )
            forked = json.loads(body.decode("utf-8"))
            self._initial_commit_id = forked.get("head") or forked.get("commit_id")
            self._last_commit_id = self._initial_commit_id

        upload_hook = getattr(self, "_upload_environment_dir_after_start", None)
        if callable(upload_hook):
            await upload_hook()
        elif force_build and self.environment_dir.is_dir():
            context_dir = self.environment_dir / "workspace"
            if context_dir.is_dir():
                await self.upload_dir(context_dir, "/workspace")

        self._started = True

    async def stop(self, delete: bool = True) -> None:
        """Flush trial receipt summary, evict warm lease, and optionally delete trial state."""
        ws_q = urllib.parse.quote(self._workspace_id, safe="")
        br_lease_q = urllib.parse.quote(self._branch, safe="")
        try:
            await self._request("DELETE", f"/compute/leases/{ws_q}?branch={br_lease_q}")
        except KelsonHttpError:
            pass

        if self.options.receipt_dir:
            self._write_receipt_summary()

        if delete and self._started:
            try:
                if self._owns_workspace:
                    await self._request("DELETE", f"/workspaces/{ws_q}")
                else:
                    br_q = "/".join(
                        urllib.parse.quote(seg, safe="") for seg in self._branch.split("/")
                    )
                    await self._request("DELETE", f"/workspaces/{ws_q}/branches/{br_q}")
            except KelsonHttpError as exc:
                if exc.status != 404:
                    raise

        self._started = False

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        """Execute a command inside Kelson compute and optionally persist its signed receipt."""
        merged_env = self._merge_env(env)
        resolved_user = self._resolve_user(user)
        if resolved_user and str(resolved_user) not in ("root", "0", "user"):
            self.logger.debug(
                "Kelson compute ignores non-default user=%r; running inside isolated sandbox",
                resolved_user,
            )

        norm_cwd: str | None = None
        if cwd is not None and cwd.strip():
            norm_cwd = _normalize_workspace_path(cwd, allow_root=True) or None

        eff_timeout_sec = timeout_sec if timeout_sec is not None else self.options.timeout_sec
        eff_network, eff_allowed_hosts = self._resolved_network_policy()
        eff_vcpu, eff_memory_mib = self._resolved_resources()
        payload: dict[str, Any] = {
            "workspace_id": self._workspace_id,
            "branch": self._branch,
            "command": command,
            "commit": True,
            "timeout_ms": int(eff_timeout_sec * 1000),
            "network": eff_network,
        }
        if norm_cwd is not None:
            payload["cwd"] = norm_cwd
        if merged_env:
            payload["env"] = merged_env
        image = self._resolved_image()
        if image:
            payload["image"] = image
        if eff_allowed_hosts:
            payload["allowed_hosts"] = eff_allowed_hosts
        if eff_vcpu is not None:
            payload["vcpu"] = eff_vcpu
        if eff_memory_mib is not None:
            payload["memory_mib"] = eff_memory_mib
        if self.options.warm_lease_ms is not None:
            payload["warm_lease_ms"] = self.options.warm_lease_ms

        _, resp_headers, body = await self._request(
            "POST",
            "/compute/exec",
            json_body=payload,
            timeout=float(eff_timeout_sec + 30),
        )
        data = json.loads(body.decode("utf-8"))

        stdout_parts: list[bytes] = []
        stderr_parts: list[bytes] = []
        for chunk in data.get("chunks") or []:
            raw = base64.b64decode(chunk.get("data_b64", ""))
            if chunk.get("stream") == "stderr":
                stderr_parts.append(raw)
            else:
                stdout_parts.append(raw)

        stdout = b"".join(stdout_parts).decode("utf-8", errors="replace")
        stderr = b"".join(stderr_parts).decode("utf-8", errors="replace")

        status_str = data.get("status", "exited")
        if status_str == "timeout":
            return_code = 124
        elif status_str == "spawn_error":
            return_code = 127
            if not stderr and data.get("error"):
                stderr = str(data["error"])
        else:
            raw_code = data.get("exit_code")
            return_code = int(raw_code) if raw_code is not None else 0

        if data.get("committed_version"):
            self._last_commit_id = str(data["committed_version"])

        receipt_id = resp_headers.get("x-kelson-receipt-id") or data.get("receipt_id")
        if receipt_id and self.options.receipt_dir:
            await self._fetch_and_store_receipt(str(receipt_id))

        return ExecResult(
            return_code=return_code,
            stdout=stdout,
            stderr=stderr,
        )

    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        """Upload a single file directly to Kelson's Zero-VM state plane (no VM boot)."""
        src = Path(source_path)
        if not src.is_file():
            raise FileNotFoundError(f"source_path is not a file: {src}")
        rel = _normalize_workspace_path(target_path, allow_root=False)
        raw = await asyncio.to_thread(src.read_bytes)
        is_exec = bool(src.stat().st_mode & stat.S_IXUSR)
        ws_q = urllib.parse.quote(self._workspace_id, safe="")
        query = urllib.parse.urlencode(
            {
                "path": rel,
                "branch": self._branch,
                "executable": "true" if is_exec else "false",
            }
        )
        _, _, body = await self._request(
            "PUT",
            f"/workspaces/{ws_q}/fs/blob?{query}",
            raw_body=raw,
            content_type="application/octet-stream",
        )
        parsed = json.loads(body.decode("utf-8"))
        new_rev = parsed.get("version") or parsed.get("commit_id")
        if new_rev:
            self._last_commit_id = str(new_rev)

    async def _flush_upload_batch(self, ws_q: str, batch: list[dict[str, Any]]) -> None:
        if not batch:
            return
        _, _, body = await self._request(
            "POST",
            f"/workspaces/{ws_q}/fs/batch",
            json_body={
                "branch": self._branch,
                "message": f"harbor upload_dir ({len(batch)} files)",
                "ops": batch,
            },
        )
        parsed = json.loads(body.decode("utf-8"))
        new_rev = parsed.get("version") or parsed.get("commit_id")
        if new_rev:
            self._last_commit_id = str(new_rev)

    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        """Upload a directory tree via Kelson's Zero-VM `/fs/batch` endpoint with symlink and byte-budget guards."""
        src_root = Path(source_dir)
        if not src_root.is_dir():
            raise NotADirectoryError(f"source_dir is not a directory: {src_root}")
        src_root_resolved = src_root.resolve()
        target_prefix = _normalize_workspace_path(target_dir, allow_root=True)
        ws_q = urllib.parse.quote(self._workspace_id, safe="")
        chunk_size = max(1, int(self.options.batch_size))
        max_batch_bytes = max(
            1024, int(getattr(self.options, "max_batch_bytes", _MAX_BATCH_JSON_BYTES))
        )

        batch: list[dict[str, Any]] = []
        batch_bytes = 0

        for dirpath, dirnames, filenames in os.walk(src_root_resolved, followlinks=False):
            dirnames.sort()
            filenames.sort()
            cur_dir = Path(dirpath)
            # Never follow directory symlinks; reject escaping directory symlinks.
            safe_dirs: list[str] = []
            for dname in dirnames:
                dpath = cur_dir / dname
                if dpath.is_symlink():
                    try:
                        resolved_d = dpath.resolve(strict=False)
                        resolved_d.relative_to(src_root_resolved)
                    except (ValueError, RuntimeError, OSError) as exc:
                        raise ValueError(
                            f"refusing escaping symlink directory in upload_dir: {dpath}"
                        ) from exc
                    continue
                safe_dirs.append(dname)
            dirnames[:] = safe_dirs

            for fname in filenames:
                item = cur_dir / fname
                try:
                    lstat_res = item.lstat()
                except OSError:
                    continue

                read_path = item
                if stat.S_ISLNK(lstat_res.st_mode):
                    try:
                        resolved_target = item.resolve(strict=False)
                        resolved_target.relative_to(src_root_resolved)
                    except (ValueError, RuntimeError, OSError) as exc:
                        raise ValueError(
                            f"refusing escaping symlink in upload_dir: {item}"
                        ) from exc
                    if not resolved_target.is_file():
                        continue
                    read_path = resolved_target
                    st = resolved_target.stat()
                else:
                    if not stat.S_ISREG(lstat_res.st_mode):
                        continue
                    st = lstat_res

                rel_sub = item.relative_to(src_root_resolved).as_posix()
                full_rel = f"{target_prefix}/{rel_sub}" if target_prefix else rel_sub
                is_exec = bool(st.st_mode & stat.S_IXUSR)
                raw = await asyncio.to_thread(read_path.read_bytes)
                encoded = base64.b64encode(raw).decode("ascii")
                est_bytes = len(encoded) + len(full_rel) + 128

                if est_bytes > max_batch_bytes:
                    await self._flush_upload_batch(ws_q, batch)
                    batch.clear()
                    batch_bytes = 0
                    await self.upload_file(read_path, f"/workspace/{full_rel}")
                    continue

                if batch and (
                    len(batch) >= chunk_size or batch_bytes + est_bytes > max_batch_bytes
                ):
                    await self._flush_upload_batch(ws_q, batch)
                    batch.clear()
                    batch_bytes = 0

                batch.append(
                    {
                        "op": "write",
                        "path": full_rel,
                        "content_b64": encoded,
                        "executable": is_exec,
                    }
                )
                batch_bytes += est_bytes

        await self._flush_upload_batch(ws_q, batch)

    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        """Download a file directly from Kelson's Zero-VM state plane (tamper-resistant)."""
        rel = _normalize_workspace_path(source_path, allow_root=False)
        ws_q = urllib.parse.quote(self._workspace_id, safe="")
        query = urllib.parse.urlencode({"path": rel, "branch": self._branch})
        _, _, raw = await self._request("GET", f"/workspaces/{ws_q}/fs/read?{query}")
        dst = Path(target_path)
        await asyncio.to_thread(dst.parent.mkdir, parents=True, exist_ok=True)
        await asyncio.to_thread(dst.write_bytes, raw)

    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        """Download a directory tree directly from Kelson's Zero-VM state plane."""
        rel_prefix = _normalize_workspace_path(source_dir, allow_root=True)
        ws_q = urllib.parse.quote(self._workspace_id, safe="")
        query = urllib.parse.urlencode(
            {"dir": rel_prefix, "branch": self._branch, "recursive": "true"}
        )
        _, _, body = await self._request("GET", f"/workspaces/{ws_q}/list?{query}")
        parsed = json.loads(body.decode("utf-8"))
        files = parsed.get("files") if isinstance(parsed, dict) else parsed
        if not isinstance(files, list):
            return

        dst_root = Path(target_dir).resolve()
        await asyncio.to_thread(dst_root.mkdir, parents=True, exist_ok=True)

        strip_prefix = f"{rel_prefix}/" if rel_prefix else ""
        for entry in files:
            is_dir_entry = False
            if isinstance(entry, str):
                path_str = entry
            elif isinstance(entry, dict):
                path_str = str(entry.get("path", ""))
                if str(entry.get("kind", "")).lower() in ("dir", "directory"):
                    is_dir_entry = True
            else:
                continue

            if not path_str:
                continue
            if path_str.endswith("/"):
                is_dir_entry = True
            clean_path = path_str.rstrip("/")
            if not clean_path:
                continue
            if rel_prefix and clean_path == rel_prefix:
                continue

            rel_local = (
                clean_path[len(strip_prefix) :]
                if strip_prefix and clean_path.startswith(strip_prefix)
                else clean_path
            ).lstrip("/")
            if not rel_local:
                continue
            dst_path = (dst_root / rel_local).resolve()
            try:
                dst_path.relative_to(dst_root)
            except ValueError as exc:
                raise ValueError(f"refusing path traversal on download: {path_str!r}") from exc
            if is_dir_entry:
                await asyncio.to_thread(dst_path.mkdir, parents=True, exist_ok=True)
                continue
            await self.download_file(clean_path, dst_path)

    async def diff(
        self,
        from_ref: str | None = None,
        to_ref: str | None = None,
    ) -> str:
        """Return a Zero-VM unified diff for verifier inspection (0 VM boots)."""
        base = from_ref or self._initial_commit_id
        head = to_ref or self._last_commit_id
        if not base or not head or base == head:
            return ""
        ws_q = urllib.parse.quote(self._workspace_id, safe="")
        query = urllib.parse.urlencode({"from": base, "to": head})
        _, _, body = await self._request("GET", f"/workspaces/{ws_q}/diff?{query}")
        parsed = json.loads(body.decode("utf-8"))
        return str(parsed.get("diff") or parsed.get("unified_diff") or "")

    async def get_receipt(self, receipt_id: str) -> dict[str, Any]:
        """Fetch a signed execution receipt JSON object by ID from Kelson."""
        valid_id = _validate_receipt_id(receipt_id)
        rid_q = urllib.parse.quote(valid_id, safe="")
        _, _, body = await self._request("GET", f"/receipts/{rid_q}")
        return json.loads(body.decode("utf-8"))

    async def _fetch_and_store_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        assert self.options.receipt_dir is not None
        valid_id = _validate_receipt_id(receipt_id)
        try:
            signed = await self.get_receipt(valid_id)
        except KelsonHttpError as exc:
            self.logger.warning("Failed to fetch receipt %s: %s", valid_id, exc)
            return None

        verify_report: dict[str, Any] | None = None
        if self.options.verify_receipts:
            rid_q = urllib.parse.quote(valid_id, safe="")
            try:
                _, _, vbody = await self._request("GET", f"/receipts/{rid_q}/verify")
                verify_report = json.loads(vbody.decode("utf-8"))
                if not verify_report.get("valid", False):
                    raise RuntimeError(
                        f"Kelson execution receipt {valid_id} failed signature verification: {verify_report}"
                    )
            except KelsonHttpError as exc:
                if exc.status != 404:
                    raise

        session_dir = (
            Path(self.options.receipt_dir)
            / _sanitize_identifier(self.session_id, "", max_len=96)
        ).resolve()
        await asyncio.to_thread(session_dir.mkdir, parents=True, exist_ok=True)
        receipt_path = (session_dir / f"{valid_id}.json").resolve()
        try:
            receipt_path.relative_to(session_dir)
        except ValueError as exc:
            raise ValueError(f"refusing unsafe receipt path for {receipt_id!r}") from exc
        await asyncio.to_thread(
            receipt_path.write_text,
            json.dumps(signed, indent=2, sort_keys=True),
            "utf-8",
        )
        record = {
            "receipt_id": valid_id,
            "path": str(receipt_path),
            "verified": bool(verify_report.get("valid")) if verify_report else None,
            "signed_receipt": signed,
        }
        self.receipts.append(record)
        return signed

    def _write_receipt_summary(self) -> None:
        if not self.options.receipt_dir:
            return
        session_dir = Path(self.options.receipt_dir) / _sanitize_identifier(
            self.session_id, "", max_len=96
        )
        session_dir.mkdir(parents=True, exist_ok=True)
        summary = {
            "session_id": self.session_id,
            "workspace_id": self._workspace_id,
            "branch": self._branch,
            "initial_commit_id": self._initial_commit_id,
            "final_commit_id": self._last_commit_id,
            "receipt_count": len(self.receipts),
            "receipts": [
                {
                    "receipt_id": r["receipt_id"],
                    "path": r["path"],
                    "verified": r["verified"],
                }
                for r in self.receipts
            ],
        }
        (session_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True),
            encoding="utf-8",
        )
