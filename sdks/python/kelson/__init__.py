"""Python SDK for Kelson — versioned workspaces and on-demand compute for AI agents."""

from .async_client import AsyncKelsonClient, AsyncWorkspace
from .client import (
    ExecResult,
    KelsonApiError,
    KelsonClient,
    WatchEvent,
    Workspace,
    validate_identifier,
)

__version__ = "0.1.0"

__all__ = [
    "AsyncKelsonClient",
    "AsyncWorkspace",
    "ExecResult",
    "KelsonApiError",
    "KelsonClient",
    "WatchEvent",
    "Workspace",
    "validate_identifier",
    "__version__",
]
