"""Drop-in Harbor / Terminal-Bench BaseEnvironment implementation backed by Kelson."""

from .environment import (
    BaseEnvironment,
    EnvironmentCapabilities,
    ExecResult,
    KelsonEnvironment,
    KelsonEnvironmentOptions,
    KelsonHttpError,
)

__all__ = [
    "BaseEnvironment",
    "EnvironmentCapabilities",
    "ExecResult",
    "KelsonEnvironment",
    "KelsonEnvironmentOptions",
    "KelsonHttpError",
]
__version__ = "0.1.0"
