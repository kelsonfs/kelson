"""Framework adapters exposing Kelson workspaces to major 2026 Python agent frameworks.

Each adapter lazily reuses upstream protocol/result classes when installed, and
ships minimal stdlib fallbacks otherwise so imports and tests stay zero-dependency.
"""

from .deepagents import KelsonDeepAgentsBackend
from .google_adk import KelsonAdkCodeExecutor, KelsonAdkToolset
from .mini_swe_agent import (
    KelsonEnvironment,
    KelsonEnvironmentConfig,
    KelsonSubmitted,
)
from .openai_agents import (
    KelsonSandboxClient,
    KelsonSandboxClientOptions,
    KelsonSandboxSession,
)
from .pydantic_ai import KelsonPydanticToolset

__all__ = [
    "KelsonAdkCodeExecutor",
    "KelsonAdkToolset",
    "KelsonDeepAgentsBackend",
    "KelsonEnvironment",
    "KelsonEnvironmentConfig",
    "KelsonPydanticToolset",
    "KelsonSandboxClient",
    "KelsonSandboxClientOptions",
    "KelsonSandboxSession",
    "KelsonSubmitted",
]
