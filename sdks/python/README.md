# kelson-sdk

Zero-dependency Python SDK (sync + async) and agent framework adapters for [Kelson](https://github.com/kelsonfs/kelson), a versioned workspace filesystem with on-demand isolated compute (import module: `kelson`).

## Installation

```bash
pip install kelson-sdk
```

Optional extras:

```bash
pip install "kelson-sdk[async]"          # Native httpx.AsyncClient transport
pip install "kelson-sdk[deepagents]"     # LangChain / LangGraph DeepAgents backend
pip install "kelson-sdk[openai-agents]"  # OpenAI Agents SDK sandbox client & session
pip install "kelson-sdk[pydantic-ai]"    # Pydantic AI AbstractToolset
pip install "kelson-sdk[adk]"            # Google ADK BaseCodeExecutor & BaseToolset
pip install "kelson-sdk[mini-swe-agent]" # mini-swe-agent Environment protocol
```

Without extras installed, both `KelsonClient` and `AsyncKelsonClient` run on the Python 3.10+ standard library with zero third-party dependencies.

## Quickstart

```python
from kelson import KelsonClient

client = KelsonClient("http://127.0.0.1:8080", api_key=None)
ws = client.create_workspace("demo")

# Zero-VM workspace operations (every mutation is a content-addressed commit)
w1 = ws.write("src/app.py", "print('hello')\n", message="init")
ws.edit("src/app.py", [("hello", "kelson")], message="update greeting")
hits = ws.grep("kelson")

# O(1) branch fork + on-demand compute execution
branch = ws.fork_branch("experiment")
res = branch.exec("python3 src/app.py > out.txt")
assert res.ok and branch.read("out.txt") == "kelson\n"

# Three-way merge (pass base explicitly, or omit base to let the server resolve the LCA)
merged = ws.merge(theirs="experiment")
assert merged["clean"]
```

### Async Client

```python
import asyncio
from kelson import AsyncKelsonClient

async def main() -> None:
    async with AsyncKelsonClient("http://127.0.0.1:8080") as client:
        ws = await client.create_workspace("async-demo")
        await ws.write("hello.txt", "world\n")
        res = await ws.exec("cat hello.txt")
        print(res.stdout)

asyncio.run(main())
```

## Framework Adapters

Every adapter dynamically subclasses its upstream protocol/base class when the target framework is installed and falls back cleanly when absent:

| Framework | Adapter | Upstream Base Class |
| --- | --- | --- |
| LangChain / DeepAgents | `kelson.adapters.KelsonDeepAgentsBackend` | `SandboxBackendProtocol` |
| OpenAI Agents SDK | `kelson.adapters.KelsonSandboxClient`, `KelsonSandboxSession` | `BaseSandboxClient`, `BaseSandboxSession` |
| Pydantic AI | `kelson.adapters.KelsonPydanticToolset` | `AbstractToolset` |
| Google ADK | `kelson.adapters.KelsonAdkCodeExecutor`, `KelsonAdkToolset` | `BaseCodeExecutor`, `BaseToolset` |
| mini-swe-agent | `kelson.adapters.KelsonEnvironment` | `Environment` protocol |

## License

Dual-licensed under `MIT OR Apache-2.0`.
