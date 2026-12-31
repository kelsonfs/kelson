# @kelsonfs/sdk

Zero-dependency TypeScript SDK for [Kelson](https://github.com/kelsonfs/kelson) with built-in adapters for Vercel AI SDK (`@kelsonfs/sdk/ai`) and Mastra 1.x (`@kelsonfs/sdk/mastra`).

```ts
import { KelsonClient } from "@kelsonfs/sdk";
import { createKelsonTools, createKelsonSandboxSession } from "@kelsonfs/sdk/ai";
import { KelsonMastraFilesystem, KelsonMastraSandbox } from "@kelsonfs/sdk/mastra";

const client = new KelsonClient({ baseUrl: "http://127.0.0.1:8080" });
const ws = await client.createWorkspace("demo");
await ws.write("README.md", "# Hello Kelson\n");
const res = await ws.exec({ command: "cat README.md" });
```
