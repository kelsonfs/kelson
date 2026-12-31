import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { registerEnvConformance } from "@earendil-works/pi-durable/testing";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { KelsonExecutionEnv } from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function resolveKelsonBin(): string {
  if (process.env.KELSON_BIN) return process.env.KELSON_BIN;
  const debugBin = path.join(repoRoot, "target/debug/kelson");
  if (existsSync(debugBin)) return debugBin;
  const releaseBin = path.join(repoRoot, "target/release/kelson");
  if (existsSync(releaseBin)) return releaseBin;
  return debugBin;
}

const kelsonBin = resolveKelsonBin();

async function findFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr && typeof addr === "object") {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close(() => reject(new Error("failed to allocate free port")));
      }
    });
  });
}

async function waitForHealth(baseUrl: string): Promise<void> {
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    if (serverProc && serverProc.exitCode !== null) {
      throw new Error(`kelson serve exited early with code ${serverProc.exitCode}`);
    }
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return;
    } catch {
      // Wait for server startup.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`kelson serve did not become ready at ${baseUrl}`);
}

let serverProc: ChildProcess | undefined;
let dataDir: string | undefined;
let baseUrl = "";

beforeAll(async () => {
  const port = await findFreePort();
  baseUrl = `http://127.0.0.1:${port}`;
  dataDir = mkdtempSync(path.join(tmpdir(), "kelson-pi-conformance-"));

  const args = ["serve", "--data-dir", dataDir, "--addr", `127.0.0.1:${port}`];
  serverProc = spawn(kelsonBin, args, {
    env: process.env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  serverProc.stderr?.on("data", (d) => process.stderr.write(d));
  serverProc.stdout?.resume();

  await waitForHealth(baseUrl);
}, 65_000);

afterAll(async () => {
  if (serverProc && serverProc.exitCode === null) {
    serverProc.kill("SIGTERM");
    await new Promise<void>((resolve) => {
      serverProc!.once("exit", () => resolve());
      setTimeout(() => {
        if (serverProc?.exitCode === null) serverProc.kill("SIGKILL");
        resolve();
      }, 3000);
    });
  }
  if (dataDir) {
    rmSync(dataDir, { recursive: true, force: true });
  }
});

registerEnvConformance(
  { describe, expect, it },
  "KelsonExecutionEnv",
  async (use) => {
    const env = await KelsonExecutionEnv.create(baseUrl);
    try {
      await use(env);
    } finally {
      await env.cleanup(BACKGROUND_CONTEXT);
    }
  },
  { symlinks: true },
);
