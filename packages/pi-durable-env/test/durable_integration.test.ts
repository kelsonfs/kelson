import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { getOrThrow } from "@earendil-works/pi-durable/env";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { KelsonExecutionEnv, KelsonHttpClient } from "../src/index.js";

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
const ctx = BACKGROUND_CONTEXT;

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
      // Wait for startup.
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
  dataDir = mkdtempSync(path.join(tmpdir(), "kelson-pi-integ-"));
  serverProc = spawn(kelsonBin, ["serve", "--data-dir", dataDir, "--addr", `127.0.0.1:${port}`], {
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

describe("KelsonExecutionEnv integration", () => {
  it("reports configured storage and compute backends via /health", async () => {
    const client = new KelsonHttpClient(baseUrl);
    const health = await client.getHealth();
    expect(health.status).toBe("ok");
    if (process.env.KELSON_PG_URL) {
      expect(health.head_store).toBe("postgres");
    } else {
      expect(health.head_store).toBe("object_store");
    }
    if (process.env.KELSON_S3_ENDPOINT) {
      expect(health.object_store).toBe("s3");
    } else {
      expect(health.object_store).toBe("local_fs");
    }
    expect(health.compute_backend).toBe(process.env.KELSON_COMPUTE_BACKEND ?? "local");
  });

  it("enforces flushFile/flushDir, appendFile, truncateFile, text line readers, temps, and zero-VM invariant", async () => {
    const env = await KelsonExecutionEnv.create(baseUrl);
    try {
      const client = new KelsonHttpClient(baseUrl);
      const before = await client.getMetrics();

      getOrThrow(await env.createDir("docs", { recursive: true }, ctx));
      getOrThrow(await env.writeFile("docs/notes.txt", "line1\nline2", ctx));
      getOrThrow(await env.appendFile("docs/notes.txt", "\nline3", ctx));
      getOrThrow(await env.flushFile("docs/notes.txt", ctx));
      getOrThrow(await env.flushDir("docs", ctx));

      // PR #12683 contract: flushDir on a non-directory fails with not_directory.
      const badFlushDir = await env.flushDir("docs/notes.txt", ctx);
      expect(badFlushDir.ok).toBe(false);
      if (!badFlushDir.ok) expect(badFlushDir.error.code).toBe("not_directory");

      const badFlushFile = await env.flushFile("docs", ctx);
      expect(badFlushFile.ok).toBe(false);
      if (!badFlushFile.ok) expect(badFlushFile.error.code).toBe("is_directory");

      const lines = getOrThrow(await env.readTextLines("docs/notes.txt", undefined, ctx));
      expect(lines).toEqual(["line1", "line2", "line3"]);

      const reader = getOrThrow(await env.openTextLineReader("docs/notes.txt", ctx));
      expect(getOrThrow(await reader.readLine(ctx))).toEqual({ text: "line1", terminated: true });
      await reader.close(ctx);

      getOrThrow(await env.truncateFile("docs/notes.txt", 5, ctx));
      expect(getOrThrow(await env.readTextFile("docs/notes.txt", ctx))).toBe("line1");
      expect(getOrThrow(await env.exists("docs/notes.txt", ctx))).toBe(true);
      expect(getOrThrow(await env.exists("docs/missing.txt", ctx))).toBe(false);

      const canon = getOrThrow(await env.canonicalPath("docs/../docs/notes.txt", ctx));
      expect(canon).toBe("/workspace/work/docs/notes.txt");

      const list = getOrThrow(await env.listDir("docs", ctx));
      expect(list.map((e) => e.name)).toEqual(["notes.txt"]);

      const tmpDir = getOrThrow(await env.createTempDir("kelson-d-", ctx));
      const tmpFile = getOrThrow(await env.createTempFile({ prefix: "kelson-f-", suffix: ".txt" }, ctx));
      expect(getOrThrow(await env.exists(tmpDir, ctx))).toBe(true);
      expect(getOrThrow(await env.exists(tmpFile, ctx))).toBe(true);

      // Zero-VM invariant: entire FS + flush workflow executed zero compute execs.
      const afterFs = await client.getMetrics();
      expect(afterFs.compute_execs).toBe(before.compute_execs);
      expect(afterFs.offline_ops).toBeGreaterThan(before.offline_ops);

      // Only exec() triggers compute, and supports spill threshold.
      const execRes = getOrThrow(
        await env.exec(
          ["sh", "-c", "printf 'alpha\\nbeta\\ngamma\\ndelta\\n'"],
          { spill: { afterBytes: 8, afterLines: 2 } },
          ctx,
        ),
      );
      expect(execRes.exitCode).toBe(0);
      expect(execRes.spillPath).toBeDefined();
      expect(getOrThrow(await env.readTextFile(execRes.spillPath!, ctx))).toBe("alpha\nbeta\ngamma\ndelta\n");

      const afterExec = await client.getMetrics();
      expect(afterExec.compute_execs).toBe(before.compute_execs + 1);
    } finally {
      await env.cleanup(ctx);
    }
  });

  it("supports O(1) time-travel branch fork isolation", async () => {
    const envMain = await KelsonExecutionEnv.create(baseUrl);
    try {
      getOrThrow(await envMain.writeFile("state.json", '{"v":1}', ctx));
      const v1 = (await envMain.fetchHead()).head;

      getOrThrow(await envMain.writeFile("state.json", '{"v":2}', ctx));
      await envMain.client.forkBranch(envMain.workspaceId, v1, "rewind-v1");

      const envFork = new KelsonExecutionEnv({
        baseUrl,
        workspaceId: envMain.workspaceId,
        branch: "rewind-v1",
      });
      try {
        expect(getOrThrow(await envMain.readTextFile("state.json", ctx))).toBe('{"v":2}');
        expect(getOrThrow(await envFork.readTextFile("state.json", ctx))).toBe('{"v":1}');

        getOrThrow(await envFork.writeFile("state.json", '{"v":"forked"}', ctx));
        expect(getOrThrow(await envMain.readTextFile("state.json", ctx))).toBe('{"v":2}');
        expect(getOrThrow(await envFork.readTextFile("state.json", ctx))).toBe('{"v":"forked"}');
      } finally {
        await envFork.cleanup(ctx);
      }
    } finally {
      await envMain.cleanup(ctx);
    }
  });

  it("creates custom non-main branches via create({ branch })", async () => {
    const customEnv = await KelsonExecutionEnv.create(baseUrl, { branch: "custom-br" });
    try {
      expect(customEnv.branch).toBe("custom-br");
      getOrThrow(await customEnv.writeFile("branch.txt", "on-custom-branch\n", ctx));
      expect(getOrThrow(await customEnv.readTextFile("branch.txt", ctx))).toBe("on-custom-branch\n");
      const head = await customEnv.fetchHead();
      expect(head.branch).toBe("custom-br");
    } finally {
      await customEnv.cleanup(ctx);
    }
  });

  it("pushes external mutations over native SSE watch without polling", async () => {
    const envA = await KelsonExecutionEnv.create(baseUrl, {
      watchPollMs: 60_000, // Ensure delivery comes from SSE push, never polling.
    });
    const envB = new KelsonExecutionEnv({
      baseUrl,
      workspaceId: envA.workspaceId,
      branch: envA.branch,
    });
    try {
      const seen: string[] = [];
      let resolveSeen!: () => void;
      const gotEvent = new Promise<void>((resolve) => {
        resolveSeen = resolve;
      });
      const watcher = getOrThrow(
        await envA.watch(
          [{ path: envA.cwd, recursive: true }],
          (change) => {
            if (change.kind === "paths") {
              seen.push(...change.paths);
              if (change.paths.some((p) => p.endsWith("/sse-push.txt"))) {
                resolveSeen();
              }
            }
          },
          ctx,
        ),
      );
      expect(watcher.mode).toBe("native");
      try {
        getOrThrow(await envB.writeFile("sse-push.txt", "hello-sse\n", ctx));
        await Promise.race([
          gotEvent,
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error("timed out waiting for SSE watch event")), 5000),
          ),
        ]);
        expect(seen.some((p) => p.endsWith("/sse-push.txt"))).toBe(true);
      } finally {
        await watcher.stop(ctx);
      }
    } finally {
      await envB.cleanup(ctx);
      await envA.cleanup(ctx);
    }
  });

  it("reuses warm session leases, invalidates on offline write, and supports explicit eviction", async () => {
    const env = await KelsonExecutionEnv.create(baseUrl);
    try {
      const execRaw = (cmd: string) =>
        env.client.exec({
          workspace_id: env.workspaceId,
          branch: env.branch,
          command: cmd,
          cwd: "work",
          commit: true,
        });

      const r1 = await execRaw("echo one > w.txt");
      expect(r1.status).toBe("exited");
      expect(r1.warm_lease_hit).toBe(false);

      const r2 = await execRaw("printf second");
      expect(r2.status).toBe("exited");
      expect(r2.warm_lease_hit).toBe(true);
      expect(r2.attach_ms).toBe(0);

      const r3 = await execRaw("printf third");
      expect(r3.status).toBe("exited");
      expect(r3.warm_lease_hit).toBe(true);
      expect(r3.attach_ms).toBe(0);

      // Offline write advances head and invalidates the warm lease.
      getOrThrow(await env.writeFile("offline.txt", "from-zero-vm\n", ctx));
      const r4 = await execRaw("cat offline.txt");
      expect(r4.status).toBe("exited");
      expect(r4.exit_code).toBe(0);
      expect(r4.warm_lease_hit).toBe(false);
      const out = r4.chunks
        .filter((c) => c.stream === "stdout")
        .map((c) => Buffer.from(c.data_b64, "base64").toString("utf8"))
        .join("");
      expect(out).toBe("from-zero-vm\n");

      const beforeEvict = await env.client.listLeases();
      expect(beforeEvict.leases.some((l) => l.workspace_id === env.workspaceId)).toBe(true);
      const ev = await env.client.evictLease(env.workspaceId, env.branch);
      expect(ev.evicted).toBe(1);
    } finally {
      await env.cleanup(ctx);
    }
  });
});
