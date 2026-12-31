import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { KelsonApiError, KelsonClient } from "../dist/index.js";
import { createKelsonSandboxSession, createKelsonTools } from "../dist/ai.js";
import { KelsonMastraFilesystem, KelsonMastraSandbox } from "../dist/mastra.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function findKelsonBin() {
  if (process.env.KELSON_BIN) return process.env.KELSON_BIN;
  for (const cand of [
    path.join(repoRoot, "target/debug/kelson"),
    path.join(repoRoot, "target/release/kelson"),
  ]) {
    if (fs.existsSync(cand)) return cand;
  }
  throw new Error("Could not find compiled kelson binary");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
    srv.on("error", reject);
  });
}

function cleanEnv() {
  const env = { ...process.env };
  for (const k of [
    "KELSON_PG_URL",
    "KELSON_S3_ENDPOINT",
    "KELSON_S3_BUCKET",
    "KELSON_S3_REGION",
    "KELSON_S3_ACCESS_KEY",
    "KELSON_S3_SECRET_KEY",
    "KELSON_API_KEY",
    "KELSON_COMPUTE_BACKEND",
    "KELSON_WARM_LEASE_MS",
  ]) {
    delete env[k];
  }
  return env;
}

async function spawnServer(dataDir, apiKey) {
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const args = ["--data-dir", dataDir];
  if (apiKey) args.push("--api-key", apiKey);
  args.push("serve", "--addr", `127.0.0.1:${port}`, "--compute-backend", "local", "--warm-lease-ms", "5000");
  const proc = spawn(findKelsonBin(), args, { env: cleanEnv(), stdio: "pipe" });
  proc.stdout?.resume();
  proc.stderr?.resume();
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return { proc, baseUrl };
    } catch {
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  proc.kill("SIGKILL");
  throw new Error("Timed out waiting for kelson serve");
}

let tmpDir;
let authTmpDir;
let proc;
let authProc;
let baseUrl;
let authUrl;
let client;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kelson-ts-sdk-"));
  authTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kelson-ts-sdk-auth-"));
  ({ proc, baseUrl } = await spawnServer(tmpDir));
  ({ proc: authProc, baseUrl: authUrl } = await spawnServer(authTmpDir, "ts-secret-key"));
  client = new KelsonClient({ baseUrl });
});

after(() => {
  proc?.kill("SIGTERM");
  authProc?.kill("SIGTERM");
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  if (authTmpDir) fs.rmSync(authTmpDir, { recursive: true, force: true });
});

test("KelsonClient & Workspace Wave 1/2 CRUD, binary, archive, patch, exec, auth, SSE", async () => {
  assert.equal((await client.health()).status, "ok");
  assert.equal((await client.openapi()).openapi, "3.1.0");

  const ws = await client.createWorkspace("ts-sdk-e2e");
  assert.ok((await client.listWorkspaces()).some((w) => w.workspace_id === "ts-sdk-e2e"));

  const w1 = await ws.write("src/index.ts", "export const v = 1;\n", { message: "init" });
  const e1 = await ws.edit("src/index.ts", [{ old_text: "1", new_text: "2" }], { message: "bump" });
  const patch = await ws.patch(w1.commit, e1.commit);
  assert.match(patch, /-export const v = 1;/);
  assert.match(patch, /\+export const v = 2;/);

  const bin = new Uint8Array([0, 1, 2, 250, 255]);
  await ws.writeBytes("bin/raw.bin", bin);
  assert.deepEqual(await ws.readBytes("bin/raw.bin"), bin);
  assert.equal((await ws.stat("bin/raw.bin")).kind, "file");

  const batch = await ws.batch(
    [
      { op: "mkdir", path: "notes", recursive: true },
      { op: "write", path: "notes/a.txt", content: "hello ts\n" },
    ],
    "batch",
  );
  assert.equal(batch.ops_applied, 2);
  assert.ok((await ws.glob("notes/*.txt")).includes("notes/a.txt"));
  await ws.rename("notes/a.txt", "notes/b.txt");
  assert.equal(await ws.read("notes/b.txt"), "hello ts\n");
  await ws.mkdir("tmp", true);
  await ws.remove("tmp", { recursive: true, force: true });

  const genBefore = (await ws.head()).generation;
  const forks = await ws.forkMany(2, { prefix: "branch" });
  assert.equal(forks.length, 2);
  const exec1 = await forks[0].exec({ command: "printf 'ts-exec\\n' > exec.txt" });
  assert.equal(exec1.ok, true);
  assert.ok(exec1.committedVersion);
  const exec2 = await forks[0].exec({ command: "cat exec.txt" });
  assert.equal(exec2.stdout, "ts-exec\n");
  assert.equal(exec2.warmLeaseHit, true);

  const merged = await ws.merge(e1.commit, forks[0].branch);
  assert.equal(merged.clean, true);
  assert.equal(await ws.read("exec.txt"), "ts-exec\n");
  assert.ok((await ws.branches()).length >= 3);
  assert.ok((await ws.log(5)).length >= 3);
  assert.equal((await ws.deleteBranch(forks[1].branch)).deleted, true);

  const tar = await ws.exportArchive({ format: "tar.gz" });
  const clone = await client.createWorkspace("ts-sdk-clone");
  const imp = await clone.importArchive(tar, "restore");
  assert.ok(imp.files_imported >= 3);
  assert.deepEqual(await clone.readBytes("bin/raw.bin"), bin);
  assert.equal((await client.deleteWorkspace("ts-sdk-clone")).deleted, true);

  const ac = new AbortController();
  let sawChange = false;
  for await (const ev of ws.watch({ lastEventId: String(genBefore), signal: ac.signal })) {
    if (ev.event === "change") {
      sawChange = true;
      ac.abort();
      break;
    }
  }
  assert.equal(sawChange, true);

  const unauth = new KelsonClient({ baseUrl: authUrl });
  const hUnauth = await unauth.health();
  assert.equal(hUnauth.auth_enabled, true);
  assert.equal(hUnauth.compute_backend, undefined);
  await assert.rejects(
    () => unauth.listWorkspaces(),
    (err) => err instanceof KelsonApiError && err.statusCode === 401,
  );
  const authed = new KelsonClient({ baseUrl: authUrl, apiKey: "ts-secret-key" });
  assert.deepEqual(await authed.listWorkspaces(), []);
  assert.ok((await authed.health()).compute_backend);

  // Wave 4 surface + validateIdentifier.
  await assert.rejects(() => client.deleteWorkspace("../evil"));
  const w4 = await client.createWorkspace("ts-wave4");
  let sawStreamOut = false;
  let sawStreamExit = false;
  for await (const ev of w4.execStream({ command: "printf 'ts-stream\\n'" })) {
    if (ev.event === "stdout" && typeof ev.data === "object" && String(ev.data.text).includes("ts-stream")) {
      sawStreamOut = true;
    }
    if (ev.event === "exit") sawStreamExit = true;
  }
  assert.equal(sawStreamOut, true);
  assert.equal(sawStreamExit, true);

  const procInfo = await w4.startProcess({ command: "printf 'ts-proc\\n'; sleep 10", exposePorts: [8092] });
  assert.ok((await client.listProcesses(w4.workspaceId)).some((p) => p.proc_id === procInfo.proc_id));
  await new Promise((r) => setTimeout(r, 150));
  const logs = await client.processLogs(procInfo.proc_id);
  assert.ok(logs.entries.some((e) => e.text.includes("ts-proc")));
  const prev = await client.createPreviewSession(procInfo.proc_id, 8092);
  assert.equal(prev.port, 8092);
  const stopped = await client.stopProcess(procInfo.proc_id, false);
  assert.equal(stopped.stopped, true);
  const ticket = await client.createPtyTicket();
  assert.ok(ticket.subprotocol.startsWith("kelson-ticket."));
  const scopedTicket = await w4.createPtyTicket();
  assert.ok(scopedTicket.subprotocol.startsWith("kelson-ticket."));
  const auditVerify = await client.auditVerify();
  assert.equal(auditVerify.valid, true);
  assert.ok(w4.ptyWsUrl({ cols: 80, rows: 24 }).includes("/compute/pty?"));
});

test("@kelsonfs/sdk/ai Vercel AI tools and SandboxSession", async () => {
  const ws = await client.createWorkspace("ts-ai-sdk");
  const tools = createKelsonTools(ws);
  assert.equal(tools.workspace_read.replay, "safe");
  assert.equal(tools.compute_exec.replay, "never");
  assert.equal(tools.workspace_read.inputSchema[Symbol.for("vercel.ai.schema")], true);
  assert.equal(tools.compute_exec.inputSchema[Symbol.for("vercel.ai.schema")], true);

  await tools.workspace_write.execute({ path: "lines.txt", content: "l1\nl2\nl3\nl4\n" });
  const readRes = await tools.workspace_read.execute({ path: "lines.txt" });
  assert.equal(readRes.content, "l1\nl2\nl3\nl4\n");

  // Verify wrapSchema().validate() contract.
  const okVal = tools.workspace_read.inputSchema.validate({ path: "lines.txt" });
  assert.equal(okVal.success, true);
  assert.deepEqual(okVal.value, { path: "lines.txt" });
  const missingReq = tools.workspace_read.inputSchema.validate({});
  assert.equal(missingReq.success, false);
  const badType = tools.workspace_read.inputSchema.validate({ path: 123 });
  assert.equal(badType.success, false);
  const extraProp = tools.workspace_read.inputSchema.validate({ path: "lines.txt", nope: true });
  assert.equal(extraProp.success, false);

  // Verify new tools: mkdir, rename, remove, branches, log.
  assert.equal(tools.workspace_mkdir.replay, "never");
  assert.equal(tools.workspace_rename.replay, "never");
  assert.equal(tools.workspace_remove.replay, "never");
  assert.equal(tools.workspace_branches.replay, "safe");
  assert.equal(tools.workspace_log.replay, "safe");
  await tools.workspace_mkdir.execute({ path: "ai-dir" });
  await tools.workspace_write.execute({ path: "ai-dir/orig.txt", content: "ai-ok\n" });
  await tools.workspace_rename.execute({ source: "ai-dir/orig.txt", destination: "ai-dir/moved.txt" });
  assert.equal((await tools.workspace_read.execute({ path: "ai-dir/moved.txt" })).content, "ai-ok\n");
  const brs = await tools.workspace_branches.execute({});
  assert.ok(brs.branches.some((b) => b.branch === "main"));
  const commits = await tools.workspace_log.execute({ limit: 5 });
  assert.ok(commits.commits.length >= 2);
  await tools.workspace_remove.execute({ path: "ai-dir", recursive: true, force: true });
  assert.equal(tools.workspace_merge.inputSchema.validate({ theirs: "feat" }).success, true);

  const session = createKelsonSandboxSession(ws);
  assert.equal(await session.readTextFile({ path: "lines.txt", startLine: 2, endLine: 3 }), "l2\nl3\n");
  assert.equal(await session.readTextFile({ path: "missing.txt" }), null);

  const stream = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode("stream-data"));
      c.close();
    },
  });
  await session.writeFile({ path: "dir/s.txt", content: stream });
  assert.equal((await session.stat({ path: "dir/s.txt" })).type, "file");
  const entries = await session.listDirectory({ path: "dir" });
  assert.equal(entries[0].name, "s.txt");
  assert.equal(await session.deleteFile({ path: "dir/s.txt" }), true);
  assert.equal(await session.deleteFile({ path: "dir/s.txt" }), false);

  const runOut = await session.run({ command: "printf '0123456789'", maxOutputLength: 4 });
  assert.equal(runOut.exitCode, 0);
  assert.equal(runOut.stdout, "0123");
  assert.equal(runOut.stdoutLength, 10);
});

test("@kelsonfs/sdk/mastra WorkspaceFilesystem and WorkspaceSandbox", async () => {
  const ws = await client.createWorkspace("ts-mastra-sdk");
  const fsAdapter = new KelsonMastraFilesystem(ws);
  await fsAdapter.writeFile("/src/hello.ts", "const emoji = '🚀'; const target = 1;\n");
  await fsAdapter.appendFile("/src/hello.ts", "// second line\n");
  assert.equal(await fsAdapter.exists("/src/hello.ts"), true);
  assert.equal((await fsAdapter.stat("/src/hello.ts")).type, "file");

  // Verify 0-based UTF-16 column offset (🚀 occupies 2 UTF-16 code units).
  const hits = await fsAdapter.grep({ pattern: "target", path: "/src" });
  assert.equal(hits.length, 1);
  assert.equal(hits[0].path, "hello.ts");
  assert.equal(hits[0].matches[0].line, 1);
  const expectedCol = "const emoji = '🚀'; const target = 1;".indexOf("target");
  assert.equal(hits[0].matches[0].column, expectedCol);

  // Verify Rust-only regex patterns do not crash JS RegExp column calculation.
  const rustInlineHits = await fsAdapter.grep({ pattern: "(?i)TARGET", path: "/src" });
  assert.equal(rustInlineHits.length, 1);
  assert.equal(rustInlineHits[0].matches[0].column, expectedCol);
  const rustPosixHits = await fsAdapter.grep({ pattern: "(?-i:target)", path: "/src" });
  assert.equal(rustPosixHits.length, 1);
  assert.equal(rustPosixHits[0].matches[0].line, 1);

  const walked = await fsAdapter.walk("/", { includeHidden: false });
  assert.ok(walked.some((w) => w.path === "src/hello.ts"));
  await fsAdapter.copyFile("/src/hello.ts", "/src/copy.ts");
  await fsAdapter.moveFile("/src/copy.ts", "/src/moved.ts");
  assert.equal(await fsAdapter.exists("/src/moved.ts"), true);
  await fsAdapter.deleteFile("/src/moved.ts");

  const sb = new KelsonMastraSandbox(ws);
  await sb.start();
  assert.equal(await sb.isReady(), true);
  assert.equal(sb.nativePipefail, false);
  assert.equal(sb.supportsCheckpoints, true);
  await sb.writeFiles([{ path: "run.sh", content: "#!/bin/sh\necho $MY_FLAG\n", mode: 0o755 }]);
  sb.setEnv((env) => ({ ...env, MY_FLAG: "mastra-ok" }));
  await sb.snapshot();

  // Verify concurrent default clones use UUIDs without colliding.
  const [autoCloneA, autoCloneB] = await Promise.all([sb.clone(), sb.clone()]);
  await autoCloneA.start();
  await autoCloneB.start();
  assert.notEqual(autoCloneA.sandboxId, autoCloneB.sandboxId);
  await autoCloneA.destroy();
  await autoCloneB.destroy();

  const cloned = await sb.clone({ branch: "mastra-clone" });
  await cloned.start();
  const cmdOut = await cloned.executeCommand("sh", ["run.sh"]);
  assert.equal(cmdOut.exitCode, 0);
  assert.equal(cmdOut.stdout.trim(), "mastra-ok");
  await cloned.writeFiles([{ path: "only-clone.txt", content: "isolated" }]);
  assert.equal(await fsAdapter.exists("only-clone.txt"), false);
  await cloned.destroy();
  await sb.destroy();
  assert.equal(await sb.isReady(), false);
});

test("Optional merge base & Mastra grep paths wire-format verification", async () => {
  const requests = [];
  const mockFetch = async (url, init) => {
    const parsedUrl = new URL(url);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    requests.push({ method: init?.method, path: parsedUrl.pathname, body });
    if (parsedUrl.pathname.endsWith("/merge")) {
      return new Response(JSON.stringify({ commit: "c-ok", clean: true, conflicts: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (parsedUrl.pathname.endsWith("/grep")) {
      return new Response(
        JSON.stringify({ matches: [{ path: "src/a.ts", line: 1, text: "const x = 1;" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    throw new Error(`Unexpected request: ${init?.method} ${parsedUrl.pathname}`);
  };

  const mockClient = new KelsonClient({ baseUrl: "http://mock.local", fetch: mockFetch });
  const mockWs = mockClient.workspace("ws-wire", "main");

  await mockWs.merge("base-1", "feat-a");
  await mockWs.merge(undefined, "feat-b");
  await mockWs.merge(null, "feat-c");
  await mockWs.merge("", "feat-d");
  await mockWs.merge({ theirs: "feat-e" });
  await mockWs.merge({ theirs: "feat-f", base: "base-2" });

  assert.deepEqual(
    requests.map((r) => r.body),
    [
      { ours: "main", theirs: "feat-a", base: "base-1" },
      { ours: "main", theirs: "feat-b" },
      { ours: "main", theirs: "feat-c" },
      { ours: "main", theirs: "feat-d" },
      { ours: "main", theirs: "feat-e" },
      { ours: "main", theirs: "feat-f", base: "base-2" },
    ],
  );

  // Mastra grep skips /list when includeHidden: true and no path/paths filter is set.
  requests.length = 0;
  const mockFs = new KelsonMastraFilesystem(mockWs);
  const r1 = await mockFs.grep({ pattern: "const", includeHidden: true });
  assert.equal(r1.length, 1);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, "/workspaces/ws-wire/grep");
  assert.equal("paths" in requests[0].body, false);
  assert.equal(requests[0].body.max_matches, 5000);

  requests.length = 0;
  const r2 = await mockFs.grep({ pattern: "const", paths: ["/src/a.ts"] });
  assert.equal(r2.length, 1);
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0].body.paths, ["src/a.ts"]);
});

test("Wave A: scoped PTY ticket, env auto-discovery, auditVerify, and client timeoutMs", async () => {
  const requests = [];
  const mockFetch = async (url, init) => {
    const parsedUrl = new URL(url);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    requests.push({
      method: init?.method,
      path: parsedUrl.pathname,
      headers: init?.headers,
      body,
      signal: init?.signal,
    });
    if (parsedUrl.pathname === "/compute/pty/ticket") {
      return new Response(
        JSON.stringify({ ticket: "tk-ts", subprotocol: "kelson-ticket.tk-ts", expires_in_secs: 60 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (parsedUrl.pathname === "/audit/verify") {
      return new Response(
        JSON.stringify({ valid: true, count: 9, last_hash: "blake3-ts" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (parsedUrl.pathname === "/compute/exec") {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, 75);
        init?.signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            reject(init.signal.reason ?? new Error("aborted"));
          },
          { once: true },
        );
      });
      return new Response(
        JSON.stringify({ status: "exited", exit_code: 0, chunks: [], duration_ms: 75, attach_ms: 1, warm_lease_hit: true }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (parsedUrl.pathname === "/health") {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, 150);
        init?.signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            reject(init.signal.reason ?? new Error("aborted"));
          },
          { once: true },
        );
      });
      return new Response(JSON.stringify({ status: "ok", auth_enabled: false }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`Unexpected request: ${init?.method} ${parsedUrl.pathname}`);
  };

  // 1. Env auto-discovery
  const prevUrl = process.env.KELSON_URL;
  const prevKey = process.env.KELSON_API_KEY;
  try {
    delete process.env.KELSON_URL;
    delete process.env.KELSON_API_KEY;
    const defClient = new KelsonClient();
    assert.equal(defClient.baseUrl, "http://127.0.0.1:8080");
    assert.equal(defClient.apiKey, undefined);
    assert.equal(defClient.timeoutMs, 30_000);

    process.env.KELSON_URL = "http://env.kelson.local:9090/";
    process.env.KELSON_API_KEY = "ts-env-secret";
    const envClient = new KelsonClient({ fetch: mockFetch });
    assert.equal(envClient.baseUrl, "http://env.kelson.local:9090");
    assert.equal(envClient.apiKey, "ts-env-secret");

    const fromEnv = KelsonClient.fromEnv({ fetch: mockFetch });
    assert.equal(fromEnv.baseUrl, "http://env.kelson.local:9090");
    assert.equal(fromEnv.apiKey, "ts-env-secret");

    const verify = await fromEnv.auditVerify();
    assert.equal(verify.valid, true);
    assert.equal(verify.count, 9);
    assert.equal(verify.last_hash, "blake3-ts");
    assert.equal(requests.at(-1).headers.Authorization, "Bearer ts-env-secret");

    const explicitNoAuth = new KelsonClient({ baseUrl: "http://mock.local", apiKey: "" });
    assert.equal(explicitNoAuth.apiKey, undefined);
  } finally {
    if (prevUrl === undefined) delete process.env.KELSON_URL;
    else process.env.KELSON_URL = prevUrl;
    if (prevKey === undefined) delete process.env.KELSON_API_KEY;
    else process.env.KELSON_API_KEY = prevKey;
  }

  // 2. Scoped PTY ticket wire format (unscoped, explicit options, workspace handle)
  requests.length = 0;
  const mockClient = new KelsonClient({ baseUrl: "http://mock.local", apiKey: "", fetch: mockFetch });
  await mockClient.createPtyTicket();
  await mockClient.createPtyTicket({ workspaceId: "ws-1", branch: "feat/pty" });
  const mockWs = mockClient.workspace("ws-2", "dev/main");
  await mockWs.createPtyTicket();
  assert.deepEqual(
    requests.map((r) => r.body),
    [
      {},
      { workspace_id: "ws-1", branch: "feat/pty" },
      { workspace_id: "ws-2", branch: "dev/main" },
    ],
  );

  // 3. Client timeoutMs aborts slow unary call, while exec() uses >= 135s and succeeds past 30ms
  const shortClient = new KelsonClient({
    baseUrl: "http://mock.local",
    apiKey: "",
    timeoutMs: 30,
    fetch: mockFetch,
  });
  await assert.rejects(() => shortClient.health());
  const execRes = await shortClient.workspace("ws-to", "main").exec({ command: "echo ok" });
  assert.equal(execRes.ok, true);

  // 4. Caller AbortSignal composes cleanly with client timeoutMs
  const ac = new AbortController();
  const pending = mockClient.health(ac.signal);
  setTimeout(() => ac.abort(new Error("caller-cancelled")), 15);
  await assert.rejects(() => pending, /caller-cancelled/);

  // 5. timeoutMs: 0 disables default timeout signal
  requests.length = 0;
  const disabledClient = new KelsonClient({
    baseUrl: "http://mock.local",
    apiKey: "",
    timeoutMs: 0,
    fetch: mockFetch,
  });
  await disabledClient.auditVerify();
  assert.equal(requests[0].signal, undefined);
});
