import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { ExecutionError, FileError } from "@earendil-works/pi-durable/env";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { KelsonExecutionEnv, KelsonHttpClient } from "../src/index.js";

describe("pi-durable-env redirect policy", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("passes redirect: 'manual' and rejects 307 without following across all HTTP methods", async () => {
    let targetHits = 0;
    const targetServer = http.createServer((_req, res) => {
      targetHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "leaked" }));
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    const targetPort = (targetServer.address() as AddressInfo).port;

    const originServer = http.createServer((req, res) => {
      const reqUrl = req.url ?? "/";
      if (reqUrl.startsWith("/workspaces/ws-redir/head")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            workspace_id: "ws-redir",
            branch: "main",
            head: "v1",
            generation: 1,
            fence_token: 1,
            updated_at: "2026-12-30T00:00:00Z",
          }),
        );
        return;
      }
      if (reqUrl.startsWith("/workspaces/ws-redir/fs/tree")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            version: "v1",
            generation: 1,
            root_exists: true,
            root_kind: "directory",
            root_path: "",
            follow_target: null,
            entries: [],
          }),
        );
        return;
      }
      res.writeHead(307, {
        location: `http://127.0.0.1:${targetPort}${reqUrl}`,
      });
      res.end();
    });
    await new Promise<void>((resolve) => originServer.listen(0, "127.0.0.1", resolve));
    const originPort = (originServer.address() as AddressInfo).port;

    const realFetch = globalThis.fetch;
    const seenRedirects: Array<RequestRedirect | undefined> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      seenRedirects.push(init?.redirect);
      return realFetch(input, init);
    });

    try {
      const baseUrl = `http://127.0.0.1:${originPort}`;
      const client = new KelsonHttpClient(baseUrl, "pi-secret-token");

      // 1. requestJson
      await expect(client.getHealth()).rejects.toThrow(FileError);
      await expect(client.getHealth()).rejects.toThrow(/HTTP 307 redirect blocked/);

      // 2. requestBytes
      await expect(client.requestBytes("/workspaces/ws-redir/fs/read?path=a.txt")).rejects.toThrow(
        /HTTP 307 redirect blocked/,
      );

      // 3. exec
      await expect(
        client.exec({ workspace_id: "ws-redir", branch: "main", command: "echo secret" }),
      ).rejects.toThrow(ExecutionError);
      await expect(
        client.exec({ workspace_id: "ws-redir", branch: "main", command: "echo secret" }),
      ).rejects.toThrow(/HTTP 307 redirect blocked/);

      // 4. execStream
      await expect(
        client.execStream({ workspace_id: "ws-redir", branch: "main", command: "echo secret" }),
      ).rejects.toThrow(/HTTP 307 redirect blocked/);

      // 5. KelsonExecutionEnv.watch() SSE fetch
      const env = new KelsonExecutionEnv({
        baseUrl,
        apiKey: "pi-secret-token",
        workspaceId: "ws-redir",
        branch: "main",
      });
      const watchRes = await env.watch([{ path: "/workspace", recursive: true }], () => {}, BACKGROUND_CONTEXT);
      expect(watchRes.ok).toBe(false);
      if (!watchRes.ok) {
        expect(watchRes.error).toBeInstanceOf(FileError);
        expect(watchRes.error.message).toMatch(/HTTP 307 redirect blocked/);
      }

      expect(targetHits).toBe(0);
      expect(seenRedirects.length).toBeGreaterThanOrEqual(7);
      expect(seenRedirects.every((r) => r === "manual")).toBe(true);
    } finally {
      await new Promise<void>((resolve) => originServer.close(() => resolve()));
      await new Promise<void>((resolve) => targetServer.close(() => resolve()));
    }
  });

  it("rejects browser opaqueredirect responses with a clear error", async () => {
    const seenRedirects: Array<RequestRedirect | undefined> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      seenRedirects.push(init?.redirect);
      return {
        type: "opaqueredirect",
        status: 0,
        statusText: "",
        ok: false,
        body: null,
      } as unknown as Response;
    });

    const client = new KelsonHttpClient("http://127.0.0.1:8080", "pi-secret-token");

    await expect(client.getHealth()).rejects.toThrow(/opaque redirect blocked/);
    await expect(client.requestBytes("/workspaces/ws/fs/read?path=a.txt")).rejects.toThrow(
      /opaque redirect blocked/,
    );
    await expect(client.exec({ command: "echo hi" })).rejects.toThrow(/opaque redirect blocked/);
    await expect(client.execStream({ command: "echo hi" })).rejects.toThrow(/opaque redirect blocked/);

    expect(seenRedirects).toEqual(["manual", "manual", "manual", "manual"]);
  });

  it("passes redirect: 'manual' on SSE watcher reconnect and does not follow 307", async () => {
    let targetHits = 0;
    const targetServer = http.createServer((_req, res) => {
      targetHits += 1;
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(": leaked\n\n");
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    const targetPort = (targetServer.address() as AddressInfo).port;

    let watchCalls = 0;
    let resolveReconnectSeen: (() => void) | undefined;
    const reconnectSeen = new Promise<void>((resolve) => {
      resolveReconnectSeen = resolve;
    });

    const originServer = http.createServer((req, res) => {
      const reqUrl = req.url ?? "/";
      if (reqUrl.startsWith("/workspaces/ws-reconn/head")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            workspace_id: "ws-reconn",
            branch: "main",
            head: "v1",
            generation: 1,
            fence_token: 1,
            updated_at: "2026-12-30T00:00:00Z",
          }),
        );
        return;
      }
      if (reqUrl.startsWith("/workspaces/ws-reconn/fs/tree")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            version: "v1",
            generation: 1,
            root_exists: true,
            root_kind: "directory",
            root_path: "",
            follow_target: null,
            entries: [],
          }),
        );
        return;
      }
      if (reqUrl.startsWith("/workspaces/ws-reconn/fs/watch")) {
        watchCalls += 1;
        if (watchCalls === 1) {
          // Initial stream succeeds then immediately closes to trigger reconnect().
          res.writeHead(200, { "content-type": "text/event-stream" });
          res.end(": initial\n\n");
          return;
        }
        res.writeHead(307, {
          location: `http://127.0.0.1:${targetPort}${reqUrl}`,
        });
        res.end();
        resolveReconnectSeen?.();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => originServer.listen(0, "127.0.0.1", resolve));
    const originPort = (originServer.address() as AddressInfo).port;

    const realFetch = globalThis.fetch;
    const watchRedirects: Array<RequestRedirect | undefined> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input).includes("/fs/watch")) {
        watchRedirects.push(init?.redirect);
      }
      return realFetch(input, init);
    });

    try {
      const env = new KelsonExecutionEnv({
        baseUrl: `http://127.0.0.1:${originPort}`,
        apiKey: "pi-secret-token",
        workspaceId: "ws-reconn",
        branch: "main",
        pollMs: 60_000,
      });
      const watchRes = await env.watch([{ path: "/workspace", recursive: true }], () => {}, BACKGROUND_CONTEXT);
      expect(watchRes.ok).toBe(true);
      await reconnectSeen;
      // Give the reconnect response handler a microtask tick to complete.
      await new Promise((r) => setTimeout(r, 50));
      if (watchRes.ok) {
        await watchRes.value.stop(BACKGROUND_CONTEXT);
      }
      expect(watchCalls).toBeGreaterThanOrEqual(2);
      expect(targetHits).toBe(0);
      expect(watchRedirects.length).toBeGreaterThanOrEqual(2);
      expect(watchRedirects.every((r) => r === "manual")).toBe(true);
    } finally {
      await new Promise<void>((resolve) => originServer.close(() => resolve()));
      await new Promise<void>((resolve) => targetServer.close(() => resolve()));
    }
  });
});
