import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { FileError } from "@earendil-works/pi-durable/env";
import posix from "node:path/posix";
import { afterEach, describe, expect, it, vi } from "vitest";
import { KelsonExecutionEnv } from "../src/index.js";

describe("pi-durable-env temp path traversal guards", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("rejects traversal and unsafe characters in createTempDir and createTempFile without HTTP calls", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const env = new KelsonExecutionEnv({
      baseUrl: "http://127.0.0.1:1",
      workspaceId: "ws-tmp-guard",
      branch: "main",
    });

    for (const badPrefix of ["../work/evil-", "a/b", "a\\b", "bad\0prefix", "..", "x..y"]) {
      const dirRes = await env.createTempDir(badPrefix, BACKGROUND_CONTEXT);
      expect(dirRes.ok).toBe(false);
      if (!dirRes.ok) {
        expect(dirRes.error).toBeInstanceOf(FileError);
        expect(dirRes.error.code).toBe("invalid");
      }

      const fileRes = await env.createTempFile({ prefix: badPrefix }, BACKGROUND_CONTEXT);
      expect(fileRes.ok).toBe(false);
      if (!fileRes.ok) {
        expect(fileRes.error).toBeInstanceOf(FileError);
        expect(fileRes.error.code).toBe("invalid");
      }
    }

    for (const badSuffix of [
      "/../../work/target.txt",
      "/sub.txt",
      "\\sub.txt",
      "ok\0.txt",
      "..",
      "a..b.txt",
    ]) {
      const fileRes = await env.createTempFile({ suffix: badSuffix }, BACKGROUND_CONTEXT);
      expect(fileRes.ok).toBe(false);
      if (!fileRes.ok) {
        expect(fileRes.error).toBeInstanceOf(FileError);
        expect(fileRes.error.code).toBe("invalid");
      }
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("creates safe temp dirs and files strictly inside /workspace/.kelson-tmp", async () => {
    const createdPaths: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(String(input));
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      if (url.pathname.endsWith("/fs/mkdir")) {
        createdPaths.push(body.path);
        return new Response(JSON.stringify({ version: "v1" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname.endsWith("/fs/write") || url.pathname.endsWith("/fs/blob")) {
        createdPaths.push(url.searchParams.get("path") ?? body.path ?? "");
        return new Response(JSON.stringify({ version: "v2" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const env = new KelsonExecutionEnv({
      baseUrl: "http://127.0.0.1:8080",
      workspaceId: "ws-tmp-ok",
      branch: "main",
    });

    const dirRes = await env.createTempDir("job-", BACKGROUND_CONTEXT);
    expect(dirRes.ok).toBe(true);
    if (dirRes.ok) {
      expect(posix.dirname(dirRes.value)).toBe("/workspace/.kelson-tmp");
      expect(posix.basename(dirRes.value).startsWith("job-")).toBe(true);
    }

    const fileRes = await env.createTempFile({ prefix: "out-", suffix: ".log" }, BACKGROUND_CONTEXT);
    expect(fileRes.ok).toBe(true);
    if (fileRes.ok) {
      expect(posix.dirname(fileRes.value)).toBe("/workspace/.kelson-tmp");
      expect(posix.basename(fileRes.value).startsWith("out-")).toBe(true);
      expect(fileRes.value.endsWith(".log")).toBe(true);
    }

    expect(createdPaths.length).toBe(2);
    expect(createdPaths.every((p) => p.startsWith(".kelson-tmp/"))).toBe(true);
  });
});
