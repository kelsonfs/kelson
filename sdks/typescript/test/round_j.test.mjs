import assert from "node:assert/strict";
import { test } from "node:test";

import { KelsonClient } from "../dist/index.js";
import { createKelsonTools } from "../dist/ai.js";
import { KelsonMastraFilesystem } from "../dist/mastra.js";

test("Round J #16 & #17: Mastra readdir() extension filtering + empty dirs and walk() depth/dirs", async () => {
  const mockFetch = async (url) => {
    const u = new URL(String(url));
    if (u.pathname === "/workspaces/ws-m/fs/listdir") {
      return new Response(
        JSON.stringify({
          entries: [
            { name: "app.ts", path: "src/app.ts", kind: "file", size: 10 },
            { name: "readme.md", path: "src/readme.md", kind: "file", size: 20 },
            { name: "types.d.ts", path: "src/types.d.ts", kind: "file", size: 5 },
            { name: "sub.ts", path: "src/sub.ts", kind: "directory", size: 0 },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (u.pathname === "/workspaces/ws-m/list") {
      const dir = u.searchParams.get("dir") ?? "";
      const list =
        dir === "src"
          ? [
              "src/empty/",
              "src/nested/empty2/",
              "src/app.ts",
              "src/readme.md",
              "src/.hidden_dir/",
              "src/node_modules/",
            ]
          : [
              "empty/",
              "nested/deep/",
              "top.ts",
              "nested/file.ts",
              ".secret_dir/",
              "node_modules/",
            ];
      return new Response(JSON.stringify(list), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  const client = new KelsonClient({ baseUrl: "http://mock.local", apiKey: "", fetch: mockFetch });
  const fs = new KelsonMastraFilesystem(client.workspace("ws-m", "main"));

  // Non-recursive readdir applies extension filter and excludes directories (even if named *.ts).
  const nonRec = await fs.readdir("src", { extension: ".ts" });
  assert.deepEqual(
    nonRec.map((e) => [e.name, e.type]),
    [
      ["app.ts", "file"],
      ["types.d.ts", "file"],
    ],
  );

  // Recursive readdir without extension preserves trailing-slash empty dirs as type: "directory" with stripped slash.
  const recAll = await fs.readdir("src", { recursive: true });
  assert.deepEqual(
    recAll.map((e) => [e.name, e.type]),
    [
      ["src/empty", "directory"],
      ["src/nested/empty2", "directory"],
      ["src/app.ts", "file"],
      ["src/readme.md", "file"],
      ["src/.hidden_dir", "directory"],
      ["src/node_modules", "directory"],
    ],
  );

  // Recursive readdir with extension excludes directories and filters files.
  const recExt = await fs.readdir("src", { recursive: true, extension: [".ts", ".md"] });
  assert.deepEqual(
    recExt.map((e) => [e.name, e.type]),
    [
      ["src/app.ts", "file"],
      ["src/readme.md", "file"],
    ],
  );

  // walk() strips trailing slash on empty dirs, emits type: "directory", does not inflate maxDepth,
  // hides dot-dirs when includeHidden=false, and respects skipDirectoryNames.
  const walkedDepth1 = await fs.walk("", {
    maxDepth: 1,
    includeHidden: false,
    skipDirectoryNames: ["node_modules"],
  });
  assert.deepEqual(walkedDepth1, [
    { path: "empty", name: "empty", type: "directory" },
    { path: "top.ts", name: "top.ts", type: "file" },
  ]);

  const walkedSrc = await fs.walk("src", {
    maxDepth: 1,
    includeHidden: false,
    skipDirectoryNames: ["node_modules"],
  });
  assert.deepEqual(walkedSrc, [
    { path: "empty", name: "empty", type: "directory" },
    { path: "app.ts", name: "app.ts", type: "file" },
    { path: "readme.md", name: "readme.md", type: "file" },
  ]);
});

test("Round J #16: Mastra grep() pre-enumerates candidate paths, handles single-file path, and forwards maxMatches", async () => {
  const grepRequests = [];
  const mockFetch = async (url, init) => {
    const u = new URL(String(url));
    if (u.pathname === "/workspaces/ws-g/list") {
      const dir = u.searchParams.get("dir") ?? "";
      if (dir === "src/only.ts") {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (dir === "src") {
        return new Response(JSON.stringify(["src/empty/", "src/.secret.ts", "src/target.ts"]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify([".big_hidden.log", "empty/", "src/target.ts"]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (u.pathname === "/workspaces/ws-g/fs/stat") {
      const p = u.searchParams.get("path") ?? "";
      if (p === "src/only.ts") {
        return new Response(JSON.stringify({ kind: "file", size: 12, resolved_path: p, mtime_ms: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ code: "not_found", error: "missing" }), { status: 404 });
    }
    if (u.pathname === "/workspaces/ws-g/grep") {
      const body = JSON.parse(String(init?.body ?? "{}"));
      grepRequests.push(body);
      const matches = (body.paths ?? ["src/target.ts"]).map((p) => ({
        path: p,
        line: 1,
        text: "const token = 1;",
      }));
      return new Response(JSON.stringify({ matches }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  const client = new KelsonClient({ baseUrl: "http://mock.local", apiKey: "", fetch: mockFetch });
  const fs = new KelsonMastraFilesystem(client.workspace("ws-g", "main"));

  // 1. Default grep (includeHidden=false) enumerates non-hidden non-dir files and passes paths + max_matches.
  const rDefault = await fs.grep({ pattern: "token" });
  assert.equal(rDefault.length, 1);
  assert.deepEqual(grepRequests.at(-1).paths, ["src/target.ts"]);
  assert.equal(grepRequests.at(-1).max_matches, 5000);

  // 2. Directory path scopes candidate paths and forwards maxTotalMatches > 200 without 200 cap.
  const rDir = await fs.grep({ pattern: "token", path: "/src", maxTotalMatches: 500 });
  assert.equal(rDir.length, 1);
  assert.equal(rDir[0].path, "target.ts");
  assert.deepEqual(grepRequests.at(-1).paths, ["src/target.ts"]);
  assert.equal(grepRequests.at(-1).max_matches, 500);

  // 3. maxTotalMatches > 5000 is clamped to 5000.
  await fs.grep({ pattern: "token", path: "/src", maxTotalMatches: 12000 });
  assert.equal(grepRequests.at(-1).max_matches, 5000);

  // 4. maxCountPerFile requests full 5000 cap so early files cannot starve later files.
  await fs.grep({ pattern: "token", path: "/src", maxCountPerFile: 2, maxTotalMatches: 10 });
  assert.equal(grepRequests.at(-1).max_matches, 5000);

  // 5. Single-file path falls back to stat() and greps that file directly.
  const rFile = await fs.grep({ pattern: "token", path: "/src/only.ts" });
  assert.equal(rFile.length, 1);
  assert.equal(rFile[0].path, "src/only.ts");
  assert.deepEqual(grepRequests.at(-1).paths, ["src/only.ts"]);

  // 6. Missing path returns empty array cleanly.
  const rMissing = await fs.grep({ pattern: "token", path: "/src/nope.ts" });
  assert.deepEqual(rMissing, []);
});

test("Round J #20: all 9 newly wired Vercel AI SDK tools forward abortSignal", async () => {
  const seenAbortReasons = [];
  const mockFetch = async (_url, init) => {
    if (init?.signal?.aborted) {
      seenAbortReasons.push(init.signal.reason);
      throw init.signal.reason ?? new Error("aborted");
    }
    throw new Error("expected aborted signal to be forwarded to fetch");
  };

  const client = new KelsonClient({
    baseUrl: "http://mock.local",
    apiKey: "",
    timeoutMs: 0,
    fetch: mockFetch,
  });
  const ws = client.workspace("ws-ai-abort", "main");
  const tools = createKelsonTools(ws);

  const invocations = [
    ["workspace_read", () => tools.workspace_read.execute({ path: "a.txt" }, { abortSignal: makeAborted("read") })],
    ["workspace_list", () => tools.workspace_list.execute({}, { abortSignal: makeAborted("list") })],
    ["workspace_glob", () => tools.workspace_glob.execute({ pattern: "*.ts" }, { abortSignal: makeAborted("glob") })],
    ["workspace_grep", () => tools.workspace_grep.execute({ pattern: "foo" }, { abortSignal: makeAborted("grep") })],
    [
      "workspace_write",
      () => tools.workspace_write.execute({ path: "a.txt", content: "hi" }, { abortSignal: makeAborted("write") }),
    ],
    [
      "workspace_edit",
      () =>
        tools.workspace_edit.execute(
          { path: "a.txt", old_text: "a", new_text: "b" },
          { abortSignal: makeAborted("edit") },
        ),
    ],
    [
      "workspace_diff",
      () => tools.workspace_diff.execute({ from: "v1", to: "v2" }, { abortSignal: makeAborted("diff") }),
    ],
    [
      "workspace_patch",
      () => tools.workspace_patch.execute({ from: "v1", to: "v2" }, { abortSignal: makeAborted("patch") }),
    ],
    [
      "workspace_fork",
      () => tools.workspace_fork.execute({ new_branch: "exp-1", as_of: "v1" }, { abortSignal: makeAborted("fork") }),
    ],
  ];

  function makeAborted(tag) {
    const ac = new AbortController();
    ac.abort(new Error(`abort:${tag}`));
    return ac.signal;
  }

  for (const [name, run] of invocations) {
    await assert.rejects(run, /abort:/, `${name} must reject with forwarded abortSignal reason`);
  }
  assert.equal(seenAbortReasons.length, 9);
});
