import assert from "node:assert/strict";
import { test } from "node:test";

import { KelsonClient } from "../dist/index.js";

test("Round 2 TS SDK parity: stats, listLeases, evictLease, fanout, compare, getPolicy, setPolicy", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    const parsedUrl = new URL(String(url));
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({
      method: init?.method ?? "GET",
      path: parsedUrl.pathname + parsedUrl.search,
      auth: init?.headers?.Authorization ?? init?.headers?.authorization,
      body,
    });

    let payload = {};
    if (parsedUrl.pathname === "/stats") {
      payload = { workspaces: 2, total_blobs: 10 };
    } else if (parsedUrl.pathname === "/compute/leases" && init?.method === "GET") {
      payload = {
        leases: [],
        manual_attachments: [],
        default_ttl_ms: 10000,
        manual_attach_ttl_ms: 60000,
        active_count: 0,
        backend: "local",
      };
    } else if (parsedUrl.pathname === "/compute/leases/ws-r2" && init?.method === "DELETE") {
      payload = { evicted: 1 };
    } else if (parsedUrl.pathname === "/workspaces/ws-r2/fanout" && init?.method === "POST") {
      payload = {
        workspace_id: "ws-r2",
        source_branch: body.source_branch,
        source_version_id: body.as_of ?? "v1",
        branches: Array.from({ length: body.count }, (_, i) => ({
          branch: `${body.prefix}-${i + 1}`,
          head_version_id: body.as_of ?? "v1",
        })),
      };
    } else if (parsedUrl.pathname === "/workspaces/ws-r2/compare" && init?.method === "GET") {
      payload = {
        workspace_id: "ws-r2",
        base_branch: parsedUrl.searchParams.get("base"),
        head_branch: parsedUrl.searchParams.get("head"),
        base_version_id: "v1",
        head_version_id: "v2",
        lca_version_id: "v1",
        added: ["a.ts"],
        modified: ["b.ts"],
        deleted: [],
        unified_diff: "--- a/b.ts\n+++ b/b.ts\n",
        total_changed_files: 2,
        can_fast_forward: true,
      };
    } else if (parsedUrl.pathname === "/workspaces/ws-r2/policy" && init?.method === "GET") {
      payload = {
        workspace_id: "ws-r2",
        scratch_prefixes: ["node_modules", ".venv", "target"],
        is_default: true,
      };
    } else if (parsedUrl.pathname === "/workspaces/ws-r2/policy" && init?.method === "PATCH") {
      payload = {
        workspace_id: "ws-r2",
        scratch_prefixes: body.scratch_prefixes,
        is_default: false,
      };
    } else {
      return new Response(JSON.stringify({ code: "not_found", error: "nope" }), { status: 404 });
    }
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new KelsonClient({
    baseUrl: "http://127.0.0.1:8080",
    apiKey: "ts-r2-key",
    fetch: mockFetch,
  });

  const st = await client.stats();
  assert.equal(st.workspaces, 2);

  const leases = await client.listLeases();
  assert.equal(leases.backend, "local");
  assert.equal(leases.active_count, 0);

  const evicted = await client.evictLease("ws-r2", "main");
  assert.equal(evicted, 1);

  const ws = client.workspace("ws-r2", "main");
  await assert.rejects(() => ws.fanout(0, "exp"));
  await assert.rejects(() => ws.fanout(2, "../bad"));

  const fan = await ws.fanout(3, "exp", { asOf: "v0" });
  assert.equal(fan.branches.length, 3);
  assert.equal(fan.branches[2].branch, "exp-3");

  const cmp = await ws.compare("exp-1");
  assert.equal(cmp.base_branch, "main");
  assert.equal(cmp.head_branch, "exp-1");
  assert.equal(cmp.total_changed_files, 2);
  assert.equal(cmp.can_fast_forward, true);

  const cmpExplicit = await ws.compare("exp-2", { base: "dev" });
  assert.equal(cmpExplicit.base_branch, "dev");

  const pol = await ws.getPolicy();
  assert.equal(pol.is_default, true);

  const updated = await ws.setPolicy(["node_modules", ".next"]);
  assert.equal(updated.is_default, false);
  assert.deepEqual(updated.scratch_prefixes, ["node_modules", ".next"]);

  assert.deepEqual(
    calls.map((c) => `${c.method} ${c.path}`),
    [
      "GET /stats",
      "GET /compute/leases",
      "DELETE /compute/leases/ws-r2?branch=main",
      "POST /workspaces/ws-r2/fanout",
      "GET /workspaces/ws-r2/compare?base=main&head=exp-1",
      "GET /workspaces/ws-r2/compare?base=dev&head=exp-2",
      "GET /workspaces/ws-r2/policy",
      "PATCH /workspaces/ws-r2/policy",
    ],
  );
  assert.ok(calls.every((c) => c.auth === "Bearer ts-r2-key"));
});
