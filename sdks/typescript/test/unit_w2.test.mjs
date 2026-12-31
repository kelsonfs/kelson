import assert from "node:assert/strict";
import { test } from "node:test";

import { KelsonClient } from "../dist/index.js";

test("Wave 2D TS SDK parity: rollback, runStaged, stagedDiff/Commit/Discard, GPU fields", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    const parsedUrl = new URL(String(url));
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method: init?.method ?? "GET", path: parsedUrl.pathname, body });

    let payload = {};
    if (parsedUrl.pathname === "/workspaces/ws-w2/rollback" && init?.method === "POST") {
      payload = {
        workspace_id: "ws-w2",
        branch: body.branch ?? "main",
        previous_head: body.expected_head ?? "v2",
        new_head: body.target_commit,
      };
    } else if (parsedUrl.pathname === "/compute/run" && init?.method === "POST") {
      payload = {
        attachment_id: "att-ts-1",
        attach_ms: 8.5,
        exit_code: 0,
        stdout: "ok\n",
        stderr: "",
        staged_changes: 1,
        unified_diff: "--- a/a.py\n+++ b/a.py\n",
        committed_version: null,
        handoff_h1_ms: 1.2,
        handoff_h2_ms: null,
        scratch_warning: "scratch cap exceeded",
      };
    } else if (parsedUrl.pathname === "/compute/staged/att-ts-1" && init?.method === "GET") {
      payload = {
        changes: [{ path: "a.py", kind: "modified" }],
        unified_diff: "--- a/a.py\n+++ b/a.py\n",
      };
    } else if (parsedUrl.pathname === "/compute/staged/att-ts-1/commit" && init?.method === "POST") {
      payload = { commit: "c-ts-1", changed_files: 1 };
    } else if (parsedUrl.pathname === "/compute/staged/att-ts-1/discard" && init?.method === "POST") {
      payload = { discarded: true, attachment_id: "att-ts-1" };
    } else if (parsedUrl.pathname === "/compute/exec" && init?.method === "POST") {
      payload = {
        status: "exited",
        exit_code: 0,
        chunks: [],
        duration_ms: 2,
        attach_ms: 1,
        warm_lease_hit: false,
        unified_diff: "--- a/b.py\n+++ b/b.py\n",
        scratch_warning: "scratch skipped",
      };
    } else if (parsedUrl.pathname === "/compute/processes" && init?.method === "POST") {
      payload = {
        proc_id: "proc-ts-1",
        workspace_id: "ws-w2",
        branch: "main",
        attachment_id: "att-p1",
        command: "vllm serve",
        pid: 99,
        status: "running",
        exit_code: null,
        expose_ports: [8000],
        preview_urls: {},
        started_at: "2026-12-29T00:00:00Z",
        ended_at: null,
      };
    } else {
      return new Response(JSON.stringify({ code: "not_found", error: "nope" }), { status: 404 });
    }
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new KelsonClient({ baseUrl: "http://127.0.0.1:8080", apiKey: "", fetch: mockFetch });
  const ws = client.workspace("ws-w2", "main");

  const rb = await client.rollback("ws-w2", "v1", { branch: "main", expectedHead: "v2" });
  assert.equal(rb.previous_head, "v2");
  assert.equal(rb.new_head, "v1");

  const rbWs = await ws.rollback("v0");
  assert.equal(rbWs.new_head, "v0");

  const run = await ws.runStaged({
    cmd: "python3 train.py",
    commit: false,
    attachmentId: "att-ts-1",
    image: "pytorch/pytorch:2.6.0-cuda12.6-cudnn9-runtime",
    network: "egress_allowlist",
    allowedHosts: ["huggingface"],
    gpuType: "L40S",
    gpuCount: 2,
    shmSizeMib: 8192,
    cacheMounts: [{ host_path: "/models", guest_path: "/mnt/models" }],
    approved: true,
  });
  assert.equal(run.attachment_id, "att-ts-1");
  assert.equal(run.scratch_warning, "scratch cap exceeded");

  const diff = await client.stagedDiff("att-ts-1");
  assert.equal(diff.changes.length, 1);

  const committed = await client.stagedCommit("att-ts-1", "keep");
  assert.equal(committed.commit, "c-ts-1");

  const discarded = await client.stagedDiscard("att-ts-1");
  assert.equal(discarded.discarded, true);

  const execRes = await ws.exec({
    command: "nvidia-smi",
    specHint: "gpu",
    approved: true,
    gpuCount: 1,
    shmSizeMib: 4096,
    cacheMounts: [{ host_path: "/hf", guest_path: "/cache/hf" }],
  });
  assert.equal(execRes.unifiedDiff, "--- a/b.py\n+++ b/b.py\n");
  assert.equal(execRes.scratchWarning, "scratch skipped");

  const proc = await ws.startProcess({
    command: "vllm serve",
    exposePorts: [8000],
    specHint: "gpu",
    image: "vllm/vllm-openai:latest",
    vcpu: 8,
    memoryMib: 32768,
    gpuType: "H100",
    gpuCount: 1,
    shmSizeMib: 8192,
    approved: true,
  });
  assert.equal(proc.proc_id, "proc-ts-1");

  assert.deepEqual(calls[0].body, { branch: "main", target_commit: "v1", expected_head: "v2" });
  assert.deepEqual(calls[1].body, { branch: "main", target_commit: "v0" });
  assert.equal(calls[2].body.gpu_count, 2);
  assert.equal(calls[2].body.shm_size_mib, 8192);
  assert.deepEqual(calls[4].body, { message: "keep" });
  assert.equal(calls[6].body.gpu_count, 1);
  assert.equal(calls[6].body.shm_size_mib, 4096);
  assert.equal(calls[7].body.gpu_type, "H100");
  assert.equal(calls[7].body.vcpu, 8);
  assert.equal(calls[7].body.memory_mib, 32768);
});

test("attach, release, and runStaged keepStaged roundtrip", async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    const u = new URL(String(url));
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    calls.push({ method: init?.method || "GET", path: u.pathname, body });
    if (u.pathname === "/compute/attach") {
      return new Response(
        JSON.stringify({
          attachment_id: "att-ts-manual",
          workspace_id: body.workspace_id,
          branch: body.branch,
          base_version: "v1",
          attach_ms: 1.5,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (u.pathname === "/compute/run") {
      return new Response(
        JSON.stringify({
          attachment_id: "att-ts-kept",
          attach_ms: 1.0,
          exit_code: 0,
          stdout: "ok",
          stderr: "",
          staged_changes: 1,
          unified_diff: "+ok",
          committed_version: null,
          handoff_h1_ms: null,
          handoff_h2_ms: null,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (u.pathname === "/compute/release") {
      return new Response(
        JSON.stringify({ released: true, attachment_id: body.attachment_id }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const client = new KelsonClient({ baseUrl: "http://127.0.0.1:8080", fetch: fakeFetch });
  const ws = client.workspace("ws-ts", "main");
  const att = await ws.attach({ image: "node:22-slim", network: "egress_allowlist", allowedHosts: ["npm"] });
  assert.equal(att.attachment_id, "att-ts-manual");

  const run = await ws.runStaged({ cmd: "echo ok", commit: false, keepStaged: true });
  assert.equal(run.attachment_id, "att-ts-kept");

  const rel = await ws.release("att-ts-manual");
  assert.equal(rel.released, true);

  assert.equal(calls[0].path, "/compute/attach");
  assert.equal(calls[0].body.image, "node:22-slim");
  assert.deepEqual(calls[0].body.allowed_hosts, ["npm"]);
  assert.equal(calls[1].path, "/compute/run");
  assert.equal(calls[1].body.keep_staged, true);
  assert.equal(calls[2].path, "/compute/release");
  assert.equal(calls[2].body.attachment_id, "att-ts-manual");
});
