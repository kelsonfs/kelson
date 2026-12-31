import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";

import { KelsonApiError, KelsonClient } from "../dist/index.js";

test("TS SDK passes redirect: 'manual' and rejects 307 without following redirect", async () => {
  let targetHits = 0;
  const targetServer = http.createServer((_req, res) => {
    targetHits += 1;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ status: "leaked" }));
  });
  await new Promise((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
  const targetPort = targetServer.address().port;

  const originServer = http.createServer((req, res) => {
    res.writeHead(307, {
      location: `http://127.0.0.1:${targetPort}${req.url ?? "/"}`,
    });
    res.end();
  });
  await new Promise((resolve) => originServer.listen(0, "127.0.0.1", resolve));
  const originPort = originServer.address().port;

  const seenRedirects = [];
  const spyFetch = async (input, init) => {
    seenRedirects.push(init?.redirect);
    return globalThis.fetch(input, init);
  };

  try {
    const client = new KelsonClient({
      baseUrl: `http://127.0.0.1:${originPort}`,
      apiKey: "ts-secret-bearer",
      fetch: spyFetch,
    });

    await assert.rejects(
      () => client.health(),
      (err) => {
        assert.ok(err instanceof KelsonApiError);
        assert.equal(err.statusCode, 307);
        assert.equal(err.code, "redirect_blocked");
        return true;
      },
    );

    await assert.rejects(
      () => client.createWorkspace("ws-redirect"),
      (err) => {
        assert.ok(err instanceof KelsonApiError);
        assert.equal(err.statusCode, 307);
        return true;
      },
    );

    assert.equal(targetHits, 0, "redirect target must never be contacted");
    assert.deepEqual(seenRedirects, ["manual", "manual"]);
  } finally {
    await new Promise((resolve) => originServer.close(resolve));
    await new Promise((resolve) => targetServer.close(resolve));
  }
});

test("TS SDK rejects 300, 304, and browser opaqueredirect responses", async () => {
  const cases = [
    {
      name: "300 Multiple Choices",
      resp: () => new Response("choices", { status: 300 }),
      expectedStatus: 300,
    },
    {
      name: "304 Not Modified",
      resp: () => new Response(null, { status: 304 }),
      expectedStatus: 304,
    },
    {
      name: "browser opaqueredirect",
      resp: () => ({
        type: "opaqueredirect",
        status: 0,
        statusText: "",
        ok: false,
        body: null,
        text: async () => "",
      }),
      expectedStatus: 0,
    },
  ];

  for (const tc of cases) {
    let observedInit;
    const mockFetch = async (_url, init) => {
      observedInit = init;
      return tc.resp();
    };
    const client = new KelsonClient({
      baseUrl: "http://127.0.0.1:8080",
      apiKey: "secret",
      fetch: mockFetch,
    });
    await assert.rejects(
      () => client.health(),
      (err) => {
        assert.ok(err instanceof KelsonApiError, `expected KelsonApiError for ${tc.name}`);
        assert.equal(err.statusCode, tc.expectedStatus, `status mismatch for ${tc.name}`);
        assert.equal(err.code, "redirect_blocked", `code mismatch for ${tc.name}`);
        return true;
      },
    );
    assert.equal(observedInit?.redirect, "manual", `redirect option must be manual for ${tc.name}`);
  }
});
