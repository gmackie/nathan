import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { authWorker } from "./helpers.mjs";

test("workerd exports coarse OTLP spans and never follows the collector's redirect", async t => {
  const calls = [];
  const host = "issuer.example.test";

  const mf = await authWorker(host, {
    NATHAN_DATAFLARE_PROJECT: "nathan-staging", NATHAN_DATAFLARE_SERVER_KEY: "test-only-key"
  }, {
    outboundService: async request => {
      calls.push({ url: request.url, authorization: request.headers.get("authorization"),
        project: request.headers.get("x-dataflare-project"), body: await request.text() });

      return new Response(null, { status: 307, headers: { Location: "https://other.example.test/drop" } });
    }
  });

  t.after(() => mf.dispose());

  for (const path of ["/healthz", "/api/auth/.well-known/openid-configuration"]) {
    const response = await mf.dispatchFetch("https://" + host + path + "?opaque=private-query",
      { headers: { Cookie: "sid=private-cookie", Authorization: "Bearer private-user-token" } });

    assert.equal(response.status, 200);
    await response.text();
  }

  const deadline = Date.now() + 3000;

  while (calls.length < 2 && Date.now() < deadline) await delay(20);
  assert.equal(calls.length, 2);

  const groups = calls.map(call => {
    assert.equal(call.url, "https://observe.gmac.io/otlp/v1/traces");
    assert.equal(call.authorization, "Bearer test-only-key");
    assert.equal(call.project, "nathan-staging");
    assert.doesNotMatch(call.body, /private-|test-only-key|issuer\.example|openid-configuration/);
    const [span] = JSON.parse(call.body).resourceSpans[0].scopeSpans[0].spans;
    assert.equal(span.attributes[0].value.intValue, "200");

    return span.name;
  });

  assert.deepEqual(groups.sort(), ["auth", "health"]);
});
