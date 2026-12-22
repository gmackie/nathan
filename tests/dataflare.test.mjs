import assert from "node:assert/strict";
import test from "node:test";
import { observeNathanRequest } from "../src/auth/dataflare.ts";

test("Dataflare receives only coarse request telemetry and cannot change the auth response", async t => {
  const issuer = "https://id.gmac.io";

  const request = new Request(issuer + "/api/auth/callback/github?code=private-code", {
    headers: { Cookie: "session=private-session", Authorization: "Bearer private-token" }
  });

  const mock = t.mock.method(globalThis, "fetch", async () => { throw Error("Unavailable"); });
  const response = new Response("private-content", { status: 403 });
  let work;
  const ctx = { waitUntil(promise) { work = promise; } };
  const handler = async () => response;
  assert.equal(await observeNathanRequest(request, { NATHAN_ISSUER: issuer }, ctx, handler), response);
  assert.equal(mock.mock.callCount(), 0);
  assert.equal(await observeNathanRequest(request, {
    NATHAN_ISSUER: issuer, NATHAN_DATAFLARE_PROJECT: "nathan", NATHAN_DATAFLARE_SERVER_KEY: "collector-key"
  }, ctx, handler), response);
  await work;
  assert.equal(mock.mock.callCount(), 1);
  const [endpoint, options] = mock.mock.calls[0].arguments;
  assert.equal(endpoint, "https://observe.gmac.io/otlp/v1/traces");
  assert.deepEqual(options.headers, {
    Authorization: "Bearer collector-key", "Content-Type": "application/json", "X-Dataflare-Project": "nathan"
  });
  assert.equal(options.redirect, "manual");
  assert.doesNotMatch(options.body, /private-|callback|github/);
  const [span] = JSON.parse(options.body).resourceSpans[0].scopeSpans[0].spans;
  assert.equal(span.name, "auth");
  assert.deepEqual(span.attributes, [{ key: "http.response.status_code", value: { intValue: "403" } }]);
});

test("both administrator MCP paths share a fixed telemetry label", async t => {
  const origin = "https://login.example.test";
  const groups = [];
  t.mock.method(globalThis, "fetch", async (_, options) => {
    groups.push(JSON.parse(options.body).resourceSpans[0].scopeSpans[0].spans[0].name);

    return new Response(null, { status: 204 });
  });
  const env = { NATHAN_ISSUER: origin, NATHAN_DATAFLARE_PROJECT: "test", NATHAN_DATAFLARE_SERVER_KEY: "fixture" };

  for (const path of ["/mcp", "/admin/mcp", "/admin/mcp/other"]) {
    let sent;
    await observeNathanRequest(new Request(origin + path), env, { waitUntil(p) { sent = p; } }, async () => new Response());
    await sent;
  }

  assert.deepEqual(groups, ["admin-mcp", "admin-mcp", "other"]);
});
