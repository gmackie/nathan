import { isText } from "../src/shared/security.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { nathanMcp } from "../src/sdk/mcp.mjs";

const RESOURCE = "https://notes.example.com/mcp";
const ISSUER = "https://login.example.com/api/auth";
const TOKEN = "eyJhbGciOiJFZERTQSJ9." + "a".repeat(40) + "." + "b".repeat(40);
const bearer = token => new Request(RESOURCE, { method: "POST", headers: { Authorization: "Bearer " + token } });

function binding(answer) {
  const calls = [];
  return { calls, mcpGrant: async input => { calls.push(input); if (answer instanceof Error) throw answer; return typeof answer === "function" ? answer() : answer; } };
}
function withClock(start, run) {
  const real = Date.now;
  let now = start;
  Date.now = () => now;
  return Promise.resolve(run(ms => { now += ms; })).finally(() => { Date.now = real; });
}

test("nathanMcp validates its resource and serves RFC 9728 metadata naming Nathan's MCP authorization server", async () => {
  for (const bad of ["http://notes.example.com/mcp", "https://notes.example.com/mcp?x=1", "https://notes.example.com/mcp#a", "notes", undefined])
    assert.throws(() => nathanMcp({ NATHAN_ISSUER: ISSUER }, { resource: bad }), /exact https URL/, String(bad));
  assert.throws(() => nathanMcp({}, { resource: RESOURCE }), /NATHAN_ISSUER/);
  const mcp = nathanMcp({ NATHAN_ISSUER: ISSUER }, { resource: RESOURCE, scopes: ["notes:read", "notes:write"], resourceName: "Notes" });
  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    const response = await mcp.handle(new Request("https://notes.example.com" + path), () => assert.fail("not a tool call"));
    assert.deepEqual(await response.json(), { resource: RESOURCE, authorization_servers: ["https://login.example.com/mcp-oauth"],
      bearer_methods_supported: ["header"], scopes_supported: ["notes:read", "notes:write"], resource_name: "Notes" });
  }
  const challenge = await mcp.handle(new Request(RESOURCE, { method: "POST" }), () => assert.fail("no token"));
  assert.equal(challenge.status, 401);
  assert.equal(challenge.headers.get("WWW-Authenticate"),
    'Bearer resource_metadata="https://notes.example.com/.well-known/oauth-protected-resource/mcp", scope="notes:read notes:write"');
});

test("user.can reads Nathan's effective scopes; require() answers insufficient_scope", async () => {
  const exp = Math.floor(Date.now() / 1000) + 300;
  const NATHAN = binding({ active: true, sub: "u-alice", clientId: "nmcp_x", grantId: "g", scopes: ["notes:read"], exp });
  const mcp = nathanMcp({ NATHAN_ISSUER: ISSUER, NATHAN }, { resource: RESOURCE });
  const response = await mcp.handle(bearer(TOKEN), user => {
    assert.equal(user.sub, "u-alice");
    assert.equal(user.principalKind, "agent");
    assert.equal(user.can("notes:read"), true);
    assert.equal(user.can("notes:write"), false);
    assert.equal(user.require("notes:read"), null);
    return user.require("notes:write");
  });
  assert.equal(response.status, 403);
  assert.match(response.headers.get("WWW-Authenticate"), /^Bearer error="insufficient_scope", scope="notes:write", resource_metadata="/);
  assert.deepEqual(NATHAN.calls, [{ token: TOKEN, resource: RESOURCE, gate: 1 }], "handle() is the gate, and says so with its check");
  const direct = binding({ active: true, sub: "u-alice", clientId: "nmcp_x", grantId: "g", scopes: ["notes:read"], exp });
  await nathanMcp({ NATHAN_ISSUER: ISSUER, NATHAN: direct }, { resource: RESOURCE }).authenticate(bearer(TOKEN));
  assert.deepEqual(direct.calls, [{ token: TOKEN, resource: RESOURCE }], "authenticate() alone is not a gate and claims nothing");
  const inactive = nathanMcp({ NATHAN_ISSUER: ISSUER, NATHAN: binding({ active: false }) }, { resource: RESOURCE });
  const denied = await inactive.handle(bearer(TOKEN), () => assert.fail("inactive grant"));
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get("WWW-Authenticate"), /error="invalid_token"/);
});

test("grant checks are cached for at most 30 seconds, so edits and revocation land within 60", async () => {
  await withClock(1_800_000_000_000, async advance => {
    let scopes = ["notes:read", "notes:write"];
    const exp = Math.floor(Date.now() / 1000) + 300;
    const NATHAN = binding(() => ({ active: true, sub: "u", clientId: "c", grantId: "g", scopes, exp }));
    const mcp = nathanMcp({ NATHAN_ISSUER: ISSUER, NATHAN }, { resource: RESOURCE, cacheSeconds: 3600 });
    const can = async () => (await mcp.authenticate(bearer(TOKEN))).can("notes:write");
    assert.equal(await can(), true);
    scopes = ["notes:read"]; // the user edits the connection
    advance(29_000);
    assert.equal(await can(), true, "still cached");
    assert.equal(NATHAN.calls.length, 1);
    advance(1_001);
    assert.equal(await can(), false, "a requested cache of an hour is clamped to 30 s");
    assert.equal(NATHAN.calls.length, 2);
  });
});

test("an unreachable Nathan fails closed with 503, and malformed tokens never reach Nathan", async () => {
  const down = binding(Error("binding down"));
  const mcp = nathanMcp({ NATHAN_ISSUER: ISSUER, NATHAN: down }, { resource: RESOURCE });
  const response = await mcp.handle(bearer(TOKEN), () => assert.fail("must not run"));
  assert.equal(response.status, 503);
  for (const token of ["short", "not a jwt at all but long enough to pass the length check", "a.b"]) {
    const r = await mcp.handle(bearer(token), () => assert.fail("must not run"));
    assert.equal(r.status, 401);
  }
  assert.equal(down.calls.length, 1);
});

test("without a binding: a JWKS outage answers 503 (retry), a bad token 401", async () => {
  const { generateKeyPair, exportJWK, SignJWT } = await import("jose");
  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const other = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "EdDSA", use: "sig" };
  let n = 0;
  const sign = (claims, key = privateKey, kid = "k1") => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ principal_kind: "agent", nathan_grant: "g", client_id: "c", scope: "notes:read", sub: "u-alice", aud: RESOURCE,
      iat: now, exp: now + 300, jti: "j" + n++, ...claims }).setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid }).sign(key);
  };
  const real = globalThis.fetch;

  /** Each case gets its own issuer so the SDK's per-issuer key set cache never carries over. */
  async function run(jwks, claims = {}, key, kid, binding) {
    const host = "login" + n++ + ".example.com";
    const iss = "https://" + host + "/api/auth";
    const calls = [];
    globalThis.fetch = async (input, init) => {
      const url = String(input instanceof Request ? input.url : input);
      calls.push(url);
      if (url === iss + "/jwks") return jwks(init);
      if (url === "https://" + host + "/mcp-oauth/grant") return Response.json({ active: true, sub: "u-alice", clientId: "c", grantId: "g", scopes: ["notes:read"], exp: Math.floor(Date.now() / 1000) + 300 });
      throw Error("unexpected fetch " + url);
    };
    try {
      const mcp = nathanMcp({ NATHAN_ISSUER: iss, NATHAN: binding }, { resource: RESOURCE, cacheSeconds: 0 });
      const token = await sign({ iss, ...claims }, key, kid);
      const response = await mcp.handle(bearer(token), user => Response.json({ sub: user.sub }));
      return { status: response.status, calls, challenge: response.headers.get("WWW-Authenticate") };
    } finally { globalThis.fetch = real; }
  }
  const keys = () => Response.json({ keys: [jwk] });

  const ok = await run(keys);
  assert.equal(ok.status, 200, "a good token passes the local check and the grant check over HTTPS");
  assert.equal(ok.calls.length, 2);

  const pinned = async () => { throw new TypeError("RPC unavailable"); };

  Object.defineProperty(pinned, "name", { get() { throw new TypeError("metadata unavailable"); } });
  const bindingError = await run(keys, {}, undefined, undefined, { mcpGrant: pinned });
  assert.equal(bindingError.status, 503);
  assert.deepEqual(bindingError.calls, [], "an inaccessible callable cannot fall back to HTTPS");

  for (const misconfigured of [{}, { mcpGrant: true }, { mcpGrant: null }]) {
    const unavailable = await run(keys, {}, undefined, undefined, misconfigured);
    assert.equal(unavailable.status, 503);
    assert.deepEqual(unavailable.calls, []);
  }

  for (const [what, jwks] of [
    ["non-200 key set", () => new Response("upstream down", { status: 502 })],
    ["invalid key set (ERR_JWKS_INVALID)", () => Response.json({ nope: true })],
    ["key set timeout (ERR_JWKS_TIMEOUT)", () => { throw new DOMException("The operation timed out", "TimeoutError"); }],
    ["network error", () => { throw new TypeError("fetch failed"); }],
    ["not JSON", () => new Response("<html>", { status: 200, headers: { "Content-Type": "text/html" } })]
  ]) {
    const outage = await run(jwks);
    assert.equal(outage.status, 503, what + " is Nathan being unavailable, not a bad token");
    assert.equal(outage.calls.filter(u => u.endsWith("/mcp-oauth/grant")).length, 0, what);
  }

  for (const [what, claims, key, kid] of [
    ["signed by another key", {}, other.privateKey, "k1"],
    ["unknown key id (ERR_JWKS_NO_MATCHING_KEY)", {}, other.privateKey, "k2"],
    ["another audience", { aud: "https://other.example.com/mcp" }],
    ["expired", { exp: Math.floor(Date.now() / 1000) - 3600 }],
    ["not an agent token", { principal_kind: "user" }]
  ]) {
    const bad = await run(keys, claims, key, kid);
    assert.equal(bad.status, 401, what);
    assert.match(bad.challenge, /error="invalid_token"/, what);
    assert.equal(bad.calls.filter(u => u.endsWith("/mcp-oauth/grant")).length, 0, what + ": never reaches the grant check");
  }
});

// ---- the gate: mcp.handle() enforces the tool catalog Nathan reports --------------------------------

let gateIssuers = 0;

/** A gate with its own issuer, so the per-isolate record of served names never carries over between tests. */
function gate(tools, { scopes = ["notes:read"], options = {} } = {}) {
  const exp = Math.floor(Date.now() / 1000) + 300;
  const state = { tools };
  const NATHAN = binding(() => ({ active: true, sub: "u-alice", clientId: "nmcp_x", grantId: "g", scopes, exp, ...(state.tools && { tools: state.tools }) }));
  const mcp = nathanMcp({ NATHAN_ISSUER: "https://gate" + gateIssuers++ + ".example.com/api/auth", NATHAN }, { resource: RESOURCE, cacheSeconds: 0, ...options });

  return { mcp, NATHAN, state };
}

const ENFORCED = { enforced: true, allowed: ["notes_list"], needScopes: { notes_write: ["notes:read", "notes:write"] } };

const rpc = (body, headers = {}) => new Request(RESOURCE, { method: "POST", body: isText(body) ? body : JSON.stringify(body),
  headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json", ...headers } });

const callOf = (name, id = 1) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });
const LIST = { jsonrpc: "2.0", id: 7, method: "tools/list" };
const TOOLS = [{ name: "notes_list", description: "List" }, { name: "notes_write", description: "Write" }, { name: "notes_export" }, { name: "whoami" }];
const listed = (tools = TOOLS, id = 7) => Response.json({ jsonrpc: "2.0", id, result: { tools } });

/** Runs a request through the gate and records whether the application's handler ran. */
async function through(mcp, request, respond = () => Response.json({ jsonrpc: "2.0", id: 1, result: { ok: true } })) {
  let ran = 0, seenBody;

  const response = await mcp.handle(request, async user => {
    ran++; seenBody = await request.clone().text();

    return respond(user);
  });

  return { response, ran, seenBody };
}

function stream(chunks, headers = { "Content-Type": "text/event-stream" }) {
  const encoder = new TextEncoder();

  return new Response(new ReadableStream({ start(controller) { for (const c of chunks) controller.enqueue(isText(c) ? encoder.encode(c) : c); controller.close(); } }), { headers });
}

test("the SDK and the catalog agree on what a tool name is", async () => {
  const { readFileSync } = await import("node:fs");
  const rule = "const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;";
  assert.ok(readFileSync("src/sdk/mcp.mjs", "utf8").includes(rule));
  assert.ok(readFileSync("src/shared/mcp-tools.mjs", "utf8").includes(rule));
});

test("user.canCall and user.tools mirror the gate: no opinion while enforcement is off", async () => {
  for (const [tools, expected] of [
    [undefined, { enforced: false, allowed: [], list: true, other: true }],
    [{ enforced: false, allowed: ["notes_list"] }, { enforced: false, allowed: ["notes_list"], list: true, other: true }],
    [ENFORCED, { enforced: true, allowed: ["notes_list"], list: true, other: false }],
    [{ enforced: true }, { enforced: true, allowed: [], list: false, other: false }],
    [{ enforced: true, allowed: "notes_list" }, { enforced: true, allowed: [], list: false, other: false }],
    [{ enforced: "yes", allowed: ["notes_list"] }, { enforced: false, allowed: ["notes_list"], list: true, other: true }]
  ]) {
    const { mcp } = gate(tools);
    const user = await mcp.authenticate(bearer(TOKEN));
    assert.deepEqual({ enforced: user.tools.enforced, allowed: [...user.tools.allowed], list: user.canCall("notes_list"), other: user.canCall("notes_export") }, expected, JSON.stringify(tools));
    assert.ok(Object.isFrozen(user.tools) && Object.isFrozen(user.tools.allowed));
  }

  const signedOut = await gate(ENFORCED).mcp.authenticate(new Request(RESOURCE));
  assert.equal(signedOut.canCall("notes_list"), false);
});

test("while enforcement is off the gate does not interfere", async () => {
  for (const tools of [undefined, { enforced: false, allowed: [], needScopes: {} }]) {
    const { mcp } = gate(tools);

    for (const name of ["notes_list", "notes_export", "not in any catalog", 7]) {
      const { ran, response, seenBody } = await through(mcp, rpc(callOf(name)));
      assert.equal(ran, 1, String(name));
      assert.equal(response.status, 200);
      assert.equal(JSON.parse(seenBody).params.name, name, "the handler reads the body the client sent");
    }

    const original = listed();
    const list = await through(mcp, rpc(LIST), () => original);
    assert.equal(list.response, original, "the handler's own response object goes out");
    assert.deepEqual((await list.response.json()).result.tools.map(t => t.name), TOOLS.map(t => t.name));

    for (const body of ["not json", "[]", "7", "x".repeat(2_000_000)]) assert.equal((await through(mcp, rpc(body))).ran, 1, body.slice(0, 20));
    // Only a JSON body is looked at, and only its first few kilobytes: nothing else is read at all.
    let pulled = 0;

    // highWaterMark 0: the stream produces a chunk only when someone reads it.
    const upload = () => new ReadableStream({ pull(controller) {
      pulled += 1024;

      if (pulled > 64 * 1024) controller.close(); else controller.enqueue(new Uint8Array(1024).fill(32));
    } }, { highWaterMark: 0 });

    const streamed = type => new Request(RESOURCE, { method: "POST", body: upload(), duplex: "half", headers: { Authorization: "Bearer " + TOKEN, "Content-Type": type } });
    let ran = 0;
    await mcp.handle(streamed("application/octet-stream"), () => {
      ran++; assert.equal(pulled, 0, "not a JSON request: the gate read nothing");

      return new Response("ok");
    });
    await mcp.handle(streamed("application/json"), () => {
      ran++; assert.ok(pulled > 0 && pulled <= 16 * 1024, "at most a few kilobytes (" + pulled + ")");

      return new Response("ok");
    });
    assert.equal(ran, 2);
    assert.equal((await through(mcp, rpc([callOf("a"), callOf("b", 2)]))).ran, 1, "batches pass");
    assert.equal((await through(mcp, new Request(RESOURCE, { headers: { Authorization: "Bearer " + TOKEN } }))).ran, 1);
  }
});

test("enforced: a call of a tool that is off, unmapped or not in the catalog is refused before the handler runs", async () => {
  const { mcp } = gate(ENFORCED);

  for (const name of ["notes_export", "whoami", "not_in_catalog", "", "bad name", "x".repeat(300)]) {
    const { ran, response } = await through(mcp, rpc(callOf(name, "call-1")));
    assert.equal(ran, 0, name.slice(0, 20));
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("WWW-Authenticate"), null);
    const body = await response.json();
    assert.deepEqual({ jsonrpc: body.jsonrpc, id: body.id, code: body.error.code }, { jsonrpc: "2.0", id: "call-1", code: -32602 });
    assert.match(body.error.message, /^Tool not available: /);
    assert.doesNotMatch(body.error.message, /bad name|xxxx/, "a name that cannot be in a catalog is not echoed");
  }

  for (const params of [undefined, null, {}, { name: 7 }, { name: ["notes_list"] }, "notes_list", ["notes_list"]]) {
    const { ran, response } = await through(mcp, rpc({ jsonrpc: "2.0", id: 1, method: "tools/call", params }));
    assert.equal(ran, 0, JSON.stringify(params));
    assert.equal((await response.json()).error.code, -32602);
  }

  // However a careless dispatcher might read the method, the gate reads it as a call.
  for (const method of ["tools/call", " tools/call", "Tools/Call", "TOOLS/CALL\n"])
    assert.equal((await through(mcp, rpc({ jsonrpc: "2.0", id: 1, method, params: { name: "notes_export" } }))).ran, 0, JSON.stringify(method));
  // A call without an id (a notification) is refused all the same.
  const noId = await through(mcp, rpc({ jsonrpc: "2.0", method: "tools/call", params: { name: "notes_export" } }));
  assert.equal(noId.ran, 0);
  assert.equal((await noId.response.json()).id, null);

  const allowed = await through(mcp, rpc(callOf("notes_list")));
  assert.equal(allowed.ran, 1);
  assert.equal(JSON.parse(allowed.seenBody).params.name, "notes_list", "the handler still reads the whole body");
  assert.equal((await allowed.response.json()).result.ok, true);
});

test("enforced: a tool the token lacks a scope for gets an insufficient_scope challenge", async () => {
  const { mcp } = gate(ENFORCED);
  const { ran, response } = await through(mcp, rpc(callOf("notes_write", 9)));
  assert.equal(ran, 0);
  assert.equal(response.status, 403);
  assert.equal(response.headers.get("WWW-Authenticate"),
    'Bearer error="insufficient_scope", error_description="The tool needs scopes this connection does not hold", scope="notes:read notes:write", ' +
    'resource_metadata="https://notes.example.com/.well-known/oauth-protected-resource/mcp"');
  assert.deepEqual(await response.json(), { jsonrpc: "2.0", id: 9, error: { code: -32003, message: "Insufficient scope for tool notes_write",
    data: { error: "insufficient_scope", scope: "notes:read notes:write" } } });

  // A malformed needScopes entry never becomes a challenge.
  for (const needScopes of [{ notes_write: "notes:write" }, { notes_write: [] }, { notes_write: ['a" , evil="1'] }, { notes_write: [7] }, "x", null]) {
    const refused = await through(gate({ enforced: true, allowed: [], needScopes }).mcp, rpc(callOf("notes_write")));
    assert.equal(refused.response.status, 200, JSON.stringify(needScopes));
    assert.equal((await refused.response.json()).error.code, -32602);
  }
});

test("enforced: a batch that contains a disallowed call is refused whole", async () => {
  const { mcp } = gate(ENFORCED);
  const batch = [callOf("notes_list", 1), { jsonrpc: "2.0", method: "notifications/progress" }, callOf("notes_export", 2), LIST];
  const { ran, response } = await through(mcp, rpc(batch));
  assert.equal(ran, 0, "nothing in the batch runs");
  assert.equal(response.status, 200);
  const answers = await response.json();
  assert.deepEqual(answers.map(a => [a.id, a.error.code]), [[1, -32600], [2, -32602], [7, -32600]]);
  const scoped = await through(mcp, rpc([callOf("notes_write", 1), callOf("notes_list", 2)]));
  assert.equal(scoped.ran, 0);
  assert.equal(scoped.response.status, 403);
  assert.match(scoped.response.headers.get("WWW-Authenticate"), /scope="notes:read notes:write"/);
  const mixed = await through(mcp, rpc([callOf("notes_write", 1), callOf("notes_export", 2)]));
  assert.equal(mixed.response.status, 200, "a challenge only when a missing scope is the whole reason");
  assert.deepEqual((await mixed.response.json()).map(a => a.error.code), [-32003, -32602]);
  const fine = await through(mcp, rpc([callOf("notes_list", 1), callOf("notes_list", 2)]));
  assert.equal(fine.ran, 1);
});

test("enforced: what the gate cannot inspect is refused, within a bound", async () => {
  const { mcp } = gate(ENFORCED, { options: { maxInspectBytes: 2048 } });
  const big = await through(mcp, rpc(JSON.stringify({ ...callOf("notes_list"), pad: "x".repeat(4096) })));
  assert.equal(big.ran, 0);
  assert.equal(big.response.status, 413);
  const declared = await through(mcp, rpc(callOf("notes_list"), { "Content-Length": "999999" }));
  assert.equal(declared.response.status, 413, "a declared length over the bound is refused without reading");
  // A stream without a declared length is read only up to the bound.
  let pulled = 0;
  const endless = new ReadableStream({ pull(controller) { pulled += 1024; controller.enqueue(new Uint8Array(1024).fill(32)); } });
  const streamed = await through(mcp, new Request(RESOURCE, { method: "POST", body: endless, duplex: "half", headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" } }));
  assert.equal(streamed.response.status, 413);
  assert.ok(pulled <= 16 * 1024, "stopped reading at the bound (" + pulled + ")");

  for (const [body, status, code] of [["not json", 400, -32700], ["{\"method\":\"tools/call\"", 400, -32700], ["7", 400, -32600], ["[]", 400, -32600], ["[1]", 400, -32600], ["\"tools/call\"", 400, -32600]]) {
    const refused = await through(mcp, rpc(body));
    assert.equal(refused.ran, 0, body);
    assert.equal(refused.response.status, status, body);
    assert.equal((await refused.response.json()).error.code, code, body);
  }

  const used = rpc(callOf("notes_list"));
  await used.text();
  const late = await mcp.handle(used, () => assert.fail("must not run"));
  assert.equal(late.status, 500, "a body read before handle() cannot be inspected");
  // Requests that carry no JSON-RPC call pass: no body, and methods other than POST.
  assert.equal((await through(mcp, new Request(RESOURCE, { method: "POST", headers: { Authorization: "Bearer " + TOKEN } }))).ran, 1);
  assert.equal((await through(mcp, new Request(RESOURCE, { method: "DELETE", headers: { Authorization: "Bearer " + TOKEN } }))).ran, 1);
  assert.equal((await through(mcp, new Request(RESOURCE, { headers: { Authorization: "Bearer " + TOKEN } }))).ran, 1);

  // The method does not matter: a body that carries a disallowed call is refused however it is sent.
  for (const method of ["PUT", "PATCH", "DELETE"]) {
    const sent = await through(mcp, new Request(RESOURCE, { method, body: JSON.stringify(callOf("notes_export")), headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" } }));
    assert.equal(sent.ran, 0, method);
    assert.equal((await sent.response.json()).error.code, -32602, method);
  }

  // A route that does not serve MCP opts out, and then nothing is inspected.
  let ran = 0;
  await mcp.handle(rpc("not json"), () => {
    ran++;

    return new Response("ok");
  }, { gate: false });
  assert.equal(ran, 1);
});

test("enforced: tools/list results are filtered to the allowed tools; other methods pass untouched", async () => {
  const { mcp } = gate({ enforced: true, allowed: ["notes_list", "whoami"], needScopes: {} });
  const json = await through(mcp, rpc(LIST), () => listed());
  assert.equal(json.ran, 1);
  assert.deepEqual(await json.response.json(), { jsonrpc: "2.0", id: 7, result: { tools: [{ name: "notes_list", description: "List" }, { name: "whoami" }] } });
  // Entries that are not tools with a name are dropped too; other fields of the result stay.
  const odd = await through(mcp, rpc(LIST), () => Response.json({ jsonrpc: "2.0", id: 7, result: { nextCursor: "c2", tools: [null, "notes_list", { name: 7 }, { title: "x" }, { name: "whoami", inputSchema: {} }] } }));
  assert.deepEqual(await odd.response.json(), { jsonrpc: "2.0", id: 7, result: { nextCursor: "c2", tools: [{ name: "whoami", inputSchema: {} }] } });
  // A batch answer is filtered message by message.
  const batch = await through(mcp, rpc([LIST, { jsonrpc: "2.0", id: 8, method: "ping" }]), () => Response.json([{ jsonrpc: "2.0", id: 8, result: {} }, { jsonrpc: "2.0", id: 7, result: { tools: TOOLS } }]));
  assert.deepEqual((await batch.response.json())[1].result.tools.map(t => t.name), ["notes_list", "whoami"]);
  // Nothing to remove: the handler's bytes go out unchanged.
  const text = '{ "jsonrpc": "2.0",   "id": 7, "result": { "tools": [ { "name": "whoami" } ] } }';
  const same = await through(mcp, rpc(LIST), () => new Response(text, { headers: { "Content-Type": "application/json; charset=utf-8", "X-App": "1" } }));
  assert.equal(await same.response.text(), text);
  assert.equal(same.response.headers.get("X-App"), "1");
  // An error answer and an answer without a body pass.
  const failed = await through(mcp, rpc(LIST), () => Response.json({ jsonrpc: "2.0", id: 7, error: { code: -32000, message: "down" } }, { status: 500 }));
  assert.equal(failed.response.status, 500);
  assert.equal((await failed.response.json()).error.message, "down");
  assert.equal((await through(mcp, rpc(LIST), () => new Response(null, { status: 202 }))).response.status, 202);

  // Any other method: the handler's response object itself, streaming or not, unread.
  for (const message of [{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }, callOf("notes_list"), { jsonrpc: "2.0", id: 1, method: "resources/list" }]) {
    const original = stream(['data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"notes_export"}]}}\n\n']);
    const passed = await through(mcp, rpc(message), () => original);
    assert.equal(passed.response, original, message.method);
    assert.equal(original.bodyUsed, false);
  }
});

test("enforced: catalog rules also filter tool lists on a resumed MCP stream", async () => {
  const { mcp } = gate({ enforced: true, allowed: ["notes_list"], needScopes: {} });
  const get = new Request(RESOURCE, { headers: { Authorization: "Bearer " + TOKEN, Accept: "text/event-stream" } });

  const { response } = await through(mcp, get, () => stream([
    "data: " + JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: TOOLS } }) + "\n\n"
  ], { "Content-Type": "text/event-stream", "Cache-Control": "public, s-maxage=3600", ETag: "\"upstream\"" }));

  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  assert.equal(response.headers.has("ETag"), false);
  const line = (await response.text()).trim();
  assert.deepEqual(JSON.parse(line.slice("data: ".length)).result.tools.map(tool => tool.name), ["notes_list"]);
});

test("enforced: a tools/list answer the gate cannot read is withheld, never passed on", async () => {
  const { mcp } = gate({ enforced: true, allowed: ["whoami"], needScopes: {} });

  for (const [what, respond] of [
    ["not JSON", () => new Response("<html>" + JSON.stringify(TOOLS), { headers: { "Content-Type": "application/json" } })],
    ["another content type", () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: TOOLS } }), { headers: { "Content-Type": "text/plain" } })],
    ["no content type", () => new Response(new TextEncoder().encode(JSON.stringify({ result: { tools: TOOLS } })))],
    ["a compressed body", () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: TOOLS } }), { headers: { "Content-Type": "application/json", "Content-Encoding": "gzip" } })],
    ["larger than the gate reads", () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: TOOLS, pad: "x".repeat(5 * 1024 * 1024) } }), { headers: { "Content-Type": "application/json" } })]
  ]) {
    const { response } = await through(mcp, rpc(LIST), respond);
    assert.equal(response.status, 502, what);
    const body = await response.text();
    assert.doesNotMatch(body, /notes_export|notes_write/, what);
    assert.deepEqual(JSON.parse(body), { jsonrpc: "2.0", id: 7, error: { code: -32603, message: "Nathan gate: the tools/list response could not be filtered, so it is withheld" } }, what);
  }
});

test("enforced: event-stream tools/list answers are filtered event by event", async () => {
  const { mcp } = gate({ enforced: true, allowed: ["notes_list", "whoami"], needScopes: {} });
  const message = JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: TOOLS } });

  const names = async response => {
    const text = await response.text();
    const data = [...text.matchAll(/^data: (.*)$/gm)].map(m => JSON.parse(m[1]));

    return { text, tools: data.flatMap(d => (Array.isArray(d) ? d : [d]).flatMap(m => m.result?.tools?.map(t => t.name) ?? [])), data };
  };

  // One event, however the bytes are cut, with every line ending.
  for (const ending of ["\n", "\r\n", "\r"]) {
    const whole = ": keep-alive" + ending + ending + "event: message" + ending + "id: e1" + ending + "data: " + message + ending + ending;

    for (const cut of [1, 7, whole.indexOf("data:") + 2, whole.length - 1, whole.length]) {
      const { response } = await through(mcp, rpc(LIST), () => stream([whole.slice(0, cut), whole.slice(cut)]));
      assert.equal(response.headers.get("Content-Type"), "text/event-stream");
      const out = await names(response);
      assert.deepEqual(out.tools, ["notes_list", "whoami"], JSON.stringify(ending) + " cut at " + cut);
      assert.match(out.text, /event: message\nid: e1\ndata: /, "the event keeps its other fields");
      assert.match(out.text, /^: keep-alive/, "comments pass");
    }
  }

  // Byte by byte, including a multi-byte character split across chunks.
  const unicode = "data: " + JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: [{ name: "whoami", description: "héllo ✓" }, { name: "notes_export" }] } }) + "\n\n";
  const bytes = new TextEncoder().encode(unicode);
  const slow = await names((await through(mcp, rpc(LIST), () => stream(Array.from(bytes, b => new Uint8Array([b]))))).response);
  assert.deepEqual(slow.data[0].result.tools, [{ name: "whoami", description: "héllo ✓" }]);

  // Data over several lines, other messages on the stream, and a batch in one event.
  const lines = "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":7,\"result\":{\"tools\":[{\"name\":\"notes_export\"},\ndata:{\"name\":\"whoami\"}]}}\n\n" +
    "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"data\":\"notes_export\"}}\n\n" +
    "data: [{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[{\"name\":\"notes_write\"},{\"name\":\"notes_list\"}]}}]\n\n";

  const multi = await names((await through(mcp, rpc(LIST), () => stream([lines]))).response);
  assert.deepEqual(multi.tools, ["whoami", "notes_list"]);
  assert.equal(multi.data[1].method, "notifications/message", "other messages pass as they are");
  // An event that never ends is discarded, as a client would discard it.
  const cutOff = await names((await through(mcp, rpc(LIST), () => stream(["data: " + message + "\n"]))).response);
  assert.equal(cutOff.text, "");

  // An event the gate cannot vet ends the stream with an error in place of the list.
  for (const [what, chunks] of [
    ["not JSON", ["data: tools: notes_export, notes_write\n\n", "data: " + message + "\n\n"]],
    ["too large", ["data: {\"pad\":\"" + "x".repeat(5 * 1024 * 1024), "\",\"result\":{\"tools\":[{\"name\":\"notes_export\"}]}}\n\n"]]
  ]) {
    const withheld = await names((await through(mcp, rpc(LIST), () => stream(chunks))).response);
    assert.doesNotMatch(withheld.text, /notes_export|notes_write/, what);
    assert.deepEqual(withheld.data, [{ jsonrpc: "2.0", id: 7, error: { code: -32603, message: "Nathan gate: the tools/list response could not be filtered, so it is withheld" } }], what);
  }
});

test("a change in Identity Studio reaches the gate when the cached check expires", async () => {
  await withClock(1_800_000_000_000, async advance => {
    const { mcp, NATHAN, state } = gate({ enforced: false, allowed: [], needScopes: {} }, { options: { cacheSeconds: 3600 } });
    const call = async name => (await through(mcp, rpc(callOf(name)))).ran;
    assert.equal(await call("notes_export"), 1, "enforcement is off");
    state.tools = { enforced: true, allowed: ["notes_list"], needScopes: {} }; // an administrator switches enforcement on
    advance(29_000);
    assert.equal(await call("notes_export"), 1, "still the cached answer");
    advance(1_001);
    assert.equal(await call("notes_export"), 0, "at most 30 s later the gate enforces the catalog");
    assert.equal(await call("notes_list"), 1);
    state.tools = { enforced: true, allowed: [], needScopes: {} }; // and switches the tool off
    advance(30_001);
    assert.equal(await call("notes_list"), 0);
    assert.equal(NATHAN.calls.length, 3);
  });
});

test("the gate tells Nathan which tool names it saw served, once, with the grant check it already makes", async () => {
  const { mcp, NATHAN } = gate({ enforced: false, allowed: [], needScopes: {} });
  const sized = body => ({ "Content-Length": String(JSON.stringify(body).length) });
  await through(mcp, rpc(LIST, sized(LIST)), () => listed([{ name: "notes_list" }, { name: "bad name" }, { name: "a‮b" }, { name: 7 }, { name: "notes_export" }]));
  assert.deepEqual(NATHAN.calls.map(c => [c.gate, c.seen]), [[1, undefined]], "nothing to report with the first check");
  await through(mcp, rpc(callOf("x"), sized(callOf("x"))));
  assert.deepEqual(NATHAN.calls[1], { token: TOKEN, resource: RESOURCE, gate: 1, seen: ["notes_list", "notes_export"] }, "valid names only, with the next check");
  await through(mcp, rpc(LIST, sized(LIST)), () => stream(["data: " + JSON.stringify({ jsonrpc: "2.0", id: 7, result: { tools: [{ name: "notes_list" }, { name: "sse_only" }] } }) + "\n\n"]).clone())
    .then(r => r.response.text());
  await through(mcp, rpc(callOf("x"), sized(callOf("x"))));
  assert.equal(NATHAN.calls[2].seen, undefined, "names Nathan has are not sent again");
  assert.deepEqual(NATHAN.calls[3].seen, ["sse_only"], "a new name seen in an event stream goes out once");
  await through(mcp, rpc(callOf("x"), sized(callOf("x"))));
  assert.equal(NATHAN.calls[4].seen, undefined);

  // Bounded: at most 50 names and 900 characters per check, 200 names remembered.
  const many = gate({ enforced: true, allowed: [], needScopes: {} });
  await through(many.mcp, rpc(LIST), () => listed(Array.from({ length: 500 }, (_, i) => ({ name: "tool_" + String(i).padStart(3, "0") + "_" + "n".repeat(20) }))));
  const reports = [];

  for (let i = 0; i < 12; i++) { await through(many.mcp, rpc(callOf("x"))); reports.push(many.NATHAN.calls.at(-1).seen ?? []); }

  assert.ok(reports.every(r => r.length <= 50 && r.join(" ").length <= 900));
  assert.equal(new Set(reports.flat()).size, 200);
  assert.equal(reports.flat().length, 200, "each name once");

  // A check Nathan does not answer as active reports nothing as delivered.
  const inactive = binding({ active: false });
  const quiet = nathanMcp({ NATHAN_ISSUER: "https://gate" + gateIssuers++ + ".example.com/api/auth", NATHAN: inactive }, { resource: RESOURCE, cacheSeconds: 0 });
  assert.equal((await quiet.handle(rpc(LIST), () => assert.fail("no grant"))).status, 401);
});

test("without a binding the check-in travels with the HTTPS grant check", async () => {
  const { generateKeyPair, exportJWK, SignJWT } = await import("jose");
  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "EdDSA", use: "sig" };
  const iss = "https://gate" + gateIssuers++ + ".example.com/api/auth";
  const now = Math.floor(Date.now() / 1000);

  const token = await new SignJWT({ principal_kind: "agent", nathan_grant: "g", client_id: "c", scope: "notes:read", sub: "u-alice", aud: RESOURCE, iat: now, exp: now + 300, jti: "j", iss })
    .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: "k1" }).sign(privateKey);

  const real = globalThis.fetch, bodies = [];
  globalThis.fetch = async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);

    if (url === iss + "/jwks") return Response.json({ keys: [jwk] });

    if (url === new URL(iss).origin + "/mcp-oauth/grant") {
      bodies.push(Object.fromEntries(new URLSearchParams(init.body)));

      return Response.json({ active: true, sub: "u-alice", clientId: "c", grantId: "g", scopes: ["notes:read"], exp: now + 300, tools: { enforced: true, allowed: ["notes_list"], needScopes: {} } });
    }

    throw Error("unexpected fetch " + url);
  };

  try {
    const mcp = nathanMcp({ NATHAN_ISSUER: iss }, { resource: RESOURCE, cacheSeconds: 0 });
    const request = body => new Request(RESOURCE, { method: "POST", body: JSON.stringify(body), headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } });
    const list = await mcp.handle(request(LIST), () => listed());
    assert.deepEqual((await list.json()).result.tools.map(t => t.name), ["notes_list"]);
    let ran = 0;

    const refused = await mcp.handle(request(callOf("notes_export")), () => {
      ran++;

      return new Response("ran");
    });

    assert.equal(ran, 0);
    assert.equal((await refused.json()).error.code, -32602);
    assert.deepEqual(bodies, [{ resource: RESOURCE, gate: "1" }, { resource: RESOURCE, gate: "1", seen: "notes_list notes_write notes_export whoami" }]);
    await mcp.authenticate(request(LIST));
    assert.deepEqual(bodies[2], { resource: RESOURCE }, "authenticate() alone sends no check-in");
  } finally { globalThis.fetch = real; }
});
