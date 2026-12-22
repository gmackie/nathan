/**
 * NATH-68 in workerd: a standard MCP client (the official TypeScript SDK, as T3 Code uses it) adds
 * Nathan's admin MCP server with a pre-registered public client ID and OAuth.
 *
 * - The owner registers the client over the admin MCP itself (nathan_client_register, purpose
 *   admin-mcp) and enables it in Identity Studio; MCP cannot enable it.
 * - The SDK follows the 401 challenge to protected-resource and authorization-server metadata, sends
 *   the RFC 8707 resource, and gets a /mcp token after the owner sees the (always forced) consent screen.
 * - The SDK then speaks standard Streamable HTTP: initialize, notifications/initialized, tools/list
 *   and tools/call. Refresh tokens work and stay bound to the /mcp audience.
 * - The raw protocol checks: version negotiation, 202 notifications, the version header, ping, GET 405,
 *   and the 2026-07-28 dialect still working beside it.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { authWorker, randomKey, enrollAdmin, insertSession, nathanUserToken, studioPost } from "./helpers.mjs";
import { signedOAuthQuery } from "../../src/auth/oauth-query.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";

const HOST = "id.example.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const RESOURCE = ORIGIN + "/mcp";
const SECRET = randomKey() + randomKey();
const T3_DESKTOP = "http://127.0.0.1:3773/oauth/mcp-client/callback";
const T3_RELAY = "https://desk.t3coderelay.example/oauth/mcp-client/callback";

let mf, db, admin, ownerToken, t3ClientId;
after(() => mf?.dispose());
const fetchIt = (url, init = {}) => mf.dispatchFetch(url, { redirect: "manual", ...init });

/** The owner (signed-in, stepped-up administrator) opens an authorization URL and accepts consent. */
async function ownerConsents(authorizationUrl, clientId) {
  let hop = await fetchIt(authorizationUrl, { headers: { Cookie: admin.cookie } });
  let next = new URL(hop.headers.get("Location") ?? "", ORIGIN);
  if (hop.status === 302 && next.pathname === "/api/auth/oauth2/authorize") {
    assert.equal(next.searchParams.get("prompt"), "consent", "admin MCP clients always get prompt=consent");
    hop = await fetchIt(next.href, { headers: { Cookie: admin.cookie } });
  }
  const consent = new URL(hop.headers.get("Location") ?? (await hop.json()).url, ORIGIN);
  assert.equal(consent.origin + consent.pathname, ORIGIN + "/consent", "the consent screen is never skipped");
  assert.equal(consent.searchParams.get("client_id"), clientId);
  await (await fetchIt(consent.href, { headers: { Cookie: admin.cookie } })).text();
  const accepted = await fetchIt(ISSUER + "/oauth2/consent", { method: "POST",
    headers: { Cookie: admin.cookie, Origin: ORIGIN, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ accept: true, oauth_query: signedOAuthQuery(consent.search) }) });
  assert.equal(accepted.status, 200, await accepted.clone().text());
  return new URL((await accepted.json()).url);
}

/** A /mcp token for the owner through the first-party nathan-mcp client (how the owner bootstraps). */
async function firstPartyToken(resource = RESOURCE) {
  const verifier = randomKey() + randomKey(), redirectUri = "http://127.0.0.1:41999/callback";
  const query = new URLSearchParams({ response_type: "code", client_id: "nathan-mcp", redirect_uri: redirectUri, scope: "openid nathan:admin",
    state: randomKey(), code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource });
  const callback = await ownerConsents(ISSUER + "/oauth2/authorize?" + query, "nathan-mcp");
  const response = await fetchIt(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: callback.searchParams.get("code"), redirect_uri: redirectUri,
      client_id: "nathan-mcp", code_verifier: verifier, resource }).toString() });
  const body = await response.json();
  assert.equal(response.status, 200, JSON.stringify(body));
  return body.access_token;
}

let rpc = 0;
/** One standard (2025-06-18 / 2025-11-25) MCP POST. */
function standard(message, { token = ownerToken, version = "2025-11-25", headers = {} } = {}) {
  return fetchIt(RESOURCE, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", ...message }),
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
      ...(token ? { Authorization: "Bearer " + token } : {}), ...(version ? { "MCP-Protocol-Version": version } : {}), ...headers } });
}
async function standardCall(name, args, options) {
  const response = await standard({ id: ++rpc, method: "tools/call", params: { name, arguments: args } }, options);
  assert.equal(response.status, 200);
  const { result } = await response.json();
  return { isError: result.isError === true, text: result.content[0].text };
}

before(async () => {
  mf = await authWorker(HOST, { NATHAN_MCP_WRITE_ENABLED: "true", BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, SECRET);
  ownerToken = await firstPartyToken();
});

test("an unauthenticated standard client is challenged and can discover both metadata documents", async () => {
  const challenge = await standard({ id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "t3", version: "1" } } },
    { token: null, version: null });
  assert.equal(challenge.status, 401);
  assert.equal(challenge.headers.get("WWW-Authenticate"),
    'Bearer resource_metadata="https://id.example.test/.well-known/oauth-protected-resource", scope="nathan:read nathan:admin offline_access"');
  // Notifications are authenticated like everything else.
  assert.equal((await standard({ method: "notifications/initialized" }, { token: null })).status, 401);
  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    const prm = await (await fetchIt(ORIGIN + path)).json();
    assert.equal(prm.resource, RESOURCE);
    assert.deepEqual(prm.authorization_servers, [ISSUER]);
    assert.deepEqual(prm.scopes_supported, ["nathan:read", "nathan:admin", "offline_access"]);
  }
  const as = await (await fetchIt(ORIGIN + "/.well-known/oauth-authorization-server/api/auth")).json();
  assert.equal(as.issuer, ISSUER);
  assert.ok(as.code_challenge_methods_supported.includes("S256"));
  assert.ok(!as.registration_endpoint, "no dynamic client registration");
});

test("initialize negotiates the version; notifications get 202; later messages need a supported version header", async () => {
  for (const [asked, answered] of [["2025-06-18", "2025-06-18"], ["2025-11-25", "2025-11-25"], ["2024-11-05", "2025-11-25"], ["2099-01-01", "2025-11-25"]]) {
    const response = await standard({ id: ++rpc, method: "initialize", params: { protocolVersion: asked, capabilities: {}, clientInfo: { name: "t3", version: "1" } } },
      { version: null });
    assert.equal(response.status, 200);
    const { result } = await response.json();
    assert.equal(result.protocolVersion, answered, asked);
    assert.deepEqual(result.capabilities, {
      tools: { listChanged: false },
      resources: { listChanged: false, subscribe: false },
      prompts: { listChanged: false },
      completions: {}
    });
    assert.equal(result.serverInfo.name, "io.github.gmackie/nathan");
    assert.equal(response.headers.get("Mcp-Session-Id"), null, "stateless: no session");
  }
  const initialized = await standard({ method: "notifications/initialized" }, { version: "2025-06-18" });
  assert.equal(initialized.status, 202);
  assert.equal(await initialized.text(), "");
  assert.equal((await standard({ method: "notifications/cancelled", params: { requestId: 1 } })).status, 202);
  const ping = await standard({ id: ++rpc, method: "ping" });
  assert.deepEqual((await ping.json()).result, {});
  for (const version of [null, "2025-03-26", "2024-11-05", "bogus"]) {
    const response = await standard({ id: ++rpc, method: "tools/list" }, { version });
    assert.equal(response.status, 400, "version header " + version);
  }
  for (const version of ["2025-06-18", "2025-11-25"]) {
    const listed = await standard({ id: ++rpc, method: "tools/list" }, { version });
    assert.equal(listed.status, 200);
    const names = (await listed.json()).result.tools.map(t => t.name);
    assert.ok(names.includes("nathan_status") && names.includes("nathan_client_register"), version);
  }
  const unknown = await (await standard({ id: ++rpc, method: "tools/call", params: { name: "nope", arguments: {} } })).json();
  assert.equal(unknown.error.code, -32602);
  const method = await (await standard({ id: ++rpc, method: "subscriptions/listen" })).json();
  assert.equal(method.error.code, -32601);
  assert.equal((await standard([{ id: 1, method: "ping" }])).status, 400, "no JSON-RPC batches");
  assert.equal((await fetchIt(RESOURCE, { method: "GET", headers: { Authorization: "Bearer " + ownerToken } })).status, 405);
  assert.equal((await standard({ id: ++rpc, method: "ping" }, { headers: { Origin: "https://evil.example" } })).status, 403);
  // The 2026-07-28 dialect still answers server/discover.
  const discover = await fetchIt(RESOURCE, { method: "POST", headers: { Authorization: "Bearer " + ownerToken, "Content-Type": "application/json",
    "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "server/discover" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: {
      "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } }) });
  assert.ok((await discover.json()).result.supportedVersions.includes(MCP_VERSION));
});

test("the dedicated admin MCP uses its own resource metadata, consent and token audience", async () => {
  const endpoint = ORIGIN + "/admin/mcp";
  const metadata = await fetchIt(ORIGIN + "/.well-known/oauth-protected-resource/admin/mcp");
  assert.deepEqual((await metadata.json()).resource, endpoint);

  const request = token => fetchIt(endpoint, { method: "POST", headers: {
    "Content-Type": "application/json", Authorization: "Bearer " + token, "MCP-Protocol-Version": "2025-11-25"
  }, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpc, method: "tools/list" }) });

  assert.equal((await request(ownerToken)).status, 401);
  const token = await firstPartyToken(endpoint);
  const response = await request(token);
  assert.equal(response.status, 200);
  assert.ok((await response.json()).result.tools.some(tool => tool.name === "nathan_users_list"));
  assert.equal((await standard({ id: ++rpc, method: "tools/list" }, { token })).status, 401);
});

test("an opt-in issuer lets a signed-in member consent to member tools on the same endpoint", async t => {
  const host = "by-role.example.test", origin = "https://" + host;
  const role = await authWorker(host, { NATHAN_MCP_BY_ROLE_ENABLED: "true", BETTER_AUTH_SECRET: SECRET });
  t.after(() => role.dispose());
  const db = await role.getD1Database("DB");
  const admin = await enrollAdmin(db, SECRET);
  await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,0,0)')
    .bind("person-1", "Member", "person@example.test").run();
  const member = await insertSession(db, SECRET, "person-1");
  const resource = origin + "/mcp", iss = origin + "/api/auth";
  const fetcher = { fetch: (url, init) => role.dispatchFetch(url, init) };

  const authorize = (cookie, scope) => nathanUserToken(fetcher, {
    issuer: iss, cookie, clientId: "nathan-mcp", redirectUri: "http://127.0.0.1:41999/callback", scope, resource
  });

  const request = (token, method = "tools/list", params = {}) => fetcher.fetch(resource, { method: "POST", headers: {
    "Content-Type": "application/json", Authorization: "Bearer " + token, "MCP-Protocol-Version": "2025-11-25"
  }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });

  const memberToken = await authorize(member.cookie, "openid nathan:member");
  const listed = await (await request(memberToken)).json();
  assert.ok(listed.result.tools.some(tool => tool.name === "nathan_my_groups"));
  assert.equal(listed.result.tools.some(tool => tool.name === "nathan_users_list"), false);
  const groupScope = "openid nathan:member nathan:groups.manage";
  await assert.rejects(authorize(member.cookie, groupScope), /did not issue an authorization code/);
  await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,'person-1','passkey')").bind(member.id).run();
  assert.ok(await authorize(member.cookie, groupScope));
  const adminToken = await authorize(admin.cookie, "openid nathan:read nathan:member");
  assert.ok((await (await request(adminToken)).json()).result.tools.some(tool => tool.name === "nathan_users_list"));
  await db.prepare('DELETE FROM "session" WHERE id=?').bind(member.id).run();
  assert.equal((await request(memberToken)).status, 401);
});

test("the owner registers T3 as an admin MCP client; it starts disabled and only a person can enable it", async () => {
  const args = { app: "t3", stage: "desktop", name: "T3 Code", purpose: "admin-mcp", redirectUris: [T3_DESKTOP, T3_RELAY] };
  const wrongConfirm = await standardCall("nathan_client_register", { ...args, confirm: "CONFIRM REGISTER t3/desktop" });
  assert.ok(wrongConfirm.isError, "the admin MCP purpose has its own confirm string");
  for (const redirectUris of [["http://127.0.0.1:3773/"], ["http://localhost:3773/oauth/mcp-client/callback"], ["http://127.0.0.1:3773/cb?x=1"], ["https://*.t3coderelay.example/cb"]]) {
    const refused = await standardCall("nathan_client_register", { ...args, redirectUris, confirm: "CONFIRM REGISTER ADMIN MCP t3/desktop" });
    assert.ok(refused.isError, "refused " + redirectUris);
  }
  const created = await standardCall("nathan_client_register", { ...args, confirm: "CONFIRM REGISTER ADMIN MCP t3/desktop" });
  assert.ok(!created.isError, created.text);
  const value = JSON.parse(created.text);
  assert.equal(value.created, true);
  assert.equal(value.disabled, true);
  assert.equal(value.resource, RESOURCE);
  t3ClientId = value.clientId;
  const row = await db.prepare('SELECT "clientSecret","tokenEndpointAuthMethod","requirePKCE","skipConsent","disabled","applicationType","redirectUris","grantTypes" FROM "oauthClient" WHERE "clientId"=?')
    .bind(t3ClientId).first();
  assert.deepEqual({ ...row }, { clientSecret: null, tokenEndpointAuthMethod: "none", requirePKCE: 1, skipConsent: 0, disabled: 1,
    applicationType: "native", redirectUris: JSON.stringify([T3_DESKTOP, T3_RELAY]), grantTypes: JSON.stringify(["authorization_code", "refresh_token"]) });
  const link = await db.prepare('SELECT "resourceId" FROM "oauthClientResource" WHERE "clientId"=?').bind(t3ClientId).all();
  assert.deepEqual(link.results.map(r => r.resourceId).sort(), [ORIGIN + "/admin/mcp", RESOURCE]);

  const viaMcp = await standardCall("nathan_client_set_disabled", { clientId: t3ClientId, disabled: false, confirm: "CONFIRM ENABLE " + t3ClientId });
  // NATH-68 owner decision: MCP only gets a passkey approval link (tests/runtime/client-approval.test.mjs).
  assert.ok(!viaMcp.isError && JSON.parse(viaMcp.text).approvalRequired === true, "MCP cannot enable an admin MCP client");
  assert.equal((await db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').bind(t3ClientId).first()).disabled, 1);
  const enabled = await studioPost({ fetch: (u, i) => mf.dispatchFetch(u, i) }, ORIGIN, "/studio/api/clients/status", { clientId: t3ClientId, disabled: false }, admin.cookie);
  assert.equal(enabled.status, 200, await enabled.clone().text());
  // Its redirect URIs stay manageable over MCP (the /mcp link is expected for this purpose).
  const same = await standardCall("nathan_client_update_redirects", { clientId: t3ClientId, redirectUris: [T3_DESKTOP, T3_RELAY], confirm: "CONFIRM REDIRECTS " + t3ClientId });
  assert.ok(!same.isError, same.text);
  // That change hit a live client, so it is disabled again and Studio enables it again.
  const again = await studioPost({ fetch: (u, i) => mf.dispatchFetch(u, i) }, ORIGIN, "/studio/api/clients/status", { clientId: t3ClientId, disabled: false }, admin.cookie);
  assert.equal(again.status, 200);
  // Review B1: once enabled, MCP alone can't disable it, point it at another redirect and enable it again.
  const off = await standardCall("nathan_client_set_disabled", { clientId: t3ClientId, disabled: true, confirm: "CONFIRM DISABLE " + t3ClientId });
  assert.ok(!off.isError, off.text);
  const moved = await standardCall("nathan_client_update_redirects", { clientId: t3ClientId, redirectUris: ["http://127.0.0.1:4999/attacker/cb"], confirm: "CONFIRM REDIRECTS " + t3ClientId });
  assert.ok(!moved.isError, moved.text);
  const back = await standardCall("nathan_client_set_disabled", { clientId: t3ClientId, disabled: false, confirm: "CONFIRM ENABLE " + t3ClientId });
  assert.ok(!back.isError && JSON.parse(back.text).approvalRequired === true, "MCP cannot re-enable an admin MCP client");
  assert.equal((await db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').bind(t3ClientId).first()).disabled, 1);
  // Restore it for the sign-in test (Studio, a person).
  const restore = await standardCall("nathan_client_update_redirects", { clientId: t3ClientId, redirectUris: [T3_DESKTOP, T3_RELAY], confirm: "CONFIRM REDIRECTS " + t3ClientId });
  assert.ok(!restore.isError, restore.text);
  const reenabled = await studioPost({ fetch: (u, i) => mf.dispatchFetch(u, i) }, ORIGIN, "/studio/api/clients/status", { clientId: t3ClientId, disabled: false }, admin.cookie);
  assert.equal(reenabled.status, 200);
});

test("the MCP SDK signs in with the pre-registered client, sends the resource, and lists and calls tools", async () => {
  assert.ok(t3ClientId, "registered by the previous test");
  const provider = {
    redirectUrl: T3_DESKTOP,
    clientMetadata: { client_name: "T3 Code", redirect_uris: [T3_DESKTOP], grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
      token_endpoint_auth_method: "none", scope: "nathan:read nathan:admin offline_access" },
    clientInformation() { return { client_id: t3ClientId }; },
    saveClientInformation() { throw Error("the SDK must not register a client"); },
    tokens() { return this.saved; }, saveTokens(t) { this.saved = t; },
    redirectToAuthorization(url) { this.authorizationUrl = url; },
    saveCodeVerifier(v) { this.verifier = v; }, codeVerifier() { return this.verifier; }
  };
  const route = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.host !== HOST) throw Error("unexpected fetch " + url.href);
    if (input instanceof Request) return mf.dispatchFetch(url.href, { method: input.method, headers: input.headers, body: input.method === "GET" ? undefined : await input.text(), redirect: "manual" });
    return mf.dispatchFetch(url.href, { ...init, body: init.body === undefined ? undefined : String(init.body), redirect: "manual" });
  };
  const transport = () => new StreamableHTTPClientTransport(new URL(RESOURCE), { authProvider: provider, fetch: route });

  const first = transport();
  await assert.rejects(new Client({ name: "t3-code", version: "1.0.0" }).connect(first), UnauthorizedError);
  const authorization = new URL(provider.authorizationUrl);
  assert.equal(authorization.origin + authorization.pathname, ISSUER + "/oauth2/authorize");
  assert.equal(authorization.searchParams.get("client_id"), t3ClientId);
  assert.equal(authorization.searchParams.get("resource"), RESOURCE, "RFC 8707 resource");
  assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
  // The SDK asks for the challenge's scopes (SEP-835), which name everything /mcp accepts.
  assert.deepEqual(authorization.searchParams.get("scope").split(" ").sort(), ["nathan:admin", "nathan:read", "offline_access"]);

  const callback = await ownerConsents(authorization.href, t3ClientId);
  assert.equal(callback.origin + callback.pathname, "http://127.0.0.1:3773/oauth/mcp-client/callback");
  assert.equal(callback.searchParams.get("state"), authorization.searchParams.get("state"));
  await first.finishAuth(callback.searchParams.get("code"));
  assert.ok(provider.saved.access_token && provider.saved.refresh_token, "access and refresh tokens");
  const claims = JSON.parse(Buffer.from(provider.saved.access_token.split(".")[1], "base64url"));
  assert.equal(claims.aud, RESOURCE);
  assert.equal(claims.azp ?? claims.client_id, t3ClientId);
  assert.equal(claims.iss, ISSUER);

  const client = new Client({ name: "t3-code", version: "1.0.0" });
  await client.connect(transport());
  assert.equal(client.getServerVersion().name, "io.github.gmackie/nathan");
  const names = (await client.listTools()).tools.map(t => t.name);
  assert.ok(names.includes("nathan_status") && names.includes("nathan_client_register"), "read and (enabled, stepped-up) write tools");
  const status = await client.callTool({ name: "nathan_status", arguments: {} });
  assert.equal(JSON.parse(status.content[0].text).resource, RESOURCE);
  const denied = await client.callTool({ name: "nathan_client_set_disabled", arguments: { clientId: t3ClientId, disabled: true, confirm: "nope" } });
  assert.equal(denied.isError, true, "writes still need their confirm string");
  await client.close();

  // A refresh (with the resource, as the SDK sends it) gives a new /mcp token that works.
  const refreshed = await fetchIt(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: provider.saved.refresh_token, client_id: t3ClientId, resource: RESOURCE }).toString() });
  const body = await refreshed.json();
  assert.equal(refreshed.status, 200, JSON.stringify(body));
  assert.equal(JSON.parse(Buffer.from(body.access_token.split(".")[1], "base64url")).aud, RESOURCE);
  assert.ok(body.refresh_token && body.refresh_token !== provider.saved.refresh_token, "rotated");
  const ping = await standard({ id: ++rpc, method: "ping" }, { token: body.access_token });
  assert.equal(ping.status, 200);
});

test("the T3 client never skips consent, refuses prompt=none and POST, and keeps exact redirects", async () => {
  const verifier = randomKey() + randomKey();
  const query = (over = {}) => new URLSearchParams({ response_type: "code", client_id: t3ClientId, redirect_uri: T3_DESKTOP, scope: "nathan:read offline_access",
    state: randomKey(), code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource: RESOURCE, ...over });
  // Consent was given in the previous test; it is still shown again.
  const callback = await ownerConsents(ISSUER + "/oauth2/authorize?" + query(), t3ClientId);
  assert.ok(callback.searchParams.get("code"));
  const none = await fetchIt(ISSUER + "/oauth2/authorize?" + query({ prompt: "none" }), { headers: { Cookie: admin.cookie } });
  assert.equal(none.status, 400);
  const post = await fetchIt(ISSUER + "/oauth2/authorize", { method: "POST", headers: { Cookie: admin.cookie, "Content-Type": "application/x-www-form-urlencoded" },
    body: query().toString() });
  assert.equal(post.status, 400);
  // Better Auth lets a loopback port vary, never the path or host.
  for (const bad of ["http://127.0.0.1:3773/oauth/mcp-client/other", "http://localhost:3773/oauth/mcp-client/callback", "https://evil.t3coderelay.example/oauth/mcp-client/callback"]) {
    const hop = await fetchIt(ISSUER + "/oauth2/authorize?" + query({ redirect_uri: bad, prompt: "consent" }), { headers: { Cookie: admin.cookie } });
    const location = hop.headers.get("Location") ?? "";
    assert.ok(!location.startsWith(bad) && !/[?&]code=/.test(location), "no code for " + bad);
  }
  // Without the resource, the token is not a /mcp token and /mcp refuses it.
  const noResource = new URLSearchParams(query());
  noResource.delete("resource");
  const plain = await ownerConsents(ISSUER + "/oauth2/authorize?" + noResource, t3ClientId);
  const token = await (await fetchIt(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: plain.searchParams.get("code"), redirect_uri: T3_DESKTOP, client_id: t3ClientId, code_verifier: verifier }).toString() })).json();
  if (token.access_token) assert.equal((await standard({ id: ++rpc, method: "ping" }, { token: token.access_token })).status, 401);
});

if (process.env.T3_SERVER_DIR) test("T3 Code OAuth and client pool initialize with only nathan:admin on the dedicated resource", async () => {
  const { t3Grant } = await import("./fixtures/t3.mjs");

  const route = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    assert.equal(url.origin,ORIGIN);

    return fetchIt(url.href, { ...init, body: init.body === undefined ? undefined : String(init.body) });
  };

  await t3Grant({ issuer: ISSUER, clientId: t3ClientId, consent: ownerConsents, route });
});
