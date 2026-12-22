/**
 * IAM suite, Phase 3 in workerd: the client lifecycle against the built identity Worker and Better
 * Auth's real authorization, consent, token and UserInfo endpoints.
 *
 * Proves what the node:sqlite unit tests (tests/client-lifecycle.test.mjs) can only stand in for:
 * Better Auth's token endpoint refuses the old secret after a rotation and takes the new one; its
 * authorization endpoint refuses the old redirect URI after a change; consents are gone and refresh
 * tokens dead; a deleted client's tokens stop working; clients of every origin, made through the
 * real endpoints that make them, refuse what the matrix refuses; the hosted sign-in and consent
 * pages take a client's stored appearance from a signed authorization only; and no secret reaches
 * an audit row, an error body or a read.
 */
import { isText } from "../../src/shared/security.mjs";
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authWorker, randomKey, enrollAdmin, insertSession, studioPost, nathanUserToken, nathanClientToken } from "./helpers.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";
import { API_SCOPE } from "../../src/shared/token-claims.mjs";
import { makeKey } from "../../scripts/lib/client-command.mjs";

const HOST = "login.realm.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const V1 = "/studio/api/v1";
const SECRET = randomKey() + randomKey();
const AUDIENCE = "https://api.billing.example.org";

let mf, db, worker, admin, member;

/** Every client secret this file was ever shown, and every refusal and read body it received. */
const secrets = [], bodies = [];

after(() => mf?.dispose());

before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET, NATHAN_REALM_APEX: "realm.test", NATHAN_MCP_WRITE_ENABLED: "true" });
  db = await mf.getD1Database("DB");
  worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
  admin = await enrollAdmin(db, SECRET);
  const at = new Date().toISOString();
  await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'u-alice\',\'Alice\',\'alice@example.test\',1,?,?,\'user\')').bind(at, at).run();
  member = await insertSession(db, SECRET, "u-alice");
  await db.prepare("INSERT INTO nathan_domain_realms(apex,issuer_hostname,account_id,zone_id,registered_by) VALUES ('realm.test',?,'account','zone','installer')").bind(HOST).run();
});

// ---- Helpers -------------------------------------------------------------------------------------

async function post(path, body, cookie = admin.cookie) {
  const response = await studioPost(worker, ORIGIN, V1 + path, body, cookie);
  const text = await response.text();
  const json = JSON.parse(text);

  if (!json.ok) bodies.push(text);

  for (const key of ["client_secret"]) if (isText(json.data?.[key])) secrets.push(json.data[key]);

  return { status: response.status, text, data: json.data, error: json.error };
}

async function get(path, cookie = admin.cookie) {
  const response = await mf.dispatchFetch(ORIGIN + V1 + path, { headers: { Cookie: cookie } });
  const text = await response.text();
  bodies.push(text);
  const json = JSON.parse(text);

  return { status: response.status, text, data: json.data, error: json.error };
}

async function created(response, what) {
  assert.equal(response.status, 200, what + ": " + response.text);

  return response.data;
}

const row = clientId => db.prepare('SELECT * FROM "oauthClient" WHERE "clientId"=?').bind(clientId).first();
const count = async (table, clientId) => (await db.prepare('SELECT count(*) AS n FROM "' + table + '" WHERE "clientId"=?').bind(clientId).first()).n;
const basic = (clientId, secret) => "Basic " + btoa(clientId + ":" + secret);

/** Authorization codes Better Auth has issued for a client and not yet redeemed (rows in its verification table). */
const pendingCodes = async clientId => (await db.prepare('SELECT count(*) AS n FROM "verification" WHERE json_valid("value") ' +
  "AND json_extract(\"value\",'$.type')='authorization_code' AND json_extract(\"value\",'$.query.client_id')=?").bind(clientId).first()).n;

/** Starts an authorization as a signed-in person; returns where Better Auth sends the browser (or null) and the PKCE verifier. */
async function authorize(clientId, redirectUri, { cookie = member.cookie, scope = "openid email offline_access", resource } = {}) {
  const verifier = randomKey() + randomKey();

  const query = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope, state: randomKey(), nonce: randomKey(),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", ...(resource && { resource }) });

  const response = await mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + query, { redirect: "manual", headers: cookie ? { Cookie: cookie } : {} });

  return { status: response.status, verifier, location: await destination(response) };
}

/** Where a response sends the browser: its Location, or the `url` of Better Auth's JSON answer to a fetch. */
async function destination(response) {
  let location = response.headers.get("Location");

  if (!location && response.status === 200) location = (await response.json().catch(() => ({}))).url ?? null;

  return location ? new URL(location, ORIGIN) : null;
}

/** Follows the authorization to a code, accepting consent when Better Auth asks for it. `consented` says whether it asked. */
async function code(clientId, redirectUri, options = {}) {
  const started = await authorize(clientId, redirectUri, options);
  let next = started.location, consented = false;

  if (next?.pathname === "/consent") {
    consented = true;
    await (await worker.fetch(next.href, { headers: { Cookie: options.cookie ?? member.cookie } })).text();
    const accepted = await studioPost(worker, ORIGIN, "/api/auth/oauth2/consent", { accept: true, oauth_query: next.search.slice(1) }, options.cookie ?? member.cookie);
    assert.equal(accepted.status, 200, await accepted.clone().text());
    next = new URL((await accepted.json()).url);
  }

  const value = next?.searchParams.get("code");
  assert.ok(value && next.href.startsWith(redirectUri), "expected a code at " + redirectUri + ", got " + started.status + " " + next?.href);

  return { code: value, verifier: started.verifier, consented };
}

function token(params, clientId, secret) {
  return mf.dispatchFetch(ISSUER + "/oauth2/token", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...(secret && { Authorization: basic(clientId, secret) }) },
    body: new URLSearchParams({ ...params, ...(!secret && { client_id: clientId }) }).toString() });
}

/** A full sign-in: code, then tokens. */
async function signIn(clientId, secret, redirectUri, options) {
  const grant = await code(clientId, redirectUri, options);
  const response = await token({ grant_type: "authorization_code", code: grant.code, redirect_uri: redirectUri, code_verifier: grant.verifier }, clientId, secret);
  const tokens = await response.json();
  assert.equal(response.status, 200, JSON.stringify(tokens));
  assert.ok(tokens.refresh_token && tokens.access_token);

  return { ...tokens, consented: grant.consented };
}

const refresh = (clientId, secret, refreshToken) => token({ grant_type: "refresh_token", refresh_token: refreshToken }, clientId, secret);
const userinfo = accessToken => mf.dispatchFetch(ISSUER + "/oauth2/userinfo", { headers: { Authorization: "Bearer " + accessToken } });

/** Client authentication alone: a bogus code is invalid_grant only once the client has authenticated. */
async function clientAuthenticates(clientId, secret) {
  const response = await token({ grant_type: "authorization_code", code: "bogus-" + randomKey(), redirect_uri: "https://nowhere.example.org/cb", code_verifier: randomKey() + randomKey() }, clientId, secret);
  const body = await response.json();
  assert.notEqual(response.status, 200);

  return body.error !== "invalid_client";
}

const webClient = async (name, redirectUris, extra = {}) => created(await post("/clients", { name, kind: "external", redirectUris, ...extra }), name);

// ---- Rotation ------------------------------------------------------------------------------------

test("after a rotation Better Auth refuses the old secret at once and accepts the new one", async () => {
  const redirect = "https://rotate.example.org/auth/callback";
  const client = await webClient("Rotate", [redirect]);
  const id = client.client_id, old = client.client_secret;
  const tokens = await signIn(id, old, redirect);
  assert.equal(await clientAuthenticates(id, old), true);

  const wrong = await post("/clients/rotate", { clientId: id, confirm: "CONFIRM ROTATE someone-else" });
  assert.equal(wrong.status, 409);
  assert.equal(await clientAuthenticates(id, old), true, "a refused rotation changes nothing");

  const rotated = await post("/clients/rotate", { clientId: id, confirm: "CONFIRM ROTATE " + id });
  assert.equal(rotated.status, 200, rotated.text);
  const next = rotated.data.client_secret;
  assert.equal(rotated.data.client_id, id);
  assert.ok(next && next !== old);
  assert.equal(await clientAuthenticates(id, old), false, "the old secret is refused");
  assert.equal(await clientAuthenticates(id, next), true, "the new secret works");
  // The grant survives; only the credential changed.
  assert.equal((await refresh(id, old, tokens.refresh_token)).status, 401);
  const refreshed = await refresh(id, next, tokens.refresh_token);
  assert.equal(refreshed.status, 200, await refreshed.clone().text());
  // Stored only as a hash; never readable again.
  const stored = await row(id);
  assert.ok(!JSON.stringify(stored).includes(next));
  assert.ok(!(await get("/clients/detail?id=" + id)).text.includes(next));
});

// ---- Redirect change -----------------------------------------------------------------------------

test("after a redirect change the old URI is refused, consents are gone and the tokens are dead", async () => {
  const before = "https://move.example.org/auth/callback", after = "https://moved.example.org/auth/callback";
  const client = await webClient("Move", [before]);
  const id = client.client_id, secret = client.client_secret;
  const tokens = await signIn(id, secret, before);
  assert.equal(tokens.consented, true);
  assert.equal((await userinfo(tokens.access_token)).status, 200);
  // The consent is remembered: a second sign-in goes straight to a code, which stays unredeemed for now.
  const pending = await code(id, before);
  assert.equal(pending.consented, false);
  assert.equal(await count("oauthConsent", id), 1);

  const impact = (await get("/clients/impact?id=" + id)).data;
  assert.deepEqual({ consents: impact.consents, refreshTokens: impact.refreshTokens, people: impact.people }, { consents: 1, refreshTokens: 1, people: 1 });

  const refused = await post("/clients/redirects", { clientId: id, redirectUris: [after], confirm: "CONFIRM REDIRECTS" });
  assert.equal(refused.status, 409);
  assert.equal((await refresh(id, secret, tokens.refresh_token)).status, 200, "a refused change ends nothing");
  // (That refresh rotated the token; use the rotated one from here.)
  const live = await signIn(id, secret, before);

  assert.equal(await pendingCodes(id), 1, "Better Auth holds the unredeemed code where the service looks for it");
  const changed = await post("/clients/redirects", { clientId: id, redirectUris: [after], confirm: "CONFIRM REDIRECTS " + id });
  assert.equal(changed.status, 200, changed.text);
  assert.equal(await pendingCodes(id), 0, "the unredeemed code is gone");
  assert.deepEqual(changed.data.previous, [before]);
  assert.equal(changed.data.ended.consents, 1);

  // The old redirect URI no longer gets a code.
  const old = await authorize(id, before);
  assert.ok(!old.location?.href.startsWith(before), "Better Auth must not send the browser to the old URI: " + old.location?.href);
  assert.ok(!old.location?.searchParams.get("code"));
  // Consents are gone: the new URI asks again.
  assert.equal(await count("oauthConsent", id), 0);
  assert.equal(await count("oauthRefreshToken", id), 0);
  // Tokens from before are dead: the refresh token, the stored access token and the unredeemed code.
  assert.notEqual((await refresh(id, secret, live.refresh_token)).status, 200);
  assert.equal((await userinfo(live.access_token)).status, 401);
  const late = await token({ grant_type: "authorization_code", code: pending.code, redirect_uri: before, code_verifier: pending.verifier }, id, secret);
  assert.notEqual(late.status, 200, "a code issued for the old URI cannot be redeemed");
  const again = await signIn(id, secret, after);
  assert.equal(again.consented, true, "the person consents again for the new destination");

  const audit = await db.prepare("SELECT target FROM nathan_security_audit WHERE action='client_redirects' AND outcome='succeeded'").all();
  assert.deepEqual(audit.results.map(r => r.target), [id + " from=" + JSON.stringify([before]) + " to=" + JSON.stringify([after])]);
});

// ---- Delete --------------------------------------------------------------------------------------

test("a deleted client's tokens stop working and nothing of it is left", async () => {
  const redirect = "https://gone.example.org/auth/callback";
  await created(await post("/apps", { id: "gone", hostname: "gone.example.org" }), "app");
  const client = await webClient("Gone", [redirect], { application: "gone" });
  const id = client.client_id, secret = client.client_secret;
  assert.equal(client.application, "gone");
  const tokens = await signIn(id, secret, redirect);
  assert.equal((await userinfo(tokens.access_token)).status, 200);

  assert.equal((await post("/clients/delete", { clientId: id, confirm: "CONFIRM DELETE" })).status, 409);
  assert.ok(await row(id), "a refused delete removes nothing");

  const deleted = await post("/clients/delete", { clientId: id, confirm: "CONFIRM DELETE " + id });
  assert.equal(deleted.status, 200, deleted.text);
  assert.equal(deleted.data.removed.application, "gone");
  assert.equal(await row(id), null);

  for (const table of ["oauthConsent", "oauthRefreshToken", "oauthAccessToken", "oauthClientResource"]) assert.equal(await count(table, id), 0, table);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_application_clients WHERE client_id=?").bind(id).first()).n, 0);

  assert.equal((await userinfo(tokens.access_token)).status, 401, "its access token is refused");
  const refreshed = await refresh(id, secret, tokens.refresh_token);
  assert.notEqual(refreshed.status, 200, "its refresh token is refused");
  assert.equal(await clientAuthenticates(id, secret), false, "its secret no longer authenticates");
  const started = await authorize(id, redirect);
  assert.ok(!started.location?.searchParams.get("code"), "it can no longer start a sign-in");
  assert.equal((await get("/clients/detail?id=" + id)).status, 404);
  assert.deepEqual((await get("/applications/detail?id=gone")).data.clients, []);
});

// ---- Creation ------------------------------------------------------------------------------------

test("a client created with several redirect URIs starts disabled in Better Auth's own insert, and each URI works once enabled", async () => {
  const uris = ["https://multi.example.org/auth/callback", "https://staging.multi.example.org/auth/callback"];
  const client = await webClient("Multi", uris, { startDisabled: true });
  assert.equal(client.disabled, true);
  assert.equal((await row(client.client_id)).disabled, 1);
  assert.deepEqual(JSON.parse((await row(client.client_id)).redirectUris), uris);
  assert.ok(!(await authorize(client.client_id, uris[0])).location?.searchParams.get("code"), "disabled: no code");
  assert.equal((await post("/clients/status", { clientId: client.client_id, disabled: false })).status, 200);

  for (const uri of uris) assert.ok((await signIn(client.client_id, client.client_secret, uri)).access_token, uri);
  assert.ok(!(await authorize(client.client_id, "https://multi.example.org/other")).location?.searchParams.get("code"), "an unregistered URI is refused");
});

// ---- The refusal matrix, with clients made the way each origin is made ---------------------------

let mcpToken, rpcId = 0;

async function mcpCall(name, args) {
  const response = await worker.fetch(ORIGIN + "/mcp", { method: "POST",
    headers: { Authorization: "Bearer " + mcpToken, "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args,
      _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } }) });

  const text = await response.text();
  assert.equal(response.status, 200, text);
  const result = JSON.parse(text).result;

  return { isError: result.isError === true, text: result.content[0].text, value: result.isError ? null : JSON.parse(result.content[0].text) };
}

const FIRST_PARTY = /nathan-mcp client allows enable and disable only/, NO_REDIRECTS = /client credentials only/, NATHAN_OWNED = /belongs to Nathan itself/;
const ALL = ["rename", "redirects", "logout", "rotate", "appearance", "link", "delete"];

/** What each origin refuses. Anything not listed is allowed. */
const REFUSED = {
  firstParty: Object.fromEntries(ALL.map(op => [op, FIRST_PARTY])),
  native: { rotate: /no secret/ },
  gateway: { logout: /gateway handles its own sign-out/ },
  realmGateway: { logout: /gateway handles its own sign-out/ },
  // Registered below as a public client, so it has no secret either.
  adminMcpStudioKind: { logout: /Admin MCP clients/, rotate: /no secret/, appearance: /stock pages/, link: NATHAN_OWNED },
  adminMcpRegistered: { logout: /Admin MCP clients/, rotate: /no secret/, appearance: /stock pages/, link: NATHAN_OWNED },
  adminMcpOverMcp: { logout: /Admin MCP clients/, rotate: /no secret/, appearance: /stock pages/, link: NATHAN_OWNED },
  machine: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS },
  agent: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS },
  directory: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS, link: NATHAN_OWNED },
  people: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS, link: NATHAN_OWNED }
};

const ORIGINS = { web: "studio", native: "studio", gateway: "studio", adminMcpStudioKind: "studio", adminMcpRegistered: "studio", mcpRegistered: "mcp-registered",
  adminMcpOverMcp: "mcp-registered", realmWeb: "realm", realmGateway: "realm", machine: "machine", agent: "machine", directory: "directory", people: "people", firstParty: "first-party" };

const request = (operation, id) => ({
  rename: ["/clients/rename", { clientId: id, name: "Renamed" }],
  redirects: ["/clients/redirects", { clientId: id, redirectUris: ["https://elsewhere.example.org/callback"], confirm: "CONFIRM REDIRECTS " + id }],
  logout: ["/clients/logout", { clientId: id, endSession: true, postLogoutRedirectUris: ["https://elsewhere.example.org/signed-out"] }],
  rotate: ["/clients/rotate", { clientId: id, confirm: "CONFIRM ROTATE " + id }],
  appearance: ["/clients/appearance", { clientId: id, appearance: { wordmark: "Elsewhere" } }],
  link: ["/applications/clients", { op: "link", clientId: id, app: "matrix" }],
  delete: ["/clients/delete", { clientId: id, confirm: "CONFIRM DELETE " + id }]
})[operation];

const clients = {};

test("clients of every origin are made through the endpoints that make them, and classified from what those leave behind", async () => {
  await created(await post("/apps", { id: "matrix", hostname: "matrix.example.org" }), "app");
  clients.web = await webClient("Matrix web", ["https://matrix.example.org/auth/callback"]);
  clients.native = await created(await post("/clients", { name: "Matrix mobile", kind: "native", publicClient: true, redirectUri: "org.example.matrix:/oauth" }), "native");
  clients.gateway = await created(await post("/clients", { name: "Matrix gateway", kind: "gateway", redirectUri: "https://gw.example.org/__nathan/callback" }), "gateway");
  clients.adminMcpStudioKind = await created(await post("/clients", { name: "Agent", kind: "mcp", publicClient: true, redirectUri: "https://agent.example.org/callback" }), "mcp kind");
  clients.adminMcpRegistered = await created(await post("/clients/admin-mcp", { name: "T3 Code", redirectUris: ["http://127.0.0.1:3773/oauth/mcp-client/callback"] }), "admin mcp");
  clients.adminMcpRegistered.client_id = clients.adminMcpRegistered.clientId;
  clients.realmWeb = await created(await post("/realm/clients", { hostname: "app.realm.test", kind: "web" }), "realm web");
  clients.realmGateway = await created(await post("/realm/clients", { hostname: "gw.realm.test", kind: "gateway" }), "realm gateway");
  await created(await post("/tokens", { op: "audience.register", identifier: AUDIENCE, app: "matrix" }), "audience");
  clients.machine = await created(await post("/tokens", { op: "machine.create", name: "Matrix jobs", audience: AUDIENCE, confirm: "CONFIRM MACHINE CLIENT Matrix jobs" }), "machine");
  clients.agent = await created(await post("/tokens", { op: "machine.create", name: "Matrix agent", audience: AUDIENCE, kind: "agent", confirm: "CONFIRM MACHINE CLIENT Matrix agent" }), "agent");
  clients.directory = await created(await post("/directory/clients", { name: "Gatekeeper", confirm: "CONFIRM DIRECTORY CLIENT Gatekeeper" }), "directory");
  clients.people = await created(await post("/people/clients", { name: "Atlas", confirm: "CONFIRM PEOPLE CLIENT Atlas" }), "people");

  // The built-in client's row is made by its first authorization request.
  await mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + new URLSearchParams({ response_type: "code", client_id: "nathan-mcp", prompt: "consent",
    redirect_uri: ORIGIN + "/oauth/agent-callback", scope: "openid nathan:read", resource: ORIGIN + "/mcp", state: randomKey(),
    code_challenge: "c".repeat(43), code_challenge_method: "S256" }), { redirect: "manual", headers: { Cookie: admin.cookie } });
  clients.firstParty = { client_id: "nathan-mcp" };
  assert.ok(await row("nathan-mcp"), "the built-in client exists");

  // Two clients registered over MCP, by an agent holding an administrator token for /mcp.
  assert.equal((await post("/clients/status", { clientId: clients.adminMcpStudioKind.client_id, disabled: false })).status, 200);
  mcpToken = await nathanUserToken(worker, { issuer: ISSUER, cookie: admin.cookie, clientId: clients.adminMcpStudioKind.client_id,
    redirectUri: "https://agent.example.org/callback", scope: "openid nathan:admin", resource: ORIGIN + "/mcp" });
  const { sealTo } = await makeKey({ keyDir: await mkdtemp(join(tmpdir(), "nathan-rt-lifecycle-")) });

  const signInClient = await mcpCall("nathan_client_register", { app: "matrix", stage: "staging", name: "Matrix staging",
    redirectUris: ["https://staging.matrix.example.org/auth/callback"], sealTo, confirm: "CONFIRM REGISTER matrix/staging" });

  assert.ok(!signInClient.isError, signInClient.text);
  clients.mcpRegistered = { client_id: signInClient.value.clientId };

  const adminClient = await mcpCall("nathan_client_register", { app: "t3", stage: "desktop", name: "T3 over MCP", purpose: "admin-mcp",
    redirectUris: ["http://127.0.0.1:4884/oauth/callback"], confirm: "CONFIRM REGISTER ADMIN MCP t3/desktop" });

  assert.ok(!adminClient.isError, adminClient.text);
  clients.adminMcpOverMcp = { client_id: adminClient.value.clientId };

  for (const [name, origin] of Object.entries(ORIGINS)) {
    const detail = await get("/clients/detail?id=" + clients[name].client_id);
    assert.equal(detail.status, 200, name + " " + detail.text);
    assert.equal(detail.data.client.origin, origin, name);

    for (const operation of ALL)
      assert.equal(detail.data.capabilities[operation].allowed, !REFUSED[name]?.[operation], name + " " + operation);
  }

  for (const name of ["gateway", "realmGateway"]) assert.equal((await get("/clients/detail?id=" + clients[name].client_id)).data.client.gateway, true, name);

  for (const name of ["adminMcpStudioKind", "adminMcpRegistered", "adminMcpOverMcp", "firstParty"])
    assert.equal((await get("/clients/detail?id=" + clients[name].client_id)).data.client.adminMcp, true, name);
});

test("every refusal in the matrix is refused, audited and leaves the client as it was", async () => {
  for (const [name, refusals] of Object.entries(REFUSED)) {
    const id = clients[name].client_id;

    for (const [operation, reason] of Object.entries(refusals)) {
      const before = JSON.stringify(await row(id));
      const [path, body] = request(operation, id);
      const result = await post(path, body);
      assert.equal(result.status, 409, name + " " + operation + " " + result.text);
      assert.equal(result.error.code, "operation_rejected", name + " " + operation);
      assert.match(result.error.message, reason, name + " " + operation);
      assert.equal(JSON.stringify(await row(id)), before, name + " " + operation + " changed the client");
    }

    assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_application_clients WHERE client_id=?").bind(id).first()).n, 0, name);
  }

  const refused = await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE outcome='refused' AND action LIKE 'client_%'").first();
  assert.ok(refused.n >= Object.values(REFUSED).reduce((n, r) => n + Object.keys(r).length, 0));

  // Redirect rules per kind hold against the real rows too.
  const redirects = (name, redirectUris) => post("/clients/redirects", { clientId: clients[name].client_id, redirectUris, confirm: "CONFIRM REDIRECTS " + clients[name].client_id });

  for (const [name, uris, reason] of [
    ["web", ["https://shop.realm.test/auth/callback"], /domain-wide SSO flow/],
    ["web", ["https://*.example.org/callback"], /exact HTTPS/],
    ["native", ["http://127.0.0.1:8000/callback"], /Native clients/],
    ["gateway", ["https://gw.example.org/auth/callback"], /__nathan\/callback/],
    ["realmWeb", ["https://other.realm.test/auth/callback"], /registered hostname/],
    ["realmWeb", ["https://elsewhere.example.org/callback"], /registered hostname/],
    ["realmGateway", ["https://gw.realm.test/auth/callback"], /__nathan\/callback/],
    ["mcpRegistered", [ORIGIN + "/callback"], /issuer itself/],
    ["mcpRegistered", ["http://127.0.0.1:7000/callback"], /public/],
    ["adminMcpRegistered", ["http://127.0.0.1:3773/"], /callback path/],
    ["adminMcpStudioKind", ["https://agent.example.org/callback?next=1"], /callback path/],
    ["adminMcpOverMcp", ["http://localhost:4884/oauth/callback"], /127\.0\.0\.1/]
  ]) {
    const before = (await row(clients[name].client_id)).redirectUris;
    const result = await redirects(name, uris);
    assert.equal(result.status, 409, name + " " + uris + " " + result.text);
    assert.match(result.error.message, reason, name + " " + uris);
    assert.equal((await row(clients[name].client_id)).redirectUris, before, name);
  }
});

test("what the matrix allows works against Better Auth: realm and gateway redirects, machine rotation and delete, MCP-registered clients in Studio", async () => {
  // A realm client moves its callback on its own hostname; the realm registration follows; sign-in uses the new one.
  const realm = clients.realmWeb, moved = "https://app.realm.test/api/auth/callback/nathan";
  assert.equal((await post("/clients/status", { clientId: realm.client_id, disabled: false })).status, 200);
  const changed = await post("/clients/redirects", { clientId: realm.client_id, redirectUris: [moved], confirm: "CONFIRM REDIRECTS " + realm.client_id });
  assert.equal(changed.status, 200, changed.text);
  assert.equal((await db.prepare("SELECT callback_uri FROM nathan_realm_clients WHERE oauth_client_id=?").bind(realm.client_id).first()).callback_uri, moved);
  assert.ok((await signIn(realm.client_id, realm.client_secret, moved)).access_token);
  assert.ok(!(await authorize(realm.client_id, "https://app.realm.test/auth/callback")).location?.searchParams.get("code"));

  // A gateway moves to another origin: its callback path stays, its back-channel logout URI follows.
  const gateway = clients.gateway;
  const gw = await post("/clients/redirects", { clientId: gateway.client_id, redirectUris: ["https://gw2.example.org/__nathan/callback"], confirm: "CONFIRM REDIRECTS " + gateway.client_id });
  assert.equal(gw.status, 200, gw.text);
  assert.equal((await row(gateway.client_id)).backchannelLogoutUri, "https://gw2.example.org/__nathan/backchannel");

  // A machine client: the rotated secret gets client-credentials tokens, the old one does not.
  const machine = clients.machine, ask = secret => nathanClientToken(worker, { issuer: ISSUER, clientId: machine.client_id, clientSecret: secret, scope: API_SCOPE, resource: AUDIENCE });
  assert.ok(await ask(machine.client_secret));
  const rotated = await post("/clients/rotate", { clientId: machine.client_id, confirm: "CONFIRM ROTATE " + machine.client_id });
  assert.equal(rotated.status, 200, rotated.text);
  await assert.rejects(ask(machine.client_secret), /401|invalid_client/);
  assert.ok(await ask(rotated.data.client_secret));
  // ... and the agent client is deleted with its principal kind and audience link.
  const agent = clients.agent;
  assert.equal((await post("/clients/delete", { clientId: agent.client_id, confirm: "CONFIRM DELETE " + agent.client_id })).status, 200);
  await assert.rejects(nathanClientToken(worker, { issuer: ISSUER, clientId: agent.client_id, clientSecret: agent.client_secret, scope: API_SCOPE, resource: AUDIENCE }));
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_client_principals WHERE client_id=?").bind(agent.client_id).first()).n, 0);
  assert.equal(await count("oauthClientResource", agent.client_id), 0);

  // A client registered over MCP is managed in Studio as well: rotated here, its sealed handoff is dropped;
  // deleted here, its registration goes, so the same app and stage can be registered again.
  const registered = clients.mcpRegistered.client_id;
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_mcp_secret_handoffs WHERE client_id=?").bind(registered).first()).n, 1);
  const studioRotated = await post("/clients/rotate", { clientId: registered, confirm: "CONFIRM ROTATE " + registered });
  assert.equal(studioRotated.status, 200, studioRotated.text);
  assert.equal(await clientAuthenticates(registered, studioRotated.data.client_secret), false, "still disabled, as MCP registered it");
  assert.equal((await post("/clients/status", { clientId: registered, disabled: false })).status, 200);
  assert.equal(await clientAuthenticates(registered, studioRotated.data.client_secret), true);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_mcp_secret_handoffs WHERE client_id=?").bind(registered).first()).n, 0);
  assert.equal((await post("/applications/clients", { op: "link", clientId: registered, app: "matrix" })).status, 200);
  assert.deepEqual((await get("/applications/detail?id=matrix")).data.clients.map(c => c.id), [registered]);
  assert.equal((await post("/clients/delete", { clientId: registered, confirm: "CONFIRM DELETE " + registered })).status, 200);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_mcp_client_registrations WHERE registration_key='matrix/staging'").first()).n, 0);

  // The MCP tools still refuse a client Studio registered for the admin MCP: it has no MCP registration.
  const repoint = await mcpCall("nathan_client_update_redirects", { clientId: clients.adminMcpRegistered.client_id,
    redirectUris: ["https://attacker.example.org/callback"], confirm: "CONFIRM REDIRECTS " + clients.adminMcpRegistered.client_id });

  assert.ok(repoint.isError);
  assert.match(repoint.text, /Identity Studio/);
});

// ---- A change never stores what creation refuses ---------------------------------------------------

test("a redirect change never stores a redirect URI that creating a client of the same kind refuses", async () => {
  const { sealTo } = await makeKey({ keyDir: await mkdtemp(join(tmpdir(), "nathan-rt-parity-")) });
  let stage = 0;

  const studio = (path, body) => async uri => {
    const made = await post(path, { ...body, redirectUris: [uri] });

    return made.status === 200 ? made.data.client_id ?? made.data.clientId : null;
  };

  const overMcp = extra => async uri => {
    const key = "parity/s" + (++stage);
    const made = await mcpCall("nathan_client_register", { app: "parity", stage: "s" + stage, name: "Parity " + key, redirectUris: [uri], confirm: "CONFIRM REGISTER " + key, ...extra });

    return made.isError ? null : made.value.clientId;
  };

  /** Each kind the lifecycle tells apart, made the way that kind is made: Better Auth validates every one of these creations. */
  const KINDS = {
    web: { start: "https://parity-web.example.org/cb", create: studio("/clients", { name: "Parity web", kind: "external" }) },
    spa: { start: "https://parity-spa.example.org/cb", create: studio("/clients", { name: "Parity SPA", kind: "external", publicClient: true }) },
    native: { start: "org.example.parity:/oauth", create: studio("/clients", { name: "Parity mobile", kind: "native", publicClient: true }) },
    gateway: { start: "https://parity-gw.example.org/__nathan/callback", path: "/__nathan/callback", create: studio("/clients", { name: "Parity gateway", kind: "gateway" }) },
    adminMcp: { start: "https://parity-agent.example.org/cb", create: studio("/clients/admin-mcp", { name: "Parity agent" }) },
    adminMcpConfidential: { start: "https://parity-agent2.example.org/cb", create: studio("/clients", { name: "Parity agent 2", kind: "mcp" }) },
    mcpPublic: { start: "https://parity-mcp.example.org/cb", create: overMcp({ clientType: "public" }) },
    mcpConfidential: { start: "https://parity-mcp2.example.org/cb", create: overMcp({ sealTo }) }
  };

  const OK = "https://parity.example.org/cb", LOOPBACK = "http://127.0.0.1:7777/cb", PRIVATE_USE = "org.example.parity2:/oauth";

  const CANDIDATES = [OK, "https://localhost:8443/cb", "https://localhost/cb", "https://127.0.0.1/cb", "https://127.0.0.1:8443/cb", "https://[::1]/cb",
    "https://10.0.0.5/cb", "https://192.168.1.10/cb", "https://169.254.169.254/cb", "https://intranet/cb", "https://app.localhost/cb",
    "https://metadata.google.internal/cb", "https://parity.example.org./cb", LOOPBACK, "http://[::1]:7777/cb", "http://localhost:7777/cb",
    "http://parity.example.org/cb", PRIVATE_USE, "parity://host/cb"];

  const outcome = {};

  for (const [kind, { start, path, create }] of Object.entries(KINDS)) {
    // The admin MCP's per-minute write limit is not what this test is about.
    await db.prepare("DELETE FROM nathan_mcp_limits").run();
    const id = await create(start);
    assert.ok(id, kind + " base client");
    outcome[kind] = {};

    for (const candidate of CANDIDATES) {
      const uri = path ? candidate.replace(/\/cb$/, path) : candidate;
      const createdId = await create(uri);
      const before = await row(id);
      const changed = await post("/clients/redirects", { clientId: id, redirectUris: [uri], confirm: "CONFIRM REDIRECTS " + id });
      outcome[kind][candidate] = [createdId !== null, changed.status === 200];

      if (createdId === null) {
        assert.equal(changed.status, 409, kind + ": creation refuses " + uri + ", and a change stored it: " + changed.text);
        assert.equal(JSON.stringify(await row(id)), JSON.stringify(before), kind + " " + uri);
      }
    }
  }

  const expect = (kind, candidate, createdToo, changedToo) => assert.deepEqual(outcome[kind][candidate], [createdToo, changedToo], kind + " " + candidate);

  // Every kind still takes an ordinary HTTPS redirect both ways.
  for (const kind of Object.keys(KINDS)) expect(kind, OK, true, true);

  // HTTPS on a loopback host: refused both ways for every kind.
  for (const kind of Object.keys(KINDS)) for (const uri of ["https://localhost:8443/cb", "https://127.0.0.1/cb", "https://[::1]/cb"]) expect(kind, uri, false, false);

  // A gateway's back-channel logout URI follows its callback: no private, link-local or metadata host.
  for (const uri of ["https://10.0.0.5/cb", "https://192.168.1.10/cb", "https://169.254.169.254/cb", "https://app.localhost/cb", "https://metadata.google.internal/cb"])
    expect("gateway", uri, false, false);

  // The loopback rules that are legitimate: http on the loopback IP literals for public MCP clients only; a private-use scheme for native clients only.
  for (const kind of Object.keys(KINDS)) expect(kind, LOOPBACK, kind === "adminMcp" || kind === "mcpPublic", kind === "adminMcp" || kind === "mcpPublic");

  for (const kind of Object.keys(KINDS)) expect(kind, PRIVATE_USE, kind === "native", kind === "native");

  for (const kind of Object.keys(KINDS)) expect(kind, "http://localhost:7777/cb", false, false);
});

// ---- Admin MCP client registered in Studio --------------------------------------------------------

test("an admin MCP client registered in Studio is public, PKCE, disabled until Studio enables it, and always shows consent", async () => {
  const id = clients.adminMcpRegistered.client_id, redirect = "http://127.0.0.1:3773/oauth/mcp-client/callback";
  const stored = await row(id);
  assert.deepEqual({ disabled: stored.disabled, method: stored.tokenEndpointAuthMethod, secret: stored.clientSecret, pkce: stored.requirePKCE, skip: stored.skipConsent ?? 0, type: stored.applicationType },
    { disabled: 1, method: "none", secret: null, pkce: 1, skip: 0, type: "native" });
  assert.deepEqual((await db.prepare('SELECT "resourceId" FROM "oauthClientResource" WHERE "clientId"=? ORDER BY "resourceId"').bind(id).all()).results,
    [{ resourceId: ORIGIN + "/admin/mcp" }, { resourceId: ORIGIN + "/mcp" }]);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_mcp_client_registrations WHERE client_id=?").bind(id).first()).n, 0);

  // Disabled: no token. MCP may request a person's passkey approval.
  await assert.rejects(nathanUserToken(worker, { issuer: ISSUER, cookie: admin.cookie, clientId: id, redirectUri: redirect, scope: "openid nathan:read", resource: ORIGIN + "/mcp" }));
  const viaMcp = await mcpCall("nathan_client_set_disabled", { clientId: id, disabled: false, confirm: "CONFIRM ENABLE " + id });
  assert.equal(viaMcp.value?.approvalRequired, true);
  assert.equal((await row(id)).disabled, 1);
  assert.equal((await post("/clients/status", { clientId: id, disabled: false })).status, 200);

  // Enabled: a token for /mcp, only through the consent screen, every time.
  for (let i = 0; i < 2; i++) {
    const start = await authorize(id, redirect, { cookie: admin.cookie, scope: "openid nathan:read", resource: ORIGIN + "/mcp" });
    assert.equal(start.location?.pathname, "/api/auth/oauth2/authorize", "Nathan adds prompt=consent");
    assert.match(start.location.searchParams.get("prompt") ?? "", /consent/);
    assert.ok(await nathanUserToken(worker, { issuer: ISSUER, cookie: admin.cookie, clientId: id, redirectUri: redirect, scope: "openid nathan:read", resource: ORIGIN + "/mcp" }));
  }

  const listed = (await get("/clients/admin-mcp")).data;
  assert.ok(listed.clients.some(c => c.id === id && !c.firstParty && c.linkedToResource));
  assert.ok(listed.clients.some(c => c.id === "nathan-mcp" && c.firstParty));
  assert.ok(!listed.clients.some(c => c.id === clients.web.client_id), "an ordinary client is not an admin MCP client");
});

// ---- Appearance ----------------------------------------------------------------------------------

test("the hosted sign-in and consent pages use a client's stored appearance, only for a signed authorization", async () => {
  const redirect = "https://brand.example.org/auth/callback";
  const client = await webClient("Brand", [redirect]);
  const id = client.client_id;
  const appearance = { variables: { colorPrimary: "#0B5FFF" }, wordmark: "Brand" };

  const page = async (url, cookie) => {
    const response = await mf.dispatchFetch(url, { headers: cookie ? { Cookie: cookie } : {} });

    return { status: response.status, html: await response.text(), csp: response.headers.get("content-security-policy") ?? "" };
  };

  const branded = html => /<style[^>]*data-nathan-appearance[^>]*>[^<]*#0B5FFF/.test(html);

  // Before anything is stored, both pages are stock Kumo.
  const signedOut = await authorize(id, redirect, { cookie: null });
  assert.equal(signedOut.location?.pathname, "/sign-in");
  assert.ok(signedOut.location.searchParams.get("sig"), "Better Auth signed the authorization query");
  assert.equal(branded((await page(signedOut.location.href)).html), false);

  const set = await post("/clients/appearance", { clientId: id, appearance });
  assert.equal(set.status, 200, set.text);

  for (const bad of [{ elements: { card: "background:red" } }, { variables: { colorPrimary: "red" } }, { logo: "https://evil.example.org/logo.png" }])
    assert.notEqual((await post("/clients/appearance", { clientId: id, appearance: bad })).status, 200, JSON.stringify(bad));
  assert.deepEqual(JSON.parse((await row(id)).metadata).appearance, appearance);

  // The sign-in page for this client's signed authorization carries its appearance, in the nonce'd style block.
  const signIn = await page(signedOut.location.href);
  assert.equal(signIn.status, 200);
  assert.equal(branded(signIn.html), true, "the stored appearance reaches the sign-in page");
  assert.ok(!/\sstyle=/i.test(signIn.html) && /style-src[^;]*'nonce-/.test(signIn.csp), "no inline style attribute; the block is nonce'd");

  // Not for a bare or forged client_id, and not without one.
  for (const search of ["", "?client_id=" + id, "?client_id=" + id + "&ba_param=client_id&sig=forged", signedOut.location.search.replace(/sig=[^&]+/, "sig=forged")])
    assert.equal(branded((await page(ORIGIN + "/sign-in" + search)).html), false, search.slice(0, 40));

  // The consent page for the same client carries it too.
  const consent = await authorize(id, redirect);
  assert.equal(consent.location?.pathname, "/consent");
  const consentPage = await page(consent.location.href, member.cookie);
  assert.equal(consentPage.status, 200);
  assert.equal(branded(consentPage.html), true, "the stored appearance reaches the consent page");

  // A disabled client's appearance is not used, and cleared means stock again.
  assert.equal((await post("/clients/status", { clientId: id, disabled: true })).status, 200);
  assert.equal(branded((await page(signedOut.location.href)).html), false, "disabled");
  assert.equal((await post("/clients/status", { clientId: id, disabled: false })).status, 200);
  assert.equal((await post("/clients/appearance", { clientId: id, appearance: null })).status, 200);
  assert.equal(branded((await page(signedOut.location.href)).html), false, "cleared");

  // Administrator consent never takes an appearance, even one stored on the client before this rule existed.
  const agent = clients.adminMcpStudioKind.client_id;
  await db.prepare('UPDATE "oauthClient" SET "metadata"=? WHERE "clientId"=?').bind(JSON.stringify({ appearance }), agent).run();
  let admin1 = await authorize(agent, "https://agent.example.org/callback", { cookie: admin.cookie, scope: "openid nathan:read", resource: ORIGIN + "/mcp" });

  // Nathan first adds prompt=consent; the second hop is Better Auth's redirect to the consent page.
  if (admin1.location?.pathname === "/api/auth/oauth2/authorize")
    admin1 = { location: await destination(await mf.dispatchFetch(admin1.location.href, { redirect: "manual", headers: { Cookie: admin.cookie } })) };
  assert.equal(admin1.location?.pathname, "/consent");
  assert.equal(branded((await page(admin1.location.href, admin.cookie)).html), false, "admin MCP consent stays stock");
});

// ---- Secrets --------------------------------------------------------------------------------------

test("no client secret is in any audit row, error body or read", async () => {
  assert.ok(secrets.length >= 8, "this file saw " + secrets.length + " secrets");

  for (const path of ["/clients", "/clients?limit=100", "/clients/admin-mcp", "/applications", "/applications/detail?id=matrix", "/audit"]) await get(path);
  const all = (await db.prepare('SELECT "clientId" FROM "oauthClient"').all()).results;

  for (const { clientId } of all) { await get("/clients/detail?id=" + clientId); await get("/clients/impact?id=" + clientId); }

  const audit = JSON.stringify((await db.prepare("SELECT * FROM nathan_security_audit").all()).results);
  const visible = bodies.join("\n");

  for (const secret of secrets) {
    assert.ok(!audit.includes(secret), "a client secret is in the audit log");
    assert.ok(!visible.includes(secret), "a client secret is in an error body or a read");
  }

  // Nor is any stored hash in a read.
  const hashes = (await db.prepare('SELECT "clientSecret" AS h FROM "oauthClient" WHERE "clientSecret" IS NOT NULL').all()).results.map(r => r.h);

  for (const hash of hashes) assert.ok(!visible.includes(hash), "a stored secret hash is in a read");
});
