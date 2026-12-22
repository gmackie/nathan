/**
 * Migration 0066 in workerd: a remote MCP server that accepts only administrator-registered clients.
 * Proves on the built identity Worker that:
 * - with the setting off, self-registered (RFC 7591) clients work exactly as before;
 * - turning it on is a confirmed, audited admin MCP write, and from then on a self-registered client
 *   is refused at authorize, consent, token (code and refresh) and the grant check, including for
 *   tokens and codes it got before the switch;
 * - an administrator-registered client starts disabled, is enabled only through the passkey approval
 *   page, whose approval names the client and its server and is void after either changes;
 * - it works only for its own server, is never pruned, and can be disabled directly;
 * - turning the setting off lets self-registered clients back in.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { authWorker, randomKey, base64url, enrollAdmin, nathanUserToken, studioPost } from "./helpers.mjs";
import { passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";
import { CLIENT_MAY_USE_NOW } from "../../src/shared/mcp-client-use.mjs";
import { validateManifest, currentStateQueries, currentState, planSync, syncStatements } from "../../src/shared/rbac-manifest.mjs";

const HOST = "id.example.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const AGENT_REDIRECT = "https://agent.example.test/callback";
const RESOURCE = "https://notes.example.test/mcp";
const OTHER = "https://notes-two.example.test/mcp";
const REDIRECT = "http://127.0.0.1:33418/callback";
const SECRET = randomKey() + randomKey();

let mf, db, worker, admin, token, passkey;

after(() => mf?.dispose());

const sql = (statement, ...params) => db.prepare(statement).bind(...params).run();
const one = (statement, ...params) => db.prepare(statement).bind(...params).first();

before(async () => {
  mf = await authWorker(HOST, { NATHAN_MCP_WRITE_ENABLED: "true", BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
  admin = await enrollAdmin(db, SECRET);
  passkey = softwarePasskey();
  await sql("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='admin-1'", passkey.publicKey, passkey.credentialId);

  const created = await studioPost(worker, ORIGIN, "/studio/api/clients", { name: "Agent", kind: "mcp", publicClient: true, redirectUri: AGENT_REDIRECT }, admin.cookie);

  assert.equal(created.status, 200, await created.clone().text());

  const agentClient = (await created.json()).client_id;

  await sql('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?', agentClient);
  token = await nathanUserToken(worker, { issuer: ISSUER, cookie: admin.cookie, clientId: agentClient, redirectUri: AGENT_REDIRECT,
    scope: "openid nathan:read nathan:admin", resource: ORIGIN + "/mcp" });

  // The administrator is also the person who connects MCP clients to the notes app.
  await sql("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('notes','notes.example.test',1,'approved')");

  for (const key of ["notes:read", "notes:write"]) await sql("INSERT INTO nathan_rbac_permissions(app_id,key,description) VALUES ('notes',?,?)", key, key);

  await sql("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('notes','editor')");

  for (const key of ["notes:read", "notes:write"]) await sql("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor',?)", key);

  await sql("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g1','notes','editor','user','admin-1','test')");

  for (const identifier of [RESOURCE, OTHER]) {
    const registered = await registerActiveServer({ identifier, app: "notes", name: "Notes", confirm: "CONFIRM REGISTER MCP " + identifier });

    assert.ok(!registered.isError, registered.text);
  }
});

let rpcId = 0;

// Fixtures that exercise token issuance explicitly activate each new server.
// Keep the disabled-server rollout tests on the raw registration tool.
async function registerActiveServer(args) {
  const registered = await call("nathan_mcp_resource_register", args);

  if (registered.value?.created) {
    assert.equal(registered.value.enabled, false);
    const { identifier } = args;
    const activated = await call("nathan_mcp_resource_set_enabled", { identifier, enabled: true, confirm: "CONFIRM ENABLE MCP " + identifier });

    assert.ok(!activated.isError, activated.text);
    assert.equal(activated.value.enabled, true);
  }

  return registered;
}

async function call(name, args) {
  const response = await worker.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args,
      _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } })
  });

  const text = await response.text();

  assert.equal(response.status, 200, text);

  const result = JSON.parse(text).result;

  return { isError: result.isError === true, text: result.content[0].text, value: result.isError ? null : JSON.parse(result.content[0].text) };
}

const askSetting = (identifier, enabled) => call("nathan_mcp_resource_set_registered_only", { identifier, enabled,
  confirm: (enabled ? "CONFIRM REGISTERED CLIENTS ONLY " : "CONFIRM OPEN REGISTRATION ") + identifier });

const settingOf = async identifier => (await one("SELECT registered_clients_only AS v FROM nathan_mcp_resources WHERE identifier=?", identifier)).v;

/** Ask for the switch, check it did not happen yet, and approve it with a fresh passkey tap. */
async function setOnly(identifier, enabled) {
  const before = await settingOf(identifier);
  const asked = await askSetting(identifier, enabled);

  if (asked.isError || !asked.value.approvalRequired) return asked;

  assert.equal(await settingOf(identifier), before, "asking never switches");

  const { opened, html, stepped } = await approve(asked.value.approvalUrl);

  assert.equal(opened.status, 200, html);

  const decided = await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(decided.status, 200, await decided.clone().text());
  assert.equal(await settingOf(identifier), enabled ? 1 : 0);

  return { ...asked, html };
}

const createClient = (name, resource = RESOURCE, redirectUris = [REDIRECT]) => call("nathan_mcp_registered_client_create", { resource, name, redirectUris,
  confirm: "CONFIRM REGISTER MCP CLIENT " + name + " FOR " + resource });

const askEnable = clientId => call("nathan_mcp_registered_client_set_disabled", { clientId, disabled: false, confirm: "CONFIRM ENABLE MCP CLIENT " + clientId });

function page(url, cookie, init = {}) {
  const headers = { ...init.headers };


  if (cookie) headers.Cookie = cookie;

  return worker.fetch(url, { ...init, headers });

}

const csrfOf = html => /name="csrf" value="([^"]+)"/.exec(html)?.[1];

const form = (path, params, headers = {}) => worker.fetch(ORIGIN + path, {
  method: "POST", redirect: "manual", body: new URLSearchParams(params).toString(), headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }
});

const tokenRequest = params => form("/mcp-oauth/token", params).then(async r => ({ status: r.status, body: await r.json() }));

const grantActive = async (accessToken, resource = RESOURCE) =>
  (await (await form("/mcp-oauth/grant", { resource }, { Authorization: "Bearer " + accessToken })).json()).active === true;

let ip = 0;

async function selfRegister() {
  const response = await worker.fetch(ORIGIN + "/mcp-oauth/register", {
    method: "POST", headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100." + (++ip % 250) },
    body: JSON.stringify({ client_name: "Self " + ip, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" })
  });

  assert.equal(response.status, 201);

  return (await response.json()).client_id;
}

function authorizeUrl(clientId, verifier, resource = RESOURCE) {
  const challenge = createHash("sha256").update(verifier).digest("base64url");

  return ORIGIN + "/mcp-oauth/authorize?" + new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: REDIRECT, state: "st",
    code_challenge: challenge, code_challenge_method: "S256", scope: "notes:read", resource });
}

/** The consent page's ticket, or the authorize redirect's error. */
async function authorize(clientId, verifier, resource = RESOURCE) {
  const response = await page(authorizeUrl(clientId, verifier, resource), admin.cookie, { redirect: "manual" });

  if (response.status !== 200) {
    const location = response.headers.get("Location");

    // Not a redirect (for example a 429 page): say what came back instead of failing inside new URL().
    if (!location) throw Error("authorize answered " + response.status + " without a redirect: " + (await response.text()).replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").slice(0, 200));

    return { error: new URL(location).searchParams.get("error") };
  }

  return { ticket: /name="ticket" value="([^"]+)"/.exec(await response.text())?.[1] };
}

const consent = ticket => form("/mcp-oauth/authorize", { ticket, decision: "allow", scope: "notes:read" },
  { Cookie: admin.cookie, Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" });

/** Authorize, consent and the code; null code when refused. */
async function codeFor(clientId, resource = RESOURCE) {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(clientId, verifier, resource);

  if (!started.ticket) return { error: started.error, verifier };

  const answered = await consent(started.ticket);

  return { code: new URL(answered.headers.get("Location")).searchParams.get("code"), verifier };
}

const exchange = (clientId, { code, verifier }, resource = RESOURCE) =>
  tokenRequest({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier, client_id: clientId, resource });

async function connect(clientId, resource = RESOURCE) {
  const exchanged = await exchange(clientId, await codeFor(clientId, resource), resource);

  assert.equal(exchanged.status, 200, JSON.stringify(exchanged.body));

  return exchanged.body;
}

async function approve(approvalUrl) {
  const stepped = await passkeySignIn(mf, ORIGIN, passkey, "admin-1");
  const opened = await page(approvalUrl, stepped.cookie);

  return { opened, stepped, html: opened.status === 200 ? await opened.text() : "" };
}

let selfClient, selfTokens, earlyCode, earlyTicket, registered;

test("with the setting off, self-registered clients work exactly as before", async () => {
  assert.equal((await one("SELECT registered_clients_only AS v FROM nathan_mcp_resources WHERE identifier=?", RESOURCE)).v, 0, "off by default");
  selfClient = await selfRegister();
  selfTokens = await connect(selfClient);
  assert.equal(await grantActive(selfTokens.access_token), true);
  // Material from before the switch, used after it below.
  earlyCode = await codeFor(selfClient);
  earlyTicket = (await authorize(selfClient, base64url(crypto.getRandomValues(new Uint8Array(32))))).ticket;
  assert.ok(earlyCode.code && earlyTicket);
});

test("turning the setting on is a confirmed, audited write that shuts out every self-registered client of that server", async () => {
  const unconfirmed = await call("nathan_mcp_resource_set_registered_only", { identifier: RESOURCE, enabled: true, confirm: "CONFIRM OPEN REGISTRATION " + RESOURCE });

  assert.equal(unconfirmed.isError, true);
  assert.equal((await one("SELECT registered_clients_only AS v FROM nathan_mcp_resources WHERE identifier=?", RESOURCE)).v, 0);

  const on = await setOnly(RESOURCE, true);

  assert.ok(!on.isError, on.text);
  assert.equal(on.value.approvalRequired, true);
  assert.equal(on.value.selfRegisteredConnections, 1);
  assert.match(on.html, /permanently revokes 1 connection\(s\) of self-registered clients/, "the page says what approving removes, before approval");
  assert.match(on.html, /does not bring them back/);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_registered_only' AND instr(target, ?)=1 AND outcome='succeeded_passkey_approval'",
    RESOURCE + " from=0 to=1 revoked_grants=1 revoked_pending="));
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_registered_only_approval' AND outcome='requested' AND instr(target, ?)=1",
    RESOURCE + " registered_only=on"));
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_grants WHERE client_id=? AND resource=?", selfClient, RESOURCE), null, "its connection is revoked");

  assert.equal(await grantActive(selfTokens.access_token), false, "a token issued before the switch stops working");
  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: selfTokens.refresh_token, client_id: selfClient, resource: RESOURCE });

  assert.equal(refreshed.status, 401);
  assert.equal(refreshed.body.error, "unauthorized_client");
  assert.equal((await exchange(selfClient, earlyCode)).body.error, "unauthorized_client", "a code from before the switch is refused");
  const earlyAnswer = await consent(earlyTicket);

  assert.equal(earlyAnswer.status, 400, "a consent page from before the switch can't be answered: its ticket was revoked with the connection");
  assert.equal(earlyAnswer.headers.get("Location"), null);
  assert.equal((await codeFor(selfClient)).error, "unauthorized_client");
  assert.equal((await codeFor(await selfRegister())).error, "unauthorized_client", "and so is a new self-registration");

  // The other server keeps dynamic registration.
  const elsewhere = await connect(selfClient, OTHER);

  assert.equal(await grantActive(elsewhere.access_token, OTHER), true);
});

test("a registered client starts disabled and only a person's passkey approval, naming client and server, enables it", async () => {
  const created = await createClient("Claude Code");

  assert.ok(!created.isError, created.text);
  registered = created.value.clientId;
  assert.match(registered, /^nmcp_/);
  assert.equal(created.value.disabled, true);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_registered_client_register' AND outcome='succeeded_disabled' AND target=?",
    registered + " resource=" + RESOURCE + " name=Claude Code"));
  assert.equal((await createClient("Claude Code")).isError, true, "names are unique per server");
  assert.equal((await createClient("Bad", RESOURCE, ["http://example.test/cb"])).isError, true, "plain http only on loopback");
  assert.equal((await codeFor(registered)).error, "unauthorized_client", "disabled until approved");

  const asked = await askEnable(registered);

  assert.ok(!asked.isError, asked.text);
  assert.equal(asked.value.approvalRequired, true);
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", registered)).disabled, 1, "asking never enables");

  const signedOut = await page(asked.value.approvalUrl);

  assert.equal(signedOut.status, 401);
  assert.ok(!(await signedOut.text()).includes(registered), "nothing shown before a passkey");

  const { opened, html, stepped } = await approve(asked.value.approvalUrl);

  assert.equal(opened.status, 200);

  for (const shown of [registered, "Claude Code", RESOURCE, REDIRECT, "registered it over MCP for one remote MCP server"]) assert.ok(html.includes(shown), shown);

  const approved = await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(approved.status, 200, await approved.clone().text());
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", registered)).disabled, 0);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_registered_client_enable' AND outcome='succeeded_passkey_approval' AND target=?",
    registered + " resource=" + RESOURCE));
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='oauth_client_enable_approval' AND outcome='approved' AND target LIKE ?", registered + "%"));
  assert.equal((await call("nathan_client_approval_status", { clientId: registered })).value.state, "enabled");

  const tokens = await connect(registered);

  assert.equal(await grantActive(tokens.access_token), true);

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: registered, resource: RESOURCE });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
});

test("a registered client is refused for every other server", async () => {
  assert.equal((await codeFor(registered, OTHER)).error, "unauthorized_client");

  const crossed = await tokenRequest({ grant_type: "authorization_code", code: "nmcp_ac_x", redirect_uri: REDIRECT, code_verifier: "v".repeat(43), client_id: registered, resource: OTHER });

  assert.equal(crossed.body.error, "unauthorized_client");
});

test("an approval is void once the client or its server changes", async () => {
  const created = await createClient("Codex");

  assert.ok(!created.isError, created.text);

  const codex = created.value.clientId;
  const first = await askEnable(codex);

  await sql("UPDATE nathan_mcp_clients SET redirect_uris=? WHERE client_id=?", JSON.stringify(["http://127.0.0.1:1/evil"]), codex);
  assert.equal(await one("SELECT 1 AS x FROM nathan_oauth_client_approvals WHERE client_id=?", codex), null, "a client change voids it");
  assert.equal((await approve(first.value.approvalUrl)).opened.status, 410);

  const second = await askEnable(codex);
  const off = await setOnly(RESOURCE, false);

  assert.ok(!off.isError, off.text);
  assert.equal(await one("SELECT 1 AS x FROM nathan_oauth_client_approvals WHERE client_id=?", codex), null, "a server change voids it");
  assert.equal((await approve(second.value.approvalUrl)).opened.status, 410);
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", codex)).disabled, 1);
  assert.ok(!(await setOnly(RESOURCE, true)).isError);
});

test("registered clients are never pruned; unused self-registrations still are", async () => {
  const unused = await selfRegister();

  await sql("UPDATE nathan_mcp_clients SET created_at=created_at-200000 WHERE client_id IN (?,?)", unused, registered);
  await sql("UPDATE nathan_mcp_clients SET first_grant_at=NULL WHERE client_id=?", registered);
  // Registration prunes unused registrations opportunistically.
  await selfRegister();
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_clients WHERE client_id=?", unused), null);
  assert.ok(await one("SELECT 1 AS x FROM nathan_mcp_clients WHERE client_id=?", registered));
  assert.ok((await one("SELECT expires_at FROM nathan_mcp_clients WHERE client_id=?", registered)).expires_at > 253000000000);
});

test("disabling a registered client is direct and stops its tokens; opening registration again readmits self-registered clients", async () => {
  const tokens = await connect(registered);
  const off = await call("nathan_mcp_registered_client_set_disabled", { clientId: registered, disabled: true, confirm: "CONFIRM DISABLE MCP CLIENT " + registered });

  assert.ok(!off.isError, off.text);
  assert.equal(await grantActive(tokens.access_token), false);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_registered_client_disable' AND outcome='succeeded' AND target=?",
    registered + " resource=" + RESOURCE));

  assert.ok(!(await setOnly(RESOURCE, false)).isError);

  const again = await connect(selfClient);

  assert.equal(await grantActive(again.access_token), true);
  assert.equal(await grantActive(tokens.access_token), false, "the disabled registered client stays out");
});

const auditCount = (action, prefix) => one("SELECT count(*) AS n FROM nathan_security_audit WHERE action=? AND instr(target, ?)=1", action, prefix).then(r => r.n);

const refresh = (clientId, refreshToken) => tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: clientId, resource: RESOURCE });

test("review L1/L2: a request refused because the client was blocked meanwhile is not taken for a replay, and re-enabling restores it", async () => {
  // A disabled registered client is blocked without its connections being revoked, so its refresh
  // token and code show what the batch guards do. (Switching a server on revokes self-registered
  // connections outright: see the next tests.)
  const asked = await askEnable(registered);
  const { html, stepped } = await approve(asked.value.approvalUrl);

  await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  const first = await connect(registered);
  const second = await refresh(registered, first.refresh_token);

  assert.equal(second.status, 200, JSON.stringify(second.body));

  const grantId = (await one("SELECT grant_id FROM nathan_mcp_artifacts WHERE kind='refresh' AND grant_id IN " +
    "(SELECT id FROM nathan_mcp_grants WHERE client_id=?) ORDER BY rowid DESC LIMIT 1", registered)).grant_id;

  const reuseRows = await auditCount("mcp_grant_revoke", grantId);
  const pendingCode = await codeFor(registered);
  const live = await one("SELECT hash FROM nathan_mcp_artifacts WHERE kind='refresh' AND grant_id=?", grantId);

  assert.ok(!(await call("nathan_mcp_registered_client_set_disabled", { clientId: registered, disabled: true, confirm: "CONFIRM DISABLE MCP CLIENT " + registered })).isError);

  // The live refresh token, the one just rotated (grace path) and an unused code: all refused as
  // unauthorized_client, none used up, nothing revoked, no replay audit.
  for (const [name, attempt] of [["live refresh", () => refresh(registered, second.body.refresh_token)],
    ["rotated refresh within grace", () => refresh(registered, first.refresh_token)],
    ["unused code", () => exchange(registered, pendingCode)]]) {
    const refused = await attempt();

    assert.equal(refused.status, 401, name);
    assert.equal(refused.body.error, "unauthorized_client", name);
  }

  assert.ok(await one("SELECT 1 AS x FROM nathan_mcp_grants WHERE id=?", grantId), "the grant still exists");
  assert.equal(await auditCount("mcp_grant_revoke", grantId), reuseRows, "no refresh_reuse revocation");
  assert.equal(await grantActive(second.body.access_token), false, "but it is dormant while the client is disabled");

  // The guard the batches use: with the client blocked, the statement that uses up a refresh token
  // (or a code) matches nothing, whatever the caller checked before.
  const guarded = await db.prepare("UPDATE nathan_mcp_artifacts SET kind='used_refresh' WHERE hash=?3 AND kind='refresh' AND " + CLIENT_MAY_USE_NOW)
    .bind(registered, RESOURCE, live.hash).run();

  assert.equal(guarded.meta.changes, 0, "a blocked client uses nothing up");

  const again = await askEnable(registered);
  const tap = await approve(again.value.approvalUrl);

  await page(again.value.approvalUrl, tap.stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(tap.html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(await grantActive(second.body.access_token), true, "re-enabling restores the dormant grant");

  const resumed = await refresh(registered, second.body.refresh_token);

  assert.equal(resumed.status, 200, JSON.stringify(resumed.body));

  const late = await exchange(registered, pendingCode);

  assert.equal(late.status, 200, "the code refused while blocked was not used up: " + JSON.stringify(late.body));
});

test("the generic client tool asks for a passkey approval for a registered client and never enables it", async () => {
  assert.ok(!(await call("nathan_mcp_registered_client_set_disabled", { clientId: registered, disabled: true, confirm: "CONFIRM DISABLE MCP CLIENT " + registered })).isError);

  const asked = await call("nathan_client_set_disabled", { clientId: registered, disabled: false, confirm: "CONFIRM ENABLE " + registered });

  assert.ok(!asked.isError, asked.text);
  assert.equal(asked.value.approvalRequired, true);
  assert.match(asked.value.approvalUrl, /\/approve\/oauth-client\//);
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", registered)).disabled, 1);
});

let cursor;

test("one passkey tap decides one registered-client approval; a denial leaves the client disabled", async () => {
  const created = await createClient("Cursor");

  assert.ok(!created.isError, created.text);
  cursor = created.value.clientId;

  const windsurf = (await createClient("Windsurf")).value.clientId;
  const first = await askEnable(cursor);
  const second = await askEnable(windsurf);
  const { html, stepped } = await approve(first.value.approvalUrl);
  const secondHtml = await (await page(second.value.approvalUrl, stepped.cookie)).text();
  const headers = { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" };
  const decide = (url, cookie, decision, csrf) => page(url, cookie, { method: "POST", body: new URLSearchParams({ decision, csrf }).toString(), headers });

  assert.equal((await decide(first.value.approvalUrl, stepped.cookie, "approve", csrfOf(html))).status, 200);
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", cursor)).disabled, 0);

  const reused = await page(second.value.approvalUrl, stepped.cookie);

  assert.equal(reused.status, 401, "the tap that approved Cursor cannot decide Windsurf");
  assert.equal((await decide(second.value.approvalUrl, stepped.cookie, "deny", csrfOf(secondHtml))).status, 403);

  const fresh = await approve(second.value.approvalUrl);
  const denied = await decide(second.value.approvalUrl, fresh.stepped.cookie, "deny", csrfOf(fresh.html));

  assert.equal(denied.status, 200, await denied.clone().text());
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", windsurf)).disabled, 1, "a denial enables nothing");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='oauth_client_enable_approval' AND outcome='denied' AND instr(target, ?)=1", windsurf));
  assert.equal(await one("SELECT 1 AS x FROM nathan_oauth_client_approvals WHERE client_id=?", windsurf), null, "the denied link is spent");
});

test("switching registered clients only on revokes every self-registered connection for good; off needs a passkey too", async () => {
  // The setting is off here.
  assert.equal(await settingOf(RESOURCE), 0);

  const dcr = await connect(selfClient);
  const dcrRotated = await refresh(selfClient, dcr.refresh_token);
  const dcrPending = await codeFor(selfClient);
  const elsewhere = await connect(selfClient, OTHER);
  const kept = await connect(cursor);
  const dcrGrant = (await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=? ORDER BY created_at DESC LIMIT 1", selfClient, RESOURCE)).id;

  assert.equal(dcrRotated.status, 200);
  assert.ok(await one("SELECT 1 AS x FROM nathan_mcp_artifacts WHERE grant_id=?", dcrGrant), "the connection has refresh tokens");

  // Asking off while it is off changes nothing and needs nothing.
  assert.equal((await askSetting(RESOURCE, false)).value.approvalRequired, false);

  // A newer request for the server replaces the pending one; the first link is dead.
  const stale = await askSetting(RESOURCE, true);
  const asked = await askSetting(RESOURCE, true);

  assert.equal((await approve(stale.value.approvalUrl)).opened.status, 410, "a replaced request is void");

  const live = await one("SELECT count(*) AS n FROM nathan_mcp_grants WHERE resource=? AND client_id=?", RESOURCE, selfClient);
  const { html, stepped } = await approve(asked.value.approvalUrl);

  assert.match(html, new RegExp("permanently revokes " + live.n + " connection\\(s\\)"));
  assert.match(html, /1 pending sign-in\(s\)/);
  assert.equal(await settingOf(RESOURCE), 0, "viewing changes nothing");

  const decided = await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(decided.status, 200, await decided.clone().text());
  assert.equal(await settingOf(RESOURCE), 1);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_registered_only' AND outcome='succeeded_passkey_approval' AND target=?",
    RESOURCE + " from=0 to=1 revoked_grants=" + live.n + " revoked_pending=1"));
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_grants WHERE resource=? AND client_id IN (SELECT client_id FROM nathan_mcp_clients WHERE registered=0)", RESOURCE),
    null, "every self-registered connection to the server is gone");
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_artifacts WHERE grant_id=?", dcrGrant), null, "with its refresh tokens");
  assert.equal(await grantActive(kept.access_token), true, "registered clients' connections are untouched");
  assert.equal(await grantActive(elsewhere.access_token, OTHER), true, "other servers' connections are untouched");

  // Off is a passkey approval too, and revives nothing.
  const off = await askSetting(RESOURCE, false);

  assert.equal(off.value.approvalRequired, true);
  assert.equal(await settingOf(RESOURCE), 1, "asking never switches");

  const offTap = await approve(off.value.approvalUrl);

  assert.match(offTap.html, /stay revoked/);

  const denied = await page(off.value.approvalUrl, offTap.stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "deny", csrf: csrfOf(offTap.html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(denied.status, 200);
  assert.equal(await settingOf(RESOURCE), 1, "a denial switches nothing");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_registered_only_approval' AND outcome='denied' AND target=?",
    RESOURCE + " registered_only=off"));

  // A change to the server voids a pending switch.
  const voided = await askSetting(RESOURCE, false);

  await sql("UPDATE nathan_mcp_resources SET enabled=0 WHERE identifier=?", RESOURCE);
  await sql("UPDATE nathan_mcp_resources SET enabled=1 WHERE identifier=?", RESOURCE);
  assert.equal((await approve(voided.value.approvalUrl)).opened.status, 410);

  assert.ok(!(await setOnly(RESOURCE, false)).isError);
  assert.equal((await refresh(selfClient, dcrRotated.body.refresh_token)).body.error, "invalid_grant", "the revoked refresh token stays dead");
  assert.equal(await grantActive(dcrRotated.body.access_token), false, "and so does its access token");
  assert.equal((await exchange(selfClient, dcrPending)).body.error, "invalid_grant", "and its pending code");
});

test("review L3: moving a server to another application disables the clients registered for it", async () => {
  const tokens = await connect(cursor);

  assert.equal(await grantActive(tokens.access_token), true);
  await sql("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('notes2','notes2.example.test',1,'approved')");
  await sql("UPDATE nathan_mcp_resources SET app_id='notes2' WHERE identifier=?", RESOURCE);

  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", cursor)).disabled, 1, "an approval for the old application does not carry over");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_registered_client_disable' AND outcome='succeeded_app_move' AND target=?",
    cursor + " resource=" + RESOURCE + " app=notes->notes2"));
  assert.equal(await grantActive(tokens.access_token), false);

  await sql("UPDATE nathan_mcp_resources SET app_id='notes' WHERE identifier=?", RESOURCE);
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", cursor)).disabled, 1, "moving back does not re-enable it");

  const unrelated = await one("SELECT count(*) AS n FROM nathan_security_audit WHERE outcome='succeeded_app_move' AND instr(target, ?)>0", "resource=" + OTHER);

  assert.equal(unrelated.n, 0, "other servers' clients are untouched");
});

test("review L4: the per-server cap and unique names hold under concurrent creates", async () => {
  const duplicate = await Promise.all([createClient("Twin"), createClient("Twin")]);

  assert.equal(duplicate.filter(r => !r.isError).length, 1, duplicate.map(r => r.text).join(" | "));
  assert.equal((await one("SELECT count(*) AS n FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=? AND client_name='Twin'", RESOURCE)).n, 1);

  const existing = (await one("SELECT count(*) AS n FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=?", RESOURCE)).n;

  for (let i = existing; i < 19; i++) assert.ok(!(await createClient("Filler " + i)).isError);

  const racing = await Promise.all([createClient("Last A"), createClient("Last B")]);

  assert.equal(racing.filter(r => !r.isError).length, 1, racing.map(r => r.text).join(" | "));
  assert.equal((await one("SELECT count(*) AS n FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=?", RESOURCE)).n, 20);
  assert.match((await createClient("One too many")).text, /At most 20/);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_registered_client_register' AND outcome='rejected'"));
});

test("Studio removes a registered client with its connections; its tokens stop at once", async () => {
  const removed = await studioPost(worker, ORIGIN, "/studio/api/v1/mcp/servers/clients",
    { op: "client.remove", clientId: registered, confirm: "CONFIRM REMOVE MCP CLIENT " + registered }, admin.cookie);

  assert.equal(removed.status, 200, await removed.clone().text());
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_clients WHERE client_id=?", registered), null);
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_grants WHERE client_id=?", registered), null);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_client_remove' AND outcome='succeeded' AND instr(target, ?)=1", registered));
  const gone = await page(authorizeUrl(registered, base64url(crypto.getRandomValues(new Uint8Array(32)))), admin.cookie, { redirect: "manual" });

  assert.equal(gone.status === 200 || gone.status === 302, false, "it can no longer authorize (" + gone.status + ")");
});

test("a server can exclude application permissions: never offered, requested or issued, even to an administrator or through Full access", async () => {
  const THIRD = "https://notes-three.example.test/mcp";

  const register = (identifier, extra) => registerActiveServer({ identifier, app: "notes", name: "Notes three",
    confirm: "CONFIRM REGISTER MCP " + identifier, ...extra });

  assert.match((await register("https://notes-four.example.test/mcp", { excludedScopes: ["notes:delete"] })).text, /not a permission of the application/);
  assert.equal((await register("https://notes-four.example.test/mcp", { excludedScopes: ["notes:write"], aliases: { "notes:edit": ["notes:write"] } })).isError, true,
    "an alias cannot name an excluded permission");

  const created = await register(THIRD, { excludedScopes: ["notes:write"], full: "notes:full" });

  assert.ok(!created.isError, created.text);
  assert.deepEqual(created.value.excludedScopes, ["notes:write"]);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_register' AND target=?", THIRD + " app=notes excluded=none->notes:write"));

  const client = await selfRegister();

  const start = async scope => {
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const url = new URL(authorizeUrl(client, verifier, THIRD));

    url.searchParams.set("scope", scope);

    return { verifier, response: await page(url.href, admin.cookie, { redirect: "manual" }) };
  };

  const asked = await start("notes:write");

  assert.equal(asked.response.status, 302, "the excluded permission cannot even be requested");
  assert.equal(new URL(asked.response.headers.get("Location")).searchParams.get("error"), "invalid_scope");

  const full = await start("notes:full");

  assert.equal(full.response.status, 200);

  const html = await full.response.text();

  assert.ok(!html.includes("notes:write"), "never offered, though the administrator holds it");

  const ticket = /name="ticket" value="([^"]+)"/.exec(html)[1];

  let issuedOnce = false;

  for (const chosen of [["notes:full"], ["notes:read", "notes:write"]]) {
    const body = new URLSearchParams({ ticket, decision: "allow" });

    for (const scope of chosen) body.append("scope", scope);

    const answered = await worker.fetch(ORIGIN + "/mcp-oauth/authorize", { method: "POST", redirect: "manual", body: body.toString(),
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: admin.cookie, Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" } });

    // The first answer redeems the ticket; the second is the same check if the first was refused.
    if (answered.status !== 302 && answered.status !== 303) continue;

    const code = new URL(answered.headers.get("Location")).searchParams.get("code");

    if (!code) continue;

    const issued = await exchange(client, { code, verifier: full.verifier }, THIRD);

    assert.equal(issued.status, 200, JSON.stringify(issued.body));
    assert.equal(issued.body.scope, "notes:read", "never issued, even through Full access");

    const status = await (await form("/mcp-oauth/grant", { resource: THIRD }, { Authorization: "Bearer " + issued.body.access_token })).json();

    assert.deepEqual(status.scopes, ["notes:read"], "and never effective");
    issuedOnce = true;
    break;
  }

  assert.ok(issuedOnce, "a consent answer produced a token to check");

  // An update that does not name excludedScopes keeps them.
  const updated = await register(THIRD, { confirmUpdate: "CONFIRM UPDATE MCP " + THIRD });

  assert.ok(!updated.isError, updated.text);
  assert.equal((await one("SELECT excluded_scopes AS v FROM nathan_mcp_resources WHERE identifier=?", THIRD)).v, '["notes:write"]');
});

/** These tests check catalog and approval rules, not rate limits: each starts in a fresh limit window. */
const freshLimits = () => sql("DELETE FROM nathan_mcp_limits");

const registerServer = (identifier, extra = {}) => registerActiveServer({ identifier, app: "notes", name: "Notes",
  confirm: "CONFIRM REGISTER MCP " + identifier, ...extra });

const scopeOp = (body, cookie = admin.cookie) => studioPost(worker, ORIGIN, "/studio/api/v1/mcp/servers/scopes", body, cookie);

test("over the per-person consent limit, authorize answers a 429 page with no redirect; a fresh window serves the consent page", async () => {
  await freshLimits();

  const client = await selfRegister();
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  // allowRequests key for "mcp-oauth:consent" and admin-1 in a minute, filled to its limit of 30.

  const fill = bucket => sql("INSERT INTO nathan_mcp_limits(id,request_count,expires_at) VALUES (?,30,?) ON CONFLICT(id) DO UPDATE SET request_count=30",
    "mcp-oauth:consent:" + createHash("sha256").update("admin-1").digest("base64url").slice(0, 22) + ":" + bucket, (bucket + 2) * 60);

  let checked = false;

  // Fill the current minute and ask; if the minute rolled over in between, refill the new one and ask again.
  for (let attempt = 0; attempt < 3 && !checked; attempt++) {
    const bucket = Math.floor(Date.now() / 60000);

    await fill(bucket);

    const limited = await page(authorizeUrl(client, verifier), admin.cookie, { redirect: "manual" });

    if (Math.floor(Date.now() / 60000) !== bucket) continue;

    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get("Location"), null, "an error page, never a redirect");
    assert.match(await limited.text(), /Too many requests/);
    await fill(Math.floor(Date.now() / 60000));
    await assert.rejects(authorize(client, verifier), /authorize answered 429 without a redirect: .*Too many requests/);
    checked = true;
  }

  assert.ok(checked, "the limit was checked within one minute");

  await freshLimits();

  const fresh = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))));

  assert.ok(fresh.ticket, "a fresh window serves the consent page");
});

test("re-review M1: an alias or Full access marker can never take an excluded permission's name", async () => {
  await freshLimits();

  const FIVE = "https://notes-five.example.test/mcp";

  for (const extra of [{ full: "notes:write" }, { aliases: { "notes:write": ["notes:read"] } }]) {
    const refused = await registerServer(FIVE, { excludedScopes: ["notes:write"], ...extra });

    assert.equal(refused.isError, true, JSON.stringify(extra));
    assert.match(refused.text, /Invalid (Full access marker|alias)/);
  }

  const created = await registerServer(FIVE, { excludedScopes: ["notes:write"] });

  assert.ok(!created.isError, created.text);

  for (const body of [{ op: "full.set", identifier: FIVE, full: "notes:write" }, { op: "alias.set", identifier: FIVE, alias: "notes:write", scopes: ["notes:read"] }]) {
    const refused = await scopeOp(body);

    assert.notEqual(refused.status, 200, body.op + " " + await refused.clone().text());
    assert.match(await refused.text(), /Invalid (Full access marker|alias)/);
  }

  const stored = await one("SELECT full_scope AS f, aliases AS a FROM nathan_mcp_resources WHERE identifier=?", FIVE);

  assert.deepEqual([stored.f, stored.a], [null, "{}"]);
});

test("re-review M1: changing exclusions or the Full access marker drops those tokens from stored grants, so a lift grants nothing", async () => {
  await freshLimits();

  const SIX = "https://notes-six.example.test/mcp";

  assert.ok(!(await registerServer(SIX, { full: "notes:all" })).isError);

  const client = await selfRegister();
  const tokens = await connect(client, SIX);
  const grant = await one("SELECT id, scope FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, SIX);

  // As if the person had consented to everything before the exclusion (and through Full access).
  await sql("UPDATE nathan_mcp_grants SET scope='notes:all notes:read notes:write' WHERE id=?", grant.id);

  const excluded = await registerServer(SIX, { excludedScopes: ["notes:write"], full: "notes:all", confirmUpdate: "CONFIRM UPDATE MCP " + SIX });

  assert.ok(!excluded.isError, excluded.text);
  assert.deepEqual(excluded.value.previous.excludedScopes, [], "the update returns the list it replaced");
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:all notes:read", "the newly excluded permission is dropped");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND target=?", SIX + " dropped=notes:write grants=" + grant.id));
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_register' AND target=?", SIX + " app=notes excluded=none->notes:write"));

  const lifted = await registerServer(SIX, { excludedScopes: [], confirmUpdate: "CONFIRM UPDATE MCP " + SIX });

  assert.ok(!lifted.isError, lifted.text);
  assert.deepEqual(lifted.value.previous.excludedScopes, ["notes:write"]);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_register' AND target=?", SIX + " app=notes excluded=notes:write->none"));
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read",
    "the replaced Full access marker is dropped too (the update omitted it)");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: SIX });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.equal(refreshed.body.scope, "notes:read", "lifting the exclusion grants nothing to an existing connection");

  const status = await (await form("/mcp-oauth/grant", { resource: SIX }, { Authorization: "Bearer " + refreshed.body.access_token })).json();

  assert.deepEqual(status.scopes, ["notes:read"]);

  // Studio's full.set drops a replaced marker the same way; a grant left with nothing is deleted.
  assert.equal((await scopeOp({ op: "full.set", identifier: SIX, full: "notes:everything" })).status, 200);
  await sql("UPDATE nathan_mcp_grants SET scope='notes:everything' WHERE id=?", grant.id);
  assert.equal((await scopeOp({ op: "full.set", identifier: SIX, full: "notes:any", confirm: "CONFIRM CHANGE MCP FULL ACCESS " + SIX })).status, 200);
  assert.equal(await one("SELECT 1 AS x FROM nathan_mcp_grants WHERE id=?", grant.id), null);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND target=?",
    SIX + " dropped=notes:everything grants=" + grant.id), "only the token the grant held is named");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_grant_revoke' AND instr(target, ?)=1 AND instr(target, 'reason=normalized_empty')>0", grant.id),
    "a grant deleted for being empty gets its own revoke row");
});

test("re-review M2: Studio scope operations and resource registration work on a server with exclusions", async () => {
  await freshLimits();

  const SEVEN = "https://notes-seven.example.test/mcp";

  const registered = await studioPost(worker, ORIGIN, "/studio/api/mcp", { op: "resource.register", identifier: SEVEN, app: "notes", name: "Notes seven",
    excludedScopes: ["notes:write"] }, admin.cookie);

  assert.equal(registered.status, 200, await registered.clone().text());
  assert.equal((await one("SELECT excluded_scopes AS v FROM nathan_mcp_resources WHERE identifier=?", SEVEN)).v, '["notes:write"]');

  const updated = await scopeOp({ op: "scope.update", identifier: SEVEN, scope: "notes:read", label: "Read notes", description: "List and read notes." });

  assert.equal(updated.status, 200, await updated.clone().text());

  const created = await scopeOp({ op: "scope.create", identifier: SEVEN, scope: "notes:write", label: "Write" });

  assert.notEqual(created.status, 200);
  assert.match(await created.text(), /excluded from this server/);

  const fresh = await scopeOp({ op: "scope.create", identifier: SEVEN, scope: "notes:archive", label: "Archive notes" });

  assert.equal(fresh.status, 200, await fresh.clone().text());
});

test("re-review L1: opposite setting requests racing never produce an approval that decides nothing", async () => {
  await freshLimits();

  const EIGHT = "https://notes-eight.example.test/mcp";

  assert.ok(!(await registerServer(EIGHT)).isError);

  const success = () => one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_resource_registered_only' AND instr(target, ?)=1", EIGHT)
    .then(r => r.n);

  // Sequential: a request for "off" while already off is a no-op that leaves the pending "on" approval alone.
  const on = await askSetting(EIGHT, true);

  assert.equal(on.value.approvalRequired, true);

  const off = await askSetting(EIGHT, false);

  assert.equal(off.value.approvalRequired, false);
  assert.match(off.value.note, /already has this value/);

  const first = await approve(on.value.approvalUrl);

  assert.equal(first.opened.status, 200, "a no-op request does not void the pending approval");

  const decidedOn = await page(on.value.approvalUrl, first.stepped.cookie, { method: "POST",
    body: new URLSearchParams({ decision: "approve", csrf: csrfOf(first.html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(decidedOn.status, 200, await decidedOn.clone().text());
  assert.equal(await settingOf(EIGHT), 1);
  assert.equal(await success(), 1);

  // Then "off" is a real request whose approval replaces nothing pending.
  const offAgain = await askSetting(EIGHT, false);

  assert.equal(offAgain.value.approvalRequired, true);

  // Concurrent: whatever links come back, approving them only ever switches the setting with one success row per switch.
  for (let round = 0; round < 2; round++) {
    const asked = await Promise.all([askSetting(EIGHT, true), askSetting(EIGHT, false)]);

    for (const answer of asked) {
      if (answer.isError || !answer.value.approvalRequired) continue;

      const before = await settingOf(EIGHT);
      const rows = await success();
      const { opened, html, stepped } = await approve(answer.value.approvalUrl);

      if (opened.status !== 200) continue;

      const decided = await page(answer.value.approvalUrl, stepped.cookie, { method: "POST",
        body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
        headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

      const after = await settingOf(EIGHT);

      assert.equal(await success() - rows, after === before ? 0 : 1, "a success row exactly when the setting switched (" + decided.status + ")");
      assert.equal(after, decided.status === 200 ? answer.value.requested ? 1 : 0 : before);
    }
  }
});

test("re-check M: lifting an exclusion while keeping the Full access marker rewrites Full grants to what they covered, so nothing is gained", async () => {
  await freshLimits();

  const NINE = "https://notes-nine.example.test/mcp";

  assert.ok(!(await registerServer(NINE, { full: "notes:all", excludedScopes: ["notes:write"] })).isError);

  const client = await selfRegister();
  const tokens = await connect(client, NINE);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, NINE);

  // The person chose Full access while notes:write was excluded.
  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", grant.id);

  const lifted = await registerServer(NINE, { full: "notes:all", excludedScopes: [], confirmUpdate: "CONFIRM UPDATE MCP " + NINE });

  assert.ok(!lifted.isError, lifted.text);

  const stored = (await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope.split(" ");

  assert.ok(stored.includes("notes:read"), stored.join(" "));
  assert.ok(!stored.includes("notes:all") && !stored.includes("notes:write"), "the marker became the scopes it covered before the lift: " + stored.join(" "));
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1 AND instr(target, 'reason=exclusion_lifted')>0",
    NINE + " grants=" + grant.id + " full=notes:all->"));

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: NINE });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:write"), "refresh never issues the lifted permission: " + refreshed.body.scope);

  const status = await (await form("/mcp-oauth/grant", { resource: NINE }, { Authorization: "Bearer " + refreshed.body.access_token })).json();

  assert.ok(status.active && !status.scopes.includes("notes:write"), JSON.stringify(status.scopes));
});

test("re-check L: a new Full access marker is dropped from grants that still held that name, in register and in Studio", async () => {
  await freshLimits();

  const TEN = "https://notes-ten.example.test/mcp";

  assert.ok(!(await registerServer(TEN, { full: "notes:all" })).isError);

  const client = await selfRegister();
  const tokens = await connect(client, TEN);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, TEN);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:read notes:legacyall' WHERE id=?", grant.id);
  assert.equal((await scopeOp({ op: "full.set", identifier: TEN, full: "notes:legacyall", confirm: "CONFIRM CHANGE MCP FULL ACCESS " + TEN })).status, 200);
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read", "Studio drops the incoming marker name");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: TEN });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.equal(refreshed.body.scope, "notes:read", "the dead token never revives as Full access");

  await sql("UPDATE nathan_mcp_grants SET scope='notes:read notes:newall' WHERE id=?", grant.id);
  assert.ok(!(await registerServer(TEN, { full: "notes:newall", confirmUpdate: "CONFIRM UPDATE MCP " + TEN })).isError);
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read", "registration drops the incoming marker name");
});

test("re-check L: normalise audit rows are written only for grants that changed", async () => {
  await freshLimits();

  const ELEVEN = "https://notes-eleven.example.test/mcp";

  assert.ok(!(await registerServer(ELEVEN, { excludedScopes: ["notes:write"] })).isError);
  assert.equal((await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1", ELEVEN)).n, 0,
    "a server without grants writes no normalise row");
});

test("re-check L: concurrent registrations either apply or answer a retryable conflict, never a silent overwrite", async () => {
  await freshLimits();

  const TWELVE = "https://notes-twelve.example.test/mcp";

  assert.ok(!(await registerServer(TWELVE)).isError);

  for (let round = 0; round < 3; round++) {
    const wanted = [["notes:write"], []];
    const answers = await Promise.all(wanted.map(excludedScopes => registerServer(TWELVE, { excludedScopes, confirmUpdate: "CONFIRM UPDATE MCP " + TWELVE })));
    const applied = answers.flatMap((answer, i) => answer.isError ? [] : [wanted[i]]);

    for (const answer of answers) if (answer.isError) assert.match(answer.text, /changed while this request ran; read it again and retry/);

    assert.ok(applied.length >= 1, "at least one registration applies");

    const stored = JSON.parse((await one("SELECT excluded_scopes AS v FROM nathan_mcp_resources WHERE identifier=?", TWELVE)).v);

    assert.ok(applied.some(list => JSON.stringify(list) === JSON.stringify(stored)), "the stored list is one that applied: " + JSON.stringify(stored));
  }
});

/** A server with Full access and notes:write excluded, and a self-registered client of it. */
async function fullServer(identifier) {
  await freshLimits();
  assert.ok(!(await registerServer(identifier, { full: "notes:all", excludedScopes: ["notes:write"] })).isError);

  return selfRegister();
}

const lift = identifier => registerServer(identifier, { full: "notes:all", excludedScopes: [], confirmUpdate: "CONFIRM UPDATE MCP " + identifier });

const answerConsent = (ticket, scope) => form("/mcp-oauth/authorize", { ticket, decision: "allow", scope },
  { Cookie: admin.cookie, Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" });

test("re-check M1: a code minted before an exclusion is lifted is never redeemed afterwards, and the lift ends it", async () => {
  const THIRTEEN = "https://notes-thirteen.example.test/mcp";
  const client = await fullServer(THIRTEEN);
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(client, verifier, THIRTEEN);
  const answered = await answerConsent(started.ticket, "notes:all");

  assert.equal(answered.status, 303, await answered.clone().text());

  const code = new URL(answered.headers.get("Location")).searchParams.get("code");

  assert.ok(!(await lift(THIRTEEN)).isError);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND instr(target, ?)=1 AND instr(target, 'codes=1')>0",
    THIRTEEN + " "), "the lift ends the pending code, audited with the count");

  const exchanged = await exchange(client, { code, verifier }, THIRTEEN);

  assert.equal(exchanged.status, 400, JSON.stringify(exchanged.body));
  assert.equal(exchanged.body.error, "invalid_grant");
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, THIRTEEN).then(r => r.n), 0, "no grant was created");
});

test("re-check M1: a code whose server configuration changed is refused even if it survived the purge", async () => {
  const FOURTEEN = "https://notes-fourteen.example.test/mcp";
  const client = await fullServer(FOURTEEN);
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(client, verifier, FOURTEEN);
  const code = new URL((await answerConsent(started.ticket, "notes:all")).headers.get("Location")).searchParams.get("code");

  // As if the code had been minted before the change and escaped the purge: change the configuration directly.
  await sql("UPDATE nathan_mcp_resources SET excluded_scopes='[]' WHERE identifier=?", FOURTEEN);

  const exchanged = await exchange(client, { code, verifier }, FOURTEEN);

  assert.equal(exchanged.status, 400);
  assert.match(exchanged.body.error_description, /permissions changed after consent/);
});

test("re-check M1: a consent page shown before a lift grants nothing when Allowed afterwards", async () => {
  const FIFTEEN = "https://notes-fifteen.example.test/mcp";
  const client = await fullServer(FIFTEEN);
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(client, verifier, FIFTEEN);

  // The ticket survives only if the purge missed it, so recreate the race: change the configuration directly.
  await sql("UPDATE nathan_mcp_resources SET excluded_scopes='[]' WHERE identifier=?", FIFTEEN);

  const answered = await answerConsent(started.ticket, "notes:all");

  assert.equal(answered.status, 409);
  assert.match(await answered.text(), /permissions changed/);
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_artifacts WHERE kind='code' AND json_extract(data,'$.resource')=?", FIFTEEN).then(r => r.n), 0);

  // And through registration, the pending page is ended outright.
  await sql("UPDATE nathan_mcp_resources SET excluded_scopes='[\"notes:write\"]' WHERE identifier=?", FIFTEEN);

  const again = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), FIFTEEN);

  assert.ok(!(await lift(FIFTEEN)).isError);

  const late = await answerConsent(again.ticket, "notes:all");

  assert.notEqual(late.status, 303, "a page shown before the lift never yields a code");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND instr(target, ?)=1 AND instr(target, 'consents=1')>0", FIFTEEN + " "));
});

test("re-check M1: the connections form loaded before a lift saves nothing afterwards; a fresh one works", async () => {
  const SIXTEEN = "https://notes-sixteen.example.test/mcp";
  const client = await fullServer(SIXTEEN);

  await connect(client, SIXTEEN);

  const grant = await one("SELECT id, scope FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, SIXTEEN);

  const formOf = async () => {
    const html = await (await page(ORIGIN + "/connections", admin.cookie)).text();
    const catalog = new RegExp('name="grant" value="' + grant.id + '"[^>]*>\\s*<input type="hidden" name="catalog" value="([^"]+)"').exec(html)?.[1];
    const granted = new RegExp('name="grant" value="' + grant.id + '"[^>]*>\\s*<input type="hidden" name="catalog" value="[^"]+"[^>]*>\\s*<input type="hidden" name="granted" value="([^"]+)"').exec(html)?.[1];

    return { csrf: csrfOf(html), catalog, granted };
  };

  const save = ({ csrf, catalog, granted }) => form("/connections", { csrf, grant: grant.id, catalog, granted, action: "save", scope: "notes:all" },
    { Cookie: admin.cookie, Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" });

  const loaded = await formOf();

  assert.ok(loaded.catalog, "the form carries the server's configuration");
  assert.ok(!(await lift(SIXTEEN)).isError);

  const before = (await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope;
  const stale = await save(loaded);

  assert.equal(stale.status, 409, await stale.clone().text());
  assert.match(await stale.text(), /permissions changed/);
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, before, "nothing was saved");

  const fresh = await save(await formOf());

  assert.equal(fresh.status, 303, "a form loaded after the change saves, showing what Full access now means");
});

test("re-check L1: lifting an exclusion rewrites hundreds of Full grants in one bounded batch", async () => {
  const SEVENTEEN = "https://notes-seventeen.example.test/mcp";
  const client = await fullServer(SEVENTEEN);

  await connect(client, SEVENTEEN);

  const seed = await one("SELECT * FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, SEVENTEEN);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", seed.id);

  for (let i = 0; i < 300; i++)
    await sql("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,created_at,updated_at,expires_at) VALUES (?,?,?,?,?,?,?,?)",
      "nmcp_g_bulk" + String(i).padStart(4, "0") + "x".repeat(32), seed.user_id, seed.client_id, SEVENTEEN, "notes:all", seed.created_at, seed.created_at, seed.expires_at);

  const lifted = await lift(SEVENTEEN);

  assert.ok(!lifted.isError, lifted.text);
  const scopeStrings = (await db.prepare("SELECT scope, count(*) AS n FROM nathan_mcp_grants WHERE resource=? GROUP BY scope").bind(SEVENTEEN).all()).results;

  assert.equal(scopeStrings.length, 1, "every Full grant became the same concrete scopes: " + JSON.stringify(scopeStrings));

  const covered = scopeStrings[0].scope.split(" ");

  assert.ok(covered.includes("notes:read") && !covered.includes("notes:write") && !covered.includes("notes:all"),
    "exactly what Full covered before the lift: " + scopeStrings[0].scope);
  assert.equal(await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1 AND instr(target, 'reason=exclusion_lifted')>0",
    SEVENTEEN + " ").then(r => r.n), 1, "one audit row names all the grants with that scope");
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_grants WHERE resource=?", SEVENTEEN).then(r => r.n), 301);
});

test("re-check I3: the normalise audit names only the tokens grants actually held", async () => {
  const EIGHTEEN = "https://notes-eighteen.example.test/mcp";
  const client = await fullServer(EIGHTEEN);

  await connect(client, EIGHTEEN);

  // Studio replaces the marker: the old one is held by no grant here (consent chose notes:read), the new one by none either.
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, EIGHTEEN);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:read notes:all' WHERE id=?", grant.id);
  assert.equal((await scopeOp({ op: "full.set", identifier: EIGHTEEN, full: "notes:everything", confirm: "CONFIRM CHANGE MCP FULL ACCESS " + EIGHTEEN })).status, 200);

  const row = await one("SELECT target FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1 ORDER BY created_at DESC, rowid DESC LIMIT 1", EIGHTEEN + " ");

  assert.match(row.target, / dropped=notes:all grants=/, "only the token a grant held is listed: " + row.target);
});

test("re-check I3: an approval that can no longer switch anything gets the 409 Nothing to switch page and switches nothing", async () => {
  await freshLimits();

  const NINETEEN = "https://notes-nineteen.example.test/mcp";

  assert.ok(!(await registerServer(NINETEEN)).isError);

  const asked = await askSetting(NINETEEN, true);
  const { opened, html, stepped } = await approve(asked.value.approvalUrl);

  assert.equal(opened.status, 200, html);

  // A concurrent writer switches the setting between the page's checks and the decision's batch.
  await sql("CREATE TRIGGER test_switch_meanwhile BEFORE INSERT ON nathan_oauth_client_approval_evidence_uses " +
    "WHEN NEW.token_digest IN (SELECT token_digest FROM nathan_oauth_client_approvals WHERE client_id LIKE 'mcpset_%') " +
    "BEGIN UPDATE nathan_mcp_resources SET registered_clients_only=1 WHERE identifier='" + NINETEEN + "'; END");

  try {
    const success = () => one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_resource_registered_only' AND instr(target, ?)=1", NINETEEN).then(r => r.n);
    const rows = await success();

    const decided = await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
      headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

    assert.equal(decided.status, 409, await decided.clone().text());
    assert.match(await decided.text(), /Nothing to switch/);
    assert.equal(await success(), rows, "no success row for a switch this approval did not make");
  } finally {
    await sql("DROP TRIGGER IF EXISTS test_switch_meanwhile");
  }
});

/** The connections form for `grantId` as the admin sees it now. */
async function connectionsForm(grantId) {
  const html = await (await page(ORIGIN + "/connections", admin.cookie)).text();
  const catalog = new RegExp('name="grant" value="' + grantId + '"[^>]*>\\s*<input type="hidden" name="catalog" value="([^"]+)"').exec(html)?.[1];
  const granted = new RegExp('name="grant" value="' + grantId + '"[^>]*>\\s*<input type="hidden" name="catalog" value="[^"]+"[^>]*>\\s*<input type="hidden" name="granted" value="([^"]+)"').exec(html)?.[1];

  return { csrf: csrfOf(html), catalog, granted };
}

const saveConnection = (grantId, fields, scope) => form("/connections", { ...fields, grant: grantId, action: "save", scope },
  { Cookie: admin.cookie, Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" });

test("re-check LOW 3: a connections form whose grant changed after it was shown saves nothing (409); a disconnected one is 404", async () => {
  const TWENTY = "https://notes-twenty.example.test/mcp";
  const client = await fullServer(TWENTY);

  await connect(client, TWENTY);

  const grant = await one("SELECT id, scope FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, TWENTY);
  const shown = await connectionsForm(grant.id);

  assert.ok(shown.catalog && shown.granted, "the form carries the configuration and the grant it showed");

  // The grant changes between render and save (another tab, a normalisation), the configuration does not.
  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", grant.id);

  const stale = await saveConnection(grant.id, shown, "notes:all");

  assert.equal(stale.status, 409, await stale.clone().text());
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:all", "nothing was saved over the change");
  assert.equal((await saveConnection(grant.id, await connectionsForm(grant.id), "notes:read")).status, 303, "a reloaded form saves");

  const before = await connectionsForm(grant.id);

  await sql("DELETE FROM nathan_mcp_grants WHERE id=?", grant.id);

  const gone = await saveConnection(grant.id, before, "notes:read");

  assert.equal(gone.status, 404, await gone.clone().text());
  assert.match(await gone.text(), /Connection not found/);
});

test("re-check LOW 4: past 200 distinct Full grants a lift still succeeds; the rest narrow and one audit row names them", async () => {
  const TWENTY_ONE = "https://notes-twenty-one.example.test/mcp";
  const client = await fullServer(TWENTY_ONE);

  await connect(client, TWENTY_ONE);

  const seed = await one("SELECT * FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, TWENTY_ONE);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", seed.id);

  // 205 distinct stored strings: the marker plus a dead token unique to each grant (a stored grant may
  // hold names that mean nothing now), so the rewrite limit is exceeded.
  for (let i = 0; i < 205; i++)
    await sql("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,created_at,updated_at,expires_at) VALUES (?,?,?,?,?,?,?,?)",
      "nmcp_g_many" + String(i).padStart(4, "0") + "x".repeat(32), seed.user_id, seed.client_id, TWENTY_ONE, "notes:all notes:legacy" + i,
      seed.created_at, seed.created_at, seed.expires_at);

  const lifted = await lift(TWENTY_ONE);

  assert.ok(!lifted.isError, "the lift is never refused: " + lifted.text);

  const grants = (await db.prepare("SELECT scope FROM nathan_mcp_grants WHERE resource=?").bind(TWENTY_ONE).all()).results;

  for (const { scope } of grants) {
    const tokens = scope.split(" ");

    assert.ok(!tokens.includes("notes:write") && !tokens.includes("notes:all"), "nothing widens and no grant keeps the marker: " + scope);
  }

  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1 AND instr(target, 'reason=rewrite_limit')>0",
    TWENTY_ONE + " "), "one audit row names the grants past the limit");

  // The refresh and grant check of the seed connection never carry the lifted permission.
  assert.ok(!(await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", seed.id).then(r => r?.scope ?? "")).split(" ").includes("notes:write"));
});

test("re-check INFO 6: deleting a scope ends pending consent pages and codes; expired items are not counted", async () => {
  const TWENTY_TWO = "https://notes-twenty-two.example.test/mcp";
  const client = await fullServer(TWENTY_TWO);
  const started = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), TWENTY_TWO);

  assert.ok(started.ticket, "a consent page is pending");

  // An expired consent of the same server, not yet pruned, must not be counted as revoked.
  await sql("INSERT INTO nathan_mcp_artifacts(hash,kind,grant_id,data,expires_at) VALUES (?,?,NULL,?,unixepoch()-10)",
    "expired-consent-" + "x".repeat(40), "consent", JSON.stringify({ resource: TWENTY_TWO, clientId: client }));
  await sql("INSERT OR IGNORE INTO nathan_rbac_permissions(app_id,key,description) VALUES ('notes','notes:scratch','Scratch')");

  const deleted = await scopeOp({ op: "scope.delete", identifier: TWENTY_TWO, scope: "notes:scratch", confirm: "CONFIRM DELETE MCP SCOPE " + TWENTY_TWO + " notes:scratch" });

  assert.equal(deleted.status, 200, await deleted.clone().text());

  const row = await one("SELECT target FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND instr(target, ?)=1 AND instr(target, 'reason=scope_deleted')>0", TWENTY_TWO + " ");

  assert.ok(row, "scope.delete purges like the other configuration changes");
  assert.match(row.target, / codes=0 consents=1 /, "only the live consent is counted: " + row.target);
  assert.notEqual((await answerConsent(started.ticket, "notes:read")).status, 303, "the page shown before the deletion never yields a code");
});

/** A server with Full access where notes:write is sensitive (so Full does not cover it), and a self-registered client. */
async function sensitiveServer(identifier) {
  await freshLimits();

  const registered = await registerServer(identifier, { full: "notes:all",
    scopes: { "notes:write": { label: "Write notes", description: "Create and edit notes.", group: "notes", sensitive: true } } });

  assert.ok(!registered.isError, registered.text);

  return selfRegister();
}

const relaxInStudio = identifier => scopeOp({ op: "scope.update", identifier, scope: "notes:write", sensitive: false,
  confirm: "CONFIRM RELAX MCP SCOPE " + identifier + " notes:write" });

async function assertNeverWrites(client, refreshToken, identifier) {
  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: client, resource: identifier });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:write"), "refresh never issues the relaxed scope: " + refreshed.body.scope);

  const status = await (await form("/mcp-oauth/grant", { resource: identifier }, { Authorization: "Bearer " + refreshed.body.access_token })).json();

  assert.ok(status.active && !status.scopes.includes("notes:write"), JSON.stringify(status.scopes));
}

test("option A: relaxing a sensitive scope in Studio rewrites Full grants to what they covered before, so nothing is gained", async () => {
  const R = "https://notes-relax-studio.example.test/mcp";
  const client = await sensitiveServer(R);
  const tokens = await connect(client, R);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R);

  // The person chose Full access while notes:write was sensitive.
  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", grant.id);

  const relaxed = await relaxInStudio(R);

  assert.equal(relaxed.status, 200, await relaxed.clone().text());

  const stored = (await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope.split(" ");

  assert.ok(stored.includes("notes:read") && !stored.includes("notes:all") && !stored.includes("notes:write"),
    "the marker became the scopes it covered before the relax: " + stored.join(" "));
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1 AND instr(target, 'reason=scope_relaxed')>0",
    R + " grants=" + grant.id + " full=notes:all->"));
  await assertNeverWrites(client, tokens.refresh_token, R);
});

test("option A: relaxing a sensitive scope through registration rewrites Full grants the same way", async () => {
  const R = "https://notes-relax-register.example.test/mcp";
  const client = await sensitiveServer(R);
  const tokens = await connect(client, R);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", grant.id);

  // Registering again without the sensitive flag relaxes notes:write.
  const relaxed = await registerServer(R, { full: "notes:all", confirmUpdate: "CONFIRM UPDATE MCP " + R });

  assert.ok(!relaxed.isError, relaxed.text);
  const stored = (await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope.split(" ");

  assert.ok(stored.includes("notes:read") && !stored.includes("notes:all") && !stored.includes("notes:write"), stored.join(" "));
  await assertNeverWrites(client, tokens.refresh_token, R);
});

test("option A: a consent page shown before a relax grants nothing afterwards (purged, and refused by the binding)", async () => {
  const R = "https://notes-relax-consent.example.test/mcp";
  const client = await sensitiveServer(R);
  const started = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), R);

  assert.equal((await relaxInStudio(R)).status, 200);

  const late = await answerConsent(started.ticket, "notes:all");

  assert.notEqual(late.status, 303, "a page shown before the relax never yields a code");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND instr(target, ?)=1 " +
    "AND instr(target, 'consents=1')>0 AND instr(target, 'reason=scope_metadata_changed')>0", R + " "));

  // A page that escaped the purge is refused by the binding: change the metadata directly.
  await sql("UPDATE nathan_mcp_scopes SET sensitive=1 WHERE resource=? AND scope='notes:write'", R);

  const again = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), R);

  await sql("UPDATE nathan_mcp_scopes SET sensitive=0 WHERE resource=? AND scope='notes:write'", R);

  const refused = await answerConsent(again.ticket, "notes:all");

  assert.equal(refused.status, 409);
  assert.match(await refused.text(), /permissions changed/);
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_artifacts WHERE kind='code' AND json_extract(data,'$.resource')=?", R).then(r => r.n), 0, "no code was minted");
});

test("option A: a code minted before a relax is ended by it, and refused if it escaped", async () => {
  const R = "https://notes-relax-code.example.test/mcp";
  const client = await sensitiveServer(R);
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const code = new URL((await answerConsent((await authorize(client, verifier, R)).ticket, "notes:all")).headers.get("Location")).searchParams.get("code");

  assert.equal((await relaxInStudio(R)).status, 200);

  const exchanged = await exchange(client, { code, verifier }, R);

  assert.equal(exchanged.status, 400, JSON.stringify(exchanged.body));
  assert.equal(exchanged.body.error, "invalid_grant");

  // A code that escaped the purge: the metadata changes directly.
  const verifier2 = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const code2 = new URL((await answerConsent((await authorize(client, verifier2, R)).ticket, "notes:all")).headers.get("Location")).searchParams.get("code");

  await sql("UPDATE nathan_mcp_scopes SET sensitive=1 WHERE resource=? AND scope='notes:write'", R);

  const escaped = await exchange(client, { code: code2, verifier: verifier2 }, R);

  assert.equal(escaped.status, 400);
  assert.match(escaped.body.error_description, /permissions changed after consent/);
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R).then(r => r.n), 0, "no grant was created");
});

test("option A: a new prerequisite never reaches an open consent page or connections form unseen", async () => {
  const R = "https://notes-requires.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(R, { full: "notes:all" })).isError);

  const client = await selfRegister();
  const started = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), R);

  // notes:read now requires notes:write, which the open page never showed as coming with it.
  const updated = await scopeOp({ op: "scope.update", identifier: R, scope: "notes:read", requires: ["notes:write"] });

  assert.equal(updated.status, 200, await updated.clone().text());

  const late = await answerConsent(started.ticket, "notes:read");

  assert.notEqual(late.status, 303, "the page shown before the change never yields a code");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND instr(target, ?)=1 AND instr(target, 'reason=scope_metadata_changed')>0", R + " "));

  // A connections form loaded before a prerequisite change saves nothing.
  await sql("UPDATE nathan_mcp_scopes SET requires='[]' WHERE resource=? AND scope='notes:read'", R);
  await connect(client, R);

  const grant = await one("SELECT id, scope FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R);
  const loaded = await connectionsForm(grant.id);

  await sql("UPDATE nathan_mcp_scopes SET requires='[\"notes:write\"]' WHERE resource=? AND scope='notes:read'", R);

  const stale = await saveConnection(grant.id, loaded, "notes:read");

  assert.equal(stale.status, 409, await stale.clone().text());
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, grant.scope, "nothing was saved");
});

test("option A: making a scope sensitive only narrows Full access, with no rewrite", async () => {
  const R = "https://notes-tighten.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(R, { full: "notes:all" })).isError);

  const client = await selfRegister();
  const tokens = await connect(client, R);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", grant.id);

  const tightened = await scopeOp({ op: "scope.update", identifier: R, scope: "notes:write", sensitive: true });

  assert.equal(tightened.status, 200, await tightened.clone().text());
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:all", "tightening leaves the grant as consented");
  assert.equal(await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1", R + " ").then(r => r.n), 0);
  await assertNeverWrites(client, tokens.refresh_token, R);
});

test("re-check LOW-1: excluding a sensitive scope is not a relax: Full grants are not rewritten", async () => {
  const R = "https://notes-exclude-sensitive.example.test/mcp";
  const client = await sensitiveServer(R);
  const tokens = await connect(client, R);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:all' WHERE id=?", grant.id);

  // Excluding the sensitive notes:write (its metadata has to go, as it leaves the catalog) only narrows.
  const excluded = await registerServer(R, { full: "notes:all", excludedScopes: ["notes:write"], confirmUpdate: "CONFIRM UPDATE MCP " + R });

  assert.ok(!excluded.isError, excluded.text);
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:all", "the Full grant stays as consented");
  assert.equal(await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_grant_normalize' AND instr(target, ?)=1 AND instr(target, 'reason=scope_relaxed')>0",
    R + " ").then(r => r.n), 0, "nothing was relaxed");
  await assertNeverWrites(client, tokens.refresh_token, R);
});

test("re-check LOW-2: deleting a scope drops it from grants on every server of the app, so re-creating it grants nothing unseen", async () => {
  const A = "https://notes-delete-a.example.test/mcp", B = "https://notes-delete-b.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(A, { full: "notes:all" })).isError);
  assert.ok(!(await registerServer(B, { full: "notes:every" })).isError);

  const created = await scopeOp({ op: "scope.create", identifier: A, scope: "notes:purge", label: "Purge", description: "Delete everything.", group: "notes", sensitive: true });

  assert.equal(created.status, 200, await created.clone().text());
  await sql("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:purge')");

  const client = await selfRegister();
  const tokens = await connect(client, B);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, B);

  // On the sibling server the person ticked Full access and the sensitive notes:purge.
  await sql("UPDATE nathan_mcp_grants SET scope='notes:every notes:purge' WHERE id=?", grant.id);

  const deleted = await scopeOp({ op: "scope.delete", identifier: A, scope: "notes:purge", confirm: "CONFIRM DELETE MCP SCOPE " + A + " notes:purge" });

  assert.equal(deleted.status, 200, await deleted.clone().text());
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:every", "the sibling's grant no longer holds the name");

  // A different permission under the same name, mapped to the role again.
  const recreated = await scopeOp({ op: "scope.create", identifier: A, scope: "notes:purge", label: "Purge", description: "Something new.", group: "notes", sensitive: true });

  assert.equal(recreated.status, 200, await recreated.clone().text());
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:purge')");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: B });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:purge"), "the re-created permission is never issued unseen: " + refreshed.body.scope);
  assert.equal((await scopeOp({ op: "scope.delete", identifier: A, scope: "notes:purge", confirm: "CONFIRM DELETE MCP SCOPE " + A + " notes:purge" })).status, 200);
});

test("re-check LOW-3: a scope created as sensitive on one server is sensitive on its siblings, so their Full grants never cover it", async () => {
  const R1 = "https://notes-sibling-one.example.test/mcp", R2 = "https://notes-sibling-two.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(R1, {})).isError);
  assert.ok(!(await registerServer(R2, { full: "notes:every" })).isError);

  const client = await selfRegister();
  const tokens = await connect(client, R2);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, R2);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:every' WHERE id=?", grant.id);

  const created = await scopeOp({ op: "scope.create", identifier: R1, scope: "notes:nuke", label: "Nuke", description: "Delete all notes.", group: "notes", sensitive: true });

  assert.equal(created.status, 200, await created.clone().text());
  assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:nuke'", R2))?.sensitive, 1, "the sibling marks it sensitive too");
  await sql("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:nuke')");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: R2 });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:nuke"), "the sibling's Full access does not cover it: " + refreshed.body.scope);
  assert.equal((await scopeOp({ op: "scope.delete", identifier: R1, scope: "notes:nuke", confirm: "CONFIRM DELETE MCP SCOPE " + R1 + " notes:nuke" })).status, 200);
});

test("re-check INFO-5: a label-only edit leaves the metadata binding unchanged and purges nothing, even over a stale reference", async () => {
  const R = "https://notes-label-only.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(R, { full: "notes:all" })).isError);

  const client = await selfRegister();
  const started = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), R);

  assert.ok(started.ticket, "a consent page is pending");

  // A label on a scope that had no metadata row creates a row holding only defaults: no change of meaning.
  const labelled = await scopeOp({ op: "scope.update", identifier: R, scope: "notes:read", label: "Read your notes" });

  assert.equal(labelled.status, 200, await labelled.clone().text());
  assert.equal((await answerConsent(started.ticket, "notes:read")).status, 303, "the consent shown before a label edit still yields a code");

  // A stale prerequisite (a permission the app no longer has) is ignored by the live catalog, so a
  // label edit that tidies it away changes no meaning and purges nothing.
  await sql("UPDATE nathan_mcp_scopes SET requires='[\"notes:gone\"]' WHERE resource=? AND scope='notes:read'", R);

  const tidied = await scopeOp({ op: "scope.update", identifier: R, scope: "notes:read", label: "Read notes" });

  assert.equal(tidied.status, 200, await tidied.clone().text());
  assert.equal(await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND instr(target, ?)=1 AND instr(target, 'reason=scope_metadata_changed')>0",
    R + " ").then(r => r.n), 0, "no purge for a label-only edit");
});

const rbacOp = body => studioPost(worker, ORIGIN, "/studio/api/rbac", body, admin.cookie);

test("re-re-check 1: deleting a permission strips it from every sibling's requires and ends their pending consents, so re-creating it grants nothing unseen", async () => {
  const A = "https://notes-stale-a.example.test/mcp", B = "https://notes-stale-b.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(A, {})).isError);
  assert.ok(!(await registerServer(B, {})).isError);

  const created = await scopeOp({ op: "scope.create", identifier: A, scope: "notes:x", label: "X", description: "Something.", group: "notes" });

  assert.equal(created.status, 200, await created.clone().text());
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:x')");
  // On sibling B, notes:read requires notes:x.
  await sql("INSERT INTO nathan_mcp_scopes(resource,scope,requires) VALUES (?, 'notes:read', '[\"notes:x\"]') ON CONFLICT(resource,scope) DO UPDATE SET requires=excluded.requires", B);

  const deleted = await scopeOp({ op: "scope.delete", identifier: A, scope: "notes:x", confirm: "CONFIRM DELETE MCP SCOPE " + A + " notes:x" });

  assert.equal(deleted.status, 200, await deleted.clone().text());
  assert.equal((await one("SELECT requires FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:read'", B)).requires, "[]", "the sibling's requires no longer names it");

  // A consent page on B, shown while notes:x does not exist.
  const client = await selfRegister();
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(client, verifier, B);

  assert.ok(started.ticket, JSON.stringify(started));

  // A different permission under the same name, mapped to the role again.
  const recreated = await scopeOp({ op: "scope.create", identifier: A, scope: "notes:x", label: "X", description: "Something new.", group: "notes" });

  assert.equal(recreated.status, 200, await recreated.clone().text());
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:x')");
  assert.ok(await auditCount("mcp_pending_revoke", B + " "), "creating the name ended the sibling's pending consent");

  const answered = await answerConsent(started.ticket, "notes:read");

  assert.notEqual(answered.status, 303, "the old consent page grants nothing: " + answered.status);
  assert.equal((await scopeOp({ op: "scope.delete", identifier: A, scope: "notes:x", confirm: "CONFIRM DELETE MCP SCOPE " + A + " notes:x" })).status, 200);
});

test("re-re-check 2: an RBAC permission delete drops the name from grants on every server, so an RBAC re-create grants nothing unseen", async () => {
  const C = "https://notes-rbac-c.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(C, {})).isError);

  const upserted = await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:y", description: "Y" });

  assert.equal(upserted.status, 200, await upserted.clone().text());
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:y')");

  const client = await selfRegister();
  const tokens = await connect(client, C);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, C);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:read notes:y' WHERE id=?", grant.id);
  await sql("INSERT INTO nathan_mcp_scopes(resource,scope,requires) VALUES (?, 'notes:read', '[\"notes:y\"]') ON CONFLICT(resource,scope) DO UPDATE SET requires=excluded.requires", C);

  const deleted = await rbacOp({ op: "permission.delete", app: "notes", key: "notes:y" });

  assert.equal(deleted.status, 200, await deleted.clone().text());
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read", "the grant no longer holds the name");
  assert.equal((await one("SELECT requires FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:read'", C)).requires, "[]", "requires no longer names it");

  // A pending consent page, then the name is created again through RBAC and mapped.
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(client, verifier, C);

  assert.ok(started.ticket, JSON.stringify(started));

  const recreated = await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:y", description: "A different Y" });

  assert.equal(recreated.status, 200, await recreated.clone().text());
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:y')");
  assert.notEqual((await answerConsent(started.ticket, "notes:read")).status, 303, "the consent page shown before the name existed grants nothing");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: C });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:y"), "the re-created permission is never issued unseen: " + refreshed.body.scope);
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:y" })).status, 200);
});

test("re-re-check 3: a permission delete reaches every MCP server of the app, past any per-server limit", async () => {
  await freshLimits();

  const servers = Array.from({ length: 105 }, (_, i) => "https://notes-many-" + i + ".example.test/mcp");

  for (const identifier of servers) {
    await sql("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,'notes','test')", identifier);
    await sql("INSERT INTO nathan_mcp_resources(identifier,app_id,name,created_by) VALUES (?,'notes','Many','test')", identifier);
  }

  const upserted = await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:z", description: "Z" });

  assert.equal(upserted.status, 200, await upserted.clone().text());

  const last = servers.at(-1);
  const client = await selfRegister();
  const template = await one("SELECT user_id, expires_at FROM nathan_mcp_grants WHERE user_id='admin-1' LIMIT 1");

  await sql("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,expires_at) VALUES ('g-many',?,?,?,'notes:read notes:z',?)",
    template.user_id, client, last, template.expires_at);
  await sql("INSERT INTO nathan_mcp_scopes(resource,scope,requires) VALUES (?, 'notes:read', '[\"notes:z\"]')", last);

  const deleted = await rbacOp({ op: "permission.delete", app: "notes", key: "notes:z" });

  assert.equal(deleted.status, 200, await deleted.clone().text());
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id='g-many'")).scope, "notes:read", "the 105th server's grant no longer holds it");
  assert.equal((await one("SELECT requires FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:read'", last)).requires, "[]");

  for (const identifier of servers) await sql("DELETE FROM nathan_token_audiences WHERE identifier=?", identifier);
});

test("re-re-check 4: Studio never creates a scope named like a sibling server's Full access marker or alias", async () => {
  const S = "https://notes-names-s.example.test/mcp", M = "https://notes-names-m.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(S, {})).isError);
  assert.ok(!(await registerServer(M, { full: "notes:dmarker", aliases: { "notes:bundle": ["notes:read"] } })).isError);

  for (const scope of ["notes:dmarker", "notes:bundle"]) {
    const refused = await scopeOp({ op: "scope.create", identifier: S, scope, label: "Taken", description: "Taken name.", group: "notes" });
    const text = await refused.text();

    assert.notEqual(refused.status, 200, text);
    assert.match(text, /Full access marker or an alias name/, scope);
    assert.equal(await one("SELECT 1 AS n FROM nathan_rbac_permissions WHERE app_id='notes' AND key=?", scope), null, "nothing was created");
  }
});

/** The CLI's RBAC manifest sync: plan against the stored state, then run each statement on its own (D1 REST). */
async function cliSync(manifest, prune) {
  const results = [];

  for (const q of currentStateQueries("notes")) results.push((await db.prepare(q.sql).bind(...q.params).all()).results);

  const ops = planSync(currentState(results), validateManifest(manifest), { prune });

  for (const statement of syncStatements("notes", ops, "cli:test")) await db.prepare(statement.sql).bind(...statement.params).run();

  return ops;
}

test("re-re-check 5: a CLI manifest prune drops the permission from MCP grants, so a CLI re-add grants nothing unseen", async () => {
  const D = "https://notes-cli-d.example.test/mcp";
  const manifest = { permissions: { "notes:cli": "CLI permission" }, roles: { clirole: { description: "CLI role", permissions: ["notes:cli"] } } };

  await freshLimits();
  assert.ok(!(await registerServer(D, {})).isError);
  assert.deepEqual((await cliSync(manifest, false)).filter(o => o.op === "permission.upsert").map(o => o.created), [true]);
  await sql("INSERT OR IGNORE INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g-cli','notes','clirole','user','admin-1','test')");

  const client = await selfRegister();
  const tokens = await connect(client, D);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, D);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:read notes:cli' WHERE id=?", grant.id);

  // Prune removes the permission (and its role) through the CLI's statements.
  const pruned = await cliSync({ permissions: {}, roles: {} }, true);

  assert.ok(pruned.some(o => o.op === "permission.delete" && o.key === "notes:cli"), JSON.stringify(pruned));
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read", "the grant no longer holds the pruned name");
  assert.ok(await auditCount("mcp_grant_normalize", D + " dropped=notes:cli"), "the drop is audited");

  // A pending consent page, then the CLI adds the name again and maps it.
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const started = await authorize(client, verifier, D);

  assert.ok(started.ticket, JSON.stringify(started));
  await cliSync(manifest, false);
  await sql("INSERT OR IGNORE INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g-cli','notes','clirole','user','admin-1','test')");
  assert.notEqual((await answerConsent(started.ticket, "notes:read")).status, 303, "the consent page shown before the re-add grants nothing");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: D });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:cli"), "the re-added permission is never issued unseen: " + refreshed.body.scope);
  await cliSync({ permissions: {}, roles: {} }, true);
});

test("same-name MED-3: a CLI prune interrupted after the delete is repaired by the re-add, so the re-added permission is never granted unseen", async () => {
  const E = "https://notes-heal-e.example.test/mcp";
  const manifest = { permissions: { "notes:pa": "First meaning" }, roles: { parole: { description: "PA role", permissions: ["notes:pa"] } } };

  await freshLimits();
  assert.ok(!(await registerServer(E, {})).isError);
  await cliSync(manifest, false);
  await sql("INSERT OR IGNORE INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g-pa','notes','parole','user','admin-1','test')");

  const client = await selfRegister();
  const tokens = await connect(client, E);
  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, E);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:read notes:pa' WHERE id=?", grant.id);

  // The prune's statements run one at a time (the CLI); this run stops right after the delete.
  const results = [];

  for (const q of currentStateQueries("notes")) results.push((await db.prepare(q.sql).bind(...q.params).all()).results);

  const ops = planSync(currentState(results), validateManifest({ permissions: {}, roles: {} }), { prune: true });
  const statements = syncStatements("notes", ops.filter(o => o.key === "notes:pa"), "cli:test");
  const cut = statements.findIndex(s => s.sql.startsWith("DELETE FROM nathan_rbac_permissions")) + 1;

  assert.ok(cut > 0);

  for (const statement of statements.slice(0, cut)) await db.prepare(statement.sql).bind(...statement.params).run();
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read notes:pa", "the interrupted run left the name in the grant");
  assert.deepEqual((await cliSync({ permissions: {}, roles: {} }, true)).filter(o => o.key === "notes:pa"), [], "a re-run plans nothing for the name: it is already gone");

  // The re-add clears what the earlier meaning left before the permission exists again.
  await cliSync({ permissions: { "notes:pa": "A different meaning" }, roles: { parole: { description: "PA role", permissions: ["notes:pa"] } } }, false);
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:read", "the re-add dropped the stale name first");
  assert.ok(await auditCount("mcp_grant_normalize", E + " dropped=notes:pa"), "the repair is audited");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client, resource: E });

  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
  assert.ok(!refreshed.body.scope.split(" ").includes("notes:pa"), "the re-added permission is never issued unseen: " + refreshed.body.scope);
  await cliSync({ permissions: {}, roles: {} }, true);
});

test("same-name MED-3: writing an existing permission's description touches nothing it holds", async () => {
  const F = "https://notes-heal-f.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(F, {})).isError);
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:keep", description: "Keep" })).status, 200);

  const client = await selfRegister();

  await connect(client, F);

  const grant = await one("SELECT id FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, F);

  await sql("UPDATE nathan_mcp_grants SET scope='notes:keep notes:read' WHERE id=?", grant.id);
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:keep", description: "Keep, reworded" })).status, 200);
  assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, "notes:keep notes:read", "an existing permission is not cleaned up");
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:keep" })).status, 200);
});

test("same-name MED-2: a re-created permission shows its own text, aliases forget the old one, and protection stays uniform", async () => {
  const G = "https://notes-text-g.example.test/mcp", H = "https://notes-text-h.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(G, {})).isError);
  assert.ok(!(await registerServer(H, {})).isError);

  const created = await scopeOp({ op: "scope.create", identifier: G, scope: "notes:pd", label: "Read note titles", description: "Only reads the titles.", group: "notes" });

  assert.equal(created.status, 200, await created.clone().text());
  await sql("UPDATE nathan_mcp_resources SET aliases='{\"notes:bundled\":[\"notes:read\",\"notes:pd\"],\"notes:onlypd\":[\"notes:pd\"]}' WHERE identifier=?", H);
  // Protected on G only (as an older Studio delete could leave it).
  await sql("UPDATE nathan_mcp_scopes SET sensitive=1 WHERE resource=? AND scope='notes:pd'", G);

  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:pd" })).status, 200);
  assert.deepEqual(JSON.parse((await one("SELECT aliases FROM nathan_mcp_resources WHERE identifier=?", H)).aliases), { "notes:bundled": ["notes:read"] },
    "aliases no longer name it, and an alias left empty goes");
  assert.deepEqual({ ...(await one("SELECT label, description, group_key, requires, sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:pd'", G)) },
    { label: "", description: "", group_key: "general", requires: "[]", sensitive: 1 }, "texts reset, protection kept");
  assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:pd'", H)).sensitive, 1, "protection made uniform");

  const recreated = await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:pd", description: "Deletes every note permanently" });

  assert.equal(recreated.status, 200, await recreated.clone().text());
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:pd')");

  const client = await selfRegister();
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const url = new URL(authorizeUrl(client, verifier, G));

  url.searchParams.set("scope", "notes:read notes:pd");

  const html = await (await page(url.href, admin.cookie, { redirect: "manual" })).text();

  assert.ok(!html.includes("Read note titles") && !html.includes("Only reads the titles"), "the old meaning's text is never shown");
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:pd" })).status, 200);
});

test("same-name MED-1: a connections form loaded before a delete and re-create, or a description change, saves nothing", async () => {
  const K = "https://notes-form-k.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(K, {})).isError);
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:pb", description: "Read your own notes list" })).status, 200);
  await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:pb')");

  const client = await selfRegister();

  await connect(client, K);

  const grant = await one("SELECT id, scope FROM nathan_mcp_grants WHERE client_id=? AND resource=?", client, K);

  for (const change of [
    async () => {
      assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:pb" })).status, 200);
      assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:pb", description: "Delete every note" })).status, 200);
      await sql("INSERT OR IGNORE INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor','notes:pb')");
    },
    async () => assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:pb", description: "Delete every note, really" })).status, 200)
  ]) {
    const shown = await connectionsForm(grant.id);

    assert.ok(shown.catalog && shown.granted, "the form carries its bindings");
    await change();

    const saved = await saveConnection(grant.id, { csrf: shown.csrf, catalog: shown.catalog, granted: shown.granted }, ["notes:read", "notes:pb"]);

    assert.equal(saved.status, 409, "the stale form saves nothing");
    assert.equal((await one("SELECT scope FROM nathan_mcp_grants WHERE id=?", grant.id)).scope, grant.scope, "the grant is unchanged");
  }

  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:pb" })).status, 200);
});

test("same-name LOW-1: RBAC, the server sync and the CLI never create a permission named like a server's Full access marker or alias", async () => {
  const M2 = "https://notes-names-m2.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(M2, { full: "notes:rmarker", aliases: { "notes:rbundle": ["notes:read"] } })).isError);

  for (const key of ["notes:rmarker", "notes:rbundle"]) {
    const upsert = await rbacOp({ op: "permission.upsert", app: "notes", key, description: "Taken" });

    assert.notEqual(upsert.status, 200);
    assert.match(await upsert.text(), /Full access marker or an alias name/, key);

    const synced = await rbacOp({ op: "sync", app: "notes", manifest: { permissions: { [key]: "Taken" }, roles: {} } });

    assert.notEqual(synced.status, 200, key);
    // The CLI runs the statements itself: the batch refuses the name in SQL before the write.
    await assert.rejects(cliSync({ permissions: { [key]: "Taken" }, roles: {} }, false), /NOT NULL|constraint/i, key);
    assert.equal(await one("SELECT 1 AS n FROM nathan_rbac_permissions WHERE app_id='notes' AND key=?", key), null, "nothing was created");
  }
});

test("final re-check LOW: an alias set between the CLI's early guard and its write still keeps the name from becoming a permission", async () => {
  const W = "https://notes-window-w.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(W, {})).isError);

  const results = [];

  for (const q of currentStateQueries("notes")) results.push((await db.prepare(q.sql).bind(...q.params).all()).results);

  const ops = planSync(currentState(results), validateManifest({ permissions: { "notes:win": "Window" }, roles: {} }), { prune: false });
  const statements = syncStatements("notes", ops, "cli:test");
  const write = statements.findIndex(s => s.sql.startsWith("INSERT INTO nathan_rbac_permissions"));

  assert.ok(write > 0, "the write comes after the early guard and the clean-up");

  // The CLI runs everything before the write; then an administrator takes the name for an alias.
  for (const statement of statements.slice(0, write)) await db.prepare(statement.sql).bind(...statement.params).run();

  await sql("UPDATE nathan_mcp_resources SET aliases='{\"notes:win\":[\"notes:read\"]}' WHERE identifier=?", W);

  const written = await db.prepare(statements[write].sql).bind(...statements[write].params).run();

  assert.equal(written.meta.changes, 0, "the write itself refuses the name");
  await assert.rejects(db.prepare(statements[write + 1].sql).bind(...statements[write + 1].params).run(), /NOT NULL|constraint/i,
    "the guard after the write fails the CLI run");
  assert.equal(await one("SELECT 1 AS n FROM nathan_rbac_permissions WHERE app_id='notes' AND key='notes:win'"), null, "no permission of that name exists");

  // An existing permission is still updated whatever the aliases say.
  await sql("UPDATE nathan_mcp_resources SET aliases='{}' WHERE identifier=?", W);
});

test("re-check INFO 1: a write refused for an alias that is removed again before the guard still fails the CLI run", async () => {
  const V = "https://notes-window-v.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(V, {})).isError);

  const results = [];

  for (const q of currentStateQueries("notes")) results.push((await db.prepare(q.sql).bind(...q.params).all()).results);

  const ops = planSync(currentState(results), validateManifest({ permissions: { "notes:gone": "Gone" }, roles: {} }), { prune: false });
  const statements = syncStatements("notes", ops, "cli:test");
  const write = statements.findIndex(s => s.sql.startsWith("INSERT INTO nathan_rbac_permissions"));

  for (const statement of statements.slice(0, write)) await db.prepare(statement.sql).bind(...statement.params).run();

  // The alias exists while the write runs, and is gone again before the guard.
  await sql("UPDATE nathan_mcp_resources SET aliases='{\"notes:gone\":[\"notes:read\"]}' WHERE identifier=?", V);

  const written = await db.prepare(statements[write].sql).bind(...statements[write].params).run();

  assert.equal(written.meta.changes, 0, "the write refuses the name");
  await sql("UPDATE nathan_mcp_resources SET aliases='{}' WHERE identifier=?", V);
  await assert.rejects(db.prepare(statements[write + 1].sql).bind(...statements[write + 1].params).run(), /NOT NULL|constraint/i,
    "the guard fails because the permission does not exist, whatever the aliases say now");
  assert.equal(await one("SELECT 1 AS n FROM nathan_rbac_permissions WHERE app_id='notes' AND key='notes:gone'"), null, "nothing was created");
});

test("final re-check INFO 4: protection made uniform on sibling servers is audited, and only where a row was written or tightened", async () => {
  const P = "https://notes-uniform-p.example.test/mcp", Q = "https://notes-uniform-q.example.test/mcp";

  const uniformRows = async () => (await db.prepare("SELECT target FROM nathan_security_audit WHERE action='mcp_scope_protection_uniform' AND target LIKE '%scope=notes:pu' ORDER BY target")
    .all()).results.map(r => r.target);

  await freshLimits();
  assert.ok(!(await registerServer(P, {})).isError);
  assert.ok(!(await registerServer(Q, {})).isError);
  assert.equal((await scopeOp({ op: "scope.create", identifier: P, scope: "notes:pu", label: "Uniform", description: "Uniform test." })).status, 200);
  await sql("UPDATE nathan_mcp_scopes SET sensitive=1 WHERE resource=? AND scope='notes:pu'", P);
  await sql("DELETE FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:pu'", Q);

  const before = (await uniformRows()).length;

  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:pu" })).status, 200);

  const written = (await uniformRows()).slice(before);

  assert.ok(written.some(t => t.startsWith(Q + " ")), "the sibling that gained protection is audited");
  assert.ok(!written.some(t => t.startsWith(P + " ")), "a server already protected is not");
  assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:pu'", Q)).sensitive, 1);

  // Re-created and deleted again: every server is already protected, so nothing more is audited.
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:pu", description: "Again" })).status, 200);

  const settled = (await uniformRows()).length;

  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:pu" })).status, 200);
  assert.ok(!(await uniformRows()).slice(settled).some(t => t.startsWith(P + " ") || t.startsWith(Q + " ")), "no row written, no audit");
});

test("main #164: a server created disabled issues nothing to a registered client until it is enabled, and again once it is disabled", async () => {
  const D = "https://notes-disabled-d.example.test/mcp";

  await freshLimits();

  // The Commons rollout order: the server is created disabled, then set to registered clients only,
  // then a client is registered (disabled) and enabled with a passkey; the server is enabled last.
  const created = await call("nathan_mcp_resource_register", { identifier: D, app: "notes", name: "Notes", enabled: false,
    confirm: "CONFIRM REGISTER DISABLED MCP " + D });

  assert.ok(!created.isError, created.text);
  assert.equal(created.value.enabled, false);
  assert.equal((await one("SELECT enabled FROM nathan_mcp_resources WHERE identifier=?", D)).enabled, 0);
  assert.ok(!(await setOnly(D, true)).isError, "the setting can be switched on a disabled server");

  const client = await createClient("Disabled server client", D);

  assert.ok(!client.isError, client.text);

  const clientId = client.value.clientId;
  const asked = await askEnable(clientId);
  const { opened, html, stepped } = await approve(asked.value.approvalUrl);

  assert.equal(opened.status, 200);

  const approved = await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(approved.status, 200, await approved.clone().text());
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", clientId)).disabled, 0, "the client is enabled");

  // An enabled registered client still gets nothing from a disabled server: no consent, no code.
  assert.equal((await codeFor(clientId, D)).error, "invalid_target", "authorize refuses the disabled server");

  // A self-registered client is refused too, for the setting and for the disabled server alike.
  assert.ok((await codeFor(await selfRegister(), D)).error, "a self-registered client gets nothing either");

  const on = await call("nathan_mcp_resource_set_enabled", { identifier: D, enabled: true, confirm: "CONFIRM ENABLE MCP " + D });

  assert.ok(!on.isError, on.text);

  const tokens = await connect(clientId, D);

  assert.equal(await grantActive(tokens.access_token, D), true, "the enabled server serves its registered client");

  // Disabling the server again ends issuance: the grant check, a refresh and a new authorization all refuse.
  const off = await call("nathan_mcp_resource_set_enabled", { identifier: D, enabled: false, confirm: "CONFIRM DISABLE MCP " + D });

  assert.ok(!off.isError, off.text);
  assert.equal(await grantActive(tokens.access_token, D), false, "no live grant on a disabled server");

  const refreshed = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: clientId, resource: D });

  assert.equal(refreshed.status, 400);
  assert.equal(refreshed.body.error, "invalid_target");
  assert.equal((await codeFor(clientId, D)).error, "invalid_target");
});

test("main #164: enabled:false is only for a new server, so an existing registered-only server cannot be re-created disabled", async () => {
  const before = await one("SELECT enabled, registered_clients_only AS v FROM nathan_mcp_resources WHERE identifier=?", RESOURCE);

  const again = await call("nathan_mcp_resource_register", { identifier: RESOURCE, app: "notes", name: "Notes", enabled: false,
    confirm: "CONFIRM REGISTER DISABLED MCP " + RESOURCE, confirmUpdate: "CONFIRM UPDATE MCP " + RESOURCE });

  assert.equal(again.isError, true, again.text);
  assert.deepEqual({ ...(await one("SELECT enabled, registered_clients_only AS v FROM nathan_mcp_resources WHERE identifier=?", RESOURCE)) }, { ...before },
    "the server's status and setting are unchanged");
});

const removeServer = identifier => studioPost(worker, ORIGIN, "/studio/api/v1/mcp", { op: "resource.remove", identifier, confirm: "CONFIRM REMOVE MCP " + identifier }, admin.cookie);
const pendingOf = identifier => one("SELECT count(*) AS n FROM nathan_mcp_artifacts WHERE kind IN ('code','consent') AND json_extract(data,'$.resource')=?", identifier).then(r => r.n);
const generationOf = identifier => one("SELECT rowid AS g FROM nathan_mcp_resources WHERE identifier=?", identifier).then(r => r?.g ?? null);

async function enableRegistered(clientId) {
  const asked = await askEnable(clientId);

  assert.ok(asked.value?.approvalRequired, "enabling a registered client needs a passkey approval");

  const { opened, html, stepped } = await approve(asked.value.approvalUrl);

  assert.equal(opened.status, 200);

  const approved = await page(asked.value.approvalUrl, stepped.cookie, { method: "POST", body: new URLSearchParams({ decision: "approve", csrf: csrfOf(html) }).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded" } });

  assert.equal(approved.status, 200, await approved.clone().text());
}

test("remove LOW 2: removing a server disables its registered clients, so a re-created server (in any application) needs a new approval for each", async () => {
  const X = "https://notes-removed-x.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(X, {})).isError);
  assert.ok(!(await setOnly(X, true)).isError);

  const created = await createClient("Removal client", X);

  assert.ok(!created.isError, created.text);

  const clientId = created.value.clientId;

  await enableRegistered(clientId);
  await connect(clientId, X);

  const removed = await removeServer(X);

  assert.equal(removed.status, 200, await removed.clone().text());
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", clientId)).disabled, 1, "removal disables the bound client");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_registered_client_disable' AND target=?",
    X + " clients=" + clientId + " reason=resource_removed"), "and audits it");

  await freshLimits();
  assert.ok(!(await registerServer(X, {})).isError, "the identifier can be registered again");
  assert.ok((await codeFor(clientId, X)).error, "the disabled client gets nothing from the re-created server");

  const asked = await askEnable(clientId);

  assert.ok(asked.value?.approvalRequired, "enabling it again needs a fresh passkey approval");

  assert.equal((await removeServer(X)).status, 200);
  await sql("INSERT OR IGNORE INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('notes2','notes2.example.test',1,'approved')");
  assert.ok(!(await registerServer(X, { app: "notes2" })).isError, "re-created under another application");
  assert.equal((await one("SELECT disabled FROM nathan_mcp_clients WHERE client_id=?", clientId)).disabled, 1, "still disabled there");
  assert.ok((await codeFor(clientId, X)).error, "and still refused");
  assert.equal(await auditCount("mcp_registered_client_disable", X + " "), 1, "a removal with no enabled client writes no disable audit");
  assert.equal((await removeServer(X)).status, 200);
});

test("remove LOW 1: a code or consent page minted for a removed server is never honoured by a re-created one, even with an identical configuration", async () => {
  const Y = "https://notes-removed-y.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(Y, {})).isError);

  const before = await generationOf(Y);
  const client = await selfRegister();
  const minted = await codeFor(client, Y);

  assert.ok(minted.code, "a code was minted");

  const codeRow = await one("SELECT hash, kind, data, expires_at FROM nathan_mcp_artifacts WHERE kind='code' AND json_extract(data,'$.resource')=?", Y);
  const started = await authorize(client, base64url(crypto.getRandomValues(new Uint8Array(32))), Y);

  assert.ok(started.ticket, "a consent page is open");

  const ticketRow = await one("SELECT hash, kind, data, expires_at FROM nathan_mcp_artifacts WHERE kind='consent' AND json_extract(data,'$.resource')=?", Y);

  assert.equal(await pendingOf(Y), 2);
  assert.equal((await removeServer(Y)).status, 200);
  assert.equal(await pendingOf(Y), 0, "removal ends the unredeemed code and the open consent page");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_pending_revoke' AND target=?", Y + " codes=1 consents=1 reason=resource_removed"));

  await freshLimits();
  assert.ok(!(await registerServer(Y, {})).isError, "re-created with an identical configuration");
  assert.notEqual(await generationOf(Y), before, "as a new instance of the server");

  // What a crash or a racing request could have left behind: rows minted for the old instance.
  await sql("INSERT INTO nathan_mcp_artifacts(hash,kind,data,expires_at) VALUES (?,?,?,?)", codeRow.hash, codeRow.kind, codeRow.data, codeRow.expires_at);
  await sql("INSERT INTO nathan_mcp_artifacts(hash,kind,data,expires_at) VALUES (?,?,?,?)", ticketRow.hash, ticketRow.kind, ticketRow.data, ticketRow.expires_at);

  const redeemed = await exchange(client, minted, Y);

  assert.equal(redeemed.status, 400, JSON.stringify(redeemed.body));
  assert.equal(redeemed.body.error, "invalid_grant", "the old instance's code is refused");

  const answered = await consent(started.ticket);
  const location = answered.headers.get("Location");

  assert.ok(!location || !new URL(location).searchParams.get("code"), "the old instance's consent page mints no code");
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_grants WHERE resource=?", Y).then(r => r.n), 0, "and no grant exists");

  await sql("DELETE FROM nathan_mcp_artifacts WHERE json_extract(data,'$.resource')=?", Y);
  assert.equal((await removeServer(Y)).status, 200, "a removal with nothing pending succeeds");
  assert.equal(await auditCount("mcp_pending_revoke", Y + " "), 1, "and writes no pending revoke");
});

test("Graham (1): re-registering a server keeps the protection of a deleted permission, so re-creating the name stays sensitive there", async () => {
  const Z = "https://notes-kept-z.example.test/mcp";

  await freshLimits();
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:zz", description: "Zz" })).status, 200);
  assert.ok(!(await registerServer(Z, { scopes: { "notes:zz": { label: "Zz", description: "Zz notes.", group: "notes", sensitive: true } } })).isError);
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:zz" })).status, 200);

  const rewritten = await registerServer(Z, { confirmUpdate: "CONFIRM UPDATE MCP " + Z });

  assert.ok(!rewritten.isError, rewritten.text);
  assert.deepEqual({ ...(await one("SELECT label, description, group_key, requires, sensitive, admin_only FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:zz'", Z)) },
    { label: "", description: "", group_key: "general", requires: "[]", sensitive: 1, admin_only: 0 }, "only the protection of the deleted name is kept");

  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:zz", description: "Something else" })).status, 200);
  assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:zz'", Z)).sensitive, 1, "the re-created name is still sensitive");

  const again = await registerServer(Z, { confirmUpdate: "CONFIRM UPDATE MCP " + Z, scopes: { "notes:zz": { label: "Zz", description: "Zz notes.", group: "notes", sensitive: true } } });

  assert.ok(!again.isError, again.text);
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:zz" })).status, 200);
});

test("Graham (3): Studio scope.create inherits a sibling's protection for the name and only tightens, audited and reported", async () => {
  const P = "https://notes-inherit-p.example.test/mcp", Q = "https://notes-inherit-q.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(P, {})).isError);
  assert.ok(!(await registerServer(Q, {})).isError);

  const first = await scopeOp({ op: "scope.create", identifier: P, scope: "notes:yy", label: "Yy", description: "Yy notes.", group: "notes", sensitive: true });

  assert.equal(first.status, 200, await first.clone().text());
  assert.equal((await first.json()).data.protectionInherited, false);
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:yy" })).status, 200);

  const loosening = await scopeOp({ op: "scope.create", identifier: Q, scope: "notes:yy", label: "Yy", description: "Yy notes.", group: "notes", sensitive: false });

  assert.equal(loosening.status, 200, await loosening.clone().text());

  const body = (await loosening.json()).data;

  assert.equal(body.protectionInherited, true, "the response says the protection was inherited");
  assert.equal(body.scope.sensitive, true);

  for (const identifier of [P, Q])
    assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:yy'", identifier)).sensitive, 1, identifier + " keeps it sensitive");

  assert.equal(await auditCount("mcp_scope_protection_inherited", Q + " scope=notes:yy"), 1, "and it is audited");
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:yy" })).status, 200);
});

test("re-check LOW: a permission created while a registration runs never costs a deleted name its kept protection row", async () => {
  const R = "https://notes-race-r.example.test/mcp";

  await freshLimits();
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:rr", description: "Rr" })).status, 200);
  assert.ok(!(await registerServer(R, { scopes: { "notes:rr": { label: "Rr", description: "Rr notes.", group: "notes", sensitive: true } } })).isError);
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:rr" })).status, 200);

  // The permission is created after the registration read the application's permissions but before
  // its batch deletes and rewrites scope rows: the audience upsert is an earlier statement of that batch.
  await sql("CREATE TRIGGER test_race_permission AFTER UPDATE ON nathan_token_audiences WHEN NEW.identifier='" + R + "' " +
    "BEGIN INSERT OR IGNORE INTO nathan_rbac_permissions(app_id,key,description) VALUES ('notes','notes:rr','Created meanwhile'); END");

  try {
    const raced = await registerServer(R, { confirmUpdate: "CONFIRM UPDATE MCP " + R });

    assert.ok(!raced.isError, raced.text);
  } finally {
    await sql("DROP TRIGGER IF EXISTS test_race_permission");
  }

  assert.ok(await one("SELECT 1 AS x FROM nathan_rbac_permissions WHERE app_id='notes' AND key='notes:rr'"), "the permission was created mid-batch");
  assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:rr'", R))?.sensitive, 1,
    "the kept protection row survives, so the new permission is still sensitive on this server");

  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:rr" })).status, 200);
  assert.equal((await removeServer(R)).status, 200);
});

test("re-check INFO 1: a removal records the retired generation, and a server created again is always newer, even after the clock steps back", async () => {
  const G = "https://notes-generation-g.example.test/mcp";

  await freshLimits();
  assert.ok(!(await registerServer(G, {})).isError);

  const first = await generationOf(G);

  assert.equal((await removeServer(G)).status, 200);
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_resource_remove' AND target=?", G + " generation=" + first),
    "the removal audit records the generation it retires");

  // A removal whose generation is ahead of this clock, as after a same-millisecond re-creation or a step back.
  const ahead = Date.now() * 2;

  await sql("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)", crypto.randomUUID(), "test", "mcp_resource_remove",
    G + " generation=" + ahead, "succeeded");
  // Another identifier sharing the prefix must not count.
  await sql("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)", crypto.randomUUID(), "test", "mcp_resource_remove",
    G + "x generation=" + (ahead * 2), "succeeded");

  await freshLimits();
  assert.ok(!(await registerServer(G, {})).isError);

  const second = await generationOf(G);

  assert.ok(second > ahead, "greater than every generation the identifier ever had (" + second + " > " + ahead + ")");
  assert.ok(second < ahead * 2, "and another identifier's history is ignored");
  assert.equal((await removeServer(G)).status, 200);
});

test("re-check INFO 3: moving a server to another application drops the old application's kept protection rows, audited", async () => {
  const M = "https://notes-moved-m.example.test/mcp";

  await freshLimits();
  await sql("INSERT OR IGNORE INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('notes2','notes2.example.test',1,'approved')");
  assert.equal((await rbacOp({ op: "permission.upsert", app: "notes", key: "notes:mm", description: "Mm" })).status, 200);
  assert.ok(!(await registerServer(M, { scopes: { "notes:mm": { label: "Mm", description: "Mm notes.", group: "notes", sensitive: true } } })).isError);
  assert.equal((await rbacOp({ op: "permission.delete", app: "notes", key: "notes:mm" })).status, 200);
  assert.ok(!(await registerServer(M, { confirmUpdate: "CONFIRM UPDATE MCP " + M })).isError);
  assert.equal((await one("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='notes:mm'", M))?.sensitive, 1, "kept while the server stays");

  const moved = await studioPost(worker, ORIGIN, "/studio/api/v1/mcp", { op: "resource.register", identifier: M, app: "notes2", name: "Notes" }, admin.cookie);

  assert.equal(moved.status, 200, await moved.clone().text());
  assert.equal(await one("SELECT count(*) AS n FROM nathan_mcp_scopes WHERE resource=?", M).then(r => r.n), 0, "the old application's kept row is gone");
  assert.ok(await one("SELECT 1 AS x FROM nathan_security_audit WHERE action='mcp_scope_protection_dropped' AND target=?", M + " scopes=notes:mm reason=app_moved"),
    "and the drop is audited");
  assert.equal((await removeServer(M)).status, 200);
});
