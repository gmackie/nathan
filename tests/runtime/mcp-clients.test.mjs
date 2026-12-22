/**
 * NATH-57 in workerd: the built identity Worker's admin MCP endpoint registers, rotates and
 * deletes an OIDC client for an enrolled administrator holding a Nathan-issued nathan:admin token.
 * Proves the parts the node:sqlite unit tests stand in for: Better Auth's real
 * adminCreateOAuthClient accepts the session built from the token's `sid`, the MCP results never
 * carry the secret, the sealed handoff opens only with the caller's key, and Better Auth's token
 * endpoint accepts the delivered (and rotated) secret and refuses the old one.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { importJWK } from "jose";
import { authWorker, randomKey, enrollAdmin, insertSession, studioPost, nathanUserToken } from "./helpers.mjs";
import { enrollAgentFixture } from "./agent-helpers.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";
import { openSealed, SEAL_ALG } from "../../src/mcp/client-registration.mjs";
import { deliverDirectoryClient } from "../../scripts/lib/directory-client.mjs";
import { makeKey, openScimCredential } from "../../scripts/lib/client-command.mjs";

const HOST = "id.example.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const AGENT_REDIRECT = "https://agent.example.test/callback";
const BETA = "https://beta.levelforge.example/api/auth/callback/nathan";
const SECRET = randomKey() + randomKey();

let mf, db, worker, admin, token, keyDir;
after(() => mf?.dispose());

before(async () => {
  mf = await authWorker(HOST, { NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_AGENTS_ENABLED: "true", BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
  admin = await enrollAdmin(db, SECRET);
  // The agent's MCP client, registered in Identity Studio as an administrator would.
  const created = await studioPost(worker, ORIGIN, "/studio/api/clients", { name: "Agent", kind: "mcp", publicClient: true, redirectUri: AGENT_REDIRECT }, admin.cookie);
  assert.equal(created.status, 200, await created.clone().text());
  const agentClient = (await created.json()).client_id;
  await db.prepare('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?').bind(agentClient).run();
  token = await nathanUserToken(worker, { issuer: ISSUER, cookie: admin.cookie, clientId: agentClient, redirectUri: AGENT_REDIRECT,
    scope: "openid nathan:admin", resource: ORIGIN + "/mcp" });
  keyDir = await mkdtemp(join(tmpdir(), "nathan-rt-keys-"));
});

let rpcId = 0;

async function mcp(method, params = {}, bearer = token, target = worker) {
  const response = await target.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + bearer, "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION,
      "Mcp-Method": method, ...(method === "tools/call" ? { "Mcp-Name": params.name } : {}) },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params: { ...params,
      _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } })
  });
  const text = await response.text();
  assert.equal(response.status, 200, text);
  return { raw: text, body: JSON.parse(text) };
}
const call = async (name, args) => {
  const { raw, body } = await mcp("tools/call", { name, arguments: args });
  const result = body.result;
  return { raw, isError: result.isError === true, text: result.content[0].text, value: result.isError ? null : JSON.parse(result.content[0].text) };
};
async function pickup(handoff, thumbprint) {
  const response = await worker.fetch(ORIGIN + "/mcp/handoff", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ handoff }) });
  assert.equal(response.status, 200);
  const { sealed, keyThumbprint } = await response.json();
  assert.equal(keyThumbprint, thumbprint);
  const jwk = JSON.parse(await readFile(join(keyDir, thumbprint + ".jwk"), "utf8"));
  return openSealed(await importJWK(jwk, SEAL_ALG), sealed);
}
/** Client authentication at Better Auth's token endpoint: a bogus code is invalid_grant only once the client authenticated. */
async function clientAuthenticates(clientId, secret) {
  const response = await worker.fetch(ISSUER + "/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: "Basic " + btoa(clientId + ":" + secret) },
    body: new URLSearchParams({ grant_type: "authorization_code", code: "bogus-" + randomKey(), redirect_uri: BETA, code_verifier: randomKey() + randomKey() }).toString()
  });
  const body = await response.json();
  if (body.error === "invalid_client") return false;
  assert.notEqual(response.status, 200);
  return true;
}

test("write tools are listed for a stepped-up administrator token", async () => {
  const { body } = await mcp("tools/list");
  const names = body.result.tools.map(t => t.name);
  for (const name of ["nathan_client_register", "nathan_client_update_redirects", "nathan_client_rotate_secret", "nathan_client_delete"])
    assert.ok(names.includes(name), name);
});

test("MCP provisions a disabled SCIM connection and seals its working token to a local key", async () => {
  const { sealTo } = await makeKey({ keyDir });
  const id = "entra-fixture";
  const args = { id, domain: "example.test", sealTo, confirm: "CONFIRM CREATE SCIM " + id };
  assert.ok((await call("nathan_scim_create", { ...args, confirm: "wrong" })).isError);
  assert.ok((await call("nathan_scim_create", { ...args, sealTo: {} })).isError);
  assert.equal(await db.prepare("SELECT id FROM nathan_scim_connections WHERE id=?").bind(id).first(), null);

  const created = await call("nathan_scim_create", args);
  assert.ok(!created.isError, created.text);
  assert.equal(created.value.enabled, false);
  assert.equal(created.value.mode, "directory-only");
  assert.equal(created.value.bearerToken, undefined);

  const input = join(keyDir, "scim.json");
  const output = join(keyDir, "scim-token");
  await writeFile(input, JSON.stringify(created.value));
  const local = { input, output, origin: ORIGIN, connection: id, "key-dir": keyDir };
  await assert.rejects(openScimCredential({ ...local, connection: "wrong-id" }), /does not match/);
  await openScimCredential(local);
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  const credential = await readFile(output, "utf8");
  assert.ok(!created.raw.includes(credential));
  assert.ok((await call("nathan_scim_create", args)).isError);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_scim_credentials WHERE connection_id=?").bind(id).first()).n, 1);

  const probe = () => worker.fetch(created.value.baseUrl + "/ServiceProviderConfig",
    { headers: { Authorization: "Bearer " + credential } });

  assert.notEqual((await probe()).status, 200);
  const enabling = { id, enabled: true, confirm: "CONFIRM ENABLE " + id };
  assert.ok((await call("nathan_scim_set_enabled", { ...enabling, confirm: "wrong" })).isError);
  assert.ok(!(await call("nathan_scim_set_enabled", enabling)).isError);
  assert.equal((await probe()).status, 200);
  assert.ok(!(await call("nathan_scim_set_enabled", { id, enabled: false, confirm: "CONFIRM DISABLE " + id })).isError);
  assert.notEqual((await probe()).status, 200);
});

test("register, deliver, enable, rotate and delete through MCP without the secret in any result", async () => {
  const first = await makeKey({ keyDir });
  const args = { app: "levelforge", stage: "staging", name: "LevelForge beta", redirectUris: [BETA], sealTo: first.sealTo };

  const unconfirmed = await call("nathan_client_register", { ...args, confirm: "CONFIRM REGISTER levelforge/production" });
  assert.ok(unconfirmed.isError);
  assert.match(unconfirmed.text, /confirmation/);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM "oauthClient" WHERE "name"=?').bind("LevelForge beta").first()).n, 0);

  // Make the admin session old enough that Better Auth would slide it, then check MCP does not.
  const aged = new Date(Date.now() - 2 * 86400_000).toISOString(), soon = new Date(Date.now() + 3600_000).toISOString();
  await db.prepare('UPDATE "session" SET "expiresAt"=?, "updatedAt"=? WHERE "id"=?').bind(soon, aged, admin.id).run();
  const registered = await call("nathan_client_register", { ...args, confirm: "CONFIRM REGISTER levelforge/staging" });
  assert.ok(!registered.isError, registered.text);
  const after = await db.prepare('SELECT "expiresAt","updatedAt" FROM "session" WHERE "id"=?').bind(admin.id).first();
  assert.deepEqual([after.expiresAt, after.updatedAt], [soon, aged], "an MCP write does not extend the browser session");
  const { clientId, handoff } = registered.value;
  assert.equal(registered.value.created, true);
  assert.equal(registered.value.disabled, true);
  const stored = await db.prepare('SELECT "disabled","tokenEndpointAuthMethod","requirePKCE","redirectUris","userId" FROM "oauthClient" WHERE "clientId"=?').bind(clientId).first();
  assert.equal(stored.disabled, 1);
  assert.equal(stored.tokenEndpointAuthMethod, "client_secret_basic");
  assert.equal(stored.requirePKCE, 1);
  assert.deepEqual(JSON.parse(stored.redirectUris), [BETA]);
  assert.equal(stored.userId, "admin-1", "Better Auth created it as the token's administrator");

  const payload = await pickup(handoff.id, first.keyThumbprint);
  assert.equal(payload.issuer, ISSUER);
  assert.equal(payload.client_id, clientId);
  assert.equal(payload.registration, "levelforge/staging");
  const secret = payload.client_secret;
  assert.ok(!registered.raw.includes(secret), "register result carries no secret");

  // Retry: same client, nothing new issued.
  const again = await call("nathan_client_register", { ...args, confirm: "CONFIRM REGISTER levelforge/staging" });
  assert.equal(again.value.created, false);
  assert.equal(again.value.clientId, clientId);

  const enabled = await call("nathan_client_set_disabled", { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId });
  assert.ok(!enabled.isError, enabled.text);
  assert.equal(await clientAuthenticates(clientId, secret), true, "Better Auth accepts the delivered secret");
  assert.equal(await clientAuthenticates(clientId, secret + "x"), false);

  // Rotating a live client disables it; MCP cannot bring it back, a person can (Studio here).
  const second = await makeKey({ keyDir });
  const rotated = await call("nathan_client_rotate_secret", { clientId, sealTo: second.sealTo, confirm: "CONFIRM ROTATE " + clientId });
  assert.ok(!rotated.isError, rotated.text);
  const next = (await pickup(rotated.value.handoff.id, second.keyThumbprint)).client_secret;
  assert.ok(!rotated.raw.includes(next));
  const reenable = await call("nathan_client_set_disabled", { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId });
  // NATH-68: MCP only gets a passkey approval link; the client stays disabled.
  assert.ok(!reenable.isError, reenable.text);
  assert.equal(reenable.value.approvalRequired, true);
  assert.equal((await db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').bind(clientId).first()).disabled, 1);
  const studio = await studioPost(worker, ORIGIN, "/studio/api/clients/status", { clientId, disabled: false }, admin.cookie);
  assert.equal(studio.status, 200, await studio.clone().text());
  assert.equal(await clientAuthenticates(clientId, next), true, "Better Auth accepts the rotated secret");
  assert.equal(await clientAuthenticates(clientId, secret), false, "the old secret stops working");

  const redirects = await call("nathan_client_update_redirects", { clientId, redirectUris: [BETA, "https://beta2.levelforge.example/cb"], confirm: "CONFIRM REDIRECTS " + clientId });
  assert.ok(!redirects.isError, redirects.text);

  const audit = await call("nathan_audit_recent", {});
  for (const s of [secret, next]) assert.ok(!audit.raw.includes(s), "audit output carries no secret");
  const actions = audit.value.events.map(e => e.action + ":" + e.outcome);
  for (const expected of ["mcp_client_register:succeeded_disabled", "mcp_client_register:existing", "mcp_secret_handoff:picked_up",
    "mcp_client_rotate:succeeded_disabled_studio_enable_required", "mcp_client_redirects:succeeded_disabled_studio_enable_required", "mcp_write:failed"])
    assert.ok(actions.includes(expected), expected);

  const deleted = await call("nathan_client_delete", { clientId, confirm: "CONFIRM DELETE " + clientId });
  assert.ok(!deleted.isError, deleted.text);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM "oauthClient" WHERE "clientId"=?').bind(clientId).first().then(r => r.n), 0);
});

test("app access as code through MCP: app, roles, grant and remote MCP server, each behind its confirmation", async () => {
  const MAIL = "https://mail.example.test/mcp";
  const { body } = await mcp("tools/list");
  const names = body.result.tools.map(t => t.name);
  for (const name of ["nathan_app_access_get", "nathan_mcp_resources_list", "nathan_app_register", "nathan_app_rbac_sync",
    "nathan_role_grant", "nathan_role_revoke", "nathan_mcp_resource_register", "nathan_mcp_resource_set_enabled"])
    assert.ok(names.includes(name), name);

  const wrong = await call("nathan_app_register", { id: "mailroom", hostname: "mail.example.test", confirm: "CONFIRM REGISTER APP other" });
  assert.ok(wrong.isError);
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM nathan_applications WHERE id='mailroom'").first()).n, 0);
  const app = await call("nathan_app_register", { id: "mailroom", hostname: "mail.example.test", confirm: "CONFIRM REGISTER APP mailroom" });
  assert.ok(!app.isError, app.text);

  const manifest = { permissions: { "mail:read": "Read mail", "mail:otp:read": "Read codes" },
    roles: { owner: { description: "All", permissions: ["mail:read", "mail:otp:read"] } } };
  const synced = await call("nathan_app_rbac_sync", { app: "mailroom", manifest, confirm: "CONFIRM RBAC SYNC mailroom" });
  assert.ok(!synced.isError, synced.text);
  const grant = await call("nathan_role_grant", { app: "mailroom", role: "owner", principalType: "user", email: "admin@example.test",
    confirm: "CONFIRM GRANT mailroom/owner admin@example.test" });
  assert.equal(grant.value.created, true, grant.text);

  const server = await call("nathan_mcp_resource_register", { identifier: MAIL, app: "mailroom", name: "Mail",
    scopes: { "mail:read": { label: "Read mail" }, "mail:otp:read": { label: "Read codes", sensitive: true, requires: ["mail:read"] } },
    confirm: "CONFIRM REGISTER MCP " + MAIL });
  assert.ok(!server.isError, server.text);
  assert.equal(server.value.enabled, false);
  const listed = await call("nathan_mcp_resources_list", {});
  assert.equal(listed.value.resources.find(r => r.identifier === MAIL)?.enabled, false);
  assert.equal(listed.value.resources.find(r => r.identifier === MAIL)?.app, "mailroom");
  const access = await call("nathan_app_access_get", { app: "mailroom" });
  assert.equal(access.value.grants.length, 1);

  const revoked = await call("nathan_role_revoke", { app: "mailroom", grantId: grant.value.id, confirm: "CONFIRM REVOKE GRANT " + grant.value.id });
  assert.equal(revoked.value.revoked, true, revoked.text);
  const audit = (await db.prepare("SELECT target FROM nathan_security_audit WHERE action='mcp_write' AND outcome='succeeded'").all()).results.map(r => r.target);
  for (const name of ["nathan_app_register", "nathan_app_rbac_sync", "nathan_role_grant", "nathan_mcp_resource_register", "nathan_role_revoke"])
    assert.ok(audit.includes(name), name);
});

async function approveServiceClient(t, clientId) {
  const args = { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId };
  assert.ok((await call("nathan_client_set_disabled", args)).isError);
  assert.equal((await db.prepare("SELECT disabled FROM oauthClient WHERE clientId=?").bind(clientId).first()).disabled, 1);
  const agentDir = await mkdtemp(join(tmpdir(), "nathan-service-"));
  t.after(() => rm(agentDir, { recursive: true, force: true }));
  const { run } = await enrollAgentFixture(t, mf, db, agentDir);
  const status = await run([{ tool: "nathan_client_set_disabled", arguments: args }]);
  assert.equal(status.state, "completed");
}

test("a machine client gets a token only after a passkey-approved activation plan", async t => {
  const AUD = "https://mail.example.test/v1";
  const app = await call("nathan_app_register", { id: "mailroom", hostname: "mail.example.test", confirm: "CONFIRM REGISTER APP mailroom" });
  assert.ok(!app.isError, app.text);
  const audience = await call("nathan_token_audience_register", { identifier: AUD, app: "mailroom", confirm: "CONFIRM REGISTER AUDIENCE " + AUD + " FOR mailroom" });
  assert.ok(!audience.isError, audience.text);
  const twin = await call("nathan_token_audience_register", { identifier: AUD + "/", app: "mailroom", confirm: "CONFIRM REGISTER AUDIENCE " + AUD + "/ FOR mailroom" });
  assert.ok(twin.isError);

  const key = await makeKey({ keyDir });
  const made = await call("nathan_machine_client_create", { name: "Codes reader", audience: AUD, sealTo: key.sealTo, confirm: "CONFIRM MACHINE CLIENT Codes reader FOR " + AUD });
  assert.ok(!made.isError, made.text);
  assert.equal(made.value.principalKind, "machine");
  assert.equal(made.value.disabled, true);
  assert.ok(!/client_secret/.test(made.raw), "no secret in the tool result");
  const payload = await pickup(made.value.handoff.id, made.value.handoff.keyThumbprint);
  assert.equal(payload.client_id, made.value.clientId);
  assert.equal(payload.registration, "machine:" + AUD);
  const audit = JSON.stringify((await db.prepare("SELECT * FROM nathan_security_audit").all()).results);
  assert.ok(!audit.includes(payload.client_secret), "no secret in the audit log");

  const exchange = () => worker.fetch(ISSUER + "/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: "Basic " + btoa(payload.client_id + ":" + payload.client_secret) },
    body: new URLSearchParams({ grant_type: "client_credentials", scope: "nathan:api", resource: AUD }).toString()
  });

  assert.ok(!(await exchange()).ok);
  await approveServiceClient(t, made.value.clientId);
  const response = await exchange();
  const body = await response.json();
  assert.equal(response.status, 200, JSON.stringify(body));
  const claims = JSON.parse(atob(body.access_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  assert.equal(claims.aud, AUD);
  assert.equal(claims.principal_kind, "machine");
});

test("an administrator token whose session has no recent step-up gets no MCP access at all", async () => {
  // Verification can expire after consent. The MCP still checks on every request.
  const plain = await insertSession(db, SECRET, "admin-1");
  const agentClient = (await db.prepare('SELECT "clientId" FROM "oauthClient" WHERE "name"=?').bind("Agent").first()).clientId;
  await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,'admin-1','passkey')").bind(plain.id).run();
  const unverified = await nathanUserToken(worker, { issuer: ISSUER, cookie: plain.cookie, clientId: agentClient, redirectUri: AGENT_REDIRECT,
    scope: "openid nathan:admin", resource: ORIGIN + "/mcp" });
  const { sealTo } = await makeKey({ keyDir });
  await db.prepare("UPDATE nathan_admin_assurance SET verified_at=unixepoch()-901 WHERE session_id=?").bind(plain.id).run();
  const response = await worker.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + unverified, "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION,
      "Mcp-Method": "tools/call", "Mcp-Name": "nathan_client_register" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "nathan_client_register",
      arguments: { app: "other", stage: "staging", name: "Other", redirectUris: [BETA], sealTo, confirm: "CONFIRM REGISTER other/staging" },
      _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } })
  });
  assert.equal(response.status, 401);
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM nathan_mcp_client_registrations WHERE registration_key='other/staging'").first()).n, 0);
});

for (const bootstrap of ["true", "false"]) {
  test("directory provisioning needs recent verification even when optional, bootstrap=" + bootstrap, async t => {
    const local = await authWorker(HOST, {
      NATHAN_MCP_WRITE_ENABLED: "true", BETTER_AUTH_SECRET: SECRET,
      NATHAN_ADMIN_STEPUP_REQUIRED: "false", NATHAN_BOOTSTRAP_REQUIRED: bootstrap
    });

    t.after(() => local.dispose());
    const store = await local.getD1Database("DB");
    const target = { fetch: (url, init) => local.dispatchFetch(url, init) };
    const session = await enrollAdmin(store, SECRET);

    const created = await studioPost(target, ORIGIN, "/studio/api/clients",
      { name: "Agent", kind: "mcp", publicClient: true, redirectUri: AGENT_REDIRECT }, session.cookie);

    assert.equal(created.status, 200);
    const clientId = (await created.json()).client_id;
    await store.prepare('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?').bind(clientId).run();

    const bearer = await nathanUserToken(target, { issuer: ISSUER, cookie: session.cookie, clientId,
      redirectUri: AGENT_REDIRECT, scope: "openid nathan:admin", resource: ORIGIN + "/mcp" });

    await store.prepare("DELETE FROM nathan_admin_assurance WHERE session_id=?").bind(session.id).run();
    const { sealTo } = await makeKey({ keyDir });
    const name = "Atlas directory fixture";

    const invoke = () => mcp("tools/call", { name: "nathan_directory_client_create",
      arguments: { name, sealTo, confirm: "CONFIRM DIRECTORY CLIENT " + name } }, bearer, target);

    const refused = await invoke();
    assert.equal(refused.body.result.isError, true);

    for (const query of [
      "SELECT COUNT(*) AS n FROM nathan_client_registrations WHERE registration_id='directory:Atlas directory fixture'",
      "SELECT COUNT(*) AS n FROM oauthClient WHERE name='Atlas directory fixture'",
      "SELECT COUNT(*) AS n FROM nathan_mcp_secret_handoffs"
    ]) assert.equal((await store.prepare(query).first()).n, 0);
    await store.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,'admin-1','passkey')").bind(session.id).run();
    assert.ok(!(await invoke()).body.result.isError);
  });
}

test("admin MCP delivers one issuer-bound directory reader and refuses replay or broader scopes", async t => {
  const tool = "nathan_directory_client_create";
  const key = await makeKey({ keyDir });
  const name = "Atlas staging PIP";
  const args = { name, sealTo: key.sealTo, confirm: "CONFIRM DIRECTORY CLIENT " + name };
  assert.ok((await mcp("tools/list")).body.result.tools.some(t => t.name === tool));

  for (const override of [{ confirm: "CONFIRM DIRECTORY CLIENT Runway" }, { scope: "nathan:admin" },
    { audience: ORIGIN + "/mcp" }, { sealTo: { ...key.sealTo, d: "private" } }]) {
    assert.ok((await call(tool, { ...args, ...override })).isError);
  }

  const made = await call(tool, args);
  assert.ok(!made.isError, made.text);
  assert.deepEqual(Object.keys(made.value).sort(), ["clientId", "disabled", "handoff", "name", "tokenRequest"]);
  assert.equal(made.value.disabled, true);
  const { clientId, tokenRequest, handoff } = made.value;
  assert.deepEqual(tokenRequest, { grant_type: "client_credentials", resource: ORIGIN + "/directory", scope: "nathan:directory.read" });
  assert.ok((await call(tool, args)).isError);
  assert.equal((await db.prepare('SELECT count(*) AS n FROM "oauthClient" WHERE name=?').bind(name).first()).n, 1);
  const payload = await pickup(handoff.id, key.keyThumbprint);
  assert.equal(payload.client_id, clientId);
  assert.equal(payload.issuer, ISSUER);
  assert.equal(payload.registration, "directory");
  assert.equal(payload.handoff, handoff.id);

  const again = await worker.fetch(handoff.pickup, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ handoff: handoff.id }) });

  assert.equal(again.status, 404);
  const audit = JSON.stringify((await db.prepare("SELECT * FROM nathan_security_audit").all()).results);
  assert.ok(![made.raw, audit].some(text => text.includes(payload.client_secret)));
  assert.match(audit, /directory_client_handoff/);

  const exchange = params => worker.fetch(ISSUER + "/oauth2/token", {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded",
      Authorization: "Basic " + btoa(clientId + ":" + payload.client_secret) },
    body: new URLSearchParams({ ...tokenRequest, ...params }).toString()
  });

  assert.ok(!(await exchange({})).ok);
  await approveServiceClient(t, clientId);
  assert.ok(!(await exchange({ scope: "nathan:admin" })).ok);
  assert.ok(!(await exchange({ resource: ORIGIN + "/mcp" })).ok);
  const issued = await exchange({});
  assert.equal(issued.status, 200);
  const { access_token } = await issued.json();
  const read = () => worker.fetch(ORIGIN + "/directory/v1/changes?limit=1", { headers: { Authorization: "Bearer " + access_token } });
  assert.equal((await read()).status, 200);
  await db.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(clientId).run();
  assert.equal((await read()).status, 401);
});

test("a failed directory handoff leaves no active credential or retrievable secret", async () => {
  const name = "Runway staging PIP";
  const key = await makeKey({ keyDir });
  const args = { name, sealTo: key.sealTo, confirm: "CONFIRM DIRECTORY CLIENT " + name };
  await db.prepare("CREATE TRIGGER reject_delivery BEFORE INSERT ON nathan_mcp_secret_handoffs BEGIN SELECT RAISE(ABORT,'private diagnostic'); END").run();

  try {
    const failed = await call("nathan_directory_client_create", args);
    assert.ok(failed.isError);
    assert.doesNotMatch(failed.raw, /private diagnostic/);
    assert.ok((await call("nathan_directory_client_create", args)).isError);

    const rows = await db.prepare('SELECT c.disabled, r.client_id IS NOT NULL AS linked, h.id AS pickup ' +
      'FROM "oauthClient" c LEFT JOIN nathan_client_registrations r ON c."clientId"=r.client_id ' +
      'LEFT JOIN nathan_mcp_secret_handoffs h ON h.client_id=c."clientId" WHERE c.name=?').bind(name).all();

    assert.deepEqual(rows.results, [{ disabled: 1, linked: 1, pickup: null }]);
  } finally {
    await db.prepare("DROP TRIGGER reject_delivery").run();
  }
});

test("directory delivery sends the secret only to the protected sink and returns a receipt", async t => {
  const tools = (await mcp("tools/list")).body.result.tools.map(t => t.name);
  const deliveries = [];

  const options = {
    issuer: ISSUER, name: "Atlas isolated directory", tools,
    call: async (name, args) => (await call(name, args)).value,
    fetchImpl: worker.fetch,
    deliver: async ({ clientId, clientSecret }) => {
      const exchange = () => worker.fetch(ISSUER + "/oauth2/token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded",
          Authorization: "Basic " + btoa(clientId + ":" + clientSecret) },
        body: new URLSearchParams({ grant_type: "client_credentials", scope: "nathan:directory.read", resource: ORIGIN + "/directory" }).toString()
      });

      deliveries.push({ clientId, exchange });

      return { clientId, delivered: true, privateData: clientSecret };
    }
  };

  for (const patch of [{ issuer: "invalid" }, { issuer: "http://" + HOST + "/api/auth" }, { tools: [] }, { deliver: undefined }]) {
    await assert.rejects(deliverDirectoryClient({ ...options, ...patch }), /Invalid directory/);
  }

  const receipt = await deliverDirectoryClient(options);
  assert.equal(deliveries.length, 1);
  const [{ clientId, exchange }] = deliveries;
  assert.deepEqual(receipt, { clientId, delivered: true });
  assert.ok(!(await exchange()).ok);
  await approveServiceClient(t, clientId);
  assert.equal((await exchange()).status, 200);
  await assert.rejects(deliverDirectoryClient({ ...options, name: "Runway isolated directory",
    deliver: async () => { throw Error("private storage diagnostics"); }
  }), { message: "Directory delivery unconfirmed. Reconcile the client and destination before retrying." });
});

test("directory activation refuses a secret changed before sealing completes", async () => {
  const key = await makeKey({ keyDir });
  const name = "Rotation fixture";
  await db.prepare(`CREATE TRIGGER fixture_rotate AFTER INSERT ON oauthClientResource
    WHEN NEW.clientId IN (SELECT clientId FROM oauthClient WHERE name='Rotation fixture')
    BEGIN UPDATE oauthClient SET clientSecret='changed-fixture-hash' WHERE clientId=NEW.clientId; END`).run();

  try {
    const result = await call("nathan_directory_client_create", { name, sealTo: key.sealTo, confirm: "CONFIRM DIRECTORY CLIENT " + name });
    assert.ok(result.isError);

    const row = await db.prepare(`SELECT c.disabled, (c.clientSecret='changed-fixture-hash') changed,
       (h.id IS NOT NULL) delivered FROM oauthClient c LEFT JOIN nathan_mcp_secret_handoffs h
       ON c.clientId=h.client_id WHERE c.name=?`).bind(name).first();

    assert.deepEqual(row, { disabled: 1, changed: 1, delivered: 0 });
  } finally {
    await db.prepare("DROP TRIGGER fixture_rotate").run();
  }
});

test("directory retries recover an abandoned name once, with audit, and respect in-flight reservations", async () => {
  const key = await makeKey({ keyDir });
  const name = "Interrupted fixture";
  const reservation = "directory:" + name;

  const create = () => call("nathan_directory_client_create", {
    name, sealTo: key.sealTo, confirm: "CONFIRM DIRECTORY CLIENT " + name
  });

  const recoveries = () => db.prepare("SELECT count(*) FROM nathan_security_audit " +
    "WHERE action='directory_reservation_recovered' AND target=? AND actor='admin-1'").bind(reservation).first("count(*)");

  await db.prepare("INSERT INTO nathan_client_registrations(registration_id,requested_by,redirect_uri) " +
    "VALUES (?,?,'[]')").bind(reservation, "admin-1").run();
  assert.ok((await create()).isError);
  assert.equal(await recoveries(), 0);
  await db.prepare("UPDATE nathan_client_registrations SET created_at=unixepoch()-86400 WHERE registration_id=?")
    .bind(reservation).run();
  const results = await Promise.all([create(), create()]);
  assert.equal(results.filter(r => !r.isError).length, 1);
  assert.equal(await recoveries(), 1);
  const id = results.find(r => !r.isError).value.clientId;
  assert.equal(await db.prepare("SELECT client_id FROM nathan_client_registrations WHERE registration_id=?")
    .bind(reservation).first("client_id"), id);

  // Simulate termination after creation followed by a rename. Never take over
  // an existing client merely because the original display name is available.
  await db.prepare("UPDATE oauthClient SET name='Renamed fixture', disabled=1 WHERE clientId=?").bind(id).run();
  await db.prepare("UPDATE nathan_client_registrations SET created_at=unixepoch()-86400,client_id=NULL WHERE registration_id=?")
    .bind(reservation).run();
  assert.ok((await create()).isError);
  assert.equal(await recoveries(), 1);
});

test("a rename during directory setup preserves the disabled client's reservation", async () => {
  const key = await makeKey({ keyDir });
  const name = "Rename during setup";

  const create = () => call("nathan_directory_client_create", {
    name, sealTo: key.sealTo, confirm: "CONFIRM DIRECTORY CLIENT " + name
  });

  await db.prepare(`CREATE TRIGGER fixture_rename AFTER INSERT ON oauthClientResource
    BEGIN UPDATE oauthClient SET name='Renamed during setup' WHERE clientId=NEW.clientId AND name='Rename during setup'; END`).run();

  try {
    assert.ok((await create()).isError);
  } finally {
    await db.prepare("DROP TRIGGER fixture_rename").run();
  }

  const linked = await db.prepare(`SELECT c.disabled, r.registration_id FROM oauthClient c
    LEFT JOIN nathan_client_registrations r ON r.client_id=c.clientId WHERE c.name='Renamed during setup'`).first();

  assert.deepEqual(linked, { disabled: 1, registration_id: "directory:" + name });
  assert.ok((await create()).isError);
  // Even a lost reservation must not create a duplicate under the same marker.
  await db.prepare("DELETE FROM nathan_client_registrations WHERE registration_id=?").bind("directory:" + name).run();
  assert.ok((await create()).isError);
});

test("admin MCP requires explicit disabled creation and reports the stored policy audience", async () => {
  const identifier = "https://gatekeeper-runway.example.test/mcp", app = "gatekeeper-runway";
  const registration = { identifier, app, name: "Runway policy", enabled: false, scopes: { "authzen:evaluate": { sensitive: true } } };
  const created = await call("nathan_app_register", { id: app, hostname: new URL(identifier).hostname, confirm: "CONFIRM REGISTER APP " + app });
  assert.equal(created.value.enabled, false);
  const manifest = { permissions: { "authzen:evaluate": "Evaluate" }, roles: {} };
  const synced = await call("nathan_app_rbac_sync", { app, manifest, confirm: "CONFIRM RBAC SYNC " + app });
  assert.ok(!synced.isError, synced.text);
  const tool = "nathan_mcp_resource_register";
  const wrong = await call(tool, { ...registration, confirm: "CONFIRM REGISTER MCP " + identifier });
  assert.equal(wrong.isError, true);
  assert.equal(await db.prepare("SELECT identifier FROM nathan_token_audiences WHERE identifier=?").bind(identifier).first(), null);

  const result = await call(tool, { ...registration, confirm: "CONFIRM REGISTER DISABLED MCP " + identifier });
  assert.ok(!result.isError, result.text);
  assert.equal(result.value.enabled, false);
  const listed = (await call("nathan_mcp_resources_list", {})).value;
  const policy = listed.resources.find(r => r.identifier === identifier);
  assert.equal(policy.enabled, false);
  assert.deepEqual(policy.scopes.map(s => [s.scope, s.sensitive]), [["authzen:evaluate", true]]);
  assert.ok(!listed.grants.some(g => g.resource === identifier));
});
