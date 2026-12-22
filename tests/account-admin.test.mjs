/**
 * Plan Phase 4: one person's account in Identity Studio (src/auth/account-admin.ts) through the
 * Studio API router, against every migration on node:sqlite: the account read and what it never
 * returns, and each operation's confirmation, effect, refusals and audit rows.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { previewWithoutGrant } from "../src/shared/access-preview.mjs";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { handleStudioApiV1, STUDIO_API_V1, STUDIO_API_V1_ROUTES } = await import("../src/auth/studio-api/index.ts");
const { blockAccount, unblockAccount, signOutEverywhere, blockState, ADMIN_BAN_REASON, ACCOUNT_CONFIRMATIONS } = await import("../src/auth/account-admin.ts");
const { applyUser } = await import("../src/auth/scim/lifecycle.ts");

const ISSUER = "https://login.example.test";
const OWNER = { id: "u-owner", email: "owner@example.test", emailVerified: true, role: "admin", name: "Owner" };
const CAROL = { id: "u-carol", email: "carol@example.test", emailVerified: true, role: "admin", name: "Carol" };
const BOB = { id: "u-bob", email: "bob@acme.example", emailVerified: true, role: "user", name: "Bob" };
const SCIM_BAN = "SCIM deprovisioned (connection acme)";
const SCIM_ID = "11111111-1111-4111-8111-111111111111";
const GRANT = "nmcp_g_" + "a".repeat(43), OTHER_GRANT = "nmcp_g_" + "b".repeat(43);

// Values the account read must never return.
const SECRETS = { session: "session-token-SECRET", passkeyKey: "passkey-public-key-SECRET", credential: "credential-id-SECRET", totp: "totp-seed-SECRET",
  backup: "backup-codes-SECRET", password: "password-hash-SECRET", providerToken: "provider-token-SECRET", providerSubject: "provider-subject-SECRET",
  refresh: "refresh-token-SECRET", access: "access-token-SECRET", clientSecret: "client-secret-SECRET" };

function setup() {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);

  const get = (sql, ...params) => {
    const row = db.prepare(sql).get(...params);

    return row ? { ...row } : null;
  };

  const all = (sql, ...params) => db.prepare(sql).all(...params).map(row => ({ ...row }));
  const future = new Date(Date.now() + 3600_000).toISOString(), past = new Date(Date.now() - 3600_000).toISOString(), now = new Date().toISOString();
  const user = u => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,?,?,?)', u.id, u.name, u.email, now, now, u.role);

  const session = (id, userId, { expires = future, token = id + "-token", ip = null, agent = null } = {}) =>
    run('INSERT INTO "session"("id","token","userId","expiresAt","createdAt","updatedAt","ipAddress","userAgent") VALUES (?,?,?,?,?,?,?,?)', id, token, userId, expires, now, now, ip, agent);

  for (const u of [OWNER, CAROL, BOB]) user(u);
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf-1',?,?,'complete')", OWNER.email, OWNER.id);
  run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,?)", CAROL.id, CAROL.email, OWNER.id);

  for (const admin of [OWNER, CAROL]) {
    run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,\'k\',?,?,0,\'singleDevice\',0)', "pk-" + admin.id, admin.id, "cred-" + admin.id);
    run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (?,\'s\',\'[]\',?,1)', "tf-" + admin.id, admin.id);
    session("s-" + admin.id, admin.id);
    run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')", "s-" + admin.id, admin.id);
  }

  session("s-nostep", OWNER.id);
  session("s-bob-1", BOB.id, { token: SECRETS.session, ip: "203.0.113.7", agent: "Mozilla/5.0 (Test)" });
  session("s-bob-2", BOB.id);
  session("s-bob-old", BOB.id, { expires: past });

  // Bob's sign-in methods.
  run('INSERT INTO "account"("id","accountId","providerId","userId","password","createdAt","updatedAt") VALUES (\'acc-pw\',?,\'credential\',?,?,?,?)', BOB.id, BOB.id, SECRETS.password, now, now);
  run('INSERT INTO "account"("id","accountId","providerId","userId","accessToken","refreshToken","idToken","createdAt","updatedAt") VALUES (\'acc-gh\',?,\'github\',?,?,?,?,?,?)',
    SECRETS.providerSubject, BOB.id, SECRETS.providerToken, SECRETS.providerToken, SECRETS.providerToken, now, now);
  run('INSERT INTO "passkey"("id","name","publicKey","userId","credentialID","counter","deviceType","backedUp","createdAt") VALUES (\'pk-bob\',\'Laptop\',?,?,?,0,\'multiDevice\',1,?)',
    SECRETS.passkeyKey, BOB.id, SECRETS.credential, now);
  run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf-bob\',?,?,?,1)', SECRETS.totp, SECRETS.backup, BOB.id);
  run('UPDATE "user" SET "twoFactorEnabled"=1 WHERE "id"=?', BOB.id);

  // Two OIDC clients; only the first has a back-channel logout URI.
  const client = (id, name, backchannel) => run('INSERT INTO "oauthClient"("id","clientId","clientSecret","name","redirectUris","disabled","backchannelLogoutUri") VALUES (?,?,?,?,?,0,?)',
    id, id, SECRETS.clientSecret, name, '["https://' + id + '.example.test/cb"]', backchannel);

  client("c-web", "Web app", "https://c-web.example.test/logout"); client("c-cli", "CLI", null);
  let n = 0;

  const token = (table, userId, clientId, sessionId, { expires = future, value = null } = {}) => {
    const id = table + "-" + (++n);
    run('INSERT INTO "' + table + '"("id","token","clientId","sessionId","userId","expiresAt","createdAt","scopes") VALUES (?,?,?,?,?,?,?,?)',
      id, value ?? id + "-value", clientId, sessionId, userId, expires, now, '["openid"]');

    return id;
  };

  const tokens = {
    r1: token("oauthRefreshToken", BOB.id, "c-web", "s-bob-1", { value: SECRETS.refresh }), a1: token("oauthAccessToken", BOB.id, "c-web", "s-bob-1", { value: SECRETS.access }),
    r2: token("oauthRefreshToken", BOB.id, "c-cli", "s-bob-2"), a2: token("oauthAccessToken", BOB.id, "c-cli", "s-bob-2"),
    offline: token("oauthRefreshToken", BOB.id, "c-cli", null), expired: token("oauthAccessToken", BOB.id, "c-cli", "s-bob-2", { expires: past }),
    carol: token("oauthRefreshToken", CAROL.id, "c-web", "s-" + CAROL.id)
  };

  run('UPDATE "oauthRefreshToken" SET "rotationReplayResponse"=\'cached\', "rotationReplayExpiresAt"=? WHERE "id"=?', future, tokens.r1);

  const consent = (userId, clientId) => run('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (?,?,?,?,?,?)',
    "consent-" + userId + "-" + clientId, clientId, userId, '["openid","email"]', now, now);

  consent(BOB.id, "c-web"); consent(CAROL.id, "c-web");

  // Access: one application through a group, one open to any signed-in user, one disabled.
  for (const [id, mode, enabled] of [["notes", "approved", 1], ["wiki", "any_signed_in", 1], ["legacy", "approved", 0]])
    run("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES (?,?,?,?)", id, id + ".example.test", enabled, mode);
  run("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('notes','notes:read')");

  for (const app of ["notes", "legacy"]) run("INSERT INTO nathan_rbac_roles(app_id,key) VALUES (?,'reader')", app);
  run("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','reader','notes:read')");
  run("INSERT INTO nathan_groups(id,name,created_by) VALUES ('team','The team','t')");
  run("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES ('team',?,'t')", BOB.id);
  run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g1','notes','reader','group','team','t')");
  run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g2','legacy','reader','user',?,'t')", BOB.id);

  // Remote MCP connections: one of Bob's, one of Carol's.
  const resource = ISSUER.replace("login", "notes") + "/mcp";
  run("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,'notes','t')", resource);
  run("INSERT INTO nathan_mcp_resources(identifier,app_id,name,created_by) VALUES (?,'notes','Notes MCP','t')", resource);
  run("INSERT INTO nathan_mcp_clients(client_id,client_name,redirect_uris,expires_at) VALUES ('nmcp_client','Agent','[]',unixepoch()+86400)");

  for (const [id, userId] of [[GRANT, BOB.id], [OTHER_GRANT, CAROL.id]])
    run("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,expires_at) VALUES (?,?,'nmcp_client',?,'notes:read',unixepoch()+86400)", id, userId, resource);

  run("INSERT INTO nathan_scim_connections(id,domain,created_by,linking_enabled) VALUES ('acme','acme.example','t',1)");

  const sessions = { owner: { user: OWNER, session: { id: "s-" + OWNER.id } }, carol: { user: CAROL, session: { id: "s-" + CAROL.id } },
    nostep: { user: OWNER, session: { id: "s-nostep" } }, bob: { user: BOB, session: { id: "s-bob-2" } } };

  const auth = { api: { getSession: async ({ headers }) => {
    const found = sessions[headers.get("Cookie") ?? ""];

    return found && get('SELECT 1 AS ok FROM "session" WHERE "id"=?', found.session.id) ? found : null;
  } } };

  const env = { DB: d1(db), NATHAN_ISSUER: ISSUER, NATHAN_ADMIN_EMAILS: [OWNER.email, CAROL.email].join(","), NATHAN_BOOTSTRAP_REQUIRED: "true",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true" };

  const call = async (path, { method = "GET", as = "owner", body } = {}) => {
    const headers = new Headers({ Cookie: as });

    if (method !== "GET") { headers.set("Origin", ISSUER); headers.set("Content-Type", "application/json"); }

    const response = await handleStudioApiV1(new Request(ISSUER + STUDIO_API_V1 + path, { method, headers, body: method === "GET" ? undefined : JSON.stringify(body) }), env, auth);

    return { status: response.status, json: await response.json() };
  };

  const post = (path, body, as) => call(path, { method: "POST", body, as });
  const mark = () => Number(get("SELECT coalesce(max(rowid),0) AS n FROM nathan_security_audit").n);
  const auditSince = rowid => all("SELECT actor,action,target,outcome FROM nathan_security_audit WHERE rowid>? ORDER BY rowid", rowid).map(r => [r.actor, r.action, r.target, r.outcome]);
  const feed = userId => all("SELECT kind FROM nathan_rbac_changes WHERE principal_id=? ORDER BY seq", userId).map(r => r.kind);
  const ban = userId => get('SELECT "banned" AS banned, "banReason" AS reason, "banExpires" AS expires FROM "user" WHERE "id"=?', userId);
  const revoked = (table, id) => get('SELECT "revoked" AS revoked FROM "' + table + '" WHERE "id"=?', id).revoked !== null;
  const deliveries = () => all("SELECT client_id AS client, user_id AS user, session_id AS session, reason, state FROM nathan_backchannel_deliveries ORDER BY rowid");

  /** Bob as a directory user, deactivated by the directory: linked, deprovisioned, with Nathan's SCIM ban. */
  const deprovision = ({ ban: reason = SCIM_BAN } = {}) => {
    run("INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_name,active,user_id,link_state,link_method,linked_email,scim_banned) " +
      "VALUES ('acme',?,'ext-bob','bob@acme.example',0,?,'deprovisioned','email',?,?)", SCIM_ID, BOB.id, BOB.email, reason === SCIM_BAN ? 1 : 0);

    if (reason) run('UPDATE "user" SET "banned"=1, "banReason"=?, "banExpires"=NULL WHERE "id"=?', reason, BOB.id);
  };

  const link = () => get("SELECT link_state AS state, scim_banned AS scimBanned, override_cause AS cause, override_by AS by, override_at AS at FROM nathan_scim_users WHERE user_id=?", BOB.id);

  return { db, env, auth, run, get, all, call, post, mark, auditSince, feed, ban, revoked, deliveries, deprovision, link, tokens, resource };
}

const account = async (t, id = BOB.id, as) => (await t.call("/users/account?id=" + encodeURIComponent(id), { as })).json.data;

// ---- Read ----------------------------------------------------------------------------------------

test("the account read shows sessions, sign-in methods, connected apps, access with the reason and the block state", async () => {
  const t = setup();
  const response = await t.call("/users/account?id=" + BOB.id);
  assert.equal(response.status, 200, JSON.stringify(response.json));
  const view = response.json.data;
  assert.deepEqual({ ...view.user, createdAt: null }, { id: BOB.id, name: "Bob", email: BOB.email, emailVerified: true, role: "user", createdAt: null,
    owner: false, adminGrant: false, administratorProtection: null });

  assert.deepEqual(view.sessions.map(s => s.id).sort(), ["s-bob-1", "s-bob-2"], "the expired session is not listed");
  const first = view.sessions.find(s => s.id === "s-bob-1");
  assert.deepEqual(Object.keys(first).sort(), ["createdAt", "current", "expiresAt", "id", "ipAddress", "updatedAt", "userAgent"]);
  assert.equal(first.ipAddress, "203.0.113.7"); assert.equal(first.userAgent, "Mozilla/5.0 (Test)"); assert.equal(first.current, false);
  assert.match(first.expiresAt, /^\d{4}-\d{2}-\d{2}T/);

  assert.deepEqual(view.signInMethods, { emailVerified: true, password: true, providers: [{ provider: "github", linkedAt: view.signInMethods.providers[0].linkedAt }],
    passkeys: [{ name: "Laptop", createdAt: view.signInMethods.passkeys[0].createdAt, deviceType: "multiDevice", backedUp: true }],
    totp: { enrolled: true, pending: false }, twoFactorEnabled: true });

  const web = view.connectedApps.oidc.find(a => a.clientId === "c-web"), cli = view.connectedApps.oidc.find(a => a.clientId === "c-cli");
  assert.deepEqual({ ...web, lastTokenAt: null, consent: { ...web.consent, grantedAt: null, updatedAt: null } }, { clientId: "c-web", name: "Web app", disabled: false, known: true,
    consent: { scopes: ["openid", "email"], grantedAt: null, updatedAt: null }, refreshTokens: 1, accessTokens: 1, lastTokenAt: null });
  assert.deepEqual([cli.consent, cli.refreshTokens, cli.accessTokens], [null, 2, 1], "a client without a consent row still shows its live tokens; the expired token is not counted");
  assert.deepEqual(view.connectedApps.mcp.map(g => [g.id, g.clientId, g.clientName, g.resource, g.resourceName, g.app, g.scopes]),
    [[GRANT, "nmcp_client", "Agent", t.resource, "Notes MCP", "notes", ["notes:read"]]]);

  const apps = Object.fromEntries(view.access.applications.map(a => [a.id, a]));
  assert.deepEqual(apps.notes, { id: "notes", enabled: true, accessMode: "approved", allowed: true, reason: "granted", roles: ["reader"], permissions: ["notes:read"],
    tenantAccess: false, requiresMember: false,
    roleDefinitions: [{ key: "reader", permissions: ["notes:read"] }],
    via: [{ role: "reader", type: "group", id: "team", name: "The team" }] });
  assert.deepEqual([apps.wiki.allowed, apps.wiki.reason, apps.wiki.via], [true, "signed_in", []]);
  assert.deepEqual([apps.legacy.allowed, apps.legacy.reason, apps.legacy.via], [false, "app_disabled", [{ role: "reader", type: "user", id: BOB.id }]]);
  assert.deepEqual(view.access.groups, [{ id: "team", name: "The team", source: "studio" }]);

  assert.deepEqual(view.block, { blocked: false, banned: false, source: null, deprovisioned: false, reason: null, expiresAt: null, directory: null, by: null, at: null,
    canBlock: true, blockRefusal: null, canUnblock: false, unblockNeedsDirectoryOverride: false });
  assert.deepEqual(view.truncated, { sessions: false, providers: false, passkeys: false, consents: false, mcp: false, tokens: false });
});

test("the account read never returns a session token, a credential, a factor secret or an OAuth token", async () => {
  const t = setup();
  const body = JSON.stringify((await t.call("/users/account?id=" + BOB.id)).json);

  for (const [name, value] of Object.entries(SECRETS)) assert.ok(!body.includes(value), name + " is in the account read");

  for (const field of ['"token"', '"publicKey"', '"credentialID"', '"secret"', '"backupCodes"', '"accessToken"', '"refreshToken"', '"idToken"', '"accountId"', '"clientSecret"'])
    assert.ok(!body.includes(field), field + " is a field of the account read");
  const own = await account(t, OWNER.id);
  assert.equal(own.sessions.find(s => s.id === "s-" + OWNER.id).current, true, "the administrator's own session is marked");
  assert.deepEqual([own.user.owner, own.user.administratorProtection, own.block.canBlock, own.block.blockRefusal], [true, "the bootstrap owner", false, "An administrator cannot block their own account"]);
});

test("the account read is an administrator read: unknown accounts are 404 and other callers are refused", async () => {
  const t = setup();
  const unknown = await t.call("/users/account?id=nobody");
  assert.equal(unknown.status, 404); assert.equal(unknown.json.error.code, "not_found");
  assert.equal((await t.call("/users/account")).json.error.code, "validation_failed");
  assert.equal((await t.call("/users/account?id=" + BOB.id, { as: "bob" })).json.error.code, "not_admin");
  assert.equal((await t.call("/users/account?id=" + BOB.id, { as: "nostep" })).json.error.code, "step_up_required");
  assert.equal((await t.call("/users/account?id=" + BOB.id, { as: "nobody" })).status, 401);
});

test("every account write has an action, a schema, a body limit and audits input its schema refuses", async () => {
  const t = setup();
  const writes = STUDIO_API_V1_ROUTES.filter(r => r.method === "POST" && r.path.startsWith("/users/"));
  assert.deepEqual(writes.map(r => r.action).sort(), ["users.block", "users.consents.revoke", "users.mcp-connections.revoke", "users.sessions.end", "users.sessions.end-all", "users.unblock"]);

  for (const route of writes) {
    assert.ok(route.maxBytes > 0 && route.maxBytes <= 4096, route.action);
    const mark = t.mark();
    const refused = await t.post(route.path, { userId: 42 });
    assert.equal(refused.status, 400, route.action); assert.equal(refused.json.error.code, "validation_failed", route.action);
    assert.deepEqual(t.auditSince(mark), [[OWNER.id, route.action, "studio_api_v1", "refused_schema"]], route.action);
    assert.equal((await t.post(route.path, { userId: BOB.id, confirm: "x" }, "nostep")).json.error.code, "step_up_required", route.action);
    assert.equal((await t.post(route.path, { userId: BOB.id, confirm: "x" }, "bob")).json.error.code, "not_admin", route.action);
    const large = await t.post(route.path, { userId: BOB.id, confirm: "x".repeat(5000) });
    assert.equal(large.status, 413, route.action);
  }
});

// ---- Sessions ------------------------------------------------------------------------------------

test("ending one session ends that session and the tokens issued through it, and nothing else", async () => {
  const t = setup();
  const mark = t.mark();
  const wrong = await t.post("/users/sessions/end", { userId: BOB.id, sessionId: "s-bob-1", confirm: "CONFIRM END SESSION s-bob-2" });
  assert.equal(wrong.status, 409); assert.equal(wrong.json.error.message, "Exact confirmation required");
  assert.ok(t.get('SELECT 1 AS ok FROM "session" WHERE "id"=\'s-bob-1\''), "nothing ended");
  assert.deepEqual(t.auditSince(mark), [[OWNER.id, "account_session_end", BOB.id, "rejected"]]);

  const ended = await t.post("/users/sessions/end", { userId: BOB.id, sessionId: "s-bob-1", confirm: "CONFIRM END SESSION s-bob-1" });
  assert.equal(ended.status, 200, JSON.stringify(ended.json));
  assert.deepEqual(ended.json.data, { id: BOB.id, sessionId: "s-bob-1", ended: true, current: false, accessTokens: 1, refreshTokens: 1, logoutNotifications: 1, logoutDelivered: 0 });
  assert.equal(t.get('SELECT 1 AS ok FROM "session" WHERE "id"=\'s-bob-1\''), null);
  assert.ok(t.get('SELECT 1 AS ok FROM "session" WHERE "id"=\'s-bob-2\''), "the other session stays");
  assert.equal(t.get('SELECT "id" FROM "oauthRefreshToken" WHERE "id"=?', t.tokens.r1), null, "the refresh row and its cached rotation reply are gone");
  assert.equal(t.revoked("oauthAccessToken", t.tokens.a1), true, "a session access token without a linked refresh row is still revoked");
  assert.deepEqual([t.revoked("oauthRefreshToken", t.tokens.r2), t.revoked("oauthAccessToken", t.tokens.a2), t.revoked("oauthRefreshToken", t.tokens.offline), t.revoked("oauthRefreshToken", t.tokens.carol)],
    [false, false, false, false], "tokens of other sessions, offline tokens and other people's tokens stay");
  assert.deepEqual(t.deliveries(), [{ client: "c-web", user: BOB.id, session: "s-bob-1", reason: "admin.session-end", state: "pending" }],
    "only the client with a back-channel logout URI and a token of that session is notified");
  assert.deepEqual(t.auditSince(mark).slice(1), [[OWNER.id, "account_session_end", BOB.id + ":s-bob-1", "succeeded"]]);
});

test("a session is ended only for the account it belongs to", async () => {
  const t = setup();
  const mark = t.mark();

  for (const [userId, sessionId] of [[BOB.id, "s-" + CAROL.id], [BOB.id, "s-missing"], [CAROL.id, "s-bob-1"]]) {
    const refused = await t.post("/users/sessions/end", { userId, sessionId, confirm: "CONFIRM END SESSION " + sessionId });
    assert.equal(refused.status, 409, sessionId);
    assert.equal(refused.json.error.message, "Unknown session for this account; nothing was ended");
  }

  assert.equal(t.all('SELECT "id" FROM "session"').length, 6, "no session was deleted");
  assert.equal(t.all('SELECT "id" FROM "oauthRefreshToken" WHERE "revoked" IS NOT NULL').length, 0);
  assert.deepEqual(t.deliveries(), []);
  assert.deepEqual(t.auditSince(mark).map(r => r[3]), ["rejected", "rejected", "rejected"]);
  assert.equal((await t.post("/users/sessions/end", { userId: "nobody", sessionId: "s-bob-1", confirm: "CONFIRM END SESSION s-bob-1" })).status, 404);
});

test("another administrator's session needs the same step-up, and ending your own reports it", async () => {
  const t = setup();
  const body = { userId: CAROL.id, sessionId: "s-" + CAROL.id, confirm: "CONFIRM END SESSION s-" + CAROL.id };
  assert.equal((await t.post("/users/sessions/end", body, "nostep")).json.error.code, "step_up_required");
  assert.ok(t.get('SELECT 1 AS ok FROM "session" WHERE "id"=?', "s-" + CAROL.id));
  assert.equal((await t.post("/users/sessions/end", body)).status, 200);
  assert.equal(t.get('SELECT 1 AS ok FROM "session" WHERE "id"=?', "s-" + CAROL.id), null);
  assert.equal(t.get("SELECT 1 AS ok FROM nathan_admin_assurance WHERE session_id=?", "s-" + CAROL.id), null, "its step-up evidence goes with it");
  const own = await t.post("/users/sessions/end", { userId: OWNER.id, sessionId: "s-" + OWNER.id, confirm: "CONFIRM END SESSION s-" + OWNER.id });
  assert.equal(own.json.data.current, true);
  assert.equal((await t.call("/users/account?id=" + BOB.id)).status, 401, "the administrator's own session is gone");
});

test("sign out everywhere ends every session and token and queues back-channel logout", async () => {
  const t = setup();
  const mark = t.mark();
  const wrong = await t.post("/users/sessions/end-all", { userId: BOB.id, confirm: "CONFIRM SIGN OUT EVERYWHERE " + CAROL.email });
  assert.equal(wrong.json.error.message, "Exact confirmation required");
  const done = await t.post("/users/sessions/end-all", { userId: BOB.id, confirm: "CONFIRM SIGN OUT EVERYWHERE " + BOB.email });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  const { note, ...counts } = done.json.data;
  assert.deepEqual(counts, { id: BOB.id, email: BOB.email, sessions: 3, accessTokens: 3, refreshTokens: 3, logoutNotifications: 1, mcpConnections: 1, logoutDelivered: 0 });
  assert.match(note, /Remote MCP connections are not ended/);
  assert.equal(t.all('SELECT "id" FROM "session" WHERE "userId"=?', BOB.id).length, 0);
  assert.equal(t.all('SELECT "id" FROM "oauthRefreshToken" WHERE "userId"=? AND "revoked" IS NULL', BOB.id).length, 0);
  assert.equal(t.all('SELECT "id" FROM "oauthAccessToken" WHERE "userId"=? AND "revoked" IS NULL', BOB.id).length, 0);
  assert.equal(t.all('SELECT "id" FROM "oauthRefreshToken" WHERE "rotationReplayResponse" IS NOT NULL').length, 0);
  assert.equal(t.revoked("oauthRefreshToken", t.tokens.carol), false, "another person's token stays");
  assert.deepEqual(t.deliveries(), [{ client: "c-web", user: BOB.id, session: null, reason: "admin.sign-out", state: "pending" }]);
  assert.ok(t.get('SELECT 1 AS ok FROM "oauthConsent" WHERE "userId"=?', BOB.id), "consents stay: signing out is not a revocation of consent");
  assert.equal(t.ban(BOB.id).banned, null, "and it is not a block");
  assert.deepEqual(t.auditSince(mark), [[OWNER.id, "account_sign_out_everywhere", BOB.id, "rejected"], [OWNER.id, "account_sign_out_everywhere", BOB.id, "succeeded"]]);
});

test("sign out everywhere notifies exactly the clients a SCIM deprovisioning notifies", async () => {
  const t = setup();
  const now = new Date().toISOString(), future = new Date(Date.now() + 3600_000).toISOString();
  const policy = { id: "acme", domain: "acme.example", organizationId: null, enabled: true, linking: true, jit: false, domainVerified: true };

  const client = (id, { backchannel = "https://" + id + ".example.test/logout", disabled = 0 } = {}) =>
    t.run('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","backchannelLogoutUri") VALUES (?,?,?,\'[]\',?,?)', id, id, id, disabled, backchannel);

  client("k-access"); client("k-refresh"); client("k-consent"); client("k-revoked"); client("k-disabled", { disabled: 1 }); client("k-unrelated"); client("k-plain", { backchannel: null });

  // The same relations for a person an administrator signs out and a person the directory deactivates.
  for (const [id, email] of [["u-signed-out", "out@acme.example"], ["u-deactivated", "off@acme.example"]]) {
    t.run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,?,?,\'user\')', id, id, email, now, now);

    const token = (table, clientId, revoked = null) => t.run('INSERT INTO "' + table + '"("id","token","clientId","userId","expiresAt","createdAt","scopes","revoked") VALUES (?,?,?,?,?,?,\'[]\',?)',
      table + id + clientId, table + id + clientId, clientId, id, future, now, revoked);

    token("oauthAccessToken", "k-access"); token("oauthRefreshToken", "k-refresh"); token("oauthRefreshToken", "k-revoked", now);
    token("oauthAccessToken", "k-disabled"); token("oauthRefreshToken", "k-plain");
    t.run('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (?,\'k-consent\',?,\'[]\',?,?)', "consent" + id, id, now, now);
  }

  await signOutEverywhere(t.env, { userId: "u-signed-out", confirm: "CONFIRM SIGN OUT EVERYWHERE out@acme.example" }, OWNER.id);

  const snap = { id: crypto.randomUUID(), externalId: "ext-off", userName: "off@acme.example", displayName: "Off", emails: [{ value: "off@acme.example" }],
    active: true, deleted: false, revision: 1, groups: [] };

  await applyUser(t.env, policy, snap);
  assert.deepEqual(await applyUser(t.env, policy, { ...snap, active: false, revision: 2 }), { changed: true, deprovisioned: true });
  const notified = userId => t.all("SELECT client_id AS client FROM nathan_backchannel_deliveries WHERE user_id=? ORDER BY client_id", userId).map(r => r.client);
  assert.deepEqual(notified("u-signed-out"), ["k-access", "k-consent", "k-refresh", "k-revoked"]);
  assert.deepEqual(notified("u-signed-out"), notified("u-deactivated"));
});

// ---- Connected apps ------------------------------------------------------------------------------

test("revoking a consent ends only that person's grant for that client", async () => {
  const t = setup();

  const verification = (id, userId, clientId, type = "authorization_code") => t.run(
    'INSERT INTO "verification"("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (?,?,?,unixepoch()+600,unixepoch(),unixepoch())',
    id, id, JSON.stringify({ type, userId, query: { client_id: clientId } }));

  verification("target-code", BOB.id, "c-web");
  verification("other-client", BOB.id, "c-cli");
  verification("other-user", CAROL.id, "c-web");
  verification("other-purpose", BOB.id, "c-web", "email-verification");
  t.run('INSERT INTO "verification"("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (\'plain\',\'plain\',\'text\',0,0,0)');
  const mark = t.mark();
  const confirm = "CONFIRM REVOKE CONSENT c-web " + BOB.email;
  assert.equal((await t.post("/users/consents/revoke", { userId: BOB.id, clientId: "c-web", confirm: "CONFIRM REVOKE CONSENT c-cli " + BOB.email })).json.error.message, "Exact confirmation required");
  const done = await t.post("/users/consents/revoke", { userId: BOB.id, clientId: "c-web", confirm });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.deepEqual({ ...done.json.data, note: null }, { id: BOB.id, clientId: "c-web", revoked: true, consents: 1, accessTokens: 1, refreshTokens: 1, logoutNotifications: 1, note: null, logoutDelivered: 0 });
  assert.equal(t.get('SELECT 1 AS ok FROM "oauthConsent" WHERE "userId"=? AND "clientId"=\'c-web\'', BOB.id), null);
  assert.ok(t.get('SELECT 1 AS ok FROM "oauthConsent" WHERE "userId"=? AND "clientId"=\'c-web\'', CAROL.id), "another person's consent for the client stays");
  assert.deepEqual([t.revoked("oauthRefreshToken", t.tokens.r1), t.revoked("oauthAccessToken", t.tokens.a1)], [true, true]);
  assert.deepEqual([t.revoked("oauthRefreshToken", t.tokens.r2), t.revoked("oauthRefreshToken", t.tokens.carol)], [false, false]);
  assert.deepEqual(t.all('SELECT "id" FROM "verification" ORDER BY "id"').map(r => r.id),
    ["other-client", "other-purpose", "other-user", "plain"]);
  assert.deepEqual(t.deliveries(), [{ client: "c-web", user: BOB.id, session: null, reason: "admin.consent-revoke", state: "pending" }]);
  assert.equal(t.all('SELECT "id" FROM "session" WHERE "userId"=?', BOB.id).length, 3, "sessions stay");

  const again = await t.post("/users/consents/revoke", { userId: BOB.id, clientId: "c-web", confirm });
  assert.equal(again.status, 409); assert.match(again.json.error.message, /^Nothing to revoke/);
  assert.equal(t.deliveries().length, 1, "nothing is queued for nothing");
  // A client without a consent row (it skips consent) is disconnected by its tokens.
  const cli = await t.post("/users/consents/revoke", { userId: BOB.id, clientId: "c-cli", confirm: "CONFIRM REVOKE CONSENT c-cli " + BOB.email });
  assert.deepEqual([cli.json.data.consents, cli.json.data.refreshTokens, cli.json.data.logoutNotifications], [0, 2, 0]);
  assert.deepEqual(t.auditSince(mark).map(r => [r[1], r[2], r[3]]), [["account_consent_revoke", BOB.id, "rejected"], ["account_consent_revoke", BOB.id + ":c-web", "succeeded"],
    ["account_consent_revoke", BOB.id, "rejected"], ["account_consent_revoke", BOB.id + ":c-cli", "succeeded"]]);
});

test("OIDC access can be revoked when only a pending authorization remains", async () => {
  const t = setup();
  t.run('INSERT INTO "oauthClient"("id","clientId","redirectUris","backchannelLogoutUri") VALUES (\'pending\',\'pending\',\'[]\',\'https://app.example.test/logout\')');
  t.run('INSERT INTO "verification"("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (\'pending\',\'pending\',?,unixepoch()+600,unixepoch(),unixepoch())',
    JSON.stringify({ type: "authorization_code", userId: BOB.id, query: { client_id: "pending" } }));
  const mark = t.mark();
  const result = await t.post("/users/consents/revoke", { userId: BOB.id, clientId: "pending", confirm: "CONFIRM REVOKE CONSENT pending " + BOB.email });
  assert.equal(result.status, 200, JSON.stringify(result.json));
  assert.equal(t.get('SELECT id FROM "verification" WHERE id=\'pending\''), null);
  assert.deepEqual(t.deliveries(), []);
  assert.deepEqual(t.auditSince(mark).map(r => r.slice(1)), [["account_consent_revoke", BOB.id + ":pending", "succeeded"]]);
});

test("revoking an MCP connection uses the MCP operation and only works on that person's connection", async () => {
  const t = setup();
  const mark = t.mark();
  const other = await t.post("/users/mcp-connections/revoke", { userId: BOB.id, grantId: OTHER_GRANT, confirm: "CONFIRM REVOKE CONNECTION " + OTHER_GRANT });
  assert.equal(other.status, 409); assert.equal(other.json.error.message, "Unknown MCP connection for this account");
  assert.ok(t.get("SELECT 1 AS ok FROM nathan_mcp_grants WHERE id=?", OTHER_GRANT), "Carol's connection is untouched");
  assert.equal((await t.post("/users/mcp-connections/revoke", { userId: BOB.id, grantId: GRANT, confirm: "CONFIRM REVOKE " + GRANT })).json.error.message, "Exact confirmation required");
  const done = await t.post("/users/mcp-connections/revoke", { userId: BOB.id, grantId: GRANT, confirm: "CONFIRM REVOKE CONNECTION " + GRANT });
  assert.deepEqual(done.json.data, { id: BOB.id, grantId: GRANT, clientId: "nmcp_client", resource: t.resource, revoked: true });
  assert.equal(t.get("SELECT 1 AS ok FROM nathan_mcp_grants WHERE id=?", GRANT), null);
  assert.deepEqual(t.auditSince(mark).map(r => [r[1], r[3]]), [["account_mcp_connection_revoke", "rejected"], ["account_mcp_connection_revoke", "rejected"],
    ["mcp_grant_revoke", "succeeded"], ["account_mcp_connection_revoke", "succeeded"]]);
  assert.equal((await t.post("/users/mcp-connections/revoke", { userId: BOB.id, grantId: GRANT, confirm: "CONFIRM REVOKE CONNECTION " + GRANT })).status, 409);
});

// ---- Block ---------------------------------------------------------------------------------------

test("blocking bans the account, ends its sessions and tokens, and the change feed records the ban", async () => {
  const t = setup();
  const mark = t.mark();
  assert.equal((await t.post("/users/block", { userId: BOB.id, confirm: "CONFIRM BLOCK " + CAROL.email })).json.error.message, "Exact confirmation required");
  assert.equal(t.ban(BOB.id).banned, null);
  const done = await t.post("/users/block", { userId: BOB.id, reason: "Left the company", confirm: "CONFIRM BLOCK " + BOB.email });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.deepEqual({ ...done.json.data, note: null }, { id: BOB.id, email: BOB.email, blocked: true, source: "administrator", replaced: null, sessions: 3, accessTokens: 3, refreshTokens: 3,
    logoutNotifications: 1, note: null, logoutDelivered: 0 });
  assert.deepEqual(t.ban(BOB.id), { banned: 1, reason: ADMIN_BAN_REASON + ": Left the company", expires: null });
  assert.equal(t.all('SELECT "id" FROM "session" WHERE "userId"=?', BOB.id).length, 0);
  assert.equal(t.all('SELECT "id" FROM "oauthRefreshToken" WHERE "userId"=? AND "revoked" IS NULL', BOB.id).length, 0);
  assert.deepEqual(t.feed(BOB.id), ["user.banned"], "the migration 0011 trigger wrote the ban to the change feed");
  assert.deepEqual(t.deliveries().map(d => [d.client, d.reason]), [["c-web", "admin.block"]]);
  assert.deepEqual(t.auditSince(mark), [[OWNER.id, "account_block", BOB.id, "rejected"], [OWNER.id, "account_block", BOB.id, "succeeded"]]);

  const view = await account(t);
  assert.deepEqual([view.block.blocked, view.block.source, view.block.reason, view.block.by, view.block.canBlock, view.block.blockRefusal, view.block.canUnblock, view.block.unblockNeedsDirectoryOverride],
    [true, "administrator", ADMIN_BAN_REASON + ": Left the company", OWNER.id, false, "This account is already blocked", true, false]);
  assert.match(view.block.at, /^\d{4}-/);
  assert.equal(view.access.applications.find(a => a.id === "notes").reason, "user_blocked", "effective access says why");
  const again = await t.post("/users/block", { userId: BOB.id, confirm: "CONFIRM BLOCK " + BOB.email });
  assert.equal(again.status, 409); assert.equal(again.json.error.message, "This account is already blocked");
});

test("an administrator never blocks themselves, the bootstrap owner or the last administrator", async () => {
  const t = setup();
  const mark = t.mark();
  const self = await t.post("/users/block", { userId: OWNER.id, confirm: "CONFIRM BLOCK " + OWNER.email });
  assert.equal(self.status, 409); assert.equal(self.json.error.message, "An administrator cannot block their own account");
  const owner = await t.post("/users/block", { userId: OWNER.id, confirm: "CONFIRM BLOCK " + OWNER.email }, "carol");
  assert.equal(owner.status, 409); assert.equal(owner.json.error.message, "The bootstrap owner is never blocked");
  assert.equal(t.ban(OWNER.id).banned, null);
  assert.equal(t.all('SELECT "id" FROM "session" WHERE "userId"=?', OWNER.id).length, 2, "the owner's sessions are untouched");
  assert.deepEqual(t.auditSince(mark), [[OWNER.id, "account_block", OWNER.id, "rejected"], [CAROL.id, "account_block", OWNER.id, "rejected"]]);

  // Another administrator can be blocked while an active administrator remains.
  const carol = await t.post("/users/block", { userId: CAROL.id, confirm: "CONFIRM BLOCK " + CAROL.email });
  assert.equal(carol.status, 200, JSON.stringify(carol.json));
  assert.equal(t.ban(CAROL.id).banned, 1);
  assert.equal(t.get("SELECT 1 AS ok FROM nathan_admin_assurance WHERE user_id=?", CAROL.id), null);

  // The last administrator: the service refuses when no other active administrator would remain.
  const last = setup();
  last.run('UPDATE "user" SET "banned"=1, "banReason"=\'out of the way\' WHERE "id"=?', OWNER.id);
  await assert.rejects(blockAccount(last.env, { userId: CAROL.id, confirm: "CONFIRM BLOCK " + CAROL.email }, "u-someone"), /The last administrator is never blocked/);
  assert.equal(last.ban(CAROL.id).banned, null);
  // Blocking anyone needs an active administrator other than the person being blocked.
  await assert.rejects(blockAccount(last.env, { userId: BOB.id, confirm: "CONFIRM BLOCK " + BOB.email }, CAROL.id).then(() => blockAccount(last.env,
    { userId: CAROL.id, confirm: "CONFIRM BLOCK " + CAROL.email }, BOB.id)), /The last administrator is never blocked/);
});

test("two administrators blocking each other at once: the batch guard lets exactly one through", async () => {
  for (let round = 0; round < 5; round++) {
    const t = setup();
    // Two granted administrators and no usable owner, so each is the other's only remaining administrator.
    t.run("UPDATE nathan_bootstrap_status SET admin_user_id=NULL, admin_email='gone@example.test'");
    t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,'t')", OWNER.id, OWNER.email);

    const results = await Promise.allSettled([
      blockAccount(t.env, { userId: CAROL.id, confirm: "CONFIRM BLOCK " + CAROL.email }, OWNER.id),
      blockAccount(t.env, { userId: OWNER.id, confirm: "CONFIRM BLOCK " + OWNER.email }, CAROL.id)
    ]);

    assert.deepEqual(results.map(r => r.status).sort(), ["fulfilled", "rejected"], "exactly one block commits");
    assert.match(results.find(r => r.status === "rejected").reason.message, /The last administrator is never blocked/);
    const banned = [OWNER.id, CAROL.id].filter(id => t.ban(id).banned === 1);
    assert.equal(banned.length, 1, "one administrator stays active");
    const loser = banned[0] === OWNER.id ? OWNER.id : CAROL.id, survivor = banned[0] === OWNER.id ? CAROL.id : OWNER.id;
    assert.ok(t.all('SELECT "id" FROM "session" WHERE "userId"=?', survivor).length > 0, "the refused block ended nothing");
    assert.equal(t.all('SELECT "id" FROM "session" WHERE "userId"=?', loser).length, 0);
    assert.deepEqual(t.all("SELECT outcome FROM nathan_security_audit WHERE action='account_block' ORDER BY outcome").map(r => r.outcome), ["rejected", "succeeded"],
      "the guard's own row never lands; the refusal is audited");
  }
});

test("a block refuses a bad reason and replaces an expiring ban", async () => {
  const t = setup();
  assert.equal((await t.post("/users/block", { userId: BOB.id, reason: "x".repeat(201), confirm: "CONFIRM BLOCK " + BOB.email })).status, 400);
  await assert.rejects(blockAccount(t.env, { userId: BOB.id, reason: "line\nbreak", confirm: "CONFIRM BLOCK " + BOB.email }, OWNER.id), /Invalid block reason/);
  t.run('UPDATE "user" SET "banned"=1, "banReason"=\'Cooling off\', "banExpires"=? WHERE "id"=?', new Date(Date.now() + 86400_000).toISOString(), BOB.id);
  assert.deepEqual([(await account(t)).block.source, (await account(t)).block.canBlock], ["administrator", true], "an expiring ban can be made permanent");
  assert.equal((await t.post("/users/block", { userId: BOB.id, confirm: "CONFIRM BLOCK " + BOB.email })).status, 200);
  assert.deepEqual(t.ban(BOB.id), { banned: 1, reason: ADMIN_BAN_REASON, expires: null });
});

// ---- Unblock and the directory -------------------------------------------------------------------

test("unblocking lifts an administrator's block and the change feed records it", async () => {
  const t = setup();
  assert.equal((await t.post("/users/unblock", { userId: BOB.id, confirm: "CONFIRM UNBLOCK " + BOB.email })).json.error.message, "This account is not blocked");
  await t.post("/users/block", { userId: BOB.id, confirm: "CONFIRM BLOCK " + BOB.email });
  const mark = t.mark();
  assert.equal((await t.post("/users/unblock", { userId: BOB.id, confirm: "CONFIRM UNBLOCK" })).json.error.message, "Exact confirmation required");
  assert.equal(t.ban(BOB.id).banned, 1);
  const override = await t.post("/users/unblock", { userId: BOB.id, directoryOverride: true, confirm: "CONFIRM UNBLOCK " + BOB.email + " OVERRIDE DIRECTORY acme" });
  assert.equal(override.status, 409); assert.match(override.json.error.message, /^No directory deprovisioning is in force/);
  const done = await t.post("/users/unblock", { userId: BOB.id, confirm: "CONFIRM UNBLOCK " + BOB.email });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.deepEqual({ ...done.json.data, note: null }, { id: BOB.id, email: BOB.email, blocked: false, directoryOverride: false, note: null });
  assert.deepEqual(t.ban(BOB.id), { banned: 0, reason: null, expires: null });
  assert.deepEqual(t.feed(BOB.id), ["user.banned", "user.unbanned"]);
  assert.equal(t.all('SELECT "id" FROM "session" WHERE "userId"=?', BOB.id).length, 0, "sessions are not restored");
  assert.deepEqual(t.auditSince(mark), [[OWNER.id, "account_unblock", BOB.id, "rejected"], [OWNER.id, "account_unblock", BOB.id, "rejected"], [OWNER.id, "account_unblock", BOB.id, "succeeded"]]);
  assert.equal((await account(t)).block.blocked, false);
});

test("an administrator's unblock never lifts a SCIM deprovisioning ban", async () => {
  const t = setup();
  t.deprovision();
  const view = await account(t);
  assert.deepEqual([view.block.blocked, view.block.source, view.block.deprovisioned, view.block.reason, view.block.canUnblock, view.block.unblockNeedsDirectoryOverride],
    [true, "scim", true, SCIM_BAN, true, true]);
  assert.deepEqual(view.block.directory, { connection: "acme", state: "deprovisioned", override: null });
  const mark = t.mark(), feed = t.feed(BOB.id).length;

  // Every plain form of the request is refused, whatever it confirms.
  for (const body of [{ confirm: "CONFIRM UNBLOCK " + BOB.email }, { confirm: "CONFIRM UNBLOCK " + BOB.email + " OVERRIDE DIRECTORY acme" },
    { directoryOverride: false, confirm: "CONFIRM UNBLOCK " + BOB.email }, { directoryOverride: true, confirm: "CONFIRM UNBLOCK " + BOB.email },
    { directoryOverride: true, confirm: "CONFIRM UNBLOCK " + BOB.email + " OVERRIDE DIRECTORY other" }, { directoryOverride: true, confirm: "CONFIRM KEEP ACTIVE " + BOB.email }]) {
    const refused = await t.post("/users/unblock", { userId: BOB.id, ...body });
    assert.equal(refused.status, 409, JSON.stringify(body));
    assert.match(refused.json.error.message, body.directoryOverride ? /^Exact confirmation required$/ : /^The directory deactivated this account \(SCIM connection acme\)/, JSON.stringify(body));
  }

  assert.deepEqual(t.ban(BOB.id), { banned: 1, reason: SCIM_BAN, expires: null }, "the SCIM ban is still there");
  assert.deepEqual(t.link(), { state: "deprovisioned", scimBanned: 1, cause: null, by: null, at: null }, "and no override was recorded");
  assert.equal(t.feed(BOB.id).length, feed, "nothing reached the change feed");
  assert.deepEqual(new Set(t.auditSince(mark).map(r => r.slice(1).join(" "))), new Set(["account_unblock " + BOB.id + " rejected"]));
  assert.equal(t.auditSince(mark).length, 6);
});

test("the directory override unblocks through SCIM's keep-active, which records the override", async () => {
  const t = setup();
  t.deprovision();
  const mark = t.mark();
  const done = await t.post("/users/unblock", { userId: BOB.id, directoryOverride: true, confirm: "CONFIRM UNBLOCK " + BOB.email + " OVERRIDE DIRECTORY acme" });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.deepEqual({ ...done.json.data, note: null }, { id: BOB.id, email: BOB.email, blocked: false, directoryOverride: true, note: null });
  assert.deepEqual(t.ban(BOB.id), { banned: 0, reason: null, expires: null });
  const link = t.link();
  assert.deepEqual([link.state, link.scimBanned, link.cause, link.by], ["deprovisioned", 0, "deactivated", OWNER.id], "the override names the administrator, as keep-active records it");
  assert.ok(link.at > 0);
  assert.deepEqual(t.feed(BOB.id), ["user.banned", "user.unbanned", "user.scim_override"], "after the directory's ban: the unban and the override are in the change feed");
  assert.deepEqual(t.auditSince(mark), [[OWNER.id, "scim_user_keep_active", "acme:" + BOB.id + ":deactivated", "succeeded"], [OWNER.id, "account_unblock", BOB.id, "succeeded_directory_override"]]);
  assert.equal(t.get("SELECT count(*) AS n FROM nathan_security_audit WHERE action='scim_override_detected'").n, 0, "it is not logged as an out-of-band unban");
  const view = await account(t);
  assert.deepEqual([view.block.blocked, view.block.source, view.block.deprovisioned], [false, null, false]);
  assert.deepEqual([view.block.directory.override.cause, view.block.directory.override.by], ["deactivated", OWNER.id]);
});

test("an administrator's block on a deprovisioned account: blocking replaces the SCIM ban, and only the override unblocks", async () => {
  const t = setup();
  t.deprovision();
  const blocked = await t.post("/users/block", { userId: BOB.id, confirm: "CONFIRM BLOCK " + BOB.email });
  assert.equal(blocked.status, 200, JSON.stringify(blocked.json));
  assert.equal(blocked.json.data.replaced, "scim");
  assert.match(blocked.json.data.note, /unblocking needs the directory override/);
  assert.deepEqual(t.ban(BOB.id), { banned: 1, reason: ADMIN_BAN_REASON, expires: null });
  assert.deepEqual([t.link().scimBanned, t.link().cause], [0, null], "the 0016 trigger records that the ban is no longer Nathan's, and no override");
  const view = await account(t);
  assert.deepEqual([view.block.source, view.block.deprovisioned, view.block.unblockNeedsDirectoryOverride], ["administrator", true, true]);

  const plain = await t.post("/users/unblock", { userId: BOB.id, confirm: "CONFIRM UNBLOCK " + BOB.email });
  assert.equal(plain.status, 409); assert.match(plain.json.error.message, /^The directory deactivated this account/);
  assert.equal(t.ban(BOB.id).banned, 1, "lifting only the administrator's ban would leave a deprovisioned account without a ban");
  const done = await t.post("/users/unblock", { userId: BOB.id, directoryOverride: true, confirm: "CONFIRM UNBLOCK " + BOB.email + " OVERRIDE DIRECTORY acme" });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.deepEqual(t.ban(BOB.id), { banned: 0, reason: null, expires: null }, "the override is recorded first, then the administrator's ban is lifted");
  assert.deepEqual([t.link().cause, t.link().by], ["deactivated", OWNER.id]);
});

test("a deprovisioned account whose ban lapsed is still blocked, by the directory", async () => {
  const t = setup();
  t.deprovision({ ban: null });
  const view = await account(t);
  assert.deepEqual([view.block.blocked, view.block.banned, view.block.source, view.block.deprovisioned, view.block.canUnblock], [true, false, "deprovisioned", true, true]);
  assert.equal((await t.post("/users/unblock", { userId: BOB.id, confirm: "CONFIRM UNBLOCK " + BOB.email })).status, 409);
  const done = await t.post("/users/unblock", { userId: BOB.id, directoryOverride: true, confirm: "CONFIRM UNBLOCK " + BOB.email + " OVERRIDE DIRECTORY acme" });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal((await account(t)).block.blocked, false);
});

test("the statement that clears a ban refuses by itself while a deprovisioning is in force", async () => {
  const t = setup();
  t.run('UPDATE "user" SET "banned"=1, "banReason"=? WHERE "id"=?', ADMIN_BAN_REASON, BOB.id);
  // The directory deprovisions the account after the service read it as an ordinary administrator block.
  const batch = t.env.DB.batch.bind(t.env.DB);
  let raced = false;
  t.env.DB.batch = async statements => {
    if (!raced && statements.some(s => /UPDATE "user" SET "banned"=0/.test(s.sql))) { raced = true; t.deprovision({ ban: null }); }

    return batch(statements);
  };

  await assert.rejects(unblockAccount(t.env, { userId: BOB.id, confirm: "CONFIRM UNBLOCK " + BOB.email }, OWNER.id), /it is still blocked/);
  assert.equal(raced, true);
  assert.equal(t.ban(BOB.id).banned, 1, "the ban was not lifted");
  assert.deepEqual(t.all("SELECT outcome FROM nathan_security_audit WHERE action='account_unblock'").map(r => r.outcome), ["rejected"]);
});

test("unblock rules: never yourself, and a ban Nathan's SCIM wrote for a link that no longer exists is an ordinary block", async () => {
  const t = setup();
  await assert.rejects(unblockAccount(t.env, { userId: OWNER.id, confirm: "CONFIRM UNBLOCK " + OWNER.email }, OWNER.id), /cannot unblock their own account/);
  // Unlinked by an administrator earlier: the SCIM ban stays on the account, with no directory behind it.
  t.run('UPDATE "user" SET "banned"=1, "banReason"=? WHERE "id"=?', SCIM_BAN, BOB.id);
  const view = await account(t);
  assert.deepEqual([view.block.source, view.block.deprovisioned, view.block.unblockNeedsDirectoryOverride], ["scim", false, false]);
  assert.equal((await t.post("/users/unblock", { userId: BOB.id, confirm: "CONFIRM UNBLOCK " + BOB.email })).status, 200);
  assert.equal(t.ban(BOB.id).banned, 0);
});

test("blockState names the source of a block", () => {
  const link = (state, overrideCause = null) => ({ connection: "acme", scimId: SCIM_ID, state, deleted: 0, scimBanned: 1, overrideCause, overrideBy: overrideCause ? "u-x" : null, overrideAt: overrideCause ? 1 : null });

  const of = (user, l = null) => {
    const s = blockState({ banned: null, banReason: null, banExpires: null, ...user }, l);

    return [s.blocked, s.source, s.deprovisioned];
  };

  assert.deepEqual(of({}), [false, null, false]);
  assert.deepEqual(of({ banned: 1, banReason: "x" }), [true, "administrator", false]);
  assert.deepEqual(of({ banned: "1", banReason: SCIM_BAN }, link("deprovisioned")), [true, "scim", true]);
  assert.deepEqual(of({ banned: 1, banReason: SCIM_BAN, banExpires: new Date(Date.now() + 1000).toISOString() }, link("deprovisioned")), [true, "administrator", true], "Nathan's SCIM ban never expires");
  assert.deepEqual(of({}, link("deprovisioned")), [true, "deprovisioned", true]);
  assert.deepEqual(of({}, link("deprovisioned", "deactivated")), [false, null, false], "an override ends the deprovisioning");
  assert.deepEqual(of({}, link("linked")), [false, null, false]);
  assert.deepEqual(of({ banned: 1, banReason: "x", banExpires: new Date(Date.now() - 1000).toISOString() }), [false, "administrator", false], "a lapsed ban no longer blocks sign-in");
  assert.equal(ACCOUNT_CONFIRMATIONS.unblockOverride("a@b.c", "acme"), "CONFIRM UNBLOCK a@b.c OVERRIDE DIRECTORY acme");
});

test("grant preview matches the actual policy after removal and preserves an overlapping path", async () => {
  const t = setup();
  const read = async () => Object.fromEntries((await account(t)).access.applications.map(a => [a.id, a]));
  t.run("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('notes','editor')");
  t.run("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('notes','notes:write')");

  for (const key of ["notes:read", "notes:write"])
    t.run("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor',?)", key);
  t.run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g3','notes','editor','user',?,'t')", BOB.id);
  const before = await read();
  assert.equal(previewWithoutGrant(BOB.id, before.legacy, 0), null);
  assert.equal(previewWithoutGrant(BOB.id, before.notes, 99), null);
  assert.equal(previewWithoutGrant(BOB.id, { ...before.notes, roleDefinitions: undefined }, 0), null);
  assert.equal(previewWithoutGrant(BOB.id, { ...before.notes, roleDefinitions: [] }, 0), null);
  assert.equal(previewWithoutGrant(BOB.id, { ...before.notes, tenantAccess: undefined }, 0), null);
  const direct = previewWithoutGrant(BOB.id, before.notes, before.notes.via.findIndex(v => v.type === "user"));
  assert.deepEqual(direct.lost, ["notes:write"]);
  assert.deepEqual(direct.permissions, ["notes:read"]);
  assert.deepEqual(await read(), before);
  t.run("DELETE FROM nathan_rbac_grants WHERE id='g3'");
  const after = (await read()).notes;

  for (const field of ["allowed", "roles", "permissions", "reason"]) assert.deepEqual(after[field], direct[field]);
  assert.equal(previewWithoutGrant(BOB.id, after, 0).allowed, false);
  t.run("UPDATE nathan_applications SET access_mode='any_signed_in' WHERE id='notes'");
  const open = previewWithoutGrant(BOB.id, (await read()).notes, 0);
  assert.equal(open.reason, "signed_in");
  assert.deepEqual(open.roles, []);
  t.deprovision();
  assert.equal(previewWithoutGrant(BOB.id, (await read()).notes, 0), null);
});

async function checkNotesRemoval(t, type, grantId, reason) {
  const read = async () => (await account(t)).access.applications.find(app => app.id === "notes");
  const before = await read();
  assert.equal(before.allowed, true);
  const preview = previewWithoutGrant(BOB.id, before, before.via.findIndex(path => path.type === type));
  t.run("DELETE FROM nathan_rbac_grants WHERE id=?", grantId);
  const after = await read();
  assert.equal(after.reason, reason);

  for (const field of ["allowed", "reason", "permissions", "roles"]) assert.deepEqual(preview[field], after[field]);
  assert.deepEqual(preview.lost, ["notes:read"]);
}

test("a provisioned user loses admission with the direct member grant despite a group grant", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('notes','member')");
  t.run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g3','notes','member','user',?,'t')", BOB.id);
  t.run("INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email) VALUES ('notes','fixture','fixture',?,?)", BOB.id, BOB.email);
  await checkNotesRemoval(t, "user", "g3", "app_membership_revoked");
});

test("an effective workspace grant preserves access without retaining app permissions", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order) VALUES ('notes','notes','workspaces','instance_admin',json_array('member'))");
  t.run("INSERT INTO nathan_rbac_roles(app_id,key,scope) VALUES ('notes','member','tenant')");
  t.run("INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('notes','acme','Acme','studio')");
  t.run("INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by) " +
    "VALUES ('notes','acme','member','user',?,'studio','studio')", BOB.id);
  await checkNotesRemoval(t, "group", "g1", "granted");
});
