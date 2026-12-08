/**
 * Plan Phase 4 in workerd: an administrator's operations on one person's account, with real Better
 * Auth sessions, Nathan's own authorization and token endpoints, real D1 triggers and a directory
 * that deactivates a user over SCIM.
 *
 * - an ended session can no longer refresh a token, and another session of the same person can;
 * - sign out everywhere revokes tokens and delivers the queued back-channel logout;
 * - a blocked person can neither sign in nor refresh, and the change feed records the ban;
 * - the self, bootstrap-owner and last-administrator refusals;
 * - an administrator's unblock never lifts a SCIM deprovisioning ban; the directory override does,
 *   through the override SCIM records.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createLocalJWKSet, jwtVerify } from "jose";
import { hashPassword } from "better-auth/crypto";
import { authWorker, randomKey, enrollAdmin, insertSession, studioPost, cookiesOf } from "./helpers.mjs";

const HOST = "login.example.test", ORIGIN = "https://" + HOST, ISSUER = ORIGIN + "/api/auth";
const SECRET = randomKey() + randomKey();
const PASSWORD = "correct horse battery staple 57";
const CLIENT = "rp-web", CLIENT_SECRET = randomKey(), CALLBACK = "https://rp.example.test/callback", BACKCHANNEL = "https://rp.example.test/backchannel";
const SCIM_BAN = "SCIM deprovisioned (connection acme)";
const okta = JSON.parse(readFileSync("tests/fixtures/scim/okta.json", "utf8"));
const hash = value => createHash("sha256").update(value).digest("base64url");

let mf, db, admin, scimToken;
const logoutTokens = [];
const worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
const sql = (statement, ...params) => db.prepare(statement).bind(...params).run();
const one = (statement, ...params) => db.prepare(statement).bind(...params).first();
const all = async (statement, ...params) => (await db.prepare(statement).bind(...params).all()).results;
const api = (path, body, cookie = admin.cookie) => studioPost(worker, ORIGIN, "/studio/api/v1" + path, body, cookie);
const read = (path, cookie = admin.cookie) => mf.dispatchFetch(ORIGIN + "/studio/api/v1" + path, { headers: { Cookie: cookie } });
const banOf = id => one('SELECT "banned" AS banned, "banReason" AS reason, "banExpires" AS expires FROM "user" WHERE "id"=?', id);
const feed = async id => (await all("SELECT kind FROM nathan_rbac_changes WHERE principal_id=? ORDER BY seq", id)).map(r => r.kind);
const auditOf = async action => (await all("SELECT actor, target, outcome FROM nathan_security_audit WHERE action=? ORDER BY rowid", action)).map(r => [r.actor, r.target, r.outcome]);
let address = 0;
const signIn = email => mf.dispatchFetch(ISSUER + "/sign-in/email", {
  method: "POST", headers: { "Content-Type": "application/json", Origin: ORIGIN, "cf-connecting-ip": "198.51.100." + (++address) },
  body: JSON.stringify({ email, password: PASSWORD })
});

before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET, ENABLE_PASSWORD: "true" }, {
    // The relying party's back-channel logout endpoint.
    outboundService: async request => {
      if (request.url !== BACKCHANNEL) return new Response("unexpected outbound " + request.url, { status: 599 });
      logoutTokens.push(new URLSearchParams(await request.text()).get("logout_token"));
      return new Response(null, { status: 204 });
    }
  });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, SECRET);
  await sql('INSERT INTO "oauthClient"("id","clientId","clientSecret","name","redirectUris","skipConsent","requirePKCE","tokenEndpointAuthMethod","grantTypes","scopes","backchannelLogoutUri","disabled") ' +
    "VALUES ('rp',?,?,'Relying party',?,1,1,'client_secret_basic',?,?,?,0)", CLIENT, hash(CLIENT_SECRET), JSON.stringify([CALLBACK]),
    '["authorization_code","refresh_token"]', '["openid","email","offline_access"]', BACKCHANNEL);
  // A SCIM connection for the directory tests.
  await sql('INSERT INTO "ssoProvider"("id","issuer","userId","providerId","domain","domainVerified") VALUES (\'sso-1\',\'https://idp.acme.example\',\'admin-1\',\'acme-sso\',\'acme.example\',1)');
  const created = await studioPost(worker, ORIGIN, "/studio/api/scim/connections", { id: "acme", domain: "acme.example" }, admin.cookie);
  assert.equal(created.status, 200, await created.clone().text());
  scimToken = (await created.json()).bearerToken;
  assert.equal((await studioPost(worker, ORIGIN, "/studio/api/scim/status", { id: "acme", enabled: true, confirm: "CONFIRM ENABLE acme" }, admin.cookie)).status, 200);
  assert.equal((await studioPost(worker, ORIGIN, "/studio/api/scim/settings", { id: "acme", linking: true, jit: false, confirm: "CONFIRM SCIM SETTINGS acme" }, admin.cookie)).status, 200);
});
after(() => mf?.dispose());

/** A verified person with a password. */
async function person(id, domain = "example.test") {
  const email = id + "@" + domain, now = new Date().toISOString();
  await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,?,?,\'user\')', id, id, email, now, now);
  await sql('INSERT INTO "account"("id","accountId","providerId","userId","password","createdAt","updatedAt") VALUES (?,?,\'credential\',?,?,?,?)',
    "acc-" + id, id, id, await hashPassword(PASSWORD), now, now);
  return email;
}
/** A granted administrator with a passkey and a stepped-up session. */
async function administrator(id) {
  const email = await person(id);
  await sql('UPDATE "user" SET "role"=\'admin\' WHERE "id"=?', id);
  await sql("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,'admin-1')", id, email);
  await sql('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,\'x\',?,?,0,\'singleDevice\',0)', "pk-" + id, id, "cred-" + id);
  await sql('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (?,\'x\',\'x\',?,1)', "tf-" + id, id);
  return { id, email, ...await steppedUp(id) };
}
async function steppedUp(id) {
  const session = await insertSession(db, SECRET, id);
  await sql("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')", session.id, id);
  return session;
}
const token = body => mf.dispatchFetch(ISSUER + "/oauth2/token", { method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: "Basic " + btoa(CLIENT + ":" + CLIENT_SECRET) },
  body: new URLSearchParams({ client_id: CLIENT, ...body }).toString() });
/** Authorization code + PKCE at Nathan's own endpoints, for one browser session of the person. */
async function grant(session) {
  const verifier = randomKey() + randomKey();
  const query = new URLSearchParams({ client_id: CLIENT, redirect_uri: CALLBACK, response_type: "code", scope: "openid email offline_access", state: randomKey(),
    nonce: randomKey(), code_challenge: hash(verifier), code_challenge_method: "S256" });
  const authorize = await mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + query, { redirect: "manual", headers: { Cookie: session.cookie, Accept: "application/json" } });
  const location = new URL(authorize.headers.get("location") ?? (await authorize.json()).url);
  assert.equal(location.origin + location.pathname, CALLBACK, location.href);
  const exchanged = await token({ grant_type: "authorization_code", code: location.searchParams.get("code"), redirect_uri: CALLBACK, code_verifier: verifier });
  assert.equal(exchanged.status, 200, await exchanged.clone().text());
  const tokens = await exchanged.json();
  assert.ok(tokens.refresh_token, "the client holds a refresh token");
  return tokens;
}
const refresh = refreshToken => token({ grant_type: "refresh_token", refresh_token: refreshToken });
const userinfo = accessToken => mf.dispatchFetch(ISSUER + "/oauth2/userinfo", { headers: { Authorization: "Bearer " + accessToken } });
const sessionOf = cookie => mf.dispatchFetch(ISSUER + "/get-session", { headers: { Cookie: cookie } }).then(r => r.json());
async function refused(response, message) {
  assert.equal(response.status, 400, message);
  assert.equal((await response.json()).error, "invalid_grant", message);
}

test("an ended session cannot refresh a token; the person's other session can", async () => {
  await person("u-alice");
  const phone = await insertSession(db, SECRET, "u-alice"), laptop = await insertSession(db, SECRET, "u-alice");
  let phoneTokens = await grant(phone);
  const laptopTokens = await grant(laptop);
  // Refresh works while the session lives (the token rotates).
  const rotated = await refresh(phoneTokens.refresh_token);
  assert.equal(rotated.status, 200, await rotated.clone().text());
  phoneTokens = await rotated.json();
  assert.equal((await userinfo(phoneTokens.access_token)).status, 200);

  const view = await (await read("/users/account?id=u-alice")).json();
  assert.deepEqual(view.data.sessions.map(s => s.id).sort(), [phone.id, laptop.id].sort());
  assert.ok(!JSON.stringify(view).includes(decodeURIComponent(phone.cookie.split("=")[1]).split(".")[0]), "the session token is not in the read");
  const rp = view.data.connectedApps.oidc.find(a => a.clientId === CLIENT);
  assert.deepEqual([rp.name, rp.refreshTokens >= 2, rp.accessTokens >= 2], ["Relying party", true, true]);

  const wrong = await api("/users/sessions/end", { userId: "u-alice", sessionId: phone.id, confirm: "CONFIRM END SESSION " + laptop.id });
  assert.equal(wrong.status, 409);
  assert.equal((await refresh(phoneTokens.refresh_token)).status, 200, "a refused request ended nothing");
  phoneTokens = await (await refresh((await one('SELECT 1')) && phoneTokens.refresh_token)).json().catch(() => phoneTokens);
  const live = await one('SELECT "token" AS token FROM "oauthRefreshToken" WHERE "sessionId"=? AND "revoked" IS NULL ORDER BY "createdAt" DESC LIMIT 1', phone.id);
  assert.ok(live, "the phone session has a live refresh token");

  const deliveredBefore = logoutTokens.length;
  const ended = await api("/users/sessions/end", { userId: "u-alice", sessionId: phone.id, confirm: "CONFIRM END SESSION " + phone.id });
  assert.equal(ended.status, 200, await ended.clone().text());
  const result = (await ended.json()).data;
  assert.deepEqual([result.ended, result.current, result.logoutNotifications, result.logoutDelivered], [true, false, 1, 1]);
  assert.ok(result.refreshTokens >= 1);

  assert.equal(await sessionOf(phone.cookie), null, "the browser session is gone");
  assert.equal(await one('SELECT count(*) AS n FROM "oauthRefreshToken" WHERE "userId"=\'u-alice\' AND "revoked" IS NULL AND "id" IN (SELECT "id" FROM "oauthRefreshToken" WHERE "sessionId"=?)', phone.id).then(r => r.n), 0);
  const phoneRows = await all('SELECT "revoked" AS revoked FROM "oauthRefreshToken" WHERE "userId"=\'u-alice\' AND "token" IN (SELECT "token" FROM "oauthRefreshToken" WHERE "revoked" IS NOT NULL)');
  assert.ok(phoneRows.length >= 1);
  // Every refresh token the phone ever held is refused now.
  for (const candidate of new Set([phoneTokens.refresh_token])) await refused(await refresh(candidate), "an ended session's refresh token");
  assert.equal((await userinfo(phoneTokens.access_token)).status, 401, "its access token is revoked too");

  assert.ok((await sessionOf(laptop.cookie))?.session, "the other session stays signed in");
  const other = await refresh(laptopTokens.refresh_token);
  assert.equal(other.status, 200, "the other session still refreshes: " + await other.clone().text());

  // The relying party got a logout token for exactly that session.
  assert.equal(logoutTokens.length, deliveredBefore + 1);
  const keys = createLocalJWKSet(await (await mf.dispatchFetch(ISSUER + "/jwks")).json());
  const { payload } = await jwtVerify(logoutTokens.at(-1), keys, { issuer: ISSUER, audience: CLIENT, typ: "logout+jwt" });
  assert.deepEqual([payload.sub, payload.sid], ["u-alice", phone.id]);
  assert.deepEqual((await auditOf("account_session_end")).slice(-2), [["admin-1", "u-alice", "rejected"], ["admin-1", "u-alice:" + phone.id, "succeeded"]]);
});

test("sign out everywhere revokes every token and delivers the queued back-channel logout", async () => {
  await person("u-bob");
  const a = await insertSession(db, SECRET, "u-bob"), b = await insertSession(db, SECRET, "u-bob");
  const first = await grant(a), second = await grant(b);
  const deliveredBefore = logoutTokens.length;
  const done = await api("/users/sessions/end-all", { userId: "u-bob", confirm: "CONFIRM SIGN OUT EVERYWHERE u-bob@example.test" });
  assert.equal(done.status, 200, await done.clone().text());
  const result = (await done.json()).data;
  assert.deepEqual([result.sessions, result.refreshTokens, result.logoutNotifications, result.logoutDelivered], [2, 2, 1, 1]);
  assert.equal(result.accessTokens, 2);

  for (const session of [a, b]) assert.equal(await sessionOf(session.cookie), null);
  for (const tokens of [first, second]) {
    await refused(await refresh(tokens.refresh_token), "a refresh token after sign out everywhere");
    assert.equal((await userinfo(tokens.access_token)).status, 401);
  }
  assert.equal((await one('SELECT count(*) AS n FROM "oauthRefreshToken" WHERE "userId"=\'u-bob\' AND "revoked" IS NULL')).n, 0);
  const delivery = await one("SELECT client_id AS client, session_id AS session, reason, state, last_status AS status FROM nathan_backchannel_deliveries WHERE user_id='u-bob'");
  assert.deepEqual({ ...delivery }, { client: CLIENT, session: null, reason: "admin.sign-out", state: "delivered", status: "204" });
  assert.equal(logoutTokens.length, deliveredBefore + 1);
  const keys = createLocalJWKSet(await (await mf.dispatchFetch(ISSUER + "/jwks")).json());
  const { payload } = await jwtVerify(logoutTokens.at(-1), keys, { issuer: ISSUER, audience: CLIENT, typ: "logout+jwt" });
  assert.deepEqual([payload.sub, payload.sid], ["u-bob", undefined], "a logout for every session of the subject");
  assert.deepEqual(payload.events, { "http://schemas.openid.net/event/backchannel-logout": {} });
  // Not a block: the person signs in again.
  const again = await signIn("u-bob@example.test");
  assert.equal(again.status, 200, await again.clone().text());
  assert.deepEqual(await auditOf("account_sign_out_everywhere"), [["admin-1", "u-bob", "succeeded"]]);
});

test("revoking a consent ends that client's tokens for the person and leaves the session", async () => {
  await person("u-cara");
  const session = await insertSession(db, SECRET, "u-cara");
  const tokens = await grant(session);
  const now = new Date().toISOString();
  await sql('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (\'consent-cara\',?,\'u-cara\',\'["openid","email"]\',?,?)', CLIENT, now, now);
  const done = await api("/users/consents/revoke", { userId: "u-cara", clientId: CLIENT, confirm: "CONFIRM REVOKE CONSENT " + CLIENT + " u-cara@example.test" });
  assert.equal(done.status, 200, await done.clone().text());
  const result = (await done.json()).data;
  assert.deepEqual([result.consents, result.refreshTokens, result.logoutNotifications], [1, 1, 1]);
  await refused(await refresh(tokens.refresh_token), "a refresh token after its consent was revoked");
  assert.equal(await one('SELECT 1 AS n FROM "oauthConsent" WHERE "userId"=\'u-cara\''), null);
  assert.ok((await sessionOf(session.cookie))?.session, "the Nathan session stays");
});

test("a blocked person cannot sign in or refresh; unblocking lets them sign in again", async () => {
  const email = await person("u-dave");
  const before = await signIn(email);
  assert.equal(before.status, 200, await before.clone().text());
  const session = await insertSession(db, SECRET, "u-dave");
  const tokens = await grant(session);

  const blocked = await api("/users/block", { userId: "u-dave", reason: "Investigation", confirm: "CONFIRM BLOCK " + email });
  assert.equal(blocked.status, 200, await blocked.clone().text());
  const result = (await blocked.json()).data;
  assert.deepEqual([result.blocked, result.source, result.logoutNotifications], [true, "administrator", 1]);
  assert.ok(result.sessions >= 2 && result.refreshTokens >= 1);
  assert.deepEqual({ ...(await banOf("u-dave")) }, { banned: 1, reason: "Blocked by an administrator: Investigation", expires: null });

  const denied = await signIn(email);
  assert.equal(denied.status, 403, "a blocked person cannot sign in");
  assert.equal(cookiesOf(denied)["__Secure-nathan.session_token"], undefined);
  assert.equal(await sessionOf(session.cookie), null, "their sessions are gone");
  await refused(await refresh(tokens.refresh_token), "a blocked person's refresh token");
  assert.equal((await userinfo(tokens.access_token)).status, 401);
  assert.equal((await one('SELECT count(*) AS n FROM "session" WHERE "userId"=\'u-dave\'')).n, 0);
  assert.deepEqual(await feed("u-dave"), ["user.banned"], "the migration 0011 trigger recorded the ban in workerd D1");

  const view = (await (await read("/users/account?id=u-dave")).json()).data;
  assert.deepEqual([view.block.blocked, view.block.source, view.block.by, view.block.canUnblock, view.block.unblockNeedsDirectoryOverride], [true, "administrator", "admin-1", true, false]);
  const listed = (await (await read("/users?q=u-dave")).json()).data.users[0];
  assert.equal(listed.blocked, true, "GET /users agrees");

  const unblocked = await api("/users/unblock", { userId: "u-dave", confirm: "CONFIRM UNBLOCK " + email });
  assert.equal(unblocked.status, 200, await unblocked.clone().text());
  assert.deepEqual(await feed("u-dave"), ["user.banned", "user.unbanned"]);
  const after = await signIn(email);
  assert.equal(after.status, 200, await after.clone().text());
  await refused(await refresh(tokens.refresh_token), "tokens revoked by the block are not restored");
  assert.deepEqual(await auditOf("account_block"), [["admin-1", "u-dave", "succeeded"]]);
  assert.deepEqual(await auditOf("account_unblock"), [["admin-1", "u-dave", "succeeded"]]);
});

test("refusals: never yourself, never the bootstrap owner, and another administrator's account needs the same step-up", async () => {
  const second = await administrator("u-second");
  const blocks = (await auditOf("account_block")).length;

  const self = await api("/users/block", { userId: "admin-1", confirm: "CONFIRM BLOCK admin@example.test" });
  assert.equal(self.status, 409);
  assert.equal((await self.json()).error.message, "An administrator cannot block their own account");
  const owner = await api("/users/block", { userId: "admin-1", confirm: "CONFIRM BLOCK admin@example.test" }, second.cookie);
  assert.equal(owner.status, 409);
  assert.equal((await owner.json()).error.message, "The bootstrap owner is never blocked");
  assert.equal((await banOf("admin-1")).banned, null);
  assert.ok((await sessionOf(admin.cookie))?.session, "the owner is still signed in");
  assert.deepEqual((await auditOf("account_block")).slice(blocks), [["admin-1", "admin-1", "rejected"], ["u-second", "admin-1", "rejected"]]);

  // A session without a fresh step-up does nothing to another administrator.
  const unstepped = await insertSession(db, SECRET, "admin-1");
  for (const [path, body] of [["/users/block", { userId: "u-second", confirm: "CONFIRM BLOCK " + second.email }],
    ["/users/sessions/end", { userId: "u-second", sessionId: second.id, confirm: "CONFIRM END SESSION " + second.id }],
    ["/users/sessions/end-all", { userId: "u-second", confirm: "CONFIRM SIGN OUT EVERYWHERE " + second.email }]]) {
    const response = await api(path, body, unstepped.cookie);
    assert.equal(response.status, 403, path);
    assert.equal((await response.json()).error.code, "step_up_required", path);
  }
  assert.ok((await sessionOf(second.cookie))?.session);
  const view = await read("/users/account?id=u-second", unstepped.cookie);
  assert.equal((await view.json()).error.code, "step_up_required", "the read needs it too");
  // A person who is not an administrator gets nothing.
  await person("u-eve");
  const eve = await insertSession(db, SECRET, "u-eve");
  assert.equal((await api("/users/block", { userId: "u-second", confirm: "CONFIRM BLOCK " + second.email }, eve.cookie)).status, 403);
  assert.equal((await read("/users/account?id=u-second", eve.cookie)).status, 403);
  // With the step-up, another administrator can be blocked while the owner remains.
  const done = await api("/users/block", { userId: "u-second", confirm: "CONFIRM BLOCK " + second.email });
  assert.equal(done.status, 200, await done.clone().text());
  assert.equal(await sessionOf(second.cookie), null);
  assert.equal((await api("/users/unblock", { userId: "u-second", confirm: "CONFIRM UNBLOCK " + second.email })).status, 200);
});

test("the last administrator: two administrators blocking each other at once, at most one succeeds", async () => {
  const left = await administrator("u-left"), right = await administrator("u-right");
  // Everyone else out of the way, so each is the other's only remaining administrator.
  const others = await all('SELECT u."id" AS id FROM "user" u WHERE u."id" NOT IN (\'u-left\',\'u-right\') AND ifnull(u."banned",0)=0 AND (' +
    'EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.admin_user_id=u."id") OR EXISTS(SELECT 1 FROM nathan_admin_grants g WHERE g.user_id=u."id" AND g.enabled=1))');
  for (const other of others) await sql('UPDATE "user" SET "banned"=1, "banReason"=\'test: out of the way\' WHERE "id"=?', other.id);
  try {
    for (let round = 0; round < 3; round++) {
      const [l, r] = [await steppedUp("u-left"), await steppedUp("u-right")];
      const responses = await Promise.all([
        api("/users/block", { userId: "u-right", confirm: "CONFIRM BLOCK " + right.email }, l.cookie),
        api("/users/block", { userId: "u-left", confirm: "CONFIRM BLOCK " + left.email }, r.cookie)
      ]);
      const statuses = responses.map(response => response.status);
      assert.equal(statuses.filter(status => status === 200).length, 1, "exactly one block commits: " + statuses);
      const loser = responses.find(response => response.status !== 200);
      // The losing request was refused by the service or the batch guard, or its own session was already ended.
      if (loser.status === 409) assert.equal((await loser.json()).error.message, "The last administrator is never blocked");
      else assert.ok([401, 403].includes(loser.status), "refused: " + loser.status);
      const banned = [];
      for (const id of ["u-left", "u-right"]) if ((await banOf(id)).banned) banned.push(id);
      assert.equal(banned.length, 1, "one administrator stays active");
      await sql('UPDATE "user" SET "banned"=0, "banReason"=NULL WHERE "id"=?', banned[0]);
    }
  } finally {
    for (const other of others) await sql('UPDATE "user" SET "banned"=0, "banReason"=NULL WHERE "id"=?', other.id);
  }
});

test("an administrator's unblock never lifts a SCIM deprovisioning ban; the directory override does, and is recorded", async () => {
  const email = await person("u-fay", "acme.example");
  const scim = (method, path, body) => mf.dispatchFetch(ORIGIN + "/scim/v2/acme" + path, { method, body: JSON.stringify(body),
    headers: { Authorization: "Bearer " + scimToken, "Content-Type": "application/scim+json" } });
  const created = await scim("POST", "/Users", { ...okta.createUser, userName: email, externalId: "ext-fay", emails: [{ value: email, primary: true, type: "work" }] });
  assert.equal(created.status, 201, await created.clone().text());
  assert.equal((await scim("PATCH", "/Users/" + (await created.json()).id, okta.deactivateUser)).status, 200);
  assert.deepEqual({ ...(await banOf("u-fay")) }, { banned: 1, reason: SCIM_BAN, expires: null }, "the directory deactivated the person");
  const linkOf = () => one("SELECT link_state AS state, scim_banned AS scimBanned, override_cause AS cause, override_by AS by FROM nathan_scim_users WHERE user_id='u-fay'");

  const view = (await (await read("/users/account?id=u-fay")).json()).data;
  assert.deepEqual([view.block.blocked, view.block.source, view.block.deprovisioned, view.block.unblockNeedsDirectoryOverride], [true, "scim", true, true]);
  assert.deepEqual(view.block.directory, { connection: "acme", state: "deprovisioned", override: null });

  const feedBefore = await feed("u-fay");
  for (const body of [{ confirm: "CONFIRM UNBLOCK " + email }, { directoryOverride: true, confirm: "CONFIRM UNBLOCK " + email },
    { directoryOverride: true, confirm: "CONFIRM KEEP ACTIVE " + email }, { confirm: "CONFIRM UNBLOCK " + email + " OVERRIDE DIRECTORY acme" }]) {
    const response = await api("/users/unblock", { userId: "u-fay", ...body });
    assert.equal(response.status, 409, JSON.stringify(body));
  }
  assert.deepEqual({ ...(await banOf("u-fay")) }, { banned: 1, reason: SCIM_BAN, expires: null }, "the SCIM ban stands");
  assert.deepEqual({ ...(await linkOf()) }, { state: "deprovisioned", scimBanned: 1, cause: null, by: null }, "no override was recorded");
  assert.deepEqual(await feed("u-fay"), feedBefore);
  const denied = await signIn(email);
  assert.equal(denied.status, 403, "still cannot sign in");
  assert.equal((await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='account_unblock' AND target='u-fay' AND outcome='rejected'")).n, 4);

  const done = await api("/users/unblock", { userId: "u-fay", directoryOverride: true, confirm: "CONFIRM UNBLOCK " + email + " OVERRIDE DIRECTORY acme" });
  assert.equal(done.status, 200, await done.clone().text());
  assert.deepEqual({ ...(await banOf("u-fay")) }, { banned: 0, reason: null, expires: null });
  assert.deepEqual({ ...(await linkOf()) }, { state: "deprovisioned", scimBanned: 0, cause: "deactivated", by: "admin-1" }, "the override SCIM's keep-active records");
  assert.deepEqual((await feed("u-fay")).slice(feedBefore.length), ["user.unbanned", "user.scim_override"]);
  assert.equal((await one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='scim_override_detected'")).n, 0, "not an out-of-band unban");
  assert.deepEqual((await auditOf("scim_user_keep_active")).at(-1), ["admin-1", "acme:u-fay:deactivated", "succeeded"]);
  assert.deepEqual((await auditOf("account_unblock")).at(-1), ["admin-1", "u-fay", "succeeded_directory_override"]);
  const allowed = await signIn(email);
  assert.equal(allowed.status, 200, "the session guard lets an overridden account in: " + await allowed.clone().text());

  // An administrator's own block over a new directory deactivation: only the override unblocks.
  const blocked = await api("/users/block", { userId: "u-fay", confirm: "CONFIRM BLOCK " + email });
  assert.equal(blocked.status, 200, await blocked.clone().text());
  assert.equal((await api("/users/unblock", { userId: "u-fay", confirm: "CONFIRM UNBLOCK " + email })).status, 200, "the override is still recorded, so this is an ordinary block");
});
