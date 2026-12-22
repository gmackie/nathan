/**
 * NATH-51 in workerd: "Sign in with Nathan" end to end between two built identity Workers. The
 * parent is a real Nathan instance (its own discovery, authorization, token and JWKS endpoints,
 * EdDSA ID tokens); the child reaches it through Miniflare's outbound service. Covers Studio
 * configuration through the parent's real discovery, the hosted button, PKCE S256 + state + nonce,
 * issuer-qualified accounts, admission (invitation-only and self-service), email_verified false,
 * linking rules, refused client-submitted ID tokens, no local MFA evidence from the parent, and the
 * Studio test sign-in.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { decodeJwt } from "jose";
import { createHash, createHmac } from "node:crypto";
import { authWorker, randomKey, enrollAdmin, insertSession, studioPost } from "./helpers.mjs";
import { softwarePasskey, passkeyRegister, passkeySignIn } from "./passkey-authenticator.mjs";
import { ownerPromotionStatements } from "../../scripts/lib/child.mjs";
import { enrollmentCodeDigest, newEnrollmentCode } from "../../src/shared/enrollment-code.mjs";

const PARENT_HOST = "parent.example.test", PARENT = "https://" + PARENT_HOST, PARENT_ISSUER = PARENT + "/api/auth";
const CHILD_HOST = "child.example.test", CHILD = "https://" + CHILD_HOST;
const CALLBACK = CHILD + "/api/auth/callback/nathan";
const PARENT_SECRET = randomKey() + randomKey(), CHILD_SECRET = randomKey() + randomKey();

let parent, child, parentDb, childDb, parentAdmin, childAdmin, client;
const outboundLog = [];
/** The child's outbound HTTP: only the parent exists. */
async function outbound(request) {
  const url = new URL(request.url);
  outboundLog.push({ url: url.href, method: request.method });
  if (url.origin !== PARENT) return new Response("unexpected outbound " + url.href, { status: 599 });
  const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer();
  const response = await parent.dispatchFetch(url.href, { method: request.method, headers: Object.fromEntries(request.headers), body, redirect: "manual" });
  return new Response(await response.arrayBuffer(), { status: response.status, headers: response.headers });
}
/** studioPost's fetcher shape over a Miniflare instance. */
const via = mf => ({ fetch: (url, init) => mf.dispatchFetch(url, init) });
const parentSql = (sql, ...args) => parentDb.prepare(sql).bind(...args).run();
const childSql = (sql, ...args) => childDb.prepare(sql).bind(...args).run();
async function parentUser(id, email, verified = true) {
  const now = new Date().toISOString();
  await parentSql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,?,?,?)', id, "Parent " + id, email, verified ? 1 : 0, now, now);
  return insertSession(parentDb, PARENT_SECRET, id);
}

before(async () => {
  parent = await authWorker(PARENT_HOST, { BETTER_AUTH_SECRET: PARENT_SECRET });
  parentDb = await parent.getD1Database("DB");
  child = await authWorker(CHILD_HOST, { BETTER_AUTH_SECRET: CHILD_SECRET, NATHAN_INSTANCE_NAME: "child" }, { outboundService: outbound });
  childDb = await child.getD1Database("DB");
  parentAdmin = await enrollAdmin(parentDb, PARENT_SECRET);
  childAdmin = await enrollAdmin(childDb, CHILD_SECRET);
  // The owner's step on the parent: an external, confidential client whose only redirect URI is the child's callback.
  const created = await studioPost(via(parent), PARENT, "/studio/api/clients", { name: "Child instance", kind: "external", redirectUri: CALLBACK }, parentAdmin.cookie);
  assert.equal(created.status, 200, await created.clone().text());
  client = await created.json();
  assert.ok(client.client_id && client.client_secret);
  // Test shortcut: the parent's consent page is Better Auth's own; this file is about the child.
  await parentSql('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?', client.client_id);
});
after(() => Promise.all([parent?.dispose(), child?.dispose()]));

/** Cookie jar with SameSite handling: Lax cookies go with top-level cross-site GETs only. */
function merge(jar, response) {
  for (const line of response.headers.getSetCookie()) {
    const [pair, ...attrs] = line.split(";");
    const name = pair.slice(0, pair.indexOf("=")), value = pair.slice(pair.indexOf("=") + 1);
    const sameSite = (attrs.map(a => a.trim().split("=")).find(([k]) => k.toLowerCase() === "samesite")?.[1] || "lax").toLowerCase();
    if (!value || attrs.some(a => /^max-age=0$/i.test(a.trim()))) delete jar[name]; else jar[name] = { value, sameSite };
  }
  return jar;
}
const cookieHeader = (jar, crossSite = false) => Object.entries(jar)
  .filter(([, c]) => !crossSite || c.sameSite !== "strict").map(([k, c]) => k + "=" + c.value).join("; ");
let ip = 0;
/** Starts "Sign in with Nathan" on the child exactly as the hosted page does. */
async function begin(jar = {}, callbackURL = "/") {
  const response = await child.dispatchFetch(CHILD + "/api/auth/sign-in/social", {
    method: "POST", redirect: "manual",
    headers: { "Content-Type": "application/json", Origin: CHILD, Cookie: cookieHeader(jar), "cf-connecting-ip": "198.51.100." + (++ip) },
    body: JSON.stringify({ provider: "nathan", callbackURL, errorCallbackURL: "/sign-in" })
  });
  assert.equal(response.status, 200, "sign-in/social: " + await response.clone().text());
  merge(jar, response);
  return { authorize: new URL((await response.json()).url), jar };
}
/** The parent authorizes the signed-in parent user and redirects back to the child. */
async function authorizeAtParent(authorize, parentCookie) {
  const response = await parent.dispatchFetch(authorize.href, { redirect: "manual",
    headers: { Cookie: parentCookie, Accept: "text/html", "Sec-Fetch-Mode": "navigate" } });
  let target = response.headers.get("Location");
  if (response.status === 200) target = (await response.clone().json()).url;
  assert.ok(target, "parent did not redirect: " + response.status + " " + await response.clone().text());
  return new URL(target, PARENT);
}
/** The browser follows the parent's redirect to the child's callback (cross-site top-level GET). */
async function finish(back, jar) {
  const response = await child.dispatchFetch(back.href, { redirect: "manual", headers: { Cookie: cookieHeader(jar, true) } });
  merge(jar, response);
  return response;
}
async function signIn(parentSession, jar = {}, callbackURL = "/") {
  const { authorize } = await begin(jar, callbackURL);
  const back = await authorizeAtParent(authorize, parentSession.cookie);
  return { authorize, back, response: await finish(back, jar), jar };
}
const nathanAccount = sub => childDb.prepare('SELECT a."userId" AS userId, a."accountId" AS accountId, u."email" AS email, u."emailVerified" AS verified ' +
  'FROM "account" a JOIN "user" u ON u."id"=a."userId" WHERE a."providerId"=\'nathan\' AND a."accountId"=?').bind(PARENT_ISSUER + "#" + sub).first();
const childUserByEmail = email => childDb.prepare('SELECT "id","emailVerified" FROM "user" WHERE "email"=?').bind(email).first();
const audits = async action => (await childDb.prepare("SELECT actor,action,target,outcome FROM nathan_security_audit WHERE action=? ORDER BY rowid").bind(action).all()).results;
const configure = fields => studioPost(via(child), CHILD, "/studio/api/providers", { id: "nathan", fields }, childAdmin.cookie);
const VALID = () => ({ issuer: PARENT_ISSUER, clientId: client.client_id, clientSecret: client.client_secret, displayName: "Parent ID", trustEmailVerified: "true" });

test("Studio configures the upstream from the parent's real discovery; untrusted or wrong issuers are refused", async () => {
  const untrusted = await configure({ ...VALID(), trustEmailVerified: "" });
  assert.equal(untrusted.status, 409, await untrusted.clone().text());
  const wrongIssuer = await configure({ ...VALID(), issuer: PARENT });
  assert.equal(wrongIssuer.status, 409, "the issuer must be exactly the parent's published issuer");
  assert.match(await wrongIssuer.text(), /discovery/);
  assert.equal((await childDb.prepare("SELECT count(*) AS n FROM nathan_oauth_providers").first()).n, 0);

  const saved = await configure(VALID());
  assert.equal(saved.status, 200, await saved.clone().text());
  assert.equal((await saved.json()).callbackUrl, CALLBACK);
  const row = await childDb.prepare("SELECT * FROM nathan_oauth_providers WHERE id='nathan'").first();
  assert.ok(!JSON.stringify(row).includes(client.client_secret), "the parent client secret is encrypted at rest");
  assert.deepEqual((await audits("oauth_provider_update")).map(a => a.outcome),
    ["attempted", "failed_validation", "attempted", "failed_validation", "attempted", "succeeded"]);
  const status = (await (await child.dispatchFetch(CHILD + "/studio/api/providers", { headers: { Cookie: childAdmin.cookie } })).json())
    .providers.find(p => p.id === "nathan");
  assert.equal(status.callbackUrl, CALLBACK);
  assert.equal(status.consoleUrl, PARENT + "/studio");
  assert.equal(status.available, true);
  assert.ok(!JSON.stringify(status).includes(client.client_secret));

  const page = await (await child.dispatchFetch(CHILD + "/sign-in")).text();
  // A stock Kumo button (src/auth/hosted-pages.tsx) with the configured label; no inline style.
  const button = page.match(/<button[^>]*data-provider="nathan"[^>]*>[\s\S]*?<\/button>/)?.[0];
  assert.ok(button, "the hosted page offers the Nathan upstream");
  assert.match(button, /Sign in with Parent ID/, "the configured button label");
  assert.doesNotMatch(button, /\sstyle=/);
});

test("invitation-only admission refuses a parent account that has no invitation", async () => {
  const frank = await parentUser("p-frank", "frank@example.test");
  const { response } = await signIn(frank);
  assert.equal(response.status, 302);
  assert.match(response.headers.get("Location"), /error=ACCOUNT_NOT_ADMITTED/);
  assert.equal(await childUserByEmail("frank@example.test"), null, "no account created");
  assert.equal(await nathanAccount("p-frank"), null);
});

let aliceJar, adminParentJar;
test("an invited, verified parent account signs in with PKCE S256, state and nonce; the account is issuer-qualified", async () => {
  const alice = await parentUser("p-alice", "alice@example.test");
  await childSql("INSERT INTO nathan_invitations(id,email,created_by,expires_at) VALUES (?,?,?,unixepoch()+3600)", crypto.randomUUID(), "alice@example.test", "admin-1");
  const tokenCalls = () => outboundLog.filter(o => o.url === PARENT_ISSUER + "/oauth2/token").length;
  const before = tokenCalls();
  const { authorize, back, response, jar } = await signIn(alice);
  assert.equal(authorize.origin + authorize.pathname, PARENT_ISSUER + "/oauth2/authorize", "the discovered authorization endpoint");
  assert.equal(authorize.searchParams.get("client_id"), client.client_id);
  assert.equal(authorize.searchParams.get("redirect_uri"), CALLBACK);
  assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
  assert.match(authorize.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
  assert.ok(authorize.searchParams.get("nonce")?.length >= 32, "nonce");
  assert.ok(authorize.searchParams.get("state")?.length >= 32, "state");
  assert.deepEqual(authorize.searchParams.get("scope").split(" ").sort(), ["email", "openid", "profile"]);
  assert.equal(back.origin + back.pathname, CALLBACK);
  assert.equal(response.status, 302, await response.clone().text());
  assert.equal(response.headers.get("Location"), "/");
  assert.ok(jar["__Secure-nathan.session_token"], "child session issued");
  assert.equal(tokenCalls(), before + 1, "one code exchange at the parent");
  assert.ok(outboundLog.some(o => o.url === PARENT_ISSUER + "/jwks"), "the ID token was verified against the parent's JWKS");

  const account = await nathanAccount("p-alice");
  assert.equal(account.email, "alice@example.test");
  assert.equal(account.verified, 1);
  assert.equal(account.accountId, PARENT_ISSUER + "#p-alice");
  assert.equal((await childDb.prepare("SELECT uses FROM nathan_invitations WHERE email='alice@example.test'").first()).uses, 1, "invitation claimed");
  // The parent's authentication is not local MFA: the child session has no assurance evidence, so no nathan_amr/nathan_acr.
  const session = await (await child.dispatchFetch(CHILD + "/api/auth/get-session", { headers: { Cookie: cookieHeader(jar) } })).json();
  assert.equal(session.user.email, "alice@example.test");
  assert.equal((await childDb.prepare("SELECT count(*) AS n FROM nathan_admin_assurance WHERE user_id=?").bind(account.userId).first()).n, 0);
  // The state is single use: replaying the parent's redirect fails without another code exchange.
  const replay = await finish(back, { ...jar });
  assert.match(replay.headers.get("Location") || "", /error=/);
  assert.equal(tokenCalls(), before + 1);
  aliceJar = jar;
});

test("a parent account whose email is not verified is refused and audited", async () => {
  await childSql("INSERT INTO nathan_admission_settings(id,mode,updated_by) VALUES ('primary','self-service','test') ON CONFLICT(id) DO UPDATE SET mode='self-service'");
  const bob = await parentUser("p-bob", "bob@example.test", false);
  const { response } = await signIn(bob);
  assert.equal(response.status, 302);
  assert.match(response.headers.get("Location"), /error=/);
  assert.equal(await childUserByEmail("bob@example.test"), null, "no account, not even with self-service admission");
  assert.deepEqual((await audits("nathan_upstream_signin")).map(a => [a.actor, a.target, a.outcome]),
    [["system:nathan-upstream", "nathan", "refused_email_unverified"]]);
});

test("self-service admission creates an account for a verified parent address without an invitation", async () => {
  const erin = await parentUser("p-erin", "erin@example.test");
  const { response } = await signIn(erin);
  assert.equal(response.headers.get("Location"), "/");
  assert.equal((await nathanAccount("p-erin")).email, "erin@example.test");
});

test("linking: a verified parent address links only to a verified local account with the same address", async () => {
  const now = new Date().toISOString();
  await childSql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'c-carol\',\'Carol\',\'carol@example.test\',1,?,?)', now, now);
  await childSql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'c-dave\',\'Dave\',\'dave@example.test\',0,?,?)', now, now);
  const carol = await parentUser("p-carol", "carol@example.test");
  const linked = await signIn(carol);
  assert.equal(linked.response.headers.get("Location"), "/");
  assert.equal((await nathanAccount("p-carol")).userId, "c-carol", "linked to the existing verified account");
  const dave = await parentUser("p-dave", "dave@example.test");
  const refused = await signIn(dave);
  assert.match(refused.response.headers.get("Location"), /error=/, "an unverified local account is never linked");
  assert.equal(await nathanAccount("p-dave"), null);
  assert.equal((await childUserByEmail("dave@example.test")).emailVerified, 0);
});

test("a client-submitted ID token is refused for sign-in and linking", async () => {
  for (const path of ["/api/auth/sign-in/social", "/api/auth/link-social"]) {
    const response = await child.dispatchFetch(CHILD + path, {
      method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/json", Origin: CHILD, Cookie: cookieHeader(aliceJar), "cf-connecting-ip": "198.51.100." + (++ip) },
      body: JSON.stringify({ provider: "nathan", idToken: { token: "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2ln", nonce: "x" } })
    });
    assert.equal(response.status, 400, path);
    assert.equal((await response.json()).code, "ID_TOKEN_SIGN_IN_DISABLED");
    assert.ok(!response.headers.getSetCookie().some(c => /session_token=[^;]/.test(c)));
  }
});

test("a forged state never reaches the parent's token endpoint", async () => {
  const before = outboundLog.length;
  const forged = await child.dispatchFetch(CALLBACK + "?code=stolen&state=" + "x".repeat(32) + "&iss=" + encodeURIComponent(PARENT_ISSUER), { redirect: "manual" });
  assert.match(forged.headers.get("Location") || "", /error=/);
  assert.ok(!outboundLog.slice(before).some(o => o.url.endsWith("/oauth2/token")));
});

test("Studio test sign-in through the parent records an administrator test", async () => {
  // The child's administrator (admin@example.test, verified) is also a verified account on the parent.
  const parentSide = parentAdmin;
  const begun = await studioPost(via(child), CHILD, "/studio/api/providers/test", { id: "nathan" }, childAdmin.cookie);
  assert.equal(begun.status, 200, await begun.clone().text());
  const { callbackURL } = await begun.json();
  const jar = {};
  const { response } = await signIn(parentSide, jar, callbackURL);
  assert.equal(response.headers.get("Location"), callbackURL, await response.clone().text());
  const done = await child.dispatchFetch(CHILD + callbackURL, { redirect: "manual", headers: { Cookie: cookieHeader(jar) } });
  assert.equal(done.status, 200, await done.clone().text());
  assert.match(await done.text(), /Test sign-in succeeded/);
  const state = await childDb.prepare("SELECT tested_user, tested_version FROM nathan_provider_state WHERE id='nathan'").first();
  assert.equal(state.tested_user, "admin-1", "the parent account linked to the child's verified administrator");
  assert.ok(state.tested_version);
  assert.equal((await nathanAccount("admin-1")).userId, "admin-1");
  adminParentJar = jar;
});

// ---- NATH-51 security review: a parent session never gives an administrator a factor -------------
const upstreamRow = async jar => {
  const session = await (await child.dispatchFetch(CHILD + "/api/auth/get-session", { headers: { Cookie: cookieHeader(jar) } })).json();
  return childDb.prepare("SELECT user_id AS userId, provider FROM nathan_upstream_sessions WHERE session_id=?").bind(session.session.id).first();
};
/** The hosted /security page's calls (src/ui/pages/security/security-client.ts). */
const registerOptions = cookie => child.dispatchFetch(CHILD + "/api/auth/passkey/generate-register-options", { headers: { Cookie: cookie, Origin: CHILD } });
const enableTotp = cookie => child.dispatchFetch(CHILD + "/api/auth/two-factor/enable", {
  method: "POST", headers: { Cookie: cookie, Origin: CHILD, "Content-Type": "application/json" }, body: JSON.stringify({ method: "totp" }) });

test("the session.create hook records sessions from the nathan callback, and only those", async () => {
  assert.deepEqual({ ...await upstreamRow(aliceJar) }, { userId: (await nathanAccount("p-alice")).userId, provider: "nathan" });
  assert.deepEqual({ ...await upstreamRow(adminParentJar) }, { userId: "admin-1", provider: "nathan" });
  const local = await childDb.prepare("SELECT count(*) AS n FROM nathan_upstream_sessions WHERE session_id=?").bind(childAdmin.id).first();
  assert.equal(local.n, 0, "a session from elsewhere is not the parent's");
});

test("an administrator without a factor signing in through the parent is refused the first factor", async () => {
  const now = new Date().toISOString();
  await childSql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'c-gina\',\'Gina\',\'gina@example.test\',1,?,?,\'admin\')', now, now);
  const gina = await parentUser("p-gina", "gina@example.test");
  const { response, jar } = await signIn(gina);
  assert.equal(response.headers.get("Location"), "/", "linked to the existing verified administrator");
  assert.equal((await upstreamRow(jar)).userId, "c-gina");
  // NATH-51 review B1: an administrator the parent reaches, with no factor, needs the operator's code.
  for (const attempt of [registerOptions, enableTotp]) {
    const refused = await attempt(cookieHeader(jar));
    assert.equal(refused.status, 403, await refused.clone().text());
    assert.equal((await refused.json()).code, "ENROLLMENT_CODE_REQUIRED");
  }
  assert.equal((await childDb.prepare("SELECT (SELECT count(*) FROM passkey WHERE userId='c-gina') + (SELECT count(*) FROM twoFactor WHERE userId='c-gina') AS n").first()).n, 0);
});

test("an enrolled administrator's parent session is refused too; its passkey session is unaffected", async () => {
  const refused = await registerOptions(cookieHeader(adminParentJar));
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).code, "UPSTREAM_SESSION_CREDENTIALS");
  const local = await registerOptions(childAdmin.cookie);
  assert.equal(local.status, 200, await local.clone().text());
  assert.ok((await local.json()).challenge);
});

test("an ordinary user may still enroll a passkey from a parent session", async () => {
  const allowed = await registerOptions(cookieHeader(aliceJar));
  assert.equal(allowed.status, 200, await allowed.clone().text());
  assert.ok((await allowed.json()).challenge);
});

test("the pending bootstrap owner may enroll the first factor from a parent session before promotion", async () => {
  // A fresh child: the owner is reserved (state pending), not yet bound or an administrator.
  const fresh = await authWorker("fresh." + CHILD_HOST, { BETTER_AUTH_SECRET: CHILD_SECRET, NATHAN_ADMIN_EMAILS: "owner@example.test" });
  try {
    const db = await fresh.getD1Database("DB");
    const now = new Date().toISOString();
    await db.prepare("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES ('primary','cf','owner@example.test','pending')").run();
    await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'c-owner\',\'Owner\',\'owner@example.test\',1,?,?)').bind(now, now).run();
    const session = await insertSession(db, CHILD_SECRET, "c-owner");
    await db.prepare("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES (?,'c-owner','nathan')").bind(session.id).run();
    const get = () => fresh.dispatchFetch("https://fresh." + CHILD_HOST + "/api/auth/passkey/generate-register-options", { headers: { Cookie: session.cookie } });
    const allowed = await get();
    assert.equal(allowed.status, 200, await allowed.clone().text());
    // Binding the owner and granting the role (migration 0030) is enough to refuse the same parent session.
    await db.prepare("UPDATE nathan_bootstrap_status SET admin_user_id='c-owner',state='identity_verified'").run();
    await db.prepare('UPDATE "user" SET role=\'admin\' WHERE id=\'c-owner\'').run();
    assert.equal((await get()).status, 403);
  } finally {
    await fresh.dispose();
  }
});

// ---- NATH-51 review B1 end to end: promotion wipes, and only the operator's code enrolls ----------
const base32 = secret => {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = ""; const out = [];
  for (const c of secret.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(c).toString(2).padStart(5, "0");
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
};
const totpCode = uri => {
  const p = new URL(uri).searchParams, counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / Number(p.get("period") || 30))));
  const h = createHmac("sha1", base32(p.get("secret"))).update(counter).digest(), o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** Number(p.get("digits") || 6)).padStart(Number(p.get("digits") || 6), "0");
};

test("B1: a parent's pre-promotion factor swap is wiped by promotion; only the session holding the operator's code enrolls the first factor", async () => {
  const HOST = "swap." + CHILD_HOST, ORIGIN = "https://" + HOST;
  const fresh = await authWorker(HOST, { BETTER_AUTH_SECRET: CHILD_SECRET, NATHAN_ADMIN_EMAILS: "owner@example.test" });
  try {
    const db = await fresh.getD1Database("DB");
    const sql = (q, ...a) => db.prepare(q).bind(...a).run();
    const now = new Date().toISOString();
    await sql("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES ('primary','cli:acct','owner@example.test','pending')");
    await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'c-owner\',\'Owner\',\'owner@example.test\',1,?,?)', now, now);
    await sql('INSERT INTO "account"("id","accountId","providerId","userId","createdAt","updatedAt") VALUES (\'a-owner\',?,\'nathan\',\'c-owner\',?,?)', PARENT_ISSUER + "#p-owner", now, now);
    const parentSession = async () => {
      const session = await insertSession(db, CHILD_SECRET, "c-owner");
      await sql("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES (?,'c-owner','nathan')", session.id);
      return session;
    };
    const post = (path, cookie, body) => fresh.dispatchFetch(ORIGIN + path, { method: "POST",
      headers: { Cookie: cookie, Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const factors = async () => (await db.prepare("SELECT (SELECT count(*) FROM passkey WHERE userId='c-owner') AS p, (SELECT count(*) FROM twoFactor WHERE userId='c-owner') AS t").first());

    // 1. Before promotion, the compromised parent signs in as the pending owner and enrolls its own
    //    passkey (self-reported AAGUID) and authenticator app, then signs out.
    const intruder = await parentSession();
    const planted = await passkeyRegister(fresh, ORIGIN, softwarePasskey(), intruder.cookie, "Owner's MacBook");
    assert.equal(planted.verify?.status, 200, await planted.verify?.clone().text());
    const enabled = await post("/api/auth/two-factor/enable", intruder.cookie, { method: "totp" });
    assert.equal(enabled.status, 200, await enabled.clone().text());
    assert.deepEqual({ ...await factors() }, { p: 1, t: 1 });

    // 2. `child promote`: one batch binds the owner, deletes every factor and session, issues the code.
    const code = newEnrollmentCode();
    const statements = ownerPromotionStatements({ userId: "c-owner", email: "owner@example.test", seed: "cli:acct", codeDigest: await enrollmentCodeDigest(code) });
    await db.batch(statements.map(x => db.prepare(x.sql).bind(...x.params)));
    assert.deepEqual({ ...await factors() }, { p: 0, t: 0 });
    assert.equal((await db.prepare("SELECT count(*) AS n FROM session WHERE userId='c-owner'").first()).n, 0);
    // Review S1: a registration or TOTP verification that passed the request gate before the batch
    // writes its factor just after it. Migration 0041 refuses it in D1 while the code is unredeemed.
    await assert.rejects(sql('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") ' +
      "VALUES ('pk-in-flight','k','c-owner','cred-in-flight',0,'singleDevice',0)"), /ENROLLMENT_CODE_REQUIRED/);
    await assert.rejects(sql('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf-in-flight\',\'s\',\'[]\',\'c-owner\',1)'),
      /ENROLLMENT_CODE_REQUIRED/);
    assert.deepEqual({ ...await factors() }, { p: 0, t: 0 });

    // 3. The parent signs in again. Without the code it gets no first factor, by any path.
    const parentAgain = await parentSession();
    for (const refused of [await registerOptionsAt(fresh, ORIGIN, parentAgain.cookie), await post("/api/auth/two-factor/enable", parentAgain.cookie, { method: "totp" })]) {
      assert.equal(refused.status, 403, await refused.clone().text());
      assert.equal((await refused.json()).code, "ENROLLMENT_CODE_REQUIRED");
    }
    const guess = await post("/security/api/enrollment-code", parentAgain.cookie, { code: newEnrollmentCode() });
    assert.equal(guess.status, 403);
    const status = await (await fresh.dispatchFetch(ORIGIN + "/security/api/bootstrap", { headers: { Cookie: parentAgain.cookie } })).json();
    assert.equal(status.enrollmentCode, "code_required");
    const crossSite = await fresh.dispatchFetch(ORIGIN + "/security/api/enrollment-code", { method: "POST",
      headers: { Cookie: parentAgain.cookie, Origin: "https://evil.example.test", "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
    assert.equal(crossSite.status, 403, "cross-origin redemption is refused");

    // 4. The owner signs in (through the parent: a parent-only child), enters the code on /security and enrolls.
    const owner = await parentSession();
    const accepted = await post("/security/api/enrollment-code", owner.cookie, { code });
    assert.equal(accepted.status, 200, await accepted.clone().text());
    const reuse = await post("/security/api/enrollment-code", parentAgain.cookie, { code });
    assert.equal(reuse.status, 403, "single use");
    assert.equal((await registerOptionsAt(fresh, ORIGIN, parentAgain.cookie)).status, 403, "bound to the owner's session only");
    const enrolled = await passkeyRegister(fresh, ORIGIN, softwarePasskey(), owner.cookie, "Owner passkey");
    assert.equal(enrolled.verify?.status, 200, await enrolled.verify?.clone().text());
    assert.deepEqual({ ...await factors() }, { p: 1, t: 0 });
    assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_enrollment_codes WHERE user_id='c-owner'").first()).n, 0,
      "review nit 3: the spent code is deleted with the first factor");

    // 5. From now on the parent's sessions are refused everything credential-related, as before.
    const after = await registerOptionsAt(fresh, ORIGIN, parentAgain.cookie);
    assert.equal(after.status, 403);
    assert.equal((await after.json()).code, "UPSTREAM_SESSION_CREDENTIALS");
    const audits = (await db.prepare("SELECT actor, outcome FROM nathan_security_audit WHERE action='admin_enrollment_code' ORDER BY rowid").all()).results;
    assert.deepEqual(audits.map(a => a.outcome), ["issued", "failed", "succeeded", "failed"]);
    assert.ok(!JSON.stringify((await db.prepare("SELECT * FROM nathan_security_audit").all()).results).includes(code));
  } finally {
    await fresh.dispose();
  }
});
test("S1: after promotion, the session that redeemed the code enrolls an authenticator app through Better Auth; other inserts stay refused until then", async () => {
  const HOST = "totp." + CHILD_HOST, ORIGIN = "https://" + HOST;
  const fresh = await authWorker(HOST, { BETTER_AUTH_SECRET: CHILD_SECRET, NATHAN_ADMIN_EMAILS: "owner@example.test" });
  try {
    const db = await fresh.getD1Database("DB");
    const sql = (q, ...a) => db.prepare(q).bind(...a).run();
    const now = new Date().toISOString();
    await sql("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES ('primary','cli:acct','owner@example.test','pending')");
    await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'c-owner\',\'Owner\',\'owner@example.test\',1,?,?)', now, now);
    const post = (path, cookie, body) => fresh.dispatchFetch(ORIGIN + path, { method: "POST",
      headers: { Cookie: cookie, Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const code = newEnrollmentCode();
    const statements = ownerPromotionStatements({ userId: "c-owner", email: "owner@example.test", seed: "cli:acct", codeDigest: await enrollmentCodeDigest(code) });
    await db.batch(statements.map(x => db.prepare(x.sql).bind(...x.params)));
    await assert.rejects(sql('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf-early\',\'s\',\'[]\',\'c-owner\',0)'),
      /ENROLLMENT_CODE_REQUIRED/);

    const owner = await insertSession(db, CHILD_SECRET, "c-owner");
    assert.equal((await post("/security/api/enrollment-code", owner.cookie, { code })).status, 200);
    const enable = await post("/api/auth/two-factor/enable", owner.cookie, { method: "totp" });
    assert.equal(enable.status, 200, await enable.clone().text());
    assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_enrollment_codes WHERE user_id='c-owner'").first()).n, 1,
      "an unverified authenticator app doesn't spend the code");
    const verify = await post("/api/auth/two-factor/verify-totp", owner.cookie, { code: totpCode((await enable.json()).totpURI), trustDevice: false });
    assert.equal(verify.status, 200, await verify.clone().text());
    assert.equal((await db.prepare('SELECT count(*) AS n FROM "twoFactor" WHERE "userId"=\'c-owner\' AND verified=1').first()).n, 1);
    assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_enrollment_codes WHERE user_id='c-owner'").first()).n, 0);
  } finally {
    await fresh.dispose();
  }
});
test("SF-1: when migration 0041 refuses a factor the request gate let through, Better Auth answers 403 ENROLLMENT_CODE_REQUIRED, not 500", async () => {
  const HOST = "stale." + CHILD_HOST, ORIGIN = "https://" + HOST;
  const fresh = await authWorker(HOST, { BETTER_AUTH_SECRET: CHILD_SECRET, NATHAN_ADMIN_EMAILS: "owner@example.test" });
  try {
    const db = await fresh.getD1Database("DB");
    const now = new Date().toISOString();
    await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'c-plain\',\'Plain\',\'plain@example.test\',1,?,?,\'user\')').bind(now, now).run();
    // An unredeemed code row for an ordinary user: what a revoked grant left behind before this fix.
    // The request gate answers "none" for an ordinary user, so only the 0041 trigger refuses.
    await db.prepare("INSERT INTO nathan_enrollment_codes(user_id,code_digest,issued_by,expires_at) VALUES ('c-plain',?,'test',unixepoch()+600)")
      .bind(await enrollmentCodeDigest(newEnrollmentCode())).run();
    const user = await insertSession(db, CHILD_SECRET, "c-plain");
    const enable = await fresh.dispatchFetch(ORIGIN + "/api/auth/two-factor/enable", { method: "POST",
      headers: { Cookie: user.cookie, Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify({ method: "totp" }) });
    assert.equal(enable.status, 403, await enable.clone().text());
    assert.equal((await enable.json()).code, "ENROLLMENT_CODE_REQUIRED");
    const { options, verify } = await passkeyRegister(fresh, ORIGIN, softwarePasskey(), user.cookie, "Plain passkey");
    assert.equal(options.status, 200, "the request gate let the registration through");
    assert.equal(verify.status, 403, await verify.clone().text());
    assert.equal((await verify.json()).code, "ENROLLMENT_CODE_REQUIRED");
    assert.equal((await db.prepare("SELECT (SELECT count(*) FROM passkey WHERE userId='c-plain') + (SELECT count(*) FROM twoFactor WHERE userId='c-plain') AS n").first()).n, 0);
  } finally {
    await fresh.dispose();
  }
});
const registerOptionsAt = (mf, origin, cookie) => mf.dispatchFetch(origin + "/api/auth/passkey/generate-register-options", { headers: { Cookie: cookie, Origin: origin } });

test("N2: an administrator's parent session can't end the administrator's other sessions", async () => {
  for (const path of ["/api/auth/revoke-other-sessions", "/api/auth/revoke-sessions"]) {
    const refused = await child.dispatchFetch(CHILD + path, { method: "POST",
      headers: { Cookie: cookieHeader(adminParentJar), Origin: CHILD, "Content-Type": "application/json" }, body: "{}" });
    assert.equal(refused.status, 403, path + ": " + await refused.clone().text());
    assert.equal((await refused.json()).code, "UPSTREAM_SESSION_CREDENTIALS");
  }
  assert.ok((await childDb.prepare("SELECT count(*) AS n FROM session WHERE id=?").bind(childAdmin.id).first()).n, "the local session survives");
});

test("S3: the session Better Auth issues when a parent session verifies its first TOTP code is a parent session too", async () => {
  const cookie = cookieHeader(aliceJar);
  const enable = await child.dispatchFetch(CHILD + "/api/auth/two-factor/enable", { method: "POST",
    headers: { Cookie: cookie, Origin: CHILD, "Content-Type": "application/json" }, body: JSON.stringify({ method: "totp" }) });
  assert.equal(enable.status, 200, await enable.clone().text());
  const verify = await child.dispatchFetch(CHILD + "/api/auth/two-factor/verify-totp", { method: "POST",
    headers: { Cookie: cookie, Origin: CHILD, "Content-Type": "application/json" }, body: JSON.stringify({ code: totpCode((await enable.json()).totpURI), trustDevice: false }) });
  assert.equal(verify.status, 200, await verify.clone().text());
  const jar = { ...aliceJar };
  merge(jar, verify);
  assert.notEqual(jar["__Secure-nathan.session_token"].value, aliceJar["__Secure-nathan.session_token"].value, "Better Auth rotated the session");
  assert.equal((await upstreamRow(jar))?.provider, "nathan");
  aliceJar = jar;
});

test("Kanbanger's issuer projects child roles after parent sign-in and reserves admin for child-local identities", async () => {
  const app = "kanbanger";
  const callback = "https://tracker.example.test/api/auth/oauth2/callback/nathan";

  const post = async (path, body) => {
    const response = await studioPost(via(child), CHILD, "/studio/api/v1/" + path, body, childAdmin.cookie);
    assert.equal(response.status, 200, await response.clone().text());

    return (await response.json()).data;
  };

  await childSql("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES (?,'tracker.example.test','[]',1)", app);
  await post("app-tenants", { app, op: "kanbanger.configure", tenantCreation: "admins", accountInvitations: true, confirm: "CONFIRM KANBANGER kanbanger" });
  const oidc = await post("clients", { kind: "external", name: "Kanbanger", redirectUri: callback });
  await post("app-tenants", { app, op: "client.app", clientId: oidc.client_id, confirm: "CONFIRM BIND CLIENT " + oidc.client_id + " TO " + app });
  await childSql('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?', oidc.client_id);
  await post("app-tenants", { app, op: "tenant.upsert", key: "acme", name: "Acme", confirm: "CONFIRM tenant.upsert kanbanger/acme" });
  const parentSession = await parentUser("p-workspace", "workspace@example.test");
  const { jar } = await signIn(parentSession);
  const userId = (await nathanAccount("p-workspace")).userId;
  assert.notEqual(userId, "p-workspace");
  await post("app-tenants", { app, op: "tenant_grant.create", key: "acme", role: "member",
    principalType: "user", principalId: userId, confirm: "CONFIRM tenant_grant.create kanbanger/acme" });
  await childSql("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('app-admin',?,'instance_admin','user',?,'test')", app, userId);

  async function appToken(cookie) {
    const verifier = randomKey();
    const nonce = randomKey();

    const query = new URLSearchParams({ client_id: oidc.client_id, redirect_uri: callback,
      response_type: "code", scope: "openid email profile", nonce,
      state: randomKey(), code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256" });

    const auth = await child.dispatchFetch(CHILD + "/api/auth/oauth2/authorize?" + query, {
      headers: { Cookie: cookie, Accept: "text/html", "Sec-Fetch-Mode": "navigate" }, redirect: "manual"
    });

    const location = auth.headers.get("Location") ?? (auth.ok ? (await auth.json()).url : null);
    assert.ok(location);
    const code = new URL(location).searchParams.get("code");
    assert.ok(code);

    const response = await child.dispatchFetch(CHILD + "/api/auth/oauth2/token", {
      method: "POST", headers: {
        Authorization: "Basic " + Buffer.from(oidc.client_id + ":" + oidc.client_secret).toString("base64"),
        "Content-Type": "application/x-www-form-urlencoded"
      }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: callback, code_verifier: verifier }).toString()
    });

    assert.equal(response.status, 200, await response.clone().text());
    const payload = decodeJwt((await response.json()).id_token);
    assert.equal(payload.iss, CHILD + "/api/auth");
    assert.equal(payload.aud, oidc.client_id);
    assert.equal(payload.nonce, nonce);

    return payload;
  }

  // A fresh local app administrator cannot be linked by a matching upstream mailbox.
  const localEmail = "local-operator@example.test";
  const localId = "local-operator";
  const now = new Date().toISOString();
  await childSql('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,?,?)',
    localId, localId, localEmail, now, now);
  await childSql("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('local-app-admin',?,'instance_admin','user',?,'test')", app, localId);
  const sameAddressUpstream = await parentUser("p-operator", localEmail);
  const refused = await signIn(sameAddressUpstream);
  assert.match(refused.response.headers.get("Location"), /error=/);
  assert.equal(await nathanAccount("p-operator"), null);
  const localPasskey = softwarePasskey();
  await childSql('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,?,?,?,0,?,0)',
    localId, localPasskey.publicKey, localId, localPasskey.credentialId, "singleDevice");
  const localAccountSession = await passkeySignIn(child, CHILD, localPasskey, localId);
  assert.equal((await appToken(localAccountSession.cookie)).kanbanger.admin, true);

  const federated = await appToken(cookieHeader(jar));
  assert.equal(federated.sub, userId);
  assert.deepEqual(federated.kanbanger, { v: 1, admin: false, workspaces: { acme: "member" } });

  const passkey = softwarePasskey();
  await passkeyRegister(child, CHILD, passkey, cookieHeader(jar));
  const localKeySession = await passkeySignIn(child, CHILD, passkey, userId);
  await childSql('DELETE FROM "account" WHERE "userId"=? AND "providerId"=?', userId, "nathan");
  assert.equal((await appToken(localKeySession.cookie)).kanbanger.admin, false,
    "unlinking an upstream identity cannot authorize a credential enrolled under its reach");
});
