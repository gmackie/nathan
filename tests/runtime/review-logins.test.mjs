import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import { createHash, randomBytes } from "node:crypto";
import { createLocalJWKSet, jwtVerify } from "jose";
import { authWorker, bundle, cookiesOf, enrollAdmin, randomKey } from "./helpers.mjs";
import { reviewCodeHash } from "../../src/shared/review-login.mjs";

const HOST = "id.review.test", ORIGIN = "https://" + HOST, ISSUER = ORIGIN + "/api/auth";
const RESOURCE = "https://classcheck.review.test/api";
const PARENT = "io.classcheck.parent:/oauth", DRIVER = "io.classcheck.driver:/oauth", WEB = "https://classcheck.review.test/auth/callback";
const secret = randomKey() + randomKey();
const messages = [], inbox = new EventEmitter();
let mf, db, admin, parent, driver, web, sequence = 0;
/** Hold the mail provider until verification checks publication or the test releases it. */
let hold = null;
const sql = (s, ...p) => db.prepare(s).bind(...p).run();
const one = (s, ...p) => db.prepare(s).bind(...p).first();
const all = async (s, ...p) => (await db.prepare(s).bind(...p).all()).results;
const cookie = (r, name) => { const entry = cookiesOf(r)[name]; return entry ? name + "=" + entry.value : ""; };
const post = (path, body, cookies = "", ip = "198.51.100." + (++sequence % 250)) =>
  mf.dispatchFetch(ORIGIN + path, { method: "POST", redirect: "manual", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", Origin: ORIGIN, Cookie: cookies, "CF-Connecting-IP": ip } });
const newCode = () => randomBytes(32).toString("base64url");

const mailed = email => messages.filter(m => m.to.includes(email));
async function mailCount(email, count) {
  const timeout = AbortSignal.timeout(5000);
  while (mailed(email).length < count) await once(inbox, email, { signal: timeout });
  return mailed(email)[count - 1].text.match(/\b[0-9]{6}\b/)[0];
}
const delivered = async email => (await one("SELECT delivered FROM nathan_email_delivery_order WHERE email=?", email))?.delivered ?? 0;
async function published(email, count) {
  const deadline = Date.now() + 10_000;
  while (await delivered(email) < count) {
    if (Date.now() > deadline) throw Error("Nathan did not publish the challenge for " + email);
    await new Promise(resolve => setTimeout(resolve, 25));
  }
}

/** An app-provisioned, verified ClassCheck account with an active membership. */
async function reviewer(email, { role = "user", provisioned = true, banned = 0 } = {}) {
  const id = "u-" + crypto.randomUUID(), now = new Date().toISOString();
  await sql('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role,banned) VALUES (?,?,?,1,?,?,?,?)', id, "Reviewer", email, now, now, role, banned);
  if (provisioned) {
    await sql("INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email) VALUES ('classcheck',?,?,?,?)", "x-" + id, "s-" + id, id, email);
    await sql("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES (?,'classcheck','member','user',?,'test')", "g-" + id, id);
  }
  return id;
}
async function reviewLogin(clientId, email, code, { expires = "+86400", revoked = null } = {}) {
  await sql("INSERT INTO nathan_review_logins(client_id,email,code_hash,created_by,created_at,expires_at,revoked_at) " +
    "VALUES (?,?,?,'test',unixepoch()-10,unixepoch()" + expires + ",?)", clientId, email, await reviewCodeHash(clientId, email, code), revoked);
}

function authorization(client, redirect, scope = "openid email", resource = RESOURCE) {
  const verifier = randomKey(), state = randomKey(), nonce = randomKey();
  const params = new URLSearchParams({ response_type: "code", client_id: client.client_id, redirect_uri: redirect,
    scope, state, nonce, ...(resource ? { resource } : {}),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256" });
  return { params, verifier, state, nonce };
}
/** Start a hosted OIDC sign-in for the client and request the email code; returns the flow.
 * An ineligible address gets the same neutral reply and a published challenge but no mail. */
async function begin(client, redirect, email, { expectMail = true, scope, resource, wait = true } = {}) {
  const flow = authorization(client, redirect, scope, resource);
  // Each simulated browser gets its own address, so Better Auth's per-IP limit (100 a minute) never
  // throttles this file's many flows.
  const ip = "203.0.113." + (++sequence % 250);
  const start = await mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + flow.params, { redirect: "manual",
    headers: { Accept: "text/html", "Sec-Fetch-Mode": "navigate", "CF-Connecting-IP": ip } });
  const login = new URL(start.headers.get("location") ?? (await start.json()).url, ORIGIN);
  const hosted = await (await mf.dispatchFetch(login.href, { headers: { "CF-Connecting-IP": ip } })).text();
  const href = hosted.match(/href="([^"]*\/sign-in\/email[^"]*)"/)?.[1];
  assert.ok(href, "hosted sign-in offers email");
  const query = new URL(href.replaceAll("&amp;", "&"), ORIGIN).search.slice(1);
  const sent = mailed(email).length, published0 = await delivered(email);
  const requested = await post("/sign-in/email/request", { email, oauth_query: query });
  assert.equal(requested.status, 202);
  const browser = cookie(requested, "__Host-nathan-email");
  const { flowId } = await requested.json();
  if (!wait) return { ...flow, client, redirect, browser, flowId, emailed: null };
  await published(email, published0 + 1);
  const emailed = expectMail ? await mailCount(email, sent + 1) : null;
  if (!expectMail) assert.equal(mailed(email).length, sent);
  return { ...flow, client, redirect, browser, flowId, emailed };
}
const submit = (flow, code) => post("/sign-in/email/verify", { flowId: flow.flowId, code }, flow.browser);
async function refusedLike(response) {
  assert.equal(response.status, 400);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.deepEqual(await response.json(), { error: "This code or link is invalid or expired. Request a new email." });
}
/** Continue a completed hosted sign-in through consent, the native callback and token exchange. */
async function tokensFor(flow, response) {
  assert.equal(response.status, 200, await response.clone().text());
  const session = cookie(response, "__Secure-nathan.session_token");
  assert.ok(session);
  let next = new URL((await response.json()).url, ORIGIN);
  if (next.pathname === "/consent") {
    const consent = await post("/api/auth/oauth2/consent", { accept: true, oauth_query: next.search.slice(1) }, session);
    assert.equal(consent.status, 200, await consent.clone().text());
    next = new URL((await consent.json()).url);
  }
  assert.equal(next.href.split("?")[0], flow.redirect);
  assert.equal(next.searchParams.get("state"), flow.state);
  const exchanged = await mf.dispatchFetch(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": "203.0.113." + (++sequence % 250) },
    body: new URLSearchParams({ grant_type: "authorization_code", client_id: flow.client.client_id, redirect_uri: flow.redirect,
      code: next.searchParams.get("code"), code_verifier: flow.verifier, resource: RESOURCE }) });
  assert.equal(exchanged.status, 200, await exchanged.clone().text());
  const tokens = await exchanged.json();
  const keys = createLocalJWKSet(await (await mf.dispatchFetch(ISSUER + "/jwks")).json());
  return { session, tokens, id: (await jwtVerify(tokens.id_token, keys, { issuer: ISSUER, audience: flow.client.client_id })).payload,
    access: (await jwtVerify(tokens.access_token, keys, { issuer: ISSUER, audience: RESOURCE })).payload };
}
const audits = (action, outcome) => all("SELECT actor,target,outcome FROM nathan_security_audit WHERE action=? AND outcome=?", action, outcome);

before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: secret, ENABLE_EMAIL_OTP: "true", RESEND_API_KEY: "test-sender", EMAIL_FROM: "nathan@review.test",
    NATHAN_ADMIN_EMAILS: "admin@example.test,listed@review.test" }, {
    modules: [
      { type: "ESModule", path: "tests/runtime/fixtures/review-worker.mjs" },
      { type: "ESModule", path: bundle("auth") }
    ],
    serviceBindings: { TEST_PUBLICATION: async () => {
      hold?.resolve();

      return new Response(null, { status: 204 });
    } },
    outboundService: async req => {
      assert.equal(req.url, "https://api.resend.com/emails");
      const mail = await req.json();
      await hold?.promise;
      messages.push(mail);
      inbox.emit(mail.to[0]);
      return Response.json({ id: crypto.randomUUID() });
    }
  });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, secret);
  const register = async body => {
    const r = await post("/studio/api/clients", body, admin.cookie);
    assert.equal(r.status, 200, await r.clone().text());
    return r.json();
  };
  parent = await register({ name: "ClassCheck Parent", kind: "native", redirectUri: PARENT });
  driver = await register({ name: "ClassCheck Driver", kind: "native", redirectUri: DRIVER });
  web = await register({ name: "ClassCheck", kind: "external", redirectUri: WEB });
  for (const operation of [{ op: "audience.register" }, ...[parent, driver, web].map(c => ({ op: "audience.link", clientId: c.client_id }))]) {
    const r = await post("/studio/api/tokens", { ...operation, identifier: RESOURCE }, admin.cookie);
    assert.equal(r.status, 200, await r.clone().text());
  }
  await sql("INSERT INTO nathan_applications(id,hostname,roles,enabled,access_mode) VALUES ('classcheck','classcheck.review.test','[]',1,'approved')");
  await sql("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('classcheck','member')");
  await sql("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('classcheck','profile:read')");
  await sql("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('classcheck','member','profile:read')");
});
after(() => mf?.dispose());

test("a review code completes the native client's hosted sign-in and resumes OIDC, repeatedly, as review_code evidence", async () => {
  const email = "appreview@review.test", code = newCode();
  const subject = await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  for (const use of [1, 2]) {
    const flow = await begin(parent, PARENT, email);
    const { session, id, access } = await tokensFor(flow, await submit(flow, code));
    assert.equal(id.sub, subject);
    assert.equal(id.nonce, flow.nonce);
    assert.deepEqual(access.nathan_amr, ["review_code"]);
    assert.equal(access.nathan_acr, undefined);
    assert.equal(access.nathan_auth_time, undefined);
    const sid = (await one("SELECT session_id, method, review_client_id FROM nathan_email_otp_sessions WHERE user_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1", subject));
    assert.equal(sid.method, "review_code");
    assert.equal(sid.review_client_id, parent.client_id);
    // No step-up or administrator evidence, and Studio stays closed to this session.
    assert.equal(await one("SELECT 1 FROM nathan_admin_assurance WHERE user_id=?", subject), null);
    assert.notEqual((await mf.dispatchFetch(ORIGIN + "/studio/api/clients", { headers: { Cookie: session } })).status, 200);
    const row = await one("SELECT use_count, last_used_at FROM nathan_review_logins WHERE client_id=? AND email=?", parent.client_id, email);
    assert.equal(row.use_count, use);
    assert.ok(row.last_used_at > 0);
    // The flow and its mailed proof are consumed; neither the emailed digits nor a replay reopen it.
    await refusedLike(await submit(flow, flow.emailed));
    await refusedLike(await submit(flow, code));
  }
  const succeeded = await audits("review_code_sign_in", "succeeded");
  assert.equal(succeeded.filter(a => a.actor === subject && a.target === parent.client_id).length, 2);
  assert.equal((await audits("email_otp_sign_in", "succeeded")).filter(a => a.actor === subject).length, 0);
  for (const row of await all("SELECT actor,target,outcome FROM nathan_security_audit WHERE action LIKE 'review%'")) {
    assert.ok(!JSON.stringify(row).includes(code));
    assert.ok(!JSON.stringify(row).includes(email));
  }
});

test("a review code submitted before its flow is published still signs in (the code is known before the mail)", async () => {
  const email = "fast-review@review.test", code = newCode();
  const subject = await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const refused = async () => (await audits("review_code_sign_in", "refused_ineligible")).length;
  const before = await refused();
  // A first request whose reservation has no subject yet, then a second browser whose new flow
  // id does not exist until publication replaces the first row: both refused before the fix.
  for (const round of [1, 2]) {
    hold = Promise.withResolvers();

    try {
      const flow = await begin(parent, PARENT, email, { wait: false });
      assert.equal(await delivered(email), round - 1, "publication is still pending");
      const response = await submit(flow, code);
      assert.equal(response.headers.get("X-Test-Publication-Query"), "true", "a matching code checks publication");
      const { id } = await tokensFor(flow, response);
      assert.equal(id.sub, subject);
    } finally {
      hold.resolve();
      hold = null;
    }
  }
  assert.equal(await refused(), before);
});

test("a nonmatching review code gets the same refusal while eligible email delivery is held", async () => {
  const eligible = "eager-eligible@review.test", unknown = "eager-unknown@review.test", code = newCode();
  await reviewer(eligible);
  await reviewLogin(parent.client_id, eligible, code);
  for (const [email, guess] of [[eligible, newCode()], [unknown, newCode()], [unknown, code]]) {
    const published0 = await delivered(email);
    hold = Promise.withResolvers();

    try {
      const flow = await begin(parent, PARENT, email, { wait: false, expectMail: email === eligible });
      const response = await submit(flow, guess);
      await refusedLike(response);
      assert.equal(response.headers.get("X-Test-Publication-Query"), "false", "a mismatch must not consult publication");

      if (email === eligible) assert.equal(await delivered(email), published0, "mail is still held");
    } finally {
      hold.resolve();
      hold = null;
    }

    await published(email, published0 + 1);
  }
});

test("a review code is bound to its exact client: the driver and web flows refuse it like a wrong emailed code", async () => {
  const email = "bound@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  // A copied digest is useless on another client, too.
  await sql("INSERT INTO nathan_review_logins(client_id,email,code_hash,created_by,expires_at) SELECT ?,email,code_hash,'test',expires_at " +
    "FROM nathan_review_logins WHERE client_id=? AND email=?", driver.client_id, parent.client_id, email);
  const before = (await audits("review_code_sign_in", "rejected")).length;
  for (const [client, redirect] of [[driver, DRIVER], [web, WEB]]) {
    const flow = await begin(client, redirect, email);
    const wrongEmailed = await submit(flow, flow.emailed === "000000" ? "111111" : "000000");
    await refusedLike(wrongEmailed);
    const review = await submit(flow, code);
    await refusedLike(review);
  }
  assert.equal((await audits("review_code_sign_in", "rejected")).length, before + 2);
  assert.equal((await one("SELECT use_count FROM nathan_review_logins WHERE client_id=? AND email=?", parent.client_id, email)).use_count, 0);
});

test("a review code for one address never signs in another address on the same client", async () => {
  const code = newCode();
  await reviewer("first@review.test");
  await reviewer("second@review.test");
  await reviewLogin(parent.client_id, "first@review.test", code);
  const flow = await begin(parent, PARENT, "second@review.test");
  await refusedLike(await submit(flow, code));
  await refusedLike(await submit(flow, newCode()));
  // The emailed code on the same flow still works once.
  const { access } = await tokensFor(flow, await submit(flow, flow.emailed));
  assert.deepEqual(access.nathan_amr, ["email"]);
  await refusedLike(await submit(flow, flow.emailed));
});

test("owner, operator, administrator, banned and unprovisioned accounts are refused even with a review row", async () => {
  const owner = await one("SELECT admin_email, admin_user_id FROM nathan_bootstrap_status WHERE id='primary'");
  // [address, account options, extra setup, whether the emailed-code path itself would mail this address]
  const cases = [
    ["owner@review.test", {}, (email, id) => sql("UPDATE nathan_bootstrap_status SET admin_email=?, admin_user_id=? WHERE id='primary'", email, id), false],
    ["listed@review.test", {}, null, true],
    ["role@review.test", { role: "admin" }, null, false],
    ["granted@review.test", {}, (email, id) => sql("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,'test')", id, email), false],
    ["banned@review.test", { banned: 1 }, null, false],
    ["unprovisioned@review.test", { provisioned: false }, null, true]
  ];
  const before = (await audits("review_code_sign_in", "refused_ineligible")).length;
  try {
    for (const [email, options, setup, expectMail] of cases) {
      const code = newCode(), id = await reviewer(email, options);
      await reviewLogin(parent.client_id, email, code);
      await setup?.(email, id);
      const flow = await begin(parent, PARENT, email, { expectMail });
      await refusedLike(await submit(flow, code));
      assert.equal(await one("SELECT 1 FROM nathan_email_otp_sessions WHERE user_id=?", id), null, email);
      assert.equal((await one("SELECT use_count FROM nathan_review_logins WHERE email=?", email)).use_count, 0);
      await sql("UPDATE nathan_bootstrap_status SET admin_email=?, admin_user_id=? WHERE id='primary'", owner.admin_email, owner.admin_user_id);
    }
  } finally {
    await sql("UPDATE nathan_bootstrap_status SET admin_email=?, admin_user_id=? WHERE id='primary'", owner.admin_email, owner.admin_user_id);
  }
  assert.equal((await audits("review_code_sign_in", "refused_ineligible")).length, before + cases.length);
});

const refresh = (client, token) => mf.dispatchFetch(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": "203.0.113." + (++sequence % 250) },
  body: new URLSearchParams({ grant_type: "refresh_token", client_id: client.client_id, refresh_token: token, resource: RESOURCE }) });

test("a review session authorizes, consents and refreshes only for its own client, and only while its login is active", async () => {
  const email = "sso@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const flow = await begin(parent, PARENT, email, { scope: "openid email offline_access" });
  const { session, tokens } = await tokensFor(flow, await submit(flow, code));
  assert.ok(tokens.refresh_token);
  for (const [client, redirect] of [[driver, DRIVER], [web, WEB]]) {
    const other = authorization(client, redirect);
    const r = await mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + other.params,
      { redirect: "manual", headers: { Accept: "text/html", "Sec-Fetch-Mode": "navigate", Cookie: session } });
    assert.equal(r.status, 403, client.client_id);
    assert.ok(!/[?&]code=/.test(r.headers.get("location") ?? ""), "no authorization code for " + client.client_id);
    const consent = await post("/api/auth/oauth2/consent", { accept: true, oauth_query: other.params.toString() }, session);
    assert.equal(consent.status, 403, client.client_id);
  }
  // The issuing client keeps working while the review login is active.
  const renewed = await refresh(parent, tokens.refresh_token);
  assert.equal(renewed.status, 200, await renewed.clone().text());
  // Revoking or expiring the login stops refresh even before its sessions are cleaned up.
  await sql("UPDATE nathan_review_logins SET revoked_at=unixepoch() WHERE client_id=? AND email=?", parent.client_id, email);
  const refused = await refresh(parent, (await renewed.json()).refresh_token);
  assert.notEqual(refused.status, 200);
  assert.equal((await refused.json()).error, "invalid_grant");
});

test("a review session stops counting when its login expires or its code is re-added, and needs a resource", async () => {
  const email = "lifetime@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const flow = await begin(parent, PARENT, email, { scope: "openid email offline_access" });
  const { session, tokens } = await tokensFor(flow, await submit(flow, code));
  const authorize = async (params, cookie = session) => mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + params,
    { redirect: "manual", headers: { Accept: "text/html", "Sec-Fetch-Mode": "navigate", Cookie: cookie } });
  const noCode = async (r, label) => {
    assert.equal(r.status, 403, label);
    assert.ok(!/[?&]code=/.test(r.headers.get("location") ?? ""), label);
  };
  // Without a resource, the grant would skip the JWT re-check, so it is refused even while active.
  const bare = authorization(parent, PARENT);
  bare.params.delete("resource");
  await noCode(await authorize(bare.params), "no resource");
  // The session-management API is closed to a review session.
  for (const path of ["/list-sessions", "/revoke-other-sessions", "/list-accounts"]) {
    const r = path === "/list-sessions" || path === "/list-accounts"
      ? await mf.dispatchFetch(ISSUER + path, { headers: { Cookie: session } })
      : await post("/api/auth" + path, {}, session);
    assert.equal(r.status, 403, path);
  }
  // A re-added or rotated code makes sessions from the earlier code stop counting.
  const original = (await one("SELECT code_hash FROM nathan_review_logins WHERE client_id=? AND email=?", parent.client_id, email)).code_hash;
  await sql("UPDATE nathan_review_logins SET code_hash=? WHERE client_id=? AND email=?", await reviewCodeHash(parent.client_id, email, newCode()), parent.client_id, email);
  await noCode(await authorize(authorization(parent, PARENT).params), "re-added");
  assert.equal((await (await refresh(parent, tokens.refresh_token)).json()).error, "invalid_grant");
  // An expired login also stops the session, with or without a resource.
  await sql("UPDATE nathan_review_logins SET code_hash=?, expires_at=unixepoch()-1 WHERE client_id=? AND email=?", original, parent.client_id, email);
  await noCode(await authorize(authorization(parent, PARENT).params), "expired");
  await noCode(await authorize(bare.params), "expired, no resource");
  // Scheduled maintenance ends the expired login's sessions and revokes their tokens without operator action.
  const sessionId = (await one("SELECT session_id FROM nathan_email_otp_sessions WHERE method='review_code' AND user_id=(SELECT id FROM \"user\" WHERE email=?)", email)).session_id;
  await (await mf.getWorker()).scheduled({ cron: "0 5 * * *" });
  assert.equal(await one("SELECT 1 FROM session WHERE id=?", sessionId), null);
  assert.equal(await one("SELECT 1 FROM oauthRefreshToken WHERE sessionId=? AND revoked IS NULL", sessionId), null);
});

test("a review session cannot smuggle a resource past authorize, and its grants end with the session", async () => {
  const email = "smuggle@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const flow = await begin(parent, PARENT, email, { scope: "openid email offline_access" });
  const { session, tokens } = await tokensFor(flow, await submit(flow, code));
  // Better Auth reads a POSTed authorization from the form body only; a resource in the URL does not count.
  const smuggled = authorization(parent, PARENT, "openid email offline_access", null);
  const posted = await mf.dispatchFetch(ISSUER + "/oauth2/authorize?resource=" + encodeURIComponent(RESOURCE), { method: "POST", redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "text/html", Origin: ORIGIN, Cookie: session }, body: smuggled.params });
  assert.equal(posted.status, 403);
  assert.ok(!/[?&]code=/.test(posted.headers.get("location") ?? ""));
  // A resource that is not linked to the client does not count either.
  const unlinked = authorization(parent, PARENT, "openid email", "https://unlinked.review.test/api");
  const r = await mf.dispatchFetch(ISSUER + "/oauth2/authorize?" + unlinked.params,
    { redirect: "manual", headers: { Accept: "text/html", "Sec-Fetch-Mode": "navigate", Cookie: session } });
  assert.equal(r.status, 403);
  // Signing out ends the session, and the trigger revokes every token issued under it.
  const sid = (await one("SELECT session_id FROM nathan_email_otp_sessions WHERE method='review_code' AND user_id=(SELECT id FROM \"user\" WHERE email=?)", email)).session_id;
  assert.ok((await post("/api/auth/sign-out", {}, session)).status < 400);
  assert.equal(await one("SELECT 1 FROM oauthRefreshToken WHERE sessionId=? AND revoked IS NULL", sid), null);
  assert.notEqual((await refresh(parent, tokens.refresh_token)).status, 200);
});

test("a review code only completes an authorization that names a resource linked to its client", async () => {
  const email = "resourceless@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const before = (await audits("review_code_sign_in", "refused_resource")).length;
  // Started without a resource, the flow would mint opaque tokens that never pass accessTokenClaims.
  const flow = await begin(parent, PARENT, email, { resource: null });
  await refusedLike(await submit(flow, code));
  assert.equal((await audits("review_code_sign_in", "refused_resource")).length, before + 1);
  assert.equal(await one("SELECT 1 FROM nathan_email_otp_sessions WHERE user_id=(SELECT id FROM \"user\" WHERE email=?)", email), null);
  // The emailed code still completes the same flow; only the review code needs a resource.
  const fresh = await begin(parent, PARENT, email, { resource: null });
  const done = await submit(fresh, fresh.emailed);
  assert.equal(done.status, 200, await done.clone().text());
});

test("a review session cannot manage credentials, and an account with a passkey is not eligible", async () => {
  const email = "creds@review.test", code = newCode();
  const subject = await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const flow = await begin(parent, PARENT, email);
  const { session } = await tokensFor(flow, await submit(flow, code));
  assert.equal((await mf.dispatchFetch(ISSUER + "/passkey/generate-register-options", { headers: { Cookie: session } })).status, 403);
  assert.equal((await post("/api/auth/two-factor/enable", { method: "totp" }, session)).status, 403);
  assert.equal(await one("SELECT 1 FROM twoFactor WHERE userId=?", subject), null);
  assert.equal(await one("SELECT 1 FROM passkey WHERE userId=?", subject), null);

  const keyed = "passkey@review.test", keyedCode = newCode();
  const keyedId = await reviewer(keyed);
  await reviewLogin(parent.client_id, keyed, keyedCode);
  await sql('INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES (?,?,?,?,0,\'singleDevice\',0)', "pk-" + keyedId, "key", keyedId, "cred-" + keyedId);
  const keyedFlow = await begin(parent, PARENT, keyed);
  await refusedLike(await submit(keyedFlow, keyedCode));
  assert.equal(await one("SELECT 1 FROM nathan_email_otp_sessions WHERE user_id=?", keyedId), null);
});

test("expired and revoked review logins are refused", async () => {
  for (const [email, options] of [["expired@review.test", { expires: "-1" }], ["revoked@review.test", { revoked: 1 }]]) {
    const code = newCode();
    await reviewer(email);
    await reviewLogin(parent.client_id, email, code, options);
    const flow = await begin(parent, PARENT, email);
    await refusedLike(await submit(flow, code));
  }
  assert.ok((await audits("review_code_sign_in", "refused_inactive")).length >= 2);
});

test("review codes share the emailed code's per-flow and per-address attempt limits", async () => {
  const email = "limited@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const flow = await begin(parent, PARENT, email);
  for (let i = 0; i < 5; i++) await refusedLike(await submit(flow, i % 2 ? newCode() : "00000" + i));
  // The correct code no longer helps once the flow's attempts are spent.
  await refusedLike(await submit(flow, code));
  // A new flow for the same address is still under the per-address verification limit (5 per 10 minutes).
  const next = await begin(parent, PARENT, email);
  await refusedLike(await submit(next, code));
  assert.equal((await one("SELECT use_count FROM nathan_review_logins WHERE email=?", email)).use_count, 0);
});

test("malformed codes and a TOTP-shaped review code are refused before any lookup", async () => {
  const email = "shape@review.test", code = newCode();
  await reviewer(email);
  await reviewLogin(parent.client_id, email, code);
  const flow = await begin(parent, PARENT, email);
  for (const value of [code + "A", code.slice(1), " " + code]) await refusedLike(await submit(flow, value));
  await refusedLike(await post("/sign-in/email/verify", { flowId: flow.flowId, totp: code }, flow.browser));
});

test("the hosted code field lets a reviewer type a 43-character review code", async () => {
  const html = await (await mf.dispatchFetch(ORIGIN + "/sign-in/email")).text();
  const input = html.match(/<input[^>]*id="email-code"[^>]*>/)?.[0] ?? "";
  assert.ok(input, "code input is rendered");
  assert.match(input, /maxlength="43"/i);
  assert.match(input, /pattern="\[0-9\]\{6\}\|\[A-Za-z0-9_\\-\]\{43\}"/);
  // iOS would otherwise capitalize or correct a typed code.
  assert.match(input, /autocapitalize="off"/i);
  assert.match(input, /autocorrect="off"/i);
  assert.match(input, /spellcheck="false"/i);
  // The numeric keypad can't enter letters, so the page offers a full keyboard for review codes.
  assert.match(html, /id="review-code-toggle"[^>]*type="button"|type="button"[^>]*id="review-code-toggle"/);
  // The page pattern must compile under the v flag browsers use for pattern attributes.
  new RegExp("^(?:[0-9]{6}|[A-Za-z0-9_\\-]{43})$", "v");
});
