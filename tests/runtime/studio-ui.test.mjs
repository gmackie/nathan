/**
 * NATH-39: Identity Studio as a Kumo SPA in the built identity Worker. The shell is server-rendered
 * with renderPage (one island, SRI, nonce'd scripts, no style=), only verified administrators who
 * pass mayAdminister get it, and the SPA's API (/studio/api/v1) and the raw admin boundary behave
 * as before.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import "../fixtures/ts-modules.mjs";
import { authWorker, randomKey, enrollAdmin, insertSession, studioShell, studioPost, cookiesOf } from "./helpers.mjs";
import { softwarePasskey } from "./passkey-authenticator.mjs";

const HOST = "login.example.test";
const ORIGIN = "https://" + HOST;
const SECRET = randomKey() + randomKey();
let mf, db, admin, member, unstepped;
after(() => mf?.dispose());

const fetcher = { fetch: (url, init) => mf.dispatchFetch(url, init) };
const get = (path, cookie) => mf.dispatchFetch(ORIGIN + path, { headers: cookie ? { Cookie: cookie } : {}, redirect: "manual" });

before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, SECRET);
  const now = new Date().toISOString();
  await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'u-alice\',\'Alice\',\'alice@example.test\',1,?,?,\'user\')').bind(now, now).run();
  member = await insertSession(db, SECRET, "u-alice");
  unstepped = await insertSession(db, SECRET, "admin-1");
});

test("the Studio shell renders under renderPage with one SRI-pinned island and no style= attributes", async () => {
  const response = await get("/studio", admin.cookie);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("cache-control"), "private, no-store, no-transform");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.match(response.headers.get("content-security-policy"), /^default-src 'none'; connect-src 'self'; img-src 'none'; style-src 'self' 'nonce-[^']+'; script-src 'self' 'nonce-[^']+'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'$/);
  const { html, code } = await studioShell(fetcher, ORIGIN, response);
  assert.match(html, /<title>People &amp; identity · Nathan<\/title>/);
  const props = JSON.parse(/data-nathan-island="studio"[^>]*data-props="([^"]+)"/.exec(html)[1].replaceAll("&quot;", '"'));
  assert.deepEqual(props, { email: "admin@example.test", issuerOrigin: ORIGIN });

  // Server-rendered on Home, with the seven areas as real links.
  for (const area of ["home", "people", "applications", "mcp", "sign-in", "activity", "settings"]) assert.ok(html.includes('href="#/' + area + '"'), area);

  for (const heading of ["Needs attention", "Start here"]) assert.ok(html.includes(heading), heading);

  // Every page of every area is in the bundle. One block per area: a change that rebuilds an area edits its own block.
  for (const [area, titles] of Object.entries(BUNDLE_TITLES)) for (const title of titles) assert.ok(code.includes(title), area + ": " + title);
  assert.doesNotMatch(code, /\/studio\/api\/(?!v1)[a-z]/, "the SPA uses only the v1 API");
});

const BUNDLE_TITLES = {
  home: ["Needs attention", "Start here", "Your administrator setup"],
  people: ["Account admission and invitations", "Reporting roots", "Create a group", "Account status", "Connected apps", "Effective access"],
  applications: ["Register OAuth client", "Roles and access", "Application settings", "Hosted sign-in branding", "Access tokens", "SAML applications"],
  mcp: ["Remote MCP servers", "MCP workspace"],
  "sign-in": ["Sign-in methods", "Enterprise connections", "SCIM directory connections", "Lifecycle settings", "Directory sources", "Registered hostnames"],
  activity: ["Audit log", "Target prefix", "Export CSV", "Export JSON"],
  settings: ["Administrators and recovery", "Add an administrator", "Authentication and MFA policy", "Level ladder", "Fleet enrollment", "Parent connection"]
};

test("Studio stays admin-only: anonymous and non-admins get 403, an unstepped admin is sent to setup", async () => {
  assert.equal((await get("/studio")).status, 403);
  assert.equal((await get("/studio", member.cookie)).status, 403);
  const unsteppedPage = await get("/studio", unstepped.cookie);
  assert.equal(unsteppedPage.status, 302);
  assert.equal(unsteppedPage.headers.get("location"), ORIGIN + "/security?setup=admin");
});

test("the SPA's reads work for the administrator, and the raw Better Auth admin API stays 404", async () => {
  const bootstrap = await get("/studio/api/v1/bootstrap", admin.cookie);
  assert.equal(bootstrap.status, 200);
  const body = await bootstrap.json();
  assert.equal(body.ok, true);
  assert.equal(body.data.isInitialAdmin, true);
  assert.equal(body.data.ready, true);
  assert.equal((await get("/studio/api/v1/bootstrap", member.cookie)).status, 403);
  assert.equal((await get("/studio/api/v1/bootstrap", unstepped.cookie)).status, 403);
  for (const path of ["/api/auth/admin/list-users", "/api/auth/admin/create-user"])
    assert.equal((await mf.dispatchFetch(ORIGIN + path, { method: "POST", headers: { Cookie: admin.cookie, Origin: ORIGIN, "Content-Type": "application/json" }, body: "{}" })).status, 404, path);
});

test("Studio writes still need a same-origin JSON request", async () => {
  const cross = await mf.dispatchFetch(ORIGIN + "/studio/api/v1/admins/grant", { method: "POST", body: JSON.stringify({ email: "x@example.test", confirm: "x" }),
    headers: { Cookie: admin.cookie, Origin: "https://evil.example", "Content-Type": "application/json" } });
  assert.equal(cross.status, 403);
  assert.equal((await cross.json()).error.code, "cross_origin");
  const form = await mf.dispatchFetch(ORIGIN + "/studio/api/v1/admins/grant", { method: "POST", body: "email=x",
    headers: { Cookie: admin.cookie, Origin: ORIGIN, "Content-Type": "application/x-www-form-urlencoded" } });
  assert.equal(form.status, 415);
  // A same-origin JSON write reaches the service, which demands the exact confirmation.
  const refused = await studioPost(fetcher, ORIGIN, "/studio/api/v1/admins/grant", { email: "alice@example.test", confirm: "yes" }, admin.cookie);
  assert.equal(refused.status, 409);
});

test("a write with a stale step-up completes in place: Studio's client verifies with a passkey and repeats the call once", async () => {
  // The Studio client and the passkey ceremony are the modules the island runs. Only the browser is stood in for:
  // fetch carries a cookie jar and the same-origin headers, and a software authenticator answers WebAuthn.
  const api = await import("../../src/ui/pages/studio/api.ts");
  const { passkeyStepUp } = await import("../../src/ui/pages/security/security-client.ts");
  const passkey = softwarePasskey();
  await db.prepare('UPDATE "passkey" SET "publicKey"=?, "credentialID"=? WHERE "userId"=?').bind(passkey.publicKey, passkey.credentialId, "admin-1").run();
  // An administrator session whose passkey verification is an hour old.
  const stale = await insertSession(db, SECRET, "admin-1");
  await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) VALUES (?,?,'passkey',unixepoch()-3600)").bind(stale.id, "admin-1").run();

  const jar = new Map([stale.cookie.split(/=(.*)/s).slice(0, 2)]);
  const calls = [];
  const browser = { fetch: globalThis.fetch, window: globalThis.window, credentials: Object.getOwnPropertyDescriptor(globalThis.navigator, "credentials") };
  globalThis.fetch = async (path, init = {}) => {
    const method = init.method ?? "GET";
    calls.push(method + " " + path);
    const headers = { ...(init.headers ?? {}), Cookie: [...jar].map(([name, value]) => name + "=" + value).join("; ") };

    if (method !== "GET") Object.assign(headers, { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" });
    const response = await mf.dispatchFetch(ORIGIN + path, { method, headers, body: init.body, redirect: "manual" });

    for (const [name, cookie] of Object.entries(cookiesOf(response))) { if (cookie.value) jar.set(name, cookie.value); else jar.delete(name); }

    return response;
  };

  globalThis.window = { PublicKeyCredential: class {} };
  Object.defineProperty(globalThis.navigator, "credentials", { configurable: true, value: { async get({ publicKey }) {
    const assertion = passkey.assert(Buffer.from(publicKey.challenge).toString("base64url"), ORIGIN, publicKey.rpId ?? HOST, "admin-1");
    const bytes = value => Buffer.from(value, "base64url");

    return { id: assertion.id, rawId: bytes(assertion.rawId), type: "public-key", getClientExtensionResults: () => ({}),
      response: Object.fromEntries(Object.entries(assertion.response).map(([name, value]) => [name, bytes(value)])) };
  } } });
  const invite = email => api.apiPost("/admission", { op: "invite", email, days: 7 });
  let remove = () => {};

  try {
    // Without the step-up dialog the refusal is what the page shows, as before.
    await assert.rejects(invite("first@example.test"), error => error instanceof api.ApiError && error.code === "step_up_required" && error.status === 403);
    assert.deepEqual(calls, ["POST /studio/api/v1/admission"]);

    // With it: one question, the real passkey ceremony, and the same write goes through.
    const asked = [];
    remove = api.setStepUpHandler(async request => {
      asked.push(request); await passkeyStepUp();

      return true;
    });
    calls.length = 0;
    await invite("second@example.test");
    assert.deepEqual(asked, [{ write: true }], "asked once");
    assert.deepEqual(calls, ["POST /studio/api/v1/admission", "GET /api/auth/passkey/generate-authenticate-options",
      "POST /api/auth/passkey/verify-authentication", "POST /studio/api/v1/admission"], "verify, then repeat the call once; nothing else is requested");
    assert.ok(calls.every(call => !call.includes("/security")), "the administrator never leaves Studio");

    // The verification lasts: the next write and read need no question.
    calls.length = 0;
    await invite("third@example.test");
    const view = await api.apiGet("/admission");
    assert.equal(asked.length, 1);
    assert.deepEqual(calls, ["POST /studio/api/v1/admission", "GET /studio/api/v1/admission"]);
    assert.deepEqual(view.invitations.map(i => i.email).sort(), ["second@example.test", "third@example.test"], "the refused write was never applied; the repeated one was, once");
  } finally {
    remove();
    globalThis.fetch = browser.fetch;

    if (browser.window === undefined) delete globalThis.window; else globalThis.window = browser.window;

    if (browser.credentials) Object.defineProperty(globalThis.navigator, "credentials", browser.credentials); else delete globalThis.navigator.credentials;
  }

  // The server recorded both writes and the verification; the refused attempt changed nothing.
  const invitations = await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action LIKE '%invit%' AND outcome='succeeded'").first();
  assert.ok(invitations.n >= 2, "each applied invitation is audited");
  assert.ok(await db.prepare("SELECT 1 FROM nathan_admin_assurance WHERE user_id='admin-1' AND method='passkey' AND verified_at>unixepoch()-60 AND session_id<>?").bind(stale.id).first()
    || await db.prepare("SELECT 1 FROM nathan_admin_assurance WHERE session_id=? AND verified_at>unixepoch()-60").bind(stale.id).first(),
  "the passkey verification is recorded by the Worker's own hook");
});
