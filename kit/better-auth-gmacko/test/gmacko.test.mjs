/**
 * The "Sign in with gmacko" block against a real Better Auth instance (memory adapter) and a stub
 * Nathan child. test/run-matrix.mjs runs this file once per Better Auth version.
 */
import nodeTest, { after } from "node:test";
import assert from "node:assert/strict";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { assertSupportedBetterAuth, detectBetterAuthLine, gmackoAccountId, gmackoDirectory, GmackoDirectoryError, gmackoRolesFromAccessToken,
  gmackoSignIn, resolveGmackoConfig, withGmacko } from "../gmacko.ts";
import { startIssuer } from "./stub-issuer.mjs";

const BASE = "http://localhost:3000";
const EXPECTED_LINE = process.env.GMACKO_EXPECTED_LINE;
// A preview the kit refuses runs only the refusal test below.
const test = EXPECTED_LINE === "unsupported" ? (name, fn) => nodeTest(name, { skip: "unsupported Better Auth build" }, fn) : nodeTest;

nodeTest("the kit refuses to start on a 1.7 preview without nonce binding", { skip: EXPECTED_LINE !== "unsupported" && "supported build" }, () => {
  assert.throws(() => gmackoSignIn({ issuer: "https://id.fab.forgegraf.com/api/auth", clientId: "a", clientSecret: "b" }), /1\.7 preview without nonce binding|pin both to the same version/);
});

nodeTest("version gate: 1.5, 1.6 and 1.7.2+ pass; 1.7 previews do not", () => {
  for (const version of ["1.7.2", "1.7.14", "1.7.26", "1.8.0"]) assert.doesNotThrow(() => assertSupportedBetterAuth("modern", version), version);
  for (const version of ["1.7.0-beta.2", "1.7.0", "1.7.1", "1.7.2-beta.1", "nonsense"]) assert.throws(() => assertSupportedBetterAuth("modern", version), undefined, version);
  assert.doesNotThrow(() => assertSupportedBetterAuth("legacy", "1.5.5"));
});
const closers = [];
after(() => Promise.all(closers.map(close => close())));

async function setup({ issuerOptions, appOptions = {} } = {}) {
  const stub = await startIssuer(issuerOptions);
  closers.push(stub.close);
  const db = { user: [], account: [], session: [], verification: [] };
  const refusals = [];
  const resource = issuerOptions?.resource;
  const kit = gmackoSignIn({ issuer: stub.issuer, clientId: stub.clientId, clientSecret: stub.clientSecret, ...(resource ? { resource } : {}) },
    { onRefuse: r => refusals.push(r) });
  const auth = betterAuth(withGmacko({
    baseURL: BASE, secret: "kit-test-secret-".padEnd(48, "x"), database: memoryAdapter(db), emailAndPassword: { enabled: true },
    logger: { disabled: true }, ...appOptions, plugins: [genericOAuth({ config: [kit.provider] })]
  }, kit));
  return { stub, db, auth, kit, refusals };
}

const cookieHeader = jar => [...jar].map(([k, v]) => k + "=" + v).join("; ");
function absorb(jar, response) {
  for (const line of response.headers.getSetCookie?.() ?? []) {
    const [pair] = line.split(";");
    const at = pair.indexOf("=");
    const name = pair.slice(0, at), value = pair.slice(at + 1);
    if (/max-age=0/i.test(line) || value === "") jar.delete(name); else jar.set(name, value);
  }
}

/** Starts a redirect sign-in exactly as the app's button does. */
async function start(t, jar = new Map()) {
  const legacy = t.kit.line === "legacy";
  const response = await t.auth.handler(new Request(BASE + "/api/auth" + (legacy ? "/sign-in/oauth2" : "/sign-in/social"), {
    method: "POST", headers: { "content-type": "application/json", origin: BASE, cookie: cookieHeader(jar) },
    body: JSON.stringify(legacy ? { providerId: "nathan", callbackURL: "/done", errorCallbackURL: "/failed" }
      : { provider: "nathan", callbackURL: "/done", errorCallbackURL: "/failed" })
  }));
  absorb(jar, response);
  const body = await response.json();
  return { status: response.status, url: body.url, jar };
}

/** Full redirect round trip. Returns where the browser lands and whose session it holds. */
async function signIn(t, claims, { jar = new Map(), audience, tamper } = {}) {
  const begun = await start(t, jar);
  assert.equal(begun.status, 200, JSON.stringify(begun));
  const authorize = new URL(begun.url);
  const code = t.stub.issueCode(begun.url, claims, { audience });
  const params = new URLSearchParams({ code, state: authorize.searchParams.get("state") });
  tamper?.(jar);
  const response = await t.auth.handler(new Request(BASE + "/api/auth" + t.kit.callbackPath + "?" + params, { headers: { cookie: cookieHeader(jar) } }));
  absorb(jar, response);
  const location = response.headers.get("location") ?? "";
  const session = await t.auth.api.getSession({ headers: new Headers({ cookie: cookieHeader(jar) }) }).catch(() => null);
  return { status: response.status, location, userId: session?.user?.id ?? null, authorize };
}

const signedIn = result => result.location.endsWith("/done") && result.userId;
const verifiedClaims = (sub, email) => ({ sub, email, email_verified: true, name: "Pat Example" });

async function localUser(t, email, verified) {
  const created = await t.auth.api.signUpEmail({ body: { email, password: "correct horse battery staple", name: "Local" } });
  const row = t.db.user.find(u => u.email === email);
  row.emailVerified = verified;
  t.db.session.length = 0;
  return created.user.id;
}

test("the kit detects this Better Auth line and uses its exact callback", async () => {
  const t = await setup();
  if (EXPECTED_LINE) assert.equal(detectBetterAuthLine(), EXPECTED_LINE);
  assert.equal(t.kit.callbackPath, t.kit.line === "legacy" ? "/oauth2/callback/nathan" : "/callback/nathan");
});

test("a new user signs in with discovery, PKCE S256, a nonce, the exact redirect URI and an issuer#sub account", async () => {
  const t = await setup();
  const result = await signIn(t, verifiedClaims("sub-1", "New@Example.test"));
  assert.ok(signedIn(result), JSON.stringify({ ...result, refusals: t.refusals }));
  const a = result.authorize.searchParams;
  assert.equal(a.get("client_id"), t.stub.clientId);
  assert.equal(a.get("redirect_uri"), BASE + "/api/auth" + t.kit.callbackPath);
  assert.equal(a.get("code_challenge_method"), "S256");
  assert.match(a.get("nonce") ?? "", /^.{16,}$/);
  assert.deepEqual(a.get("scope").split(" ").sort(), ["email", "openid", "profile"]);
  assert.equal(t.stub.tokenRequests.at(-1).get("redirect_uri"), BASE + "/api/auth" + t.kit.callbackPath);
  const account = t.db.account.find(x => x.providerId === "nathan");
  assert.equal(account.accountId, gmackoAccountId(t.stub.issuer, "sub-1"));
  const user = t.db.user.find(u => u.id === result.userId);
  assert.equal(user.email, "new@example.test");
  assert.equal(user.emailVerified, true);
});

test("an email Nathan did not verify is refused, including the string \"true\"", async () => {
  for (const email_verified of [false, "true", undefined]) {
    const t = await setup();
    const result = await signIn(t, { sub: "sub-u", email: "u@example.test", email_verified });
    assert.equal(result.userId, null, String(email_verified));
    assert.equal(t.db.user.length, 0);
    assert.ok(t.refusals.includes("gmacko_email_not_verified"));
  }
});

test("a verified local user links once, then resolves by subject after a gmacko email change", async () => {
  const t = await setup();
  const local = await localUser(t, "pat@example.test", true);
  const first = await signIn(t, verifiedClaims("sub-pat", "pat@example.test"));
  assert.equal(first.userId, local, JSON.stringify({ ...first, refusals: t.refusals }));
  const again = await signIn(t, verifiedClaims("sub-pat", "pat.new@example.test"));
  assert.equal(again.userId, local);
  assert.equal(t.db.user.find(u => u.id === local).email, "pat@example.test", "a gmacko email change never rewrites the local email");
  assert.equal(t.db.account.filter(a => a.providerId === "nathan").length, 1);
});

test("a local user whose own email is unverified is never linked (no pre-registration takeover)", async () => {
  // The second case turns off 1.7's own requireLocalEmailVerified, so the kit's guard must refuse.
  for (const appOptions of [{}, { account: { accountLinking: { requireLocalEmailVerified: false } } }]) {
    const t = await setup({ appOptions });
    const local = await localUser(t, "victim@example.test", false);
    const result = await signIn(t, verifiedClaims("sub-v", "victim@example.test"));
    assert.notEqual(result.userId, local, JSON.stringify(appOptions));
    assert.equal(result.userId, null);
    assert.equal(t.db.account.filter(a => a.providerId === "nathan").length, 0);
    assert.equal(t.db.user.find(u => u.id === local).emailVerified, false);
  }
});

test("a second subject from the same issuer cannot attach to a linked user", async () => {
  const t = await setup();
  const local = await localUser(t, "one@example.test", true);
  assert.equal((await signIn(t, verifiedClaims("sub-a", "one@example.test"))).userId, local);
  const intruder = await signIn(t, verifiedClaims("sub-b", "one@example.test"));
  assert.equal(intruder.userId, null);
  assert.deepEqual(t.db.account.filter(a => a.providerId === "nathan").map(a => a.accountId), [gmackoAccountId(t.stub.issuer, "sub-a")]);
});

test("ID tokens with a wrong nonce, issuer or audience, or none at all, are refused", async () => {
  const cases = [
    [{ nonce: "n".repeat(40) }, {}],
    [{ nonce: null }, {}],
    [{ iss: "http://127.0.0.1:9/api/auth" }, {}],
    [{}, { audience: "someone-else" }],
    [{ omitIdToken: true }, {}]
  ];
  for (const [extra, options] of cases) {
    const t = await setup();
    const result = await signIn(t, { ...verifiedClaims("sub-x", "x@example.test"), ...extra }, options);
    assert.equal(result.userId, null, JSON.stringify(extra) + JSON.stringify(options));
    assert.equal(t.db.user.length, 0, JSON.stringify(extra));
  }
});

test("UserInfo for another subject is refused", async () => {
  const t = await setup();
  const result = await signIn(t, { ...verifiedClaims("sub-real", "real@example.test"), userinfoSub: "sub-other" });
  assert.equal(result.userId, null);
  assert.equal(t.db.user.length, 0);
  assert.ok(t.refusals.includes("gmacko_userinfo_subject_mismatch"));
});

test("the client secret only ever goes to the issuer's own token endpoint", async () => {
  const t = await setup({ issuerOptions: { discoveryOverrides: { token_endpoint: "https://attacker.example/token" } } });
  const begun = await start(t);
  assert.equal(begun.status, 200);
  {
    assert.equal(new URL(begun.url).origin, new URL(t.stub.issuer).origin, "authorization stays on the issuer");
    const code = t.stub.issueCode(begun.url, verifiedClaims("sub-s", "s@example.test"));
    const state = new URL(begun.url).searchParams.get("state");
    await t.auth.handler(new Request(BASE + "/api/auth" + t.kit.callbackPath + "?" + new URLSearchParams({ code, state }),
      { headers: { cookie: cookieHeader(begun.jar) } }));
    assert.equal(t.stub.tokenRequests.length, 1, "the token request reached the stub, not the advertised endpoint");
  }
  assert.equal(t.db.user.length, 0, "and the mismatching discovery still refuses the sign-in");
});

test("the nonce is bound to the browser that started the sign-in", async t0 => {
  const t = await setup();
  // 1.7 keeps the nonce in its own state record; a wrong nonce is covered above on every line.
  if (t.kit.line !== "legacy") return t0.skip("1.7 binds the nonce in Better Auth's state");
  const result = await signIn(t, verifiedClaims("sub-n", "n@example.test"), {
    tamper: jar => { for (const name of jar.keys()) if (name.includes("gmacko_oidc_nonce")) jar.set(name, "f".repeat(64)); }
  });
  assert.equal(result.userId, null);
  if (t.kit.line === "legacy") assert.ok(t.refusals.includes("gmacko_nonce_mismatch"));
});

test("discovery that names another issuer or other endpoints, or only symmetric algorithms, signs nobody in", async () => {
  for (const issuerOptions of [{ advertisedIssuer: "https://elsewhere.example/api/auth" },
    { discoveryOverrides: { jwks_uri: "http://localhost:9/jwks" } }, { discoveryOverrides: { token_endpoint: "https://attacker.example/token" } },
    { discoveryOverrides: { id_token_signing_alg_values_supported: ["HS256"] } }]) {
    const t = await setup({ issuerOptions });
    const begun = await start(t);
    assert.equal(begun.status, 200, "the sign-in starts; the refusal must come at the callback");
    {
      const code = t.stub.issueCode(begun.url, verifiedClaims("sub-d", "d@example.test"));
      const state = new URL(begun.url).searchParams.get("state");
      const response = await t.auth.handler(new Request(BASE + "/api/auth" + t.kit.callbackPath + "?" + new URLSearchParams({ code, state }),
        { headers: { cookie: cookieHeader(begun.jar) } }));
      assert.doesNotMatch(response.headers.get("location") ?? "", /\/done$/);
    }
    assert.equal(t.db.user.length, 0, JSON.stringify(issuerOptions));
  }
});

test("posted gmacko ID tokens are refused on /sign-in/social and /link-social", async () => {
  const t = await setup();
  const token = await t.stub.mintIdToken(verifiedClaims("sub-p", "p@example.test"));
  for (const path of ["/sign-in/social", "/link-social"]) {
    const response = await t.auth.handler(new Request(BASE + "/api/auth" + path, { method: "POST",
      headers: { "content-type": "application/json", origin: BASE }, body: JSON.stringify({ provider: "nathan", idToken: { token } }) }));
    assert.equal(response.status, 400, path);
    assert.equal((await response.json()).code, "GMACKO_ID_TOKEN_NOT_ACCEPTED");
  }
  assert.equal(t.db.user.length, 0);
});

test("withGmacko keeps the app's own hooks and trusted providers", async () => {
  const seen = [];
  const t = await setup({ appOptions: {
    account: { accountLinking: { trustedProviders: ["github"] } },
    databaseHooks: { user: { create: { after: async user => { seen.push("user:" + user.email); } } },
      account: { create: { before: async account => { seen.push("account:" + account.providerId); } } } }
  } });
  assert.ok(signedIn(await signIn(t, verifiedClaims("sub-h", "h@example.test"))));
  assert.deepEqual(seen.sort(), ["account:nathan", "user:h@example.test"]);
  assert.deepEqual(t.auth.options.account.accountLinking.trustedProviders, ["github", "nathan"]);
});

test("configuration is all or nothing and https-only outside loopback", () => {
  assert.equal(resolveGmackoConfig({}), undefined);
  assert.throws(() => resolveGmackoConfig({ issuer: "https://id.fab.forgegraf.com/api/auth" }), /Missing: NATHAN_CLIENT_ID, NATHAN_CLIENT_SECRET/);
  assert.throws(() => resolveGmackoConfig({ issuer: "http://id.fab.forgegraf.com/api/auth", clientId: "a", clientSecret: "b" }), /https/);
  assert.throws(() => resolveGmackoConfig({ issuer: "https://id.fab.forgegraf.com/api/auth?x=1", clientId: "a", clientSecret: "b" }), /query/);
  assert.equal(resolveGmackoConfig({ issuer: " https://id.fab.forgegraf.com/api/auth/ ", clientId: " a ", clientSecret: "b" }).issuer,
    "https://id.fab.forgegraf.com/api/auth");
});

const RESOURCE = "https://fab.example.test/api";

test("with the app's bound resource, sign-in carries it and the access token yields this app's roles", async () => {
  const t = await setup({ issuerOptions: { resource: RESOURCE, roles: ["editor", "viewer"] } });
  const result = await signIn(t, verifiedClaims("sub-r", "r@example.test"));
  assert.ok(signedIn(result), JSON.stringify({ ...result, refusals: t.refusals }));
  assert.equal(result.authorize.searchParams.get("resource"), RESOURCE);
  assert.equal(t.stub.tokenRequests.at(-1).get("resource"), RESOURCE);
  const account = t.db.account.find(a => a.providerId === "nathan");
  const roles = await gmackoRolesFromAccessToken(account.accessToken, { issuer: t.stub.issuer, resource: RESOURCE, subject: account.accountId });
  assert.deepEqual(roles.roles, ["editor", "viewer"]);
  assert.equal(roles.sub, "sub-r");
  await assert.rejects(gmackoRolesFromAccessToken(account.accessToken, { issuer: t.stub.issuer, resource: "https://other.example.test/api" }));
  await assert.rejects(gmackoRolesFromAccessToken(account.accessToken, { issuer: t.stub.issuer, resource: RESOURCE, subject: gmackoAccountId(t.stub.issuer, "sub-x") }));
  await assert.rejects(gmackoRolesFromAccessToken(account.idToken, { issuer: t.stub.issuer, resource: RESOURCE }), undefined, "an ID token is not an access token");
});

test("the directory returns only this app's roles, denies unknown subjects and fails closed", async () => {
  const directory = { clientId: "dir-client", clientSecret: "dir-secret-0123456789", principals: {} };
  const t = await setup({ issuerOptions: { directory } });
  const subject = gmackoAccountId(t.stub.issuer, "u1");
  directory.principals[subject] = { applications: {
    fab: { enabled: true, allowed: true, reason: "granted", roles: ["editor"], permissions: ["jobs:read", "jobs:write"] },
    billing: { enabled: true, allowed: true, reason: "granted", roles: ["admin"], permissions: ["invoices:write"] } } };
  const dir = gmackoDirectory({ issuer: t.stub.issuer, clientId: directory.clientId, clientSecret: directory.clientSecret, applicationId: "fab" });
  const access = await dir.access(subject);
  assert.deepEqual([access.allowed, access.roles, access.permissions], [true, ["editor"], ["jobs:read", "jobs:write"]]);
  const none = gmackoDirectory({ issuer: t.stub.issuer, clientId: directory.clientId, clientSecret: directory.clientSecret, applicationId: "creator" });
  assert.deepEqual([(await none.access(subject)).allowed, (await none.access(subject)).roles], [false, []]);
  const unknown = await dir.access(gmackoAccountId(t.stub.issuer, "nobody"));
  assert.deepEqual([unknown.allowed, unknown.reason], [false, "unknown_subject"]);
  await assert.rejects(dir.access("https://elsewhere.example/api/auth#u1"), GmackoDirectoryError);
  const wrong = gmackoDirectory({ issuer: t.stub.issuer, clientId: directory.clientId, clientSecret: "wrong-secret-000000", applicationId: "fab" });
  await assert.rejects(wrong.access(subject), GmackoDirectoryError);
  directory.fail = true;
  await assert.rejects(dir.access(subject), GmackoDirectoryError);
});

test("NATHAN_RESOURCE must be an exact https audience", () => {
  const base = { issuer: "https://id.gmac.io/api/auth", clientId: "a", clientSecret: "b" };
  assert.equal(resolveGmackoConfig({ ...base, resource: "https://fab.forgegraf.com/api" }).resource, "https://fab.forgegraf.com/api");
  assert.equal(resolveGmackoConfig(base).resource, undefined);
  for (const resource of ["http://fab.forgegraf.com/api", "https://fab.forgegraf.com/api?x=1", "https://fab.forgegraf.com/a%20b", "https://*.forgegraf.com/api"])
    assert.throws(() => resolveGmackoConfig({ ...base, resource }), /NATHAN_RESOURCE/, resource);
});
