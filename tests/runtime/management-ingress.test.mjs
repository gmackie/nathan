import assert from "node:assert/strict";
import test, { after, before } from "node:test";
import { SignJWT, generateKeyPair, exportJWK } from "jose";
import { authWorker, bundle, enrollAdmin, randomKey, start } from "./helpers.mjs";
import { makeCertificate } from "../fixtures/x509.mjs";
import { authnRequestId, idpMetadata, samlResponse } from "../fixtures/saml-idp.mjs";
import { attributeMapping } from "../../src/auth/saml-policy.mjs";
import { passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";

const host = "id.management.test";
const origin = "https://" + host;
const team = "team.cloudflareaccess.com";
const audience = "a".repeat(64);
const secret = randomKey();
const vars = { NATHAN_APP_ORIGIN: "https://management.test", NATHAN_APP_ID: "customer", NATHAN_ACCESS_TEAM_DOMAIN: team, NATHAN_ACCESS_AUD: audience, BETTER_AUTH_SECRET: secret };
const { publicKey, privateKey } = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(publicKey), kid: "test-key", alg: "RS256", use: "sig" };
const accessJwt = (overrides = {}) => new SignJWT({
  iss: "https://" + team, aud: [audience], sub: "owner", email: "admin@example.test", type: "app",
  exp: Math.floor(Date.now() / 1000) + 300, ...overrides
}).setProtectedHeader({ alg: "RS256", kid: jwk.kid }).sign(privateKey);
const ownerJwt = await accessJwt();
const assertion = token => ({ "Cf-Access-Jwt-Assertion": token });
let mf, admin, db, passkey;
async function operator(db, id, email) {
  const now = new Date().toISOString();
  await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES (?,?,?,1,?,?,?)')
    .bind(id, "Operator", email, now, now, "admin").run();
}
before(async () => {
  mf = await authWorker(host, vars, { outboundService(request) {
    assert.equal(request.url, "https://" + team + "/cdn-cgi/access/certs");
    return Response.json({ keys: [jwk] });
  } });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, secret);
  passkey = softwarePasskey();
  await db.prepare('UPDATE passkey SET publicKey=?, credentialID=? WHERE userId=?')
    .bind(passkey.publicKey, passkey.credentialId, "admin-1").run();
  await operator(db, "peer", "peer@example.test");
  await db.prepare("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('peer','peer@example.test','admin-1')").run();
});
after(() => mf?.dispose());

test("standalone management checks Access before serving any route, including assets and health", async () => {
  for (const path of ["/healthz", "/__nathan/ui/missing.css", "/sign-in", "/studio", "/api/auth/get-session"]) {
    assert.equal((await mf.dispatchFetch(origin + path)).status, 403, path);
  }
  const verified = await mf.dispatchFetch(origin + "/healthz", { headers: assertion(ownerJwt) });
  assert.equal(verified.status, 200);
  assert.equal((await verified.json()).system, "nathan");
  for (const other of [vars.NATHAN_APP_ORIGIN, "https://management-preview.example.test"]) {
    assert.equal((await mf.dispatchFetch(other + "/healthz", { headers: assertion(ownerJwt) })).status, 421);
  }
  for (const claims of [{ iss: "https://other.cloudflareaccess.com" }, { aud: "other-application" }, { exp: 10 },
    { exp: undefined }, { sub: "" }, { type: "service_token" }, { email: undefined }]) {
    assert.equal((await mf.dispatchFetch(origin + "/healthz", { headers: assertion(await accessJwt(claims)) })).status, 403);
  }
  for (const path of ["/api/auth/oauth2/authorize", "/sign-in/email", "/consent"]) {
    assert.equal((await mf.dispatchFetch(origin + path, { headers: assertion(ownerJwt) })).status, 404, path);
  }
});

test("a signed Access identity must be a live Nathan custodian even to read management assets", async () => {
  const email = "second@example.test";
  const jwt = await accessJwt({ email, sub: "second" });
  const visit = path => mf.dispatchFetch(origin + path, { headers: assertion(jwt) });
  for (const path of ["/healthz", "/sign-in", "/__nathan/ui/missing.css", "/api/auth/passkey/generate-authenticate-options"])
    assert.equal((await visit(path)).status, 403, path);
  await operator(db, "second", email);
  assert.equal((await visit("/healthz")).status, 403);
  await db.prepare("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('second',?,'admin-1')").bind(email).run();
  assert.equal((await visit("/healthz")).status, 200);
  await db.prepare("UPDATE nathan_admin_grants SET enabled=0 WHERE user_id='second'").run();
  assert.equal((await visit("/healthz")).status, 403);
  await db.prepare("UPDATE nathan_admin_grants SET enabled=1 WHERE user_id='second'").run();
  await db.prepare('UPDATE "user" SET banned=1 WHERE id=?').bind("second").run();
  assert.equal((await visit("/healthz")).status, 403);
  await db.prepare('UPDATE "user" SET banExpires=? WHERE id=?').bind(new Date(Date.now() + 60000).toISOString(), "second").run();
  assert.equal((await visit("/healthz")).status, 403);
  await db.prepare('UPDATE "user" SET banExpires=? WHERE id=?').bind(new Date(Date.now() - 60000).toISOString(), "second").run();
  assert.equal((await visit("/healthz")).status, 200);
  await db.prepare("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES('staff','example.test','test')").run();
  await db.prepare("INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_name,active,user_id,link_state) " +
    "VALUES('staff','second','second',?,0,'second','deprovisioned')").bind(email).run();
  assert.equal((await visit("/healthz")).status, 403);
});

test("management accepts its own Access-bound passkey session and keeps ordinary signed sessions outside Studio", async () => {
  const status = (token, cookie) => mf.dispatchFetch(origin + "/studio/api/status", { headers: { ...assertion(token), Cookie: cookie } });
  assert.equal((await status(ownerJwt, admin.cookie)).status, 403);
  const asOperator = token => ({ dispatchFetch(url, init) {
    return mf.dispatchFetch(url, { ...init, headers: { ...init.headers, ...assertion(token) } });
  } });
  const fetcher = asOperator(ownerJwt);
  const management = await passkeySignIn(fetcher, origin, passkey, "admin-1");
  assert.match(management.cookie, /^__Host-/);
  const studio = await status(ownerJwt, management.cookie);
  assert.equal(studio.status, 200);
  assert.equal((await studio.json()).issuer, vars.NATHAN_APP_ORIGIN + "/api/auth");
  assert.equal((await status(await accessJwt({ sub: "another-person" }), management.cookie)).status, 403);
  assert.equal((await status(await accessJwt({ email: "other@example.test" }), management.cookie)).status, 403);
  await assert.rejects(passkeySignIn(asOperator(await accessJwt({ email: "peer@example.test", sub: "peer" })), origin, passkey, "admin-1"),
    /verify-authentication: 403/);
  await db.prepare("DELETE FROM nathan_admin_assurance WHERE session_id=?").bind(management.id).run();
  assert.equal((await status(ownerJwt, management.cookie)).status, 403);
  const newKey = await fetcher.dispatchFetch(origin + "/api/auth/passkey/generate-register-options",
    { headers: { Cookie: management.cookie, Origin: origin } });
  assert.equal(newKey.status, 403, "adding a passkey to an enrolled administrator requires a recent passkey sign-in");
});

test("management SSO returns a first-passkey sign-in to the Passkeys section", async t => {
  const install = await authWorker(host, { ...vars, ENTERPRISE_SSO: "true" },
    { outboundService: () => Response.json({ keys: [jwk] }) });
  t.after(() => install.dispose());
  const database = await install.getD1Database("DB");
  await enrollAdmin(database, secret);
  const idp = makeCertificate({ cn: "Management IdP" });
  const issuer = "https://idp.example.test/saml", entryPoint = "https://idp.example.test/sso";
  const entityID = origin + "/api/auth/sso/saml2/sp/metadata?providerId=staff-idp";
  const acs = origin + "/api/auth/sso/saml2/sp/acs/staff-idp";
  const config = { entryPoint, audience: entityID, callbackUrl: origin + "/",
    idpMetadata: { metadata: idpMetadata({ entityID: issuer, ssoUrl: entryPoint, certB64s: [idp.certB64] }) },
    spMetadata: { entityID }, wantAssertionsSigned: true, authnRequestsSigned: false, mapping: attributeMapping("generic") };
  await database.prepare(`INSERT INTO ssoProvider(id,issuer,samlConfig,userId,providerId,domain,domainVerified)
    VALUES('staff-idp',?,?,'admin-1','staff-idp','example.test',1)`).bind(entityID,JSON.stringify(config)).run();
  await database.prepare(`INSERT INTO nathan_saml_connections(provider_id,domain,idp_entity_id,sso_url,certificates,attribute_preset,enabled,created_by)
    VALUES('staff-idp','example.test',?,?,'[]','generic',1,'admin-1')`).bind(issuer,entryPoint).run();
  const email = "admin@example.test";
  for (const [intent, expected] of [[{}, "/"], [{ setup: "passkey" }, "/security?setup=admin#passkeys-section"]]) {
    const start = await install.dispatchFetch(origin + "/sign-in/sso/start", { method: "POST",
      headers: { ...assertion(ownerJwt), Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({ email, ...intent }) });
    assert.equal(start.status, 200);
    const { url } = await start.json();
    const form = new URLSearchParams({ RelayState: new URL(url).searchParams.get("RelayState"),
      SAMLResponse: samlResponse({ issuer, audience: entityID, acs, inResponseTo: authnRequestId(url), email,
        privateKey: idp.privateKey, certB64: idp.certB64 }) });
    const callback = await install.dispatchFetch(acs, { method: "POST", redirect: "manual", body: form.toString(),
      headers: { ...assertion(ownerJwt), "Content-Type": "application/x-www-form-urlencoded" } });
    assert.equal(callback.status, 302);
    assert.equal(new URL(callback.headers.get("Location"), origin).href, origin + expected);
    assert.ok(callback.headers.getSetCookie().some(cookie => cookie.includes("session_token=")));
  }
});

test("the management choice also admits a passkey-only administrator and honors a stricter enrollment policy", async () => {
  const install = await authWorker(host, { ...vars, NATHAN_MANAGEMENT_AUTHENTICATORS: "passkey-or-totp" },
    { outboundService: () => Response.json({ keys: [jwk] }) });
  try {
    const database = await install.getD1Database("DB");
    await enrollAdmin(database, secret);
    const key = softwarePasskey();
    await database.prepare("UPDATE passkey SET publicKey=?, credentialID=? WHERE userId='admin-1'").bind(key.publicKey,key.credentialId).run();
    await database.prepare("DELETE FROM twoFactor WHERE userId='admin-1'").run();
    const client = { dispatchFetch(url,init) {
      return install.dispatchFetch(url,{...init,headers:{...init?.headers,...assertion(ownerJwt)}});
    } };
    const session = await passkeySignIn(client,origin,key,"admin-1");
    const status = () => client.dispatchFetch(origin+"/studio/api/users",{headers:{Cookie:session.cookie}});
    assert.equal((await status()).status,200);
    await database.prepare("INSERT INTO nathan_security_overrides(id,require_both_admin_authenticators,modified_by) VALUES ('primary',1,'admin-1')").run();
    assert.equal((await status()).status,403);
  } finally { await install.dispose(); }
});

test("only the invited bootstrap owner can choose a management password and verify the real mailbox link", async () => {
  let verification;
  const install = await authWorker(host, { ...vars, ENABLE_PASSWORD: "true", EMAIL_FROM: "operator@example.test", RESEND_API_KEY: randomKey() },
    { async outboundService(request) {
      if (request.url === "https://" + team + "/cdn-cgi/access/certs") return Response.json({ keys: [jwk] });
      assert.equal(request.url, "https://api.resend.com/emails");
      const message = await request.json();
      assert.equal([message.to].flat()[0], "admin@example.test");
      verification = message.text.match(/https:\/\/[^\s]+/)[0];
      return Response.json({ id: "sent" });
    } });
  const setup = "/security/setup-owner";
  const password = randomKey();
  const get = (path, token = ownerJwt) => install.dispatchFetch(new URL(path, origin).href, { redirect: "manual", headers: assertion(token) });
  const submit = (source, token, supplied = password) => install.dispatchFetch(origin + setup, { method: "POST", redirect: "manual",
    headers: { ...assertion(token), Origin: source, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ password: supplied }).toString() });
  try {
    const database = await install.getD1Database("DB");
    await database.prepare("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES ('primary','cli:account','admin@example.test','pending')").run();
    assert.equal((await get(setup)).status, 404);
    await database.prepare("INSERT INTO nathan_invitations(id,email,created_by,expires_at) VALUES ('initial','admin@example.test','cli:account',unixepoch()+3600)").run();
    assert.equal((await get("/")).headers.get("Location"), origin + setup);
    const form = await get(setup);
    assert.equal(form.status, 200);
    assert.equal(form.headers.get("Cache-Control"), "private, no-store, no-transform");
    assert.match(await form.text(), /autocomplete="new-password"/i);
    assert.equal((await submit("https://management.test", ownerJwt)).status, 403);
    assert.equal((await submit(origin, ownerJwt)).status, 303);
    const revokedVerification = verification;
    assert.ok(verification);
    assert.equal(new URL(verification).origin, origin);
    assert.equal((await submit(origin, ownerJwt, randomKey())).status, 401);
    assert.equal((await submit(origin, ownerJwt)).status, 303);
    await database.prepare("UPDATE nathan_invitations SET revoked_at=unixepoch() WHERE id='initial'").run();
    await get(verification);
    assert.equal(await database.prepare('SELECT emailVerified FROM "user" WHERE email=?').bind("admin@example.test").first("emailVerified"), 0);
    await database.prepare("INSERT INTO nathan_invitations(id,email,created_by,expires_at) VALUES ('reissued','admin@example.test','cli:account',unixepoch()+3600)").run();
    await get(revokedVerification);
    assert.equal(await database.prepare('SELECT emailVerified FROM "user" WHERE email=?').bind("admin@example.test").first("emailVerified"), 0);
    assert.equal((await submit(origin, ownerJwt)).status, 303);
    assert.notEqual(verification, revokedVerification);
    await database.prepare("CREATE TRIGGER fail_owner_verification BEFORE UPDATE OF emailVerified ON user WHEN NEW.emailVerified=1 BEGIN SELECT RAISE(ABORT,'verification interrupted'); END").run();
    await get(verification);
    const pending = await database.prepare('SELECT u.emailVerified, i.uses, p.user_id FROM "user" u JOIN nathan_invitations i ON i.email=u.email LEFT JOIN nathan_admission_pending p ON p.email=u.email WHERE i.id=?').bind("reissued").first();
    assert.equal(pending.emailVerified, 0);
    assert.equal(pending.uses, 0);
    assert.ok(pending.user_id);
    await database.prepare("DROP TRIGGER fail_owner_verification").run();
    await database.prepare('UPDATE "user" SET banned=1,banExpires=? WHERE id=?')
      .bind(new Date(Date.now() - 60000).toISOString(), pending.user_id).run();
    assert.equal((await get(setup)).status, 200);
    await database.prepare("CREATE TABLE owner_verification_writes(user_id TEXT NOT NULL)").run();
    await database.prepare("CREATE TRIGGER record_owner_verification AFTER UPDATE OF emailVerified ON user " +
      "BEGIN INSERT INTO owner_verification_writes VALUES (NEW.id); END").run();
    const confirmed = await Promise.all([get(verification), get(verification)]);
    for (const response of confirmed) {
      assert.equal(response.status, 302);
      assert.equal(response.headers.get("Location"), origin + setup);
    }
    assert.match(await (await get(setup)).text(), /email is verified/i);
    const owner = await database.prepare('SELECT u.emailVerified, u.role, b.state, i.uses FROM "user" u JOIN nathan_bootstrap_status b ON b.admin_email=u.email JOIN nathan_invitations i ON i.email=u.email WHERE i.id=?').bind("reissued").first();
    assert.equal(owner.emailVerified, 1);
    assert.notEqual(owner.role, "admin");
    assert.equal(owner.state, "pending");
    assert.equal(owner.uses, 1);
    assert.equal(await database.prepare("SELECT COUNT(*) AS n FROM owner_verification_writes").first("n"), 1);
    assert.equal(await database.prepare("SELECT COUNT(*) FROM nathan_security_audit WHERE action='account_admission' AND outcome='admitted_invitation'").first("COUNT(*)"), 1);
    assert.equal((await get(setup, await accessJwt({ email: "wrong@example.test" }))).status, 403);
  } finally { await install.dispose(); }
});

test("incomplete standalone setup fails closed; an existing hosted deployment keeps its sign-in route", async () => {
  for (const overrides of [
    { NATHAN_APP_ID: "customer" },
    { NATHAN_APP_ORIGIN: vars.NATHAN_APP_ORIGIN },
    { NATHAN_ACCESS_AUD: audience },
    { ...vars, NATHAN_APP_ORIGIN: origin },
    { ...vars, NATHAN_ACCESS_TEAM_DOMAIN: "invalid.example.test" }
  ]) {
    // Fail before accessing D1, bootstrapping Better Auth, or fetching keys.
    const invalid = await start({ scriptPath: bundle("auth"), bindings: { NATHAN_ISSUER: origin,
      NATHAN_CONFIG_KEY: randomKey(), NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_STEPUP_REQUIRED: "true", ...overrides } });
    try { assert.equal((await invalid.dispatchFetch(origin + "/healthz", { headers: assertion(ownerJwt) })).status, 503); }
    finally { await invalid.dispose(); }
  }
  const legacy = await authWorker(host);
  try { assert.equal((await legacy.dispatchFetch(origin + "/sign-in")).status, 200); }
  finally { await legacy.dispose(); }
});

test("a shared issuer keeps public OIDC on the login host and admits Studio operators on its Access host", async () => {
  const adminOrigin = "https://admin." + host;
  const worker = await authWorker(host, {
    NATHAN_ADMIN_ORIGIN: adminOrigin, NATHAN_ACCESS_TEAM_DOMAIN: team, NATHAN_ACCESS_AUD: audience, NATHAN_FLEET_PARENT: "true",
    BETTER_AUTH_SECRET: secret, NATHAN_SECURITY_PROFILE: "standard", NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp"
  }, { outboundService(request) {
    assert.equal(request.url, "https://" + team + "/cdn-cgi/access/certs");
    return Response.json({ keys: [jwk] });
  } });
  try {
    const database = await worker.getD1Database("DB");
    const local = await enrollAdmin(database, secret);
    const key = softwarePasskey();
    await database.prepare("UPDATE passkey SET publicKey=?, credentialID=? WHERE userId=?")
      .bind(key.publicKey, key.credentialId, "admin-1").run();
    const fetcher = { dispatchFetch(url, init) {
      return worker.dispatchFetch(url, { ...init, headers: { ...init?.headers, ...assertion(ownerJwt) } });
    } };
    const discoveryPath = "/api/auth/.well-known/openid-configuration";
    const discovery = await worker.dispatchFetch(origin + discoveryPath);
    assert.equal(discovery.status, 200);
    assert.equal((await discovery.json()).issuer, origin + "/api/auth");
    assert.equal((await worker.dispatchFetch(origin + "/sign-in")).status, 200);

    for (const path of ["/studio", "/studio/api/clients", "/studio/api/v1/status", "/studio/api/v1/app-tenants"]) {
      assert.equal((await fetcher.dispatchFetch(origin + path, { headers: { Cookie: local.cookie } })).status, 403);
      assert.equal((await worker.dispatchFetch(adminOrigin + path)).status, 403);
    }
    assert.equal((await fetcher.dispatchFetch(adminOrigin + discoveryPath)).status, 404);
    assert.equal((await fetcher.dispatchFetch("https://preview.example.test/studio")).status, 421);
    for (const claims of [{ iss: "https://other.cloudflareaccess.com" }, { aud: "another-app" }, { exp: 1 }]) {
      const headers = assertion(await accessJwt(claims));
      assert.equal((await worker.dispatchFetch(adminOrigin + "/studio", { headers })).status, 403);
    }
    // The public session has a current local admin role and step-up. OAuth management
    // must still require the verified host, even when the caller uses a plugin route.
    const publicClients = await worker.dispatchFetch(origin + "/api/auth/oauth2/get-clients", { headers: { Cookie: local.cookie } });
    assert.equal(publicClients.status, 401);
    const api = adminOrigin + "/studio/api/v1";
    assert.equal((await fetcher.dispatchFetch(api + "/status", { headers: { Cookie: local.cookie } })).status, 401);
    const options = await fetcher.dispatchFetch(adminOrigin + "/api/auth/passkey/generate-authenticate-options");
    assert.equal((await options.json()).rpId, host);
    const session = await passkeySignIn(fetcher, adminOrigin, key, "admin-1");
    const headers = { Cookie: session.cookie };
    assert.equal((await fetcher.dispatchFetch(adminOrigin + "/studio", { headers })).status, 200);
    const status = await fetcher.dispatchFetch(api + "/status", { headers });
    assert.equal(status.status, 200);
    assert.equal((await status.json()).data.issuer, origin + "/api/auth");
    const register = from => fetcher.dispatchFetch(api + "/clients", {
      method: "POST", headers: { ...headers, Origin: from, "Content-Type": "application/json" },
      body: JSON.stringify({ kind: "native", publicClient: true, name: "Shared Studio check", redirectUri: "io.example.check:/oauth" })
    });
    assert.equal((await register(origin)).status, 403);
    const result = await register(adminOrigin);
    assert.equal(result.status, 200);
    const client = (await result.json()).data;
    assert.ok(client.client_id);
    // The public session has a current local admin role and step-up, but no Access: the admin MCP
    // and its scopes stay on the administrator host, like Studio. Ordinary OIDC is unaffected.
    const mcp = await worker.dispatchFetch(origin + "/mcp", { method: "POST", headers: { Authorization: "Bearer " + "a".repeat(40) } });
    assert.equal(mcp.status, 403);
    const authorize = (scope, extra = {}) => worker.dispatchFetch(origin + "/api/auth/oauth2/authorize?" + new URLSearchParams({
      client_id: client.client_id, response_type: "code", redirect_uri: "io.example.check:/oauth", scope, state: "state-1",
      code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256", ...extra
    }), { headers: { Cookie: local.cookie }, redirect: "manual" });
    for (const [scope, extra] of [["openid nathan:admin"], ["openid nathan:read"], ["openid", { resource: origin + "/mcp" }]]) {
      const refused = await authorize(scope, extra);
      assert.equal(refused.status, 400, scope);
      assert.equal((await refused.json()).error, "invalid_scope", scope);
    }
    const ordinary = await authorize("openid email");
    assert.notEqual(ordinary.status, 400);
    assert.ok(!new URL(ordinary.headers.get("Location") ?? origin, origin).searchParams.has("error"), ordinary.headers.get("Location") ?? "");
    const childIssuer = "https://child.example.test/api/auth";
    const fleet = api + "/fleet/invitations";
    const post = (path, body) => fetcher.dispatchFetch(path, {
      method: "POST", headers: { ...headers, Origin: adminOrigin, "Content-Type": "application/json" }, body: JSON.stringify(body)
    });
    const issue = await post(fleet, { childIssuer });
    assert.equal(issue.status, 200);
    const invitation = (await issue.json()).data;
    assert.equal(invitation.parentIssuer, origin + "/api/auth");
    assert.equal(invitation.childIssuer, childIssuer);
    assert.ok(invitation.code);
    assert.equal((await post(fleet + "/cancel", { id: invitation.id, childIssuer })).status, 200);
    const list = await fetcher.dispatchFetch(fleet, { headers });
    const stored = (await list.json()).data.invitations.find(row => row.id === invitation.id);
    assert.equal(stored.state, "closed");
    assert.equal(stored.code, undefined);
    await operator(database, "another-admin", "peer@example.test");
    await database.prepare("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('another-admin','peer@example.test','admin-1')").run();
    assert.equal((await worker.dispatchFetch(adminOrigin + "/healthz", { headers: assertion(await accessJwt({ email: "peer@example.test" })) })).status, 403);
    await database.prepare("UPDATE user SET banned=1 WHERE id='admin-1'").run();
    assert.equal((await fetcher.dispatchFetch(api + "/status", { headers })).status, 403);
  } finally { await worker.dispose(); }
});

test("incomplete shared Access settings keep Studio closed and public discovery available", async () => {
  const worker = await authWorker(host, { NATHAN_ADMIN_ORIGIN: "https://admin." + host });
  try {
    assert.equal((await worker.dispatchFetch(origin + "/studio")).status, 403);
    assert.equal((await worker.dispatchFetch("https://admin." + host + "/studio")).status, 503);
    assert.equal((await worker.dispatchFetch(origin + "/api/auth/.well-known/openid-configuration")).status, 200);
  } finally { await worker.dispose(); }
});
