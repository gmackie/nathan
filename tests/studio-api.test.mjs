/**
 * NATH-24: Identity Studio JSON API v1 (/studio/api/v1). Runs the real router, authorization and
 * service functions against every migration on node:sqlite, with a stand-in for Better Auth's
 * session lookup and admin client endpoints.
 *
 * Covered: every route refuses unauthenticated, non-admin and missing-step-up requests (and writes
 * refuse cross-origin and non-JSON requests) before any service runs; schema failures give 400
 * validation_failed; and representative writes leave exactly the audit rows of the shared service
 * function the legacy /studio/api/* route calls.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { handleStudioApiV1, STUDIO_API_V1_ROUTES, STUDIO_API_V1 } = await import("../src/auth/studio-api/index.ts");
const { managementEmail } = await import("../src/auth/env.ts");
const schemas = await import("../src/auth/studio-api/schemas.ts");
const { grantAdmin, createOAuthClient } = await import("../src/auth/admin-service.ts");
const { setOAuthClientStatus } = await import("../src/auth/studio-api/clients.ts");
const { applyRbacOperation } = await import("../src/auth/rbac.ts");
const { applyAdmissionOperation } = await import("../src/auth/admission.ts");

const ISSUER = "https://login.example.test";
const ADMIN = { id: "u-admin", email: "admin@example.test", emailVerified: true, role: "admin", name: "Admin" };
const PLAIN = { id: "u-user", email: "user@example.test", emailVerified: true, role: "user", name: "User" };
const SESSIONS = {
  admin: { user: ADMIN, session: { id: "s-admin" } },      // enrolled, recent passkey step-up
  nostep: { user: ADMIN, session: { id: "s-nostep" } },    // enrolled, no step-up for this session
  user: { user: PLAIN, session: { id: "s-user" } }
};

test('People publication and its dedicated client use the protected Studio service boundary',async()=>{
  const t=setup();
  const input={kind:'person',subject:'u-user',expectedRevision:0,published:true,profile:{displayName:'Published Person',title:'Engineer'},idempotencyKey:'people-publication-1'};
  const first=await call(t,'/people/publication',{method:'POST',session:'admin',body:input});
  assert.equal(first.status,200,JSON.stringify(first.json));assert.equal(first.json.data.revision,'1');
  const replay=await call(t,'/people/publication',{method:'POST',session:'admin',body:input});assert.deepEqual(replay.json,first.json);
  const record=await call(t,'/people/publication?kind=person&subject=u-user',{session:'admin'});assert.deepEqual(record.json.data.profile,input.profile);
  const forbidden=await call(t,'/people/publication',{method:'POST',session:'admin',body:{...input,expectedRevision:1,idempotencyKey:'unsafe',profile:{displayName:'Person',salary:'never-publish'}}});assert.equal(forbidden.status,409);
  assert.equal(t.db.prepare('SELECT count(*) AS n FROM nathan_people_changes').get().n,1);
  const created=await call(t,'/people/clients',{method:'POST',session:'admin',body:{name:'Atlas People',confirm:'CONFIRM PEOPLE CLIENT Atlas People'}});assert.equal(created.status,200,JSON.stringify(created.json));
  assert.deepEqual(t.created.at(-1).client_credentials_scopes,['nathan:people.read']);assert.deepEqual(t.created.at(-1).resources,[ISSUER+'/people']);assert.deepEqual(t.created.at(-1).grant_types,['client_credentials']);
  assert.ok(t.auditRows().some(row=>row.action==='people.publication'&&row.outcome==='published'));
  t.db.close();
});

function setup({ bootstrapState = "complete" } = {}) {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const user = (u, verified = 1) => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,?,0,0,?)',
    u.id, u.name, u.email, verified, u.role);
  user(ADMIN); user(PLAIN);
  for (const { session, user: owner } of Object.values(SESSIONS))
    run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (?,?,?,unixepoch()+3600,unixepoch(),unixepoch())', session.id, session.id, owner.id);
  user({ id: "u-bob", email: "bob@example.test", name: "Bob", role: "user" });
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf-1',?,?,?)", ADMIN.email, ADMIN.id, bootstrapState);
  run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (\'pk1\',\'k\',?,\'cred\',0,\'singleDevice\',0)', ADMIN.id);
  run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf1\',\'s\',\'[]\',?,1)', ADMIN.id);
  run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-admin',?,'passkey')", ADMIN.id);
  const created = [], updated = [];
  const auth = {
    api: {
      getSession: async ({ headers }) => SESSIONS[headers.get("Cookie") ?? ""] ?? null,
      adminCreateOAuthClient: async ({ body }) => {
        const client_id = "client-" + (created.length + 1);
        run('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","createdAt") VALUES (?,?,?,?,0,?)',
          client_id, client_id, body.client_name ?? "", JSON.stringify(body.redirect_uris ?? []), String(created.length));
        created.push(body);
        return { client_id, client_secret: "secret-" + client_id };
      },
      adminUpdateOAuthClient: async ({ body }) => {
        run('UPDATE "oauthClient" SET "disabled"=? WHERE "clientId"=?', body.update.disabled ? 1 : 0, body.client_id);
        updated.push(body);
        return {};
      }
    }
  };
  const env = {
    DB: d1(db), NATHAN_ISSUER: ISSUER, NATHAN_ADMIN_EMAILS: ADMIN.email, NATHAN_BOOTSTRAP_REQUIRED: "true",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true", ENTERPRISE_SSO: "false", ENABLE_PASSWORD: "false"
  };
  const auditRows = () => db.prepare("SELECT actor,action,target,outcome FROM nathan_security_audit ORDER BY rowid").all().map(r => ({ ...r }));
  return { db, run, env, auth, auditRows, created, updated };
}

function request(path, { method = "GET", session, body, origin = ISSUER, contentType = "application/json", headers = {} } = {}) {
  const h = new Headers(headers);
  if (session) h.set("Cookie", session);
  if (method !== "GET") {
    if (origin) h.set("Origin", origin);
    if (contentType) h.set("Content-Type", contentType);
  }
  return new Request(ISSUER + STUDIO_API_V1 + path, { method, headers: h, body: method === "GET" ? undefined : typeof body === "string" ? body : JSON.stringify(body ?? {}) });
}
async function call(t, path, options) {
  const response = await handleStudioApiV1(request(path, options), t.env, t.auth);
  const json = await response.json();
  return { status: response.status, json, headers: response.headers };
}

// ---- Route table ----------------------------------------------------------------------------------

test("every legacy /studio/api/* route has a v1 route with the same path and method", () => {
  const sources = ["src/auth/worker.ts", "src/auth/saml-routes.ts", "src/auth/saml-idp.ts"].map(f => readFileSync(f, "utf8")).join("\n");
  const legacy = new Set([...sources.matchAll(/"\/studio\/api\/(?!v1)([a-z0-9/_-]+)"/g)].map(m => "/" + m[1]));
  const v1 = new Set(STUDIO_API_V1_ROUTES.map(r => r.path));
  const missing = [...legacy].filter(p => !v1.has(p));
  assert.deepEqual(missing, [], "legacy Studio routes without a v1 route");
  assert.ok(legacy.size >= 40, "found the legacy routes (" + legacy.size + ")");
});

test("route actions are unique and every route has an input schema", () => {
  const actions = STUDIO_API_V1_ROUTES.map(r => r.action);
  assert.equal(new Set(actions).size, actions.length);
  for (const route of STUDIO_API_V1_ROUTES) {
    assert.equal(typeof route.input?.safeParse, "function", route.action);
    if (route.method === "POST") assert.ok(route.maxBytes > 0, route.action + " has a body limit");
  }
});

test("every error code the API returns is a published, stable code", () => {
  const sources = readdirSync("src/auth/studio-api").filter(f => f.endsWith(".ts") && f !== "schemas.ts")
    .map(f => readFileSync("src/auth/studio-api/" + f, "utf8")).join("\n");
  const used = new Set([...sources.matchAll(/\(\d{3}, "([a-z_]+)"/g)].map(m => m[1]));
  for (const call of sources.matchAll(/deny\(\d{3}, "([a-z_]+)"/g)) used.add(call[1]);
  assert.ok(used.size >= 10, [...used].join(","));
  for (const code of used) assert.ok(schemas.STUDIO_ERROR_CODES.includes(code), code + " is not in STUDIO_ERROR_CODES");
});

// ---- Authorization --------------------------------------------------------------------------------

test("every v1 route refuses unauthenticated, non-admin and missing-step-up requests before any service runs", async () => {
  const t = setup();
  const before = t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit").get().n;
  for (const route of STUDIO_API_V1_ROUTES) {
    const options = { method: route.method, body: {} };
    const anon = await call(t, route.path, options);
    assert.equal(anon.status, 401, route.action);
    assert.deepEqual(anon.json, { ok: false, error: { code: "unauthenticated", message: anon.json.error.message } }, route.action);

    const plain = await call(t, route.path, { ...options, session: "user" });
    assert.equal(plain.status, 403, route.action);
    assert.equal(plain.json.error.code, "not_admin", route.action);

    const nostep = await call(t, route.path, { ...options, session: "nostep" });
    assert.equal(nostep.status, 403, route.action);
    assert.equal(nostep.json.error.code, "step_up_required", route.action);

    if (route.method === "POST") {
      const cross = await call(t, route.path, { ...options, session: "admin", origin: "https://evil.example" });
      assert.equal(cross.status, 403, route.action);
      assert.equal(cross.json.error.code, "cross_origin", route.action);
      const site = await call(t, route.path, { ...options, session: "admin", headers: { "Sec-Fetch-Site": "cross-site" } });
      assert.equal(site.json.error.code, "cross_origin", route.action);
      const form = await call(t, route.path, { ...options, session: "admin", contentType: "application/x-www-form-urlencoded" });
      assert.equal(form.status, 415, route.action);
      assert.equal(form.json.error.code, "unsupported_media_type", route.action);
    }
  }
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit").get().n, before, "no refused request reached a service");
  assert.equal(t.created.length + t.updated.length, 0);
});

test("an administrator whose bootstrap is incomplete gets enrollment_incomplete", async () => {
  const t = setup({ bootstrapState: "identity_verified" });
  const r = await call(t, "/users", { session: "admin" });
  assert.equal(r.status, 403);
  // The bootstrap owner is not an admin principal until bootstrap completes (isAdminPrincipal).
  assert.equal(r.json.error.code, "not_admin");
  const granted = setup();
  granted.run("UPDATE nathan_bootstrap_status SET admin_user_id='someone-else'");
  granted.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,'root')", ADMIN.id, ADMIN.email);
  granted.run("UPDATE nathan_bootstrap_status SET state='identity_verified'");
  const g = await call(granted, "/users", { session: "admin" });
  assert.equal(g.status, 403);
  assert.equal(g.json.error.code, "enrollment_incomplete");
});

test("the Studio API requires a current non-email administrator session", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_email_otp_sessions(session_id,user_id) VALUES (?,?)", "s-admin", ADMIN.id);
  assert.equal((await call(t, "/users", { session: "admin" })).json.error.code, "not_admin");
  t.run('DELETE FROM "session" WHERE id=?', "s-admin");
  assert.equal((await call(t, "/users", { session: "admin" })).json.error.code, "not_admin");
});

test("Studio registers a public native client with its exact callback", async () => {
  const t = setup();
  const redirectUri = "io.example.mobile:/oauth";
  const result = await call(t, "/clients", {
    method: "POST", session: "admin", body: { name: "Mobile", kind: "native", publicClient: true, redirectUri }
  });
  assert.equal(result.status, 200);
  assert.equal(t.created[0].application_type, "native");
  assert.equal(t.created[0].token_endpoint_auth_method, "none");
  assert.equal(t.created[0].require_pkce, true);
  assert.deepEqual(t.created[0].redirect_uris, [redirectUri]);
});

test("only opted-in Standard accepts authenticator-app proof and only for its live factor and non-email session", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_admin_totp_assurance(factor_id,code_tag,user_id,session_id) VALUES('tf1',X'01',?,'s-nostep')", ADMIN.id);
  const status = async () => (await call(t, "/clients", { session: "nostep" })).status;
  t.env.NATHAN_ADMIN_STEPUP_METHOD = "passkey-or-totp";
  assert.equal(await status(), 403, "Business");
  t.env.NATHAN_SECURITY_PROFILE = "standard";
  delete t.env.NATHAN_ADMIN_STEPUP_METHOD;
  assert.equal(await status(), 403, "existing passkey-only deployment");
  t.env.NATHAN_ADMIN_STEPUP_METHOD = "passkey-or-totp";
  assert.equal(await status(), 200);
  t.run("INSERT INTO nathan_email_otp_sessions(session_id,user_id,hosted) VALUES('s-nostep',?,1)", ADMIN.id);
  assert.equal(await status(), 403, "email-origin session");
  t.run("DELETE FROM nathan_email_otp_sessions");
  t.run("DELETE FROM twoFactor WHERE id='tf1'");
  assert.equal(await status(), 403, "removed authenticator");
});

test("passkey-only tightening and subsequent grants require passkeys for all enabled administrators", async () => {
  const t = setup();
  Object.assign(t.env, { NATHAN_SECURITY_PROFILE: "standard", NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp" });
  const grant = () => grantAdmin(t.env, { email: "bob@example.test", confirm: "CONFIRM GRANT ADMIN bob@example.test" }, ADMIN.id);
  const tighten = () => call(t, "/security-policy/tighten", { method: "POST", session: "admin",
    body: { setting: "recent-passkey", confirm: "CONFIRM REQUIRE recent-passkey" } });
  await grant();
  assert.equal((await tighten()).status, 409);
  assert.equal(t.db.prepare("SELECT * FROM nathan_security_overrides").get(), undefined);
  t.run("UPDATE nathan_admin_grants SET enabled=0 WHERE user_id='u-bob'");
  t.run("UPDATE user SET role='user' WHERE id='u-bob'");
  assert.equal((await tighten()).status, 200);
  await assert.rejects(grant(), /required passkey/);
  assert.equal(t.db.prepare("SELECT enabled FROM nathan_admin_grants WHERE user_id='u-bob'").get().enabled, 0);
  assert.equal(t.db.prepare("SELECT role FROM user WHERE id='u-bob'").get().role, "user");
  t.run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES('pk-b','k','u-bob','cred-b',0,'singleDevice',0)");
  // A pre-0029 strict override starts with its last-key guard unarmed.
  t.run("UPDATE nathan_security_overrides SET protect_last_passkey=0");
  await grant();
  assert.equal(t.db.prepare("SELECT protect_last_passkey FROM nathan_security_overrides").get().protect_last_passkey, 1);
  assert.equal(t.db.prepare("SELECT role FROM user WHERE id='u-bob'").get().role, "admin");
  assert.throws(() => t.run("DELETE FROM passkey WHERE id='pk-b'"), /last administrator passkey/);
});

test("dedicated Access hosts can grant and enroll a new administrator under the passkey override", async () => {
  const t = setup();
  Object.assign(t.env, { NATHAN_APP_ID: "customer", NATHAN_APP_ORIGIN: "https://customer.example.test" });
  const { mayEnrollManagementFactor, adminAssurance } = await import("../src/auth/bootstrap.ts");
  const { allowsAdminTotp } = await import("../src/auth/env.ts");
  t.run("INSERT INTO nathan_security_overrides(id,require_recent_admin_passkey,modified_by) VALUES('primary',1,?)", ADMIN.id);
  const result = await grantAdmin(t.env, { email: "bob@example.test", confirm: "CONFIRM GRANT ADMIN bob@example.test" }, ADMIN.id);
  assert.equal(result.enabled, true);
  const sid = "dedicated-first-session";
  t.run("INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES(?,?,'u-bob',unixepoch()+3600,0,0)", sid, sid);
  assert.equal(await mayEnrollManagementFactor(t.env, "u-bob", sid, "/passkey/generate-register-options"), true);
  assert.equal(await mayEnrollManagementFactor(t.env, "u-bob", sid, "/passkey/verify-registration"), true);
  assert.equal((await adminAssurance(t.env, "u-bob", sid)).ok, false);
  Object.assign(t.env, { NATHAN_SECURITY_PROFILE: "standard", NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp" });
  assert.equal(allowsAdminTotp(t.env), false, "the alternative is only offered on a shared issuer");
});

test("reverifying a changed or reset TOTP row cannot restore an earlier session's proof", async () => {
  const t = setup();
  Object.assign(t.env, { NATHAN_SECURITY_PROFILE: "standard", NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp" });
  const status = async () => (await call(t, "/clients", { session: "nostep" })).status;
  const proof = tag => t.run("INSERT INTO nathan_admin_totp_assurance(factor_id,code_tag,user_id,session_id) VALUES('tf1',?,?,'s-nostep')", Buffer.from(tag), ADMIN.id);
  proof("first");
  assert.equal(await status(), 200);
  t.run("UPDATE twoFactor SET secret='replacement' WHERE id='tf1'");
  assert.equal(await status(), 403);
  proof("second");
  assert.equal(await status(), 200);
  t.run("UPDATE twoFactor SET verified=0 WHERE id='tf1'");
  t.run("UPDATE twoFactor SET verified=1 WHERE id='tf1'");
  assert.equal(await status(), 403);
  assert.throws(() => proof("second"), /UNIQUE constraint/, "the code remains consumed");
});

test("a stepped-up administrator reads every GET route with the ok envelope", async () => {
  const t = setup();
  t.env.NATHAN_FLEET_PARENT = "true";
  t.env[managementEmail] = ADMIN.email;
  const query = { "/rbac": "?app=demo", "/rbac/group": "?id=team", "/scim/connection": "?id=acme", "/scim/outbox": "?id=acme" };
  t.run("INSERT INTO nathan_applications(id,hostname) VALUES ('demo','demo.example.test')");
  for (const route of STUDIO_API_V1_ROUTES.filter(r => r.method === "GET")) {
    const r = await call(t, route.path + (query[route.path] ?? ""), { session: "admin" });
    assert.equal(r.headers.get("Cache-Control"), "no-store", route.action);
    if (r.json.ok) { assert.equal(r.status, 200, route.action); assert.ok("data" in r.json, route.action); }
    else assert.ok(["not_found", "unavailable", "operation_rejected", "validation_failed"].includes(r.json.error.code), route.action + " " + JSON.stringify(r.json));
  }
  const users = await call(t, "/users", { session: "admin" });
  assert.deepEqual(users.json.data.users.map(u => u.email).sort(), ["admin@example.test", "bob@example.test", "user@example.test"]);
  const policy = await call(t, "/security-policy", { session: "admin" });
  assert.equal(policy.json.data.requireRecentPasskey, true);
});

test("the typed directory finds accounts by name or email and rejects overlong searches", async () => {
  const t = setup();
  const read = query => call(t, "/users?q=" + encodeURIComponent(query), { session: "admin" });
  assert.deepEqual((await read("BoB")).json.data.users.map(u => u.id), ["u-bob"]);
  assert.deepEqual((await read("%")).json.data.users, [], "search treats wildcard characters literally");
  assert.equal((await read("a".repeat(255))).status, 400);
});

// ---- Errors and validation ------------------------------------------------------------------------

test("unknown routes, wrong methods, bad JSON and oversized bodies have stable codes", async () => {
  const t = setup();
  const baseline = t.auditRows().length;
  const unknown = await call(t, "/nope", { session: "admin" });
  assert.equal(unknown.status, 404); assert.equal(unknown.json.error.code, "not_found");
  const method = await call(t, "/users", { method: "POST", session: "admin" });
  assert.equal(method.status, 405); assert.equal(method.json.error.code, "method_not_allowed");
  assert.equal(method.headers.get("Allow"), "GET");
  const json = await call(t, "/admins/grant", { method: "POST", session: "admin", body: "{not json" });
  assert.equal(json.status, 400); assert.equal(json.json.error.code, "invalid_json");
  const large = await call(t, "/admins/grant", { method: "POST", session: "admin", body: JSON.stringify({ email: "x".repeat(5000) }) });
  assert.equal(large.status, 413); assert.equal(large.json.error.code, "payload_too_large");
  assert.equal(t.auditRows().length, baseline, "nothing reached a service");
});

test("schema failures give 400 validation_failed with issue paths and no submitted values", async () => {
  const t = setup();
  const r = await call(t, "/clients", { method: "POST", session: "admin", body: { name: 42, kind: "nope", redirectUri: "https://app.example.test/cb", secret: "s3cr3t-value" } });
  assert.equal(r.status, 400);
  assert.equal(r.json.error.code, "validation_failed");
  assert.deepEqual(r.json.error.issues.map(i => i.path).sort(), ["kind", "name"]);
  assert.doesNotMatch(JSON.stringify(r.json), /s3cr3t-value/);
  assert.equal(t.created.length, 0, "the service refused it too: no client was created");

  t.env.NATHAN_FLEET_PARENT = "true";
  t.env[managementEmail] = ADMIN.email;
  for (const route of STUDIO_API_V1_ROUTES.filter(r => r.method === "POST")) {
    const bad = await call(t, route.path, { method: "POST", session: "admin", body: [] });
    assert.equal(bad.status, 400, route.action + " " + JSON.stringify(bad.json));
    assert.equal(bad.json.error.code, "validation_failed", route.action);
  }
  assert.equal(t.created.length + t.updated.length, 0);
});

test("a refused change is 409 operation_rejected with the service's safe message", async () => {
  const t = setup();
  const r = await call(t, "/admins/grant", { method: "POST", session: "admin", body: { email: "nobody@example.test", confirm: "CONFIRM GRANT ADMIN nobody@example.test" } });
  assert.equal(r.status, 409);
  assert.deepEqual(r.json.error, { code: "operation_rejected", message: "Admin grant/revocation denied; check verified identity, confirmation and recovery policy" });
  const rbac = await call(t, "/rbac", { method: "POST", session: "admin", body: { op: "role.upsert", app: "missing", key: "viewer", permissions: [] } });
  assert.equal(rbac.status, 409);
  assert.equal(rbac.json.error.code, "operation_rejected");
});

// ---- Audit parity ---------------------------------------------------------------------------------

/** Runs `direct` on one fresh database and the v1 request on another; both must audit the same rows. */
async function parity(prepare, direct, path, body) {
  const a = setup(), b = setup();
  await prepare?.(a); await prepare?.(b);
  const baseA = a.auditRows().length, baseB = b.auditRows().length;
  let directResult, directError;
  try { directResult = await direct(a); } catch (e) { directError = e; }
  const v1 = await call(b, path, { method: "POST", session: "admin", body });
  const rowsA = a.auditRows().slice(baseA), rowsB = b.auditRows().slice(baseB);
  return { rowsA, rowsB, v1, directResult, directError };
}
const headers = new Headers({ Origin: ISSUER });

test("audit parity: OAuth client disable (oauth_client_disable)", async () => {
  const prepare = t => t.run('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled") VALUES (\'c1\',\'client-a\',\'A\',\'[]\',0)');
  const body = { clientId: "client-a", disabled: true };
  const { rowsA, rowsB, v1 } = await parity(prepare, t => setOAuthClientStatus(t.auth, t.env, headers, body, ADMIN.id), "/clients/status", body);
  assert.equal(v1.status, 200);
  assert.deepEqual(v1.json.data, { updated: true, clientId: "client-a", disabled: true });
  assert.deepEqual(rowsB, [{ actor: ADMIN.id, action: "oauth_client_disable", target: "client-a", outcome: "succeeded" }]);
  assert.deepEqual(rowsB, rowsA);
});

test("audit parity: admin grant", async () => {
  const body = { email: "bob@example.test", confirm: "CONFIRM GRANT ADMIN bob@example.test" };
  const { rowsA, rowsB, v1 } = await parity(null, t => grantAdmin(t.env, body, ADMIN.id), "/admins/grant", body);
  assert.equal(v1.status, 200);
  assert.equal(v1.json.data.enabled, true);
  assert.deepEqual(rowsB, [
    { actor: ADMIN.id, action: "admin_grant", target: "u-bob", outcome: "attempted" },
    { actor: ADMIN.id, action: "admin_grant", target: "u-bob", outcome: "succeeded" },
    // NATH-51 review S1: a grant signs the grantee out everywhere.
    { actor: ADMIN.id, action: "admin_grant_sessions_revoked", target: "u-bob", outcome: "succeeded" }
  ]);
  assert.deepEqual(rowsB, rowsA);
});

test("audit parity: OAuth client create", async () => {
  const body = { name: "Billing", kind: "external", redirectUri: "https://billing.example.test/callback" };
  const { rowsA, rowsB, v1 } = await parity(null, t => createOAuthClient(t.auth, t.env, headers, body, ADMIN.id), "/clients", body);
  assert.equal(v1.status, 200);
  assert.equal(v1.json.data.client_id, "client-1");
  assert.deepEqual(rowsB, [
    { actor: ADMIN.id, action: "client_create", target: "external:https://billing.example.test", outcome: "attempted" },
    { actor: ADMIN.id, action: "client_create", target: "external:https://billing.example.test", outcome: "succeeded" }
  ]);
  assert.deepEqual(rowsB, rowsA);
});

test("Studio revokes grants only in the selected application", async () => {
  const t = setup();
  const post = body => call(t, "/rbac", { method: "POST", session: "admin", body });
  const grant = async app => {
    t.run("INSERT INTO nathan_applications(id,hostname) VALUES (?,?)", app, app + ".example.test");
    assert.equal((await post({ op: "role.upsert", app, key: "viewer", permissions: [] })).status, 200);
    const result = await post({ op: "grant.create", app, role: "viewer", principalType: "user", email: "bob@example.test" });
    assert.equal(result.status, 200);
    return result.json.data.id;
  };
  const billing = await grant("billing");
  const support = await grant("support");
  const remaining = () => t.db.prepare("SELECT id FROM nathan_rbac_grants ORDER BY app_id").all().map(row => row.id);
  assert.equal((await post({ op: "grant.revoke", app: "billing", id: support })).status, 409);
  assert.equal((await post({ op: "grant.revoke", id: support })).status, 400);
  assert.deepEqual(remaining(), [billing, support]);
  assert.equal((await post({ op: "grant.revoke", app: "billing", id: billing })).status, 200);
  assert.deepEqual(remaining(), [support]);
  assert.deepEqual(t.auditRows().filter(r => r.action === "rbac_grant_revoke" && r.outcome === "succeeded")
    .map(r => r.target), ["billing:viewer:user:u-bob"]);
});

test("audit parity: RBAC role grant, and a refused RBAC operation", async () => {
  const prepare = async t => {
    t.run("INSERT INTO nathan_applications(id,hostname) VALUES ('demo','demo.example.test')");
    await applyRbacOperation(t.env, { op: "role.upsert", app: "demo", key: "viewer", permissions: [] }, ADMIN.id);
  };
  const body = { op: "grant.create", app: "demo", role: "viewer", principalType: "user", email: "bob@example.test" };
  const { rowsA, rowsB, v1 } = await parity(prepare, t => applyRbacOperation(t.env, body, ADMIN.id), "/rbac", body);
  assert.equal(v1.status, 200);
  assert.equal(v1.json.data.created, true);
  assert.deepEqual(rowsB, [{ actor: ADMIN.id, action: "rbac_grant_create", target: "demo:viewer:user:u-bob", outcome: "succeeded" }]);
  assert.deepEqual(rowsB, rowsA);

  // Refused by the schema: the service never runs (independent review 2026-11-23), and the router
  // records the refused write instead of the service's own "rejected" row.
  const invalid = { op: "grant.create", app: "demo", role: 7, principalType: "robot" };
  const refused = await parity(prepare, t => applyRbacOperation(t.env, invalid, ADMIN.id), "/rbac", invalid);
  assert.ok(refused.directError);
  assert.equal(refused.v1.status, 400);
  assert.equal(refused.v1.json.error.code, "validation_failed");
  assert.deepEqual(refused.rowsA, [{ actor: ADMIN.id, action: "rbac_grant_create", target: "demo", outcome: "rejected" }]);
  assert.deepEqual(refused.rowsB, [{ actor: ADMIN.id, action: "rbac.apply", target: "studio_api_v1", outcome: "refused_schema" }]);
});

test("audit parity: invitation create, and a refused invitation", async () => {
  const body = { op: "invite", email: "new@example.test", days: 3 };
  const { rowsA, rowsB, v1 } = await parity(null, t => applyAdmissionOperation(t.env, body, ADMIN.id), "/admission", body);
  assert.equal(v1.status, 200);
  assert.equal(v1.json.data.email, "new@example.test");
  assert.equal(rowsB.length, 1);
  assert.deepEqual({ ...rowsB[0], target: undefined }, { actor: ADMIN.id, action: "invitation_create", target: undefined, outcome: "succeeded" });
  assert.deepEqual(rowsB.map(r => ({ ...r, target: r.target.length })), rowsA.map(r => ({ ...r, target: r.target.length })));

  const invalid = { op: "invite", email: "new@example.test", days: 90 };
  const refused = await parity(null, t => applyAdmissionOperation(t.env, invalid, ADMIN.id), "/admission", invalid);
  assert.equal(refused.v1.status, 400);
  assert.equal(refused.v1.json.error.code, "validation_failed");
  assert.deepEqual(refused.rowsA, [{ actor: ADMIN.id, action: "invitation_create", target: "invalid", outcome: "rejected" }]);
  assert.deepEqual(refused.rowsB, [{ actor: ADMIN.id, action: "admission.apply", target: "studio_api_v1", outcome: "refused_schema" }]);
});

test("NATH-39: the MCP register schema accepts the scope catalog the service and Studio send", () => {
  const body = { op: "resource.register", identifier: "https://notes.example.com/mcp", app: "notes", name: "Notes", full: null,
    aliases: { "notes:basic": ["notes:read"] },
    scopes: { "notes:read": { label: "Read notes", description: "List notes.", group: "notes" }, "notes:export": { label: "Export", sensitive: true, requires: ["notes:read"] } } };

  assert.equal(schemas.mcpInput.safeParse({ ...body, op: "resource.registerDisabled" }).success, true);
  assert.equal(schemas.mcpInput.safeParse(body).success, true, "keyed catalog, full: null (Studio's 'no full marker')");
  assert.equal(schemas.mcpInput.safeParse({ ...body, scopes: [{ scope: "notes:read", label: "Read" }] }).success, true, "array form still accepted");
  assert.equal(schemas.mcpInput.safeParse({ ...body, scopes: { "notes:read": { sensitive: "yes" } } }).success, false);
});

test("NATH-39: GET /bootstrap is an admin read returning the administrator's own setup state", () => {
  const route = STUDIO_API_V1_ROUTES.find(r => r.path === "/bootstrap");
  assert.ok(route);
  assert.equal(route.method, "GET");
  assert.equal(route.action, "bootstrap.read");
  assert.equal(route.stepUp ?? "admin-policy", "admin-policy");
});

test("schema-refused input never reaches the service (array redirectUri), and wildcard hosts are refused", async () => {
  const { createOAuthClient } = await import("../src/auth/admin-service.ts");
  const env = { DB: { prepare: () => ({ bind: () => ({ run: async () => ({}) }) }) }, NATHAN_ISSUER: "https://login.example.test" };
  for (const redirectUri of [["https://ok.example.test/a"], "https://*.example.test/cb", "https://a_b.example.test/cb"])
    await assert.rejects(createOAuthClient({ api: {} }, env, new Headers(), { name: "x", kind: "external", redirectUri }, "a"), /redirect/i, String(redirectUri));
});

test("fleet enrollment confines pending invitations to the verified parent and selected child", async () => {
  const t = setup();
  t.env.NATHAN_CONFIG_KEY = Buffer.alloc(32, 1).toString("base64url");
  // Shared Access mode: fleet operator rights need the Access-verified marker.
  const ADMIN_ORIGIN = "https://admin.login.example.test";
  t.env.NATHAN_ADMIN_ORIGIN = ADMIN_ORIGIN;
  let origin = ISSUER;
  const childIssuer = "https://login.child.example/api/auth";
  const post = (path, body) => call(t, path, { method: "POST", session: "admin", body, origin });
  const path = "/fleet/invitations";
  assert.equal((await post(path, { childIssuer })).status, 403);
  t.env.NATHAN_FLEET_PARENT = "true";
  assert.equal((await post(path, { childIssuer })).status, 403, "an allowlisted admin without Access is refused in shared mode");
  origin = ADMIN_ORIGIN;
  t.env[managementEmail] = PLAIN.email;
  assert.equal((await post(path, { childIssuer })).status, 403);
  t.env[managementEmail] = ADMIN.email;
  assert.equal((await post(path, { childIssuer: childIssuer + "/" })).status, 409);
  const responses = await Promise.all([post(path, { childIssuer }), post(path, { childIssuer })]);
  assert.deepEqual(responses.map(r => r.status).sort(), [200, 409]);
  const offer = responses.find(r => r.status === 200).json.data;
  const row = t.db.prepare("SELECT * FROM nathan_fleet_invitations").get();
  assert.equal(offer.parentIssuer, ISSUER + "/api/auth");
  assert.equal(row.id, offer.id);
  assert.equal(row.child_issuer, childIssuer);
  assert.equal(row.expires_at - row.created_at, 600);
  assert.equal(row.fingerprint, offer.fingerprint);
  assert.equal(JSON.parse(row.public_jwk).d, undefined);
  assert.match(row.sealed_private_key, /^v1\./);
  assert.ok(!JSON.stringify(row).includes(offer.code));
  const overview = await call(t, path, { session: "admin" });
  assert.equal(overview.json.data.invitations[0].state, "pending");
  assert.ok(!JSON.stringify(overview.json).includes(offer.code));
  assert.equal((await post(path + "/cancel", { id: offer.id, childIssuer: "https://other.example/api/auth" })).status, 409);
  assert.equal((await post(path + "/cancel", { id: offer.id, childIssuer })).status, 200);
  assert.deepEqual({ ...t.db.prepare("SELECT code_digest,sealed_private_key FROM nathan_fleet_invitations WHERE id=?").get(offer.id) },
    { code_digest: null, sealed_private_key: null });
  const second = (await post(path, { childIssuer })).json.data;
  t.run("UPDATE nathan_fleet_invitations SET expires_at=unixepoch()-1 WHERE id=?", second.id);
  assert.equal((await post(path, { childIssuer })).status, 200);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_fleet_invitations WHERE closed_at IS NULL").get().n, 1);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM oauthClient").get().n, 0);
  assert.equal(t.auditRows().filter(r => r.action === "fleet_invitation_issue" && r.outcome === "succeeded").length, 3);
});

test("a Nathan-admin-only parent grants fleet rights to a current, allowlisted administrator with a forced recent step-up", async () => {
  const t = setup();
  t.env.NATHAN_CONFIG_KEY = Buffer.alloc(32, 1).toString("base64url");
  // An ordinary-session policy: Studio reads need no step-up, fleet actions still do.
  t.env.NATHAN_ADMIN_STEPUP_REQUIRED = "false";
  const childIssuer = "https://login.child.example/api/auth";
  const path = "/fleet/invitations";
  const issue = session => call(t, path, { method: "POST", session, body: { childIssuer } });
  const read = session => call(t, path, { session });
  assert.equal((await issue("admin")).status, 403, "not a fleet parent");
  t.env.NATHAN_FLEET_PARENT = "true";
  assert.equal((await issue("user")).status, 403, "not an administrator");
  assert.equal((await read("nostep")).status, 403, "fleet reads need a recent step-up");
  assert.equal((await call(t, "/users", { session: "nostep" })).status, 200, "the deployment policy itself needs none");
  const issued = await issue("admin");
  assert.equal(issued.status, 200, JSON.stringify(issued.json));
  assert.equal(issued.json.data.parentIssuer, ISSUER + "/api/auth");
  assert.equal((await read("admin")).status, 200);
  // A granted (not allowlisted) administrator is refused.
  t.env.NATHAN_ADMIN_EMAILS = "someone-else@example.test";
  t.run("UPDATE nathan_bootstrap_status SET admin_user_id='someone-else', admin_email='someone-else@example.test'");
  t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,'root')", ADMIN.id, ADMIN.email);
  assert.equal((await call(t, "/users", { session: "admin" })).status, 200, "still a current administrator");
  assert.equal((await read("admin")).status, 403, "but not on the allowlist");
  // An allowlisted administrator whose step-up has lapsed is refused.
  t.env.NATHAN_ADMIN_EMAILS = ADMIN.email;
  assert.equal((await read("admin")).status, 200);
  t.run("UPDATE nathan_admin_assurance SET verified_at=unixepoch()-901");
  assert.equal((await read("admin")).status, 403, "step-up older than 15 minutes");
  // A dedicated installation never accepts fleet rights without the Access marker.
  t.run("UPDATE nathan_admin_assurance SET verified_at=unixepoch()");
  t.env.NATHAN_APP_ID = "customer";
  assert.equal((await read("admin")).status, 403);
});

test("the parent audits every enrollment proof it signs or refuses, without the code or key material", async () => {
  const { proveInvitation } = await import("../src/auth/fleet/enrollment-proof.ts");
  const t = setup();
  t.env.NATHAN_CONFIG_KEY = Buffer.alloc(32, 1).toString("base64url");
  t.env.NATHAN_FLEET_PARENT = "true";
  const childIssuer = "https://login.child.example/api/auth";
  const offer = (await call(t, "/fleet/invitations", { method: "POST", session: "admin", body: { childIssuer } })).json.data;
  assert.ok(offer?.id);
  const nonce = Buffer.alloc(32, 7).toString("base64url");
  const proofs = () => t.auditRows().filter(r => r.action === "fleet_invitation_proof");
  const proof = await proveInvitation(t.env, childIssuer, { offer, nonce });
  assert.ok(proof?.assertion);
  assert.deepEqual(proofs(), [{ actor: "fleet-child:" + childIssuer, action: "fleet_invitation_proof", target: offer.id, outcome: "succeeded" }]);
  assert.equal(await proveInvitation(t.env, "https://login.other.example/api/auth", { offer, nonce }), null);
  assert.equal(await proveInvitation(t.env, childIssuer, { offer: { ...offer, code: Buffer.alloc(32, 9).toString("base64url") }, nonce }), null);
  assert.equal(await proveInvitation(t.env, childIssuer, { offer: { ...offer, code: 42 }, nonce }), null);
  assert.equal(await proveInvitation(t.env, undefined, { offer, nonce }), null);
  t.env.NATHAN_FLEET_PARENT = "false";
  assert.equal(await proveInvitation(t.env, childIssuer, { offer, nonce }), null);
  assert.deepEqual(proofs().slice(1).map(r => [r.actor, r.target, r.outcome]), [
    ["fleet-child:https://login.other.example/api/auth", offer.id, "issuer_mismatch"],
    ["fleet-child:" + childIssuer, offer.id, "not_found"],
    ["fleet-child:" + childIssuer, "invalid", "invalid_request"],
    ["fleet-child:unbound", offer.id, "issuer_mismatch"],
    ["fleet-child:" + childIssuer, offer.id, "unavailable"]
  ]);
  const row = t.db.prepare("SELECT public_jwk,sealed_private_key FROM nathan_fleet_invitations WHERE id=?").get(offer.id);
  const logged = JSON.stringify(t.db.prepare("SELECT * FROM nathan_security_audit").all());
  for (const secret of [offer.code, nonce, row.sealed_private_key, JSON.parse(row.public_jwk).x, proof.assertion])
    assert.ok(!logged.includes(secret));
});

test("enrollment-proof refusals are rate limited before they are audited, one rate_limited audit per window", async () => {
  const { proveInvitation } = await import("../src/auth/fleet/enrollment-proof.ts");
  const t = setup();
  const childIssuer = "https://login.child.example/api/auth";
  const nonce = Buffer.alloc(32, 7).toString("base64url");
  const proofs = () => t.auditRows().filter(r => r.action === "fleet_invitation_proof");
  // Not a parent: each call would be an `unavailable` refusal; invalid input an `invalid_request`.
  for (let i = 0; i < 100; i++)
    assert.equal(await proveInvitation(t.env, childIssuer, i % 2 ? { nonce } : { offer: {}, nonce }), null);
  const rows = proofs();
  assert.equal(rows.filter(r => r.outcome !== "rate_limited").length, 30, "only calls within the limit are audited");
  assert.deepEqual(rows.filter(r => r.outcome === "rate_limited").length, 1, "over the limit, one audit per window");
  assert.ok(rows.every(r => r.actor === "fleet-child:" + childIssuer));
  // Another bound child has its own window; an unbound caller shares the `unbound` one.
  for (let i = 0; i < 40; i++) await proveInvitation(t.env, undefined, { nonce });
  assert.equal(proofs().filter(r => r.actor === "fleet-child:unbound").length, 31);
  assert.ok(!JSON.stringify(t.db.prepare("SELECT * FROM nathan_security_audit").all()).includes(nonce));
});

test("parent consent requires the enrolled local owner and fresh verification even on an ordinary-session deployment", async () => {
  const t = setup();
  const path = "/fleet/child/consents";
  assert.equal((await call(t, path, { session: "admin" })).status, 200);
  t.env.NATHAN_ADMIN_STEPUP_REQUIRED = "false";
  t.run("DELETE FROM nathan_admin_assurance");
  assert.equal((await call(t, path, { session: "admin" })).status, 403);
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-admin',?,'passkey')", ADMIN.id);
  t.run("UPDATE nathan_bootstrap_status SET admin_user_id='someone-else'");
  t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,'root')", ADMIN.id, ADMIN.email);
  assert.equal((await call(t, "/users", { session: "admin" })).status, 200);
  assert.equal((await call(t, path, { session: "admin" })).status, 403);
  t.env.NATHAN_BOOTSTRAP_REQUIRED = "false";
  assert.equal((await call(t, path, { session: "admin" })).status, 403);
});

// NATH-23: an app client on a child starts disabled and its secret is returned only once it is.
function betterAuthLikeCreate(t, { stripMetadata = false } = {}) {
  t.auth.api.adminCreateOAuthClient = async ({ body }) => {
    const client_id = "client-" + (t.created.length + 1);
    const metadata = stripMetadata || body.metadata === undefined ? null : JSON.stringify(body.metadata);
    t.run('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","userId","metadata","createdAt") VALUES (?,?,?,?,NULL,?,?,?)',
      client_id, client_id, body.client_name, JSON.stringify(body.redirect_uris ?? []), ADMIN.id, metadata, String(t.created.length));
    t.created.push(body);
    return { client_id, client_secret: "secret-" + client_id };
  };
}

test("startDisabled clients are disabled in the insert, linked to their reservation and audited", async () => {
  const t = setup();
  betterAuthLikeCreate(t);
  const body = { name: "FabForge", kind: "external", redirectUri: "https://fab.example.test/api/auth/callback/nathan", startDisabled: true };
  const r = await call(t, "/clients", { method: "POST", session: "admin", body });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.data.disabled, true);
  assert.equal(r.json.data.client_secret, "secret-client-1");
  assert.equal(t.db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').get("client-1").disabled, 1);
  assert.deepEqual({ ...t.db.prepare("SELECT requested_by,redirect_uri,client_id FROM nathan_client_registrations").get() },
    { requested_by: ADMIN.id, redirect_uri: body.redirectUri, client_id: "client-1" });
  assert.equal(t.auditRows().filter(a => a.action === "client_create").map(a => a.outcome).join(","), "attempted,succeeded_disabled");
  // The default is unchanged: without startDisabled a client is created as before.
  const plain = await call(t, "/clients", { method: "POST", session: "admin", body: { ...body, startDisabled: undefined } });
  assert.equal(plain.status, 200);
  assert.notEqual(t.db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').get("client-2").disabled, 1);
  assert.equal(t.created[1].metadata, undefined);
  assert.equal((await call(t, "/clients", { method: "POST", session: "admin", body: { ...body, startDisabled: "yes" } })).status, 400);
});

test("a client the trigger did not disable is disabled for review and its secret withheld", async () => {
  const t = setup();
  betterAuthLikeCreate(t, { stripMetadata: true });
  const body = { name: "Creator", kind: "external", redirectUri: "https://creator.example.test/api/auth/oauth2/callback/nathan", startDisabled: true };
  const r = await call(t, "/clients", { method: "POST", session: "admin", body });
  assert.equal(r.status, 409);
  assert.doesNotMatch(JSON.stringify(r.json), /secret-client-1/);
  assert.equal(t.db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').get("client-1").disabled, 1);
  assert.equal(t.db.prepare("SELECT client_id FROM nathan_client_registrations").get().client_id, null);
  assert.deepEqual(t.auditRows().filter(a => a.action === "client_create").map(a => a.outcome), ["attempted", "failed"]);
});

test("Studio machine and agent clients can start disabled without changing the default", async () => {
  const t = setup();
  betterAuthLikeCreate(t);
  const audience = "https://operations.example.test/api";
  t.run("INSERT INTO nathan_token_audiences(identifier,created_by) VALUES (?,?)", audience, ADMIN.id);

  const create = (name, kind, startDisabled) => call(t, "/tokens", { method: "POST", session: "admin",
    body: { op: "machine.create", audience, name, kind, startDisabled, confirm: "CONFIRM MACHINE CLIENT " + name } });

  for (const kind of ["machine", "agent"]) {
    const result = await create(kind + " jobs", kind, true);
    assert.equal(result.status, 200, JSON.stringify(result.json));
    const { client_id, client_secret, disabled } = result.json.data;
    assert.equal(disabled, true);
    assert.ok(client_secret);
    assert.deepEqual({ ...t.db.prepare('SELECT disabled, "redirectUris" FROM "oauthClient" WHERE "clientId"=?').get(client_id) },
      { disabled: 1, redirectUris: "[]" });
    assert.deepEqual({ ...t.db.prepare("SELECT requested_by,redirect_uri FROM nathan_client_registrations WHERE client_id=?").get(client_id) },
      { requested_by: ADMIN.id, redirect_uri: "[]" });
    assert.doesNotMatch(JSON.stringify(t.auditRows()), new RegExp(client_secret));
  }

  const older = await create("Existing API behavior", "machine", undefined);
  assert.equal(older.status, 200, JSON.stringify(older.json));
  assert.notEqual(t.db.prepare('SELECT disabled FROM "oauthClient" WHERE "clientId"=?').get(older.json.data.client_id).disabled, 1);
  assert.equal(t.created.at(-1).metadata, undefined);
  assert.equal((await create("Invalid flag", "machine", "yes")).status, 400);
  t.db.close();
});

test("a failed machine start-disabled check removes the client and withholds its secret", async () => {
  const t = setup();
  betterAuthLikeCreate(t, { stripMetadata: true });
  const audience = "https://operations.example.test/api";
  t.run("INSERT INTO nathan_token_audiences(identifier,created_by) VALUES (?,?)", audience, ADMIN.id);

  const result = await call(t, "/tokens", { method: "POST", session: "admin",
    body: { op: "machine.create", audience, name: "Jobs", startDisabled: true, confirm: "CONFIRM MACHINE CLIENT Jobs" } });

  assert.equal(result.status, 409);
  assert.doesNotMatch(JSON.stringify(result.json), /secret-client-1/);
  assert.equal(t.db.prepare('SELECT count(*) AS n FROM "oauthClient"').get().n, 0);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_client_registrations").get().n, 0);
  assert.deepEqual(t.auditRows().filter(row => row.action === "machine_client_create").map(row => row.outcome), ["attempted", "failed"]);
  t.db.close();
});

test("a machine registration interrupted after insert is reclaimed by its reservation", async () => {
  const t = setup();
  betterAuthLikeCreate(t);
  const create = t.auth.api.adminCreateOAuthClient;
  t.auth.api.adminCreateOAuthClient = async args => {
    await create(args);
    throw Error("Registration interrupted before returning credentials");
  };

  const audience = "https://operations.example.test/api";
  t.run("INSERT INTO nathan_token_audiences(identifier,created_by) VALUES (?,?)", audience, ADMIN.id);

  const result = await call(t, "/tokens", { method: "POST", session: "admin",
    body: { op: "machine.create", name: "Jobs", audience, startDisabled: true, confirm: "CONFIRM MACHINE CLIENT Jobs" } });

  assert.equal(result.status, 409);
  assert.equal(t.db.prepare('SELECT count(*) AS n FROM "oauthClient"').get().n, 0);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_client_registrations").get().n, 0);
  t.db.close();
});

test("the fleet registry lists only this parent's children and follows the fleet access rule", async () => {
  const t = setup();
  const parent = ISSUER + "/api/auth";
  t.run(`INSERT INTO nathan_fleet_instances(child_issuer,parent_issuer,app,stage,hostname,ownership,registered_by)
    VALUES ('https://id.fab.example.test/api/auth',?,'fab','production','id.fab.example.test','owned','cli:test')`, parent);
  t.run(`INSERT INTO nathan_fleet_instances(child_issuer,parent_issuer,app,stage,hostname,ownership,registered_by)
    VALUES ('https://id.other.example.test/api/auth','https://elsewhere.example.test/api/auth','other','production','id.other.example.test','owned','cli:test')`);
  assert.equal((await call(t, "/fleet/instances", { session: "admin" })).status, 403);
  t.env.NATHAN_FLEET_PARENT = "true";
  t.env[managementEmail] = ADMIN.email;
  const r = await call(t, "/fleet/instances", { session: "admin" });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json.data.instances.map(i => i.hostname), ["id.fab.example.test"]);
  assert.equal(r.json.data.instances[0].ownership, "owned");
  assert.equal((await call(t, "/fleet/instances", { session: "user" })).status, 403);
  // The schema refuses a mismatched hostname and a self-registration.
  assert.throws(() => t.run(`INSERT INTO nathan_fleet_instances(child_issuer,parent_issuer,app,stage,hostname,ownership,registered_by)
    VALUES ('https://id.x.example.test/api/auth',?,'x','production','id.y.example.test','owned','cli')`, parent));
  assert.throws(() => t.run(`INSERT INTO nathan_fleet_instances(child_issuer,parent_issuer,app,stage,hostname,ownership,registered_by)
    VALUES (?,?,'self','production','login.example.test','owned','cli')`, parent, parent));
});

test("legacy installations never skip the forced step-up for fleet and fleet-child actions", async () => {
  const { adminAssurance } = await import("../src/auth/bootstrap.ts");
  const t = setup();
  t.env.NATHAN_CONFIG_KEY = Buffer.alloc(32, 1).toString("base64url");
  Object.assign(t.env, { NATHAN_BOOTSTRAP_REQUIRED: "false", NATHAN_ADMIN_STEPUP_REQUIRED: "false", NATHAN_FLEET_PARENT: "true" });
  t.run("DELETE FROM nathan_admin_assurance");
  assert.deepEqual(await adminAssurance(t.env, ADMIN.id, "s-admin"), { ok: true }, "ordinary legacy policy unchanged");
  assert.deepEqual(await adminAssurance(t.env, ADMIN.id, "s-admin", true), { ok: false, reason: "step_up_required" });
  const child = await call(t, "/fleet/child/consents", { session: "admin" });
  assert.equal(child.status, 403);
  assert.equal(child.json.error.code, "step_up_required");
  const parent = await call(t, "/fleet/invitations", { session: "admin" });
  assert.equal(parent.status, 403);
  assert.equal(parent.json.error.code, "step_up_required");
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-admin',?,'passkey')", ADMIN.id);
  assert.deepEqual(await adminAssurance(t.env, ADMIN.id, "s-admin", true), { ok: true });
  // Even freshly verified, a legacy Nathan-admin-only parent grants no fleet rights.
  assert.equal((await call(t, "/fleet/invitations", { session: "admin" })).status, 403);
  assert.equal((await call(t, "/fleet/invitations", { method: "POST", session: "admin", body: { childIssuer: "https://login.child.example/api/auth" } })).status, 403);
  t.env.NATHAN_BOOTSTRAP_REQUIRED = "true";
  assert.equal((await call(t, "/fleet/invitations", { session: "admin" })).status, 200);
});

// ---- Directory attributes (NATH-61) -------------------------------------------------------------

test("directory attributes: Studio overrides by key, manager by email, ladder ranks, audit names keys never values", async () => {
  const t = setup();
  const post = body => call(t, "/directory", { method: "POST", session: "admin", body });
  t.run("INSERT INTO nathan_user_attribute_values(user_id,key,source_kind,source_id,value,updated_by) VALUES ('u-user','costCenter','scim','acme','4100','scim:acme'),('u-user','level','scim','acme','IC5','scim:acme')");
  let r = await post({ op: "set", userId: "u-user", attributes: { costCenter: "9999", manager: "BOB@example.test", isManager: true } });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(r.json.data.changed, ["costCenter", "isManager", "manager"]);
  r = await call(t, "/directory/user?id=u-user", { session: "admin" });
  assert.equal(r.status, 200);
  const view = r.json.data;
  assert.equal(view.profile.costCenter, "9999");
  assert.equal(view.profile.manager.email, "bob@example.test");
  assert.equal(view.profile.isManager, true);
  assert.equal(view.profile.isManagerSource, "flag");
  assert.equal(view.profile.level, "IC5");
  assert.equal(view.profile.levelRank, null);
  assert.deepEqual(view.values.find(v => v.key === "manager"), { key: "manager", source: "studio", value: "bob@example.test", updatedBy: "u-admin", updatedAt: view.values.find(v => v.key === "manager").updatedAt });
  assert.ok(view.values.some(v => v.key === "costCenter" && v.source === "scim:acme" && v.value === "4100"), "source values stay visible under the override");

  // Clearing the override lets the source apply again; a replay changes nothing.
  r = await post({ op: "set", userId: "u-user", attributes: { costCenter: null } });
  assert.deepEqual(r.json.data.changed, ["costCenter"]);
  assert.deepEqual((await post({ op: "set", userId: "u-user", attributes: { costCenter: null } })).json.data.changed, []);
  assert.equal((await call(t, "/directory/user?id=u-user", { session: "admin" })).json.data.profile.costCenter, "4100");

  // Ladder: lowest first, explicit confirmation, re-ranks existing profiles.
  assert.equal((await post({ op: "ladder", levels: ["IC4", "IC5"], confirm: "yes" })).status, 409);
  assert.equal((await post({ op: "ladder", levels: ["IC4", "ic4"], confirm: "CONFIRM LEVEL LADDER" })).status, 409, "duplicates (any case) are refused");
  assert.equal((await post({ op: "ladder", levels: ["IC3", "IC4", "IC5"], confirm: "CONFIRM LEVEL LADDER" })).status, 200);
  assert.equal((await call(t, "/directory/user?id=u-user", { session: "admin" })).json.data.profile.levelRank, 2);
  assert.deepEqual((await call(t, "/directory/settings", { session: "admin" })).json.data.levels, ["IC3", "IC4", "IC5"]);

  // Refusals: own manager, unknown manager, unknown key, bad value, unknown user, unknown source.
  for (const [body, message] of [
    [{ op: "set", userId: "u-user", attributes: { manager: "user@example.test" } }, "A user cannot be their own manager"],
    [{ op: "set", userId: "u-user", attributes: { manager: "nobody@example.test" } }, "Manager not found: give a Nathan user's email"],
    [{ op: "set", userId: "u-user", attributes: { salary: "1" } }, "Unknown directory attribute"],
    [{ op: "set", userId: "u-user", attributes: { title: "a\u0000b" } }, "Invalid value for title"],
    [{ op: "set", userId: "u-nobody", attributes: { title: "x" } }, "User not found"],
    [{ op: "priority", kind: "scim", id: "missing", priority: 5 }, "Unknown attribute source"],
    [{ op: "set", userId: "u-user", attributes: { manager: "x".repeat(140) + "@example.test" } }, "Manager not found: give a Nathan user's email"]
  ]) {
    const refused = await post(body);
    assert.equal(refused.status, 409, JSON.stringify(body));
    assert.equal(refused.json.error.message, message);
  }
  const rows = t.auditRows().filter(a => a.action.startsWith("directory_"));
  assert.ok(rows.some(a => a.action === "directory_attributes_set" && a.target === "u-user:costCenter,isManager,manager" && a.outcome === "succeeded"));
  assert.ok(rows.some(a => a.action === "directory_attributes_set" && a.target === "u-user" && a.outcome === "rejected"));
  assert.ok(rows.some(a => a.action === "directory_level_ladder_set" && a.outcome === "succeeded"));
  assert.ok(!JSON.stringify(rows).includes("9999") && !JSON.stringify(rows).includes("bob@"), "values never reach the audit log");
});

test("directory source priority re-resolves the source's users", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('acme','example.test','t'),('hr2','example.test','t')");
  t.run("INSERT INTO nathan_user_attribute_values(user_id,key,source_kind,source_id,value,updated_by) VALUES ('u-user','department','scim','acme','A','s'),('u-user','department','scim','hr2','B','s')");
  const post = body => call(t, "/directory", { method: "POST", session: "admin", body });
  assert.equal((await post({ op: "priority", kind: "scim", id: "hr2", priority: 5 })).status, 200);
  assert.equal((await call(t, "/directory/user?id=u-user", { session: "admin" })).json.data.profile.department, "B");
  assert.equal((await post({ op: "priority", kind: "scim", id: "hr2", priority: 500 })).status, 200);
  assert.equal((await call(t, "/directory/user?id=u-user", { session: "admin" })).json.data.profile.department, "A");
});
