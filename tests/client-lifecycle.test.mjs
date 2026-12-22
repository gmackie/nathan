/**
 * IAM suite, Phase 3: the OAuth client lifecycle in Identity Studio (src/auth/client-lifecycle.ts),
 * through the real Studio API router on node:sqlite with every migration applied.
 *
 * Refusals first: every client origin against every operation, then each operation's own rules.
 * The load-bearing properties: an operation a client's origin does not allow changes nothing; a
 * redirect change ends what was granted for the old destinations; a secret appears in exactly one
 * response and never in an audit row, an error or a read.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { hashClientSecret } from "../src/mcp/client-registration.mjs";

const { handleStudioApiV1, STUDIO_API_V1 } = await import("../src/auth/studio-api/index.ts");
const lifecycle = await import("../src/auth/client-lifecycle.ts");
const { ensureNathanMcpClient } = await import("../src/auth/first-party-mcp-client.ts");
const { updateRedirects, rotateSecret, deleteClient } = await import("../src/auth/mcp-clients.ts");
const { setOAuthClientDisabledWithMcp } = await import("../src/auth/admin-service.ts");
const { hostedAppearance } = await import("../src/auth/hosted-pages.tsx");

const ISSUER = "https://login.example.test";
const ADMIN = { id: "u-admin", email: "admin@example.test", emailVerified: true, role: "admin", name: "Admin" };
const OLD_SECRET = "old-secret-0123456789abcdefghijklmnopqrstuv";
const AUTH_CODE = ["authorization_code", "refresh_token"];

async function setup({ realm = false } = {}) {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const rows = (sql, ...params) => db.prepare(sql).all(...params).map(r => ({ ...r }));
  const issuer = realm ? "https://login.realm.test" : ISSUER;

  for (const [id, email, role] of [[ADMIN.id, ADMIN.email, "admin"], ["u-bob", "bob@example.test", "user"], ["u-eve", "eve@example.test", "user"]])
    run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,?)', id, id, email, role);
  run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (\'s-admin\',\'s-admin\',?,unixepoch()+3600,unixepoch(),unixepoch())', ADMIN.id);
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf-1',?,?,'complete')", ADMIN.email, ADMIN.id);
  run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (\'pk1\',\'k\',?,\'cred\',0,\'singleDevice\',0)', ADMIN.id);
  run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf1\',\'s\',\'[]\',?,1)', ADMIN.id);
  run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-admin',?,'passkey')", ADMIN.id);

  // Better Auth seeds Nathan's own resources from src/auth/instance.ts.
  for (const path of ["/mcp", "/directory", "/people"])
    run('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (?,?,?,\'0\')', "r" + path, issuer + path, path);
  run("INSERT INTO nathan_applications(id,hostname) VALUES ('billing','billing.example.test'),('support','support.example.test')");

  if (realm) run("INSERT INTO nathan_domain_realms(apex,issuer_hostname,account_id,zone_id,registered_by,registration_mode) VALUES ('realm.test','login.realm.test','acct','zone','installer','approved-only')");

  const created = [];

  const auth = { api: {
    getSession: async ({ headers }) => headers.get("Cookie") === "admin" ? { user: ADMIN, session: { id: "s-admin" } } : null,
    // Like Better Auth: the row carries the creating administrator and the metadata, so the start-disabled trigger sees them.
    adminCreateOAuthClient: async ({ body }) => {
      const client_id = "created-" + (created.length + 1);
      const secret = body.token_endpoint_auth_method === "none" ? undefined : "issued-secret-" + crypto.randomUUID();
      run('INSERT INTO "oauthClient"("id","clientId","clientSecret","name","redirectUris","disabled","tokenEndpointAuthMethod","applicationType","grantTypes","userId","metadata","createdAt") VALUES (?,?,?,?,?,NULL,?,?,?,?,?,?)',
        client_id, client_id, secret ? await hashClientSecret(secret) : null, body.client_name, JSON.stringify(body.redirect_uris ?? []),
        body.token_endpoint_auth_method ?? null, body.application_type ?? null, JSON.stringify(body.grant_types ?? []), ADMIN.id,
        body.metadata ? JSON.stringify(body.metadata) : null, "2026-01-0" + (created.length + 1));

      for (const resource of body.resources ?? [])
        run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (?,?,?,\'0\')', crypto.randomUUID(), client_id, resource);
      created.push({ body, secret });

      return { client_id, client_secret: secret };
    }
  } };

  const env = {
    DB: d1(db), NATHAN_ISSUER: issuer, NATHAN_ADMIN_EMAILS: ADMIN.email, NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_SECURITY_PROFILE: "business",
    NATHAN_ADMIN_STEPUP_REQUIRED: "true", ENTERPRISE_SSO: "false", ENABLE_PASSWORD: "false", NATHAN_REALM_APEX: realm ? "realm.test" : "",
    BETTER_AUTH_SECRET: "better-auth-secret-for-tests-0123456789"
  };

  /** Inserts a client row as its origin leaves it. */
  const client = async (id, over = {}) => {
    const c = { name: id, redirectUris: ["https://" + id + ".example.test/callback"], secret: OLD_SECRET, authMethod: "client_secret_basic",
      applicationType: "web", grantTypes: AUTH_CODE, disabled: 0, backchannel: null, endSession: null, metadata: null, resources: [], ...over };

    run('INSERT INTO "oauthClient"("id","clientId","clientSecret","name","redirectUris","disabled","tokenEndpointAuthMethod","applicationType","grantTypes","backchannelLogoutUri","enableEndSession","metadata","userId","createdAt") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
      id, id, c.secret ? await hashClientSecret(c.secret) : null, c.name, JSON.stringify(c.redirectUris), c.disabled, c.authMethod, c.applicationType,
      JSON.stringify(c.grantTypes), c.backchannel, c.endSession, c.metadata, ADMIN.id, "2025-01-01T00:00:00.000Z");

    for (const resource of c.resources)
      run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (?,?,?,\'0\')', crypto.randomUUID(), id, resource);

    return id;
  };

  /** Gives a client a consent, a live refresh token, a stored access token and an unredeemed authorization code. */
  const grant = (id, user = "u-bob") => {
    const n = crypto.randomUUID(), later = new Date(Date.now() + 3600_000).toISOString(), at = new Date().toISOString();
    run('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (?,?,?,?,?,?)', "consent-" + n, id, user, '["openid"]', at, at);
    run('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","scopes") VALUES (?,?,?,?,?,?,?)', "rt-" + n, "rt-" + n, id, user, later, at, '["openid"]');
    run('INSERT INTO "oauthAccessToken"("id","token","clientId","userId","refreshId","expiresAt","createdAt","scopes") VALUES (?,?,?,?,?,?,?,?)', "at-" + n, "at-" + n, id, user, "rt-" + n, later, at, '["openid"]');
    run('INSERT INTO "verification"("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (?,?,?,?,?,?)', "code-" + n, "code-" + n,
      JSON.stringify({ type: "authorization_code", query: { client_id: id, redirect_uri: "https://" + id + ".example.test/callback" }, userId: user }), later, at, at);
  };

  const granted = id => ({
    consents: rows('SELECT 1 FROM "oauthConsent" WHERE "clientId"=?', id).length, refresh: rows('SELECT 1 FROM "oauthRefreshToken" WHERE "clientId"=?', id).length,
    access: rows('SELECT 1 FROM "oauthAccessToken" WHERE "clientId"=?', id).length,
    codes: rows('SELECT 1 FROM "verification" WHERE json_valid("value") AND json_extract("value",\'$.query.client_id\')=?', id).length
  });

  const row = id => rows('SELECT * FROM "oauthClient" WHERE "clientId"=?', id)[0];
  const audit = (action) => rows("SELECT actor,action,target,outcome FROM nathan_security_audit" + (action ? " WHERE action=?" : "") + " ORDER BY rowid", ...(action ? [action] : []));

  const api = async (path, body) => {
    const post = body !== undefined;

    const response = await handleStudioApiV1(new Request(issuer + STUDIO_API_V1 + path, {
      method: post ? "POST" : "GET", body: post ? JSON.stringify(body) : undefined,
      headers: { Cookie: "admin", ...(post && { Origin: issuer, "Content-Type": "application/json" }) }
    }), env, auth);

    const text = await response.text();

    return { status: response.status, text, json: JSON.parse(text), data: JSON.parse(text).data, error: JSON.parse(text).error };
  };

  return { db, run, rows, env, auth, created, client, grant, granted, row, audit, api, issuer };
}

/** No visible text holds a secret: responses already collected, every audit row, and the reads. */
async function assertNoSecret(t, secrets, ...visible) {
  const reads = [];

  for (const path of ["/clients", "/clients?limit=100", "/clients/admin-mcp", "/applications", "/audit"]) reads.push((await t.api(path)).text);

  for (const { clientId } of t.rows('SELECT "clientId" FROM "oauthClient"')) reads.push((await t.api("/clients/detail?id=" + clientId)).text);
  const text = JSON.stringify([visible, reads, t.audit()]);

  for (const secret of secrets.filter(Boolean)) assert.ok(!text.includes(secret), "a client secret is visible outside its one-time response");
}

// ---- The refusal matrix -------------------------------------------------------------------------

/** One client of every origin. */
async function everyOrigin(t) {
  const origin = t.issuer;
  await t.client("studio-web");
  await t.client("studio-native", { secret: null, authMethod: "none", applicationType: "native", redirectUris: ["io.example.mobile:/oauth"] });
  await t.client("gateway", { redirectUris: ["https://gw.example.test/__nathan/callback"], backchannel: "https://gw.example.test/__nathan/backchannel", endSession: 1 });
  await t.client("mcp-registered");
  t.run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by,purpose) VALUES ('levelforge/staging','mcp-registered','t','u-admin','sign-in')");
  await t.client("admin-mcp-registered", { secret: null, authMethod: "none", applicationType: "native",
    redirectUris: ["http://127.0.0.1:3773/oauth/callback"], resources: [origin + "/mcp"] });
  t.run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by,purpose,studio_enable_required) VALUES ('t3/desktop','admin-mcp-registered','t','u-admin','admin-mcp',1)");
  await t.client("admin-mcp-studio", { redirectUris: ["https://agent.example.test/callback"], resources: [origin + "/mcp"] });
  t.run('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (\'r-api\',\'https://api.example.test\',\'api\',\'0\')');
  t.run("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES ('https://api.example.test','billing','u-admin')");
  await t.client("machine", { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null, resources: ["https://api.example.test"] });
  await t.client("agent", { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null, resources: ["https://api.example.test"] });
  t.run("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES ('agent','agent','u-admin')");
  await t.client("directory", { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null, resources: [origin + "/directory"] });
  await t.client("people", { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null, resources: [origin + "/people"] });
  assert.equal(await ensureNathanMcpClient(t.env), "created");
}

const OPERATIONS = {
  rename: id => ["/clients/rename", { clientId: id, name: "Renamed " + id }],
  redirects: id => ["/clients/redirects", { clientId: id, redirectUris: ["https://moved.example.test/callback"], confirm: "CONFIRM REDIRECTS " + id }],
  logout: id => ["/clients/logout", { clientId: id, endSession: true, postLogoutRedirectUris: ["https://moved.example.test/signed-out"] }],
  rotate: id => ["/clients/rotate", { clientId: id, confirm: "CONFIRM ROTATE " + id }],
  appearance: id => ["/clients/appearance", { clientId: id, appearance: { wordmark: "Billing" } }],
  link: id => ["/applications/clients", { op: "link", clientId: id, app: "billing" }],
  delete: id => ["/clients/delete", { clientId: id, confirm: "CONFIRM DELETE " + id }]
};

/** What each origin refuses, and the reason it gives. Anything not listed is allowed. */
const FIRST_PARTY = /nathan-mcp client allows enable and disable only/;
const NO_REDIRECTS = /client credentials only/;

const REFUSED = {
  "nathan-mcp": { rename: FIRST_PARTY, redirects: FIRST_PARTY, logout: FIRST_PARTY, rotate: FIRST_PARTY, appearance: FIRST_PARTY, link: FIRST_PARTY, delete: FIRST_PARTY },
  "studio-native": { rotate: /no secret/ },
  gateway: { logout: /gateway handles its own sign-out/ },
  "admin-mcp-registered": { logout: /Admin MCP clients/, rotate: /no secret/, appearance: /stock pages/, link: /belongs to Nathan itself/ },
  "admin-mcp-studio": { logout: /Admin MCP clients/, appearance: /stock pages/, link: /belongs to Nathan itself/ },
  machine: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS },
  agent: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS },
  directory: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS, link: /belongs to Nathan itself/ },
  people: { redirects: NO_REDIRECTS, logout: NO_REDIRECTS, appearance: NO_REDIRECTS, link: /belongs to Nathan itself/ }
};

const ORIGINS = { "studio-web": "studio", "studio-native": "studio", gateway: "studio", "mcp-registered": "mcp-registered", "admin-mcp-registered": "mcp-registered",
  "admin-mcp-studio": "studio", machine: "machine", agent: "machine", directory: "directory", people: "people", "nathan-mcp": "first-party" };

test("every client origin is classified from stored rows, and the detail read reports the same matrix", async () => {
  const t = await setup();
  await everyOrigin(t);

  for (const [id, origin] of Object.entries(ORIGINS)) {
    const detail = await t.api("/clients/detail?id=" + id);
    assert.equal(detail.status, 200, id);
    assert.equal(detail.data.client.origin, origin, id);

    for (const operation of Object.keys(OPERATIONS)) {
      const expected = REFUSED[id]?.[operation];
      assert.equal(detail.data.capabilities[operation].allowed, !expected, id + " " + operation);

      if (expected) assert.match(detail.data.capabilities[operation].reason, expected, id + " " + operation);
    }
  }

  assert.equal((await t.api("/clients/detail?id=gateway")).data.client.gateway, true);
  assert.equal((await t.api("/clients/detail?id=agent")).data.client.principalKind, "agent");

  for (const id of ["admin-mcp-registered", "admin-mcp-studio", "nathan-mcp"]) assert.equal((await t.api("/clients/detail?id=" + id)).data.client.adminMcp, true, id);
});

test("an operation a client's origin does not allow is refused, audited and changes nothing", async () => {
  const t = await setup();
  await everyOrigin(t);

  for (const [id, refusals] of Object.entries(REFUSED)) {
    for (const [operation, reason] of Object.entries(refusals)) {
      const before = JSON.stringify([t.row(id), t.rows("SELECT * FROM nathan_application_clients"), t.rows('SELECT * FROM "oauthClientResource" ORDER BY "id"')]);
      const audited = t.audit().length;
      const [path, body] = OPERATIONS[operation](id);
      const result = await t.api(path, body);
      assert.equal(result.status, 409, id + " " + operation + " " + result.text);
      assert.equal(result.error.code, "operation_rejected");
      assert.match(result.error.message, reason, id + " " + operation);
      assert.equal(JSON.stringify([t.row(id), t.rows("SELECT * FROM nathan_application_clients"), t.rows('SELECT * FROM "oauthClientResource" ORDER BY "id"')]), before, id + " " + operation + " changed something");
      assert.deepEqual(t.audit().slice(audited).map(r => r.outcome), ["attempted", "refused"], id + " " + operation);
      assert.ok(!result.text.includes(OLD_SECRET));
    }
  }

  // The built-in client still allows the one thing it should: enable and disable.
  t.auth.api.adminUpdateOAuthClient = async ({ body }) => { t.run('UPDATE "oauthClient" SET "disabled"=? WHERE "clientId"=?', body.update.disabled ? 1 : 0, body.client_id); };

  assert.equal((await t.api("/clients/status", { clientId: "nathan-mcp", disabled: true })).status, 200);
  assert.equal(t.row("nathan-mcp").disabled, 1);
});

test("every operation the matrix allows succeeds for that origin", async () => {
  for (const [id] of Object.entries(ORIGINS)) {
    for (const operation of Object.keys(OPERATIONS)) {
      if (REFUSED[id]?.[operation]) continue;
      const t = await setup();
      await everyOrigin(t);
      let [path, body] = OPERATIONS[operation](id);

      // Each kind's own redirect rules still apply to an allowed change.
      if (operation === "redirects" && id === "gateway") body = { ...body, redirectUris: ["https://moved.example.test/__nathan/callback"] };

      if (operation === "redirects" && id === "studio-native") body = { ...body, redirectUris: ["io.example.mobile:/moved"] };

      if (operation === "logout" && id === "studio-native") body = { ...body, postLogoutRedirectUris: ["io.example.mobile:/signed-out"] };
      const result = await t.api(path, body);
      assert.equal(result.status, 200, id + " " + operation + " " + result.text);
    }
  }
});

test("unknown clients are 404 on reads and writes, and a malformed client ID never reaches the service", async () => {
  const t = await setup();

  for (const path of ["/clients/detail?id=nope", "/clients/impact?id=nope"]) {
    const read = await t.api(path);
    assert.equal(read.status, 404, path);
    assert.equal(read.error.code, "not_found");
  }

  for (const operation of Object.keys(OPERATIONS)) {
    const [path, body] = OPERATIONS[operation]("nope");
    const result = await t.api(path, body);
    assert.equal(result.status, 404, operation);
  }

  const bad = await t.api("/clients/delete", { clientId: "no spaces allowed", confirm: "CONFIRM DELETE no spaces allowed" });
  assert.equal(bad.status, 400);
  assert.equal(bad.error.code, "validation_failed");
  assert.deepEqual(t.audit("clients.delete").map(r => r.outcome), ["refused_schema"]);
});

// ---- Rename -------------------------------------------------------------------------------------

test("rename changes only the name and records the old and the new one", async () => {
  const t = await setup();
  await t.client("billing-web", { name: "Billing" });
  const result = await t.api("/clients/rename", { clientId: "billing-web", name: "  Billing portal " });
  assert.deepEqual(result.data, { clientId: "billing-web", name: "Billing portal", previous: "Billing" });
  assert.equal(t.row("billing-web").name, "Billing portal");
  assert.deepEqual(t.audit("client_rename").map(r => [r.target, r.outcome]),
    [["billing-web", "attempted"], ['billing-web from="Billing" to="Billing portal"', "succeeded"]]);

  for (const name of ["<b>Billing</b>", "line\nbreak", "   "]) {
    const refused = await t.api("/clients/rename", { clientId: "billing-web", name });
    assert.equal(refused.status, 409, JSON.stringify(name));
  }

  assert.equal((await t.api("/clients/rename", { clientId: "billing-web", name: "Billing portal" })).error.message, "The name is unchanged");
  assert.equal(t.row("billing-web").name, "Billing portal");
});

// ---- Redirect URIs ------------------------------------------------------------------------------

test("a redirect change needs the confirm string naming the client, and ends what was granted for the old destinations", async () => {
  const t = await setup();
  await t.client("billing-web");
  await t.client("other");
  t.grant("billing-web", "u-bob"); t.grant("billing-web", "u-eve"); t.grant("other");
  const next = ["https://billing.example.test/auth/callback", "https://staging.billing.example.test/auth/callback"];

  const impact = (await t.api("/clients/impact?id=billing-web")).data;
  assert.deepEqual({ consents: impact.consents, refreshTokens: impact.refreshTokens, accessTokens: impact.accessTokens, people: impact.people },
    { consents: 2, refreshTokens: 2, accessTokens: 2, people: 2 });
  assert.equal(impact.confirm.redirects, "CONFIRM REDIRECTS billing-web");

  for (const confirm of ["CONFIRM REDIRECTS other", "confirm redirects billing-web", ""]) {
    const refused = await t.api("/clients/redirects", { clientId: "billing-web", redirectUris: next, confirm });
    assert.equal(refused.status, 409, confirm);
    assert.equal(refused.error.message, "Explicit confirmation required");
  }

  assert.deepEqual(JSON.parse(t.row("billing-web").redirectUris), ["https://billing-web.example.test/callback"]);
  assert.deepEqual(t.granted("billing-web"), { consents: 2, refresh: 2, access: 2, codes: 2 }, "a refused change revokes nothing");

  const changed = await t.api("/clients/redirects", { clientId: "billing-web", redirectUris: next, confirm: "CONFIRM REDIRECTS billing-web" });
  assert.equal(changed.status, 200, changed.text);
  assert.deepEqual(changed.data.redirectUris, next);
  assert.deepEqual(changed.data.previous, ["https://billing-web.example.test/callback"]);
  assert.deepEqual(changed.data.ended, { consents: 2, refreshTokens: 2, accessTokens: 2, people: 2 });
  assert.deepEqual(JSON.parse(t.row("billing-web").redirectUris), next);
  assert.deepEqual(t.granted("billing-web"), { consents: 0, refresh: 0, access: 0, codes: 0 }, "consents, tokens and unredeemed codes are gone");
  assert.deepEqual(t.granted("other"), { consents: 1, refresh: 1, access: 1, codes: 1 }, "another client's grants are untouched");
  assert.equal(t.row("billing-web").disabled, 0, "Studio does not disable the client");
  // The audit row holds the old and the new destinations.
  const success = t.audit("client_redirects").find(r => r.outcome === "succeeded");
  assert.equal(success.target, 'billing-web from=["https://billing-web.example.test/callback"] to=' + JSON.stringify(next));
  assert.equal((await t.api("/clients/redirects", { clientId: "billing-web", redirectUris: next, confirm: "CONFIRM REDIRECTS billing-web" })).error.message,
    "The redirect URIs are unchanged");
});

test("redirect URIs are 1 to 5 exact URLs under the rules of the client's kind", async () => {
  const t = await setup();
  await t.client("web");
  await t.client("native", { secret: null, authMethod: "none", applicationType: "native", redirectUris: ["io.example.mobile:/oauth"] });
  await t.client("gateway", { redirectUris: ["https://gw.example.test/__nathan/callback"], backchannel: "https://gw.example.test/__nathan/backchannel", endSession: 1 });
  await t.client("mcp-public", { secret: null, authMethod: "none", redirectUris: ["https://app.example.test/cb"] });
  t.run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by,purpose) VALUES ('app/mobile','mcp-public','t','u-admin','sign-in')");
  await t.client("mcp-confidential");
  t.run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by,purpose) VALUES ('app/web','mcp-confidential','t','u-admin','sign-in')");
  await t.client("admin-mcp", { secret: null, authMethod: "none", applicationType: "web", redirectUris: ["https://agent.example.test/callback"], resources: [ISSUER + "/mcp"] });
  await t.client("admin-mcp-confidential", { redirectUris: ["https://agent2.example.test/callback"], resources: [ISSUER + "/mcp"] });
  const change = (clientId, redirectUris) => t.api("/clients/redirects", { clientId, redirectUris, confirm: "CONFIRM REDIRECTS " + clientId });

  const refused = async (clientId, redirectUris, why) => {
    const before = t.row(clientId).redirectUris;
    const result = await change(clientId, redirectUris);
    assert.ok(result.status === 409 || result.status === 400, clientId + " " + JSON.stringify(redirectUris) + " " + result.text);

    if (why) assert.match(result.text, why, clientId + " " + JSON.stringify(redirectUris));
    assert.equal(t.row(clientId).redirectUris, before, clientId + " " + JSON.stringify(redirectUris));
  };

  // Web: exact HTTPS on a DNS host name, in normal form, no wildcard, fragment, userinfo or duplicate.
  for (const bad of ["http://web.example.test/cb", "https://*.example.test/cb", "https://web.example.test/cb#frag", "https://web.example.test/cb#",
    "https://user:pw@web.example.test/cb", "https://web.example.test", "https://WEB.example.test/cb", "https://web.example.test/a b",
    "https://web.example.test/cb/*", "https://a_b.example.test/cb", "javascript:alert(1)", "io.example.mobile:/oauth", "http://127.0.0.1:8000/cb"])
    await refused("web", [bad]);
  await refused("web", ["https://web.example.test/a", "https://web.example.test/a"], /Duplicate/);
  await refused("web", [], undefined);
  await refused("web", Array.from({ length: 6 }, (_, i) => "https://web.example.test/cb" + i), undefined);
  assert.equal((await change("web", Array.from({ length: 5 }, (_, i) => "https://web.example.test/cb" + i))).status, 200);

  // Native: an app-claimed HTTPS or reverse-domain private-use callback; no loopback http, no single-label scheme.
  for (const bad of ["http://127.0.0.1:8000/cb", "myapp:/oauth", "io.example.mobile:/oauth#x", "https://app.example.test/cb/*"]) await refused("native", [bad], /Native clients/);
  assert.equal((await change("native", ["io.example.mobile:/oauth2", "https://app.example.test/.well-known/callback"])).status, 200);
  assert.equal(t.row("native").applicationType, "native");

  // Gateway: one callback, on /__nathan/callback; its back-channel logout URI follows the origin.
  await refused("gateway", ["https://gw.example.test/auth/callback"], /__nathan\/callback/);
  await refused("gateway", ["https://gw.example.test/__nathan/callback", "https://gw2.example.test/__nathan/callback"], /exactly one/);
  assert.equal((await change("gateway", ["https://gw2.example.test/__nathan/callback"])).status, 200);
  assert.equal(t.row("gateway").backchannelLogoutUri, "https://gw2.example.test/__nathan/backchannel");
  assert.equal(t.row("gateway").enableEndSession, 1);

  // MCP-registered clients keep the registration tool's rules: no issuer host, loopback for public clients only.
  await refused("mcp-public", [ISSUER + "/cb"], /issuer itself/);
  await refused("mcp-public", ["http://localhost:7777/cb"], /127\.0\.0\.1/);
  await refused("mcp-confidential", ["http://127.0.0.1:7777/cb"], /public/);
  assert.equal((await change("mcp-public", ["http://127.0.0.1:7777/cb"])).status, 200);
  assert.equal(t.row("mcp-public").applicationType, "native", "a public client's type follows its loopback redirect");
  assert.equal((await change("mcp-public", ["https://app.example.test/cb2"])).status, 200);
  assert.equal(t.row("mcp-public").applicationType, "web");

  // A refusal names the rule, never the URI that was submitted.
  for (const [clientId, uri] of [["mcp-public", "https://app.example.test/submitted-PATH/../x"], ["admin-mcp", "https://agent.example.test/cb?submitted=VALUE"]]) {
    const echoed = await change(clientId, [uri]);
    assert.equal(echoed.status, 409, uri);
    assert.ok(!/submitted/.test(echoed.text), "the refused URI is not echoed: " + echoed.text);
    assert.match(echoed.error.message, /normal form$|no query$/);
  }

  // Admin MCP clients: an exact callback path and no query, on top of those rules.
  for (const bad of ["https://agent.example.test/", "https://agent.example.test/cb?x=1", "http://localhost:3773/cb", ISSUER + "/cb"]) await refused("admin-mcp", [bad]);
  await refused("admin-mcp-confidential", ["http://127.0.0.1:3773/cb"], /public/);
  assert.equal((await change("admin-mcp", ["http://127.0.0.1:3773/oauth/callback"])).status, 200);
  assert.equal(t.row("admin-mcp").applicationType, "native");
  assert.deepEqual(t.rows('SELECT "resourceId" FROM "oauthClientResource" WHERE "clientId"=\'admin-mcp\''), [{ resourceId: ISSUER + "/mcp" }], "still linked to /mcp only");
});

test("a redirect change refuses the hosts creation refuses: loopback, IP and single-label hosts, and a gateway that is not publicly routable", async () => {
  const t = await setup();
  await t.client("web");
  await t.client("native", { secret: null, authMethod: "none", applicationType: "native", redirectUris: ["io.example.mobile:/oauth"] });
  await t.client("gateway", { redirectUris: ["https://gw.example.test/__nathan/callback"], backchannel: "https://gw.example.test/__nathan/backchannel", endSession: 1 });
  await t.client("admin-mcp", { secret: null, authMethod: "none", applicationType: "native", redirectUris: ["https://agent.example.test/callback"], resources: [ISSUER + "/mcp"] });
  await t.client("mcp-public", { secret: null, authMethod: "none", redirectUris: ["https://app.example.test/cb"] });
  t.run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by,purpose) VALUES ('app/mobile','mcp-public','t','u-admin','sign-in')");
  const change = (clientId, uri) => t.api("/clients/redirects", { clientId, redirectUris: [uri], confirm: "CONFIRM REDIRECTS " + clientId });

  const refused = async (clientId, uri, why) => {
    const before = JSON.stringify(t.row(clientId));
    const result = await change(clientId, uri);
    assert.equal(result.status, 409, clientId + " " + uri + " " + result.text);

    if (why) assert.match(result.error.message, why, clientId + " " + uri);
    assert.equal(JSON.stringify(t.row(clientId)), before, clientId + " " + uri + " changed the client");
  };

  // Better Auth refuses an HTTPS loopback redirect on a web client and on a native one. The
  // lifecycle writes the row itself, so it refuses them too, with every other host that is not a DNS name.
  for (const uri of ["https://localhost:8443/cb", "https://127.0.0.1/cb", "https://[::1]/cb", "https://10.0.0.5/cb", "https://intranet/cb", "https://0x7f.1/cb"])
    for (const clientId of ["web", "native"]) await refused(clientId, uri);
  await refused("web", "https://localhost:8443/cb", /DNS host name/);
  await refused("native", "https://127.0.0.1/cb", /DNS host name/);
  // What each kind legitimately has still goes in.
  assert.equal((await change("web", "https://web2.example.test/cb")).status, 200);
  assert.equal((await change("native", "https://app.example.test/.well-known/callback")).status, 200);
  assert.equal((await change("native", "io.example.mobile:/oauth2")).status, 200);

  // A gateway's back-channel logout URI follows its callback, and Nathan posts signed logout
  // tokens there: Better Auth refuses a private or reserved address at creation, and so does a change.
  for (const host of ["10.0.0.5", "127.0.0.1", "192.168.1.10", "169.254.169.254", "100.64.0.1", "localhost", "gw.localhost", "metadata.google.internal", "instance-data.ec2.internal"])
    await refused("gateway", "https://" + host + "/__nathan/callback");
  await refused("gateway", "https://gw.localhost/__nathan/callback", /publicly routable/);
  assert.equal(t.row("gateway").backchannelLogoutUri, "https://gw.example.test/__nathan/backchannel");
  assert.equal((await change("gateway", "https://gw2.example.test/__nathan/callback")).status, 200);
  assert.equal(t.row("gateway").backchannelLogoutUri, "https://gw2.example.test/__nathan/backchannel");

  // The loopback redirects that public MCP clients legitimately have are http on the IP literals, never https.
  for (const clientId of ["admin-mcp", "mcp-public"]) {
    for (const uri of ["https://localhost:3773/oauth/callback", "https://127.0.0.1:3773/oauth/callback", "https://[::1]:3773/oauth/callback"]) await refused(clientId, uri);

    for (const uri of ["http://127.0.0.1:3773/oauth/callback", "http://[::1]:3773/oauth/callback"]) {
      assert.equal((await change(clientId, uri)).status, 200, clientId + " " + uri);
      assert.equal(t.row(clientId).applicationType, "native", clientId + " " + uri);
    }
  }
});

test("hosts in a verified realm go through the realm flow; a realm client keeps one callback on its own hostname", async () => {
  const t = await setup({ realm: true });
  await t.client("outside", { redirectUris: ["https://outside.example.test/cb"] });
  await t.client("already", { redirectUris: ["https://legacy.realm.test/cb"] });
  await t.client("realm-web", { redirectUris: ["https://app.realm.test/auth/callback"] });
  t.run("INSERT INTO nathan_realm_clients(hostname,realm_apex,kind,callback_uri,status,oauth_client_id,requested_by) VALUES ('app.realm.test','realm.test','web','https://app.realm.test/auth/callback','registered','realm-web','u-admin')");
  await t.client("realm-gateway", { redirectUris: ["https://gw.realm.test/__nathan/callback"], backchannel: "https://gw.realm.test/__nathan/backchannel", endSession: 1 });
  t.run("INSERT INTO nathan_realm_clients(hostname,realm_apex,kind,callback_uri,status,oauth_client_id,requested_by) VALUES ('gw.realm.test','realm.test','gateway','https://gw.realm.test/__nathan/callback','registered','realm-gateway','u-admin')");
  const change = (clientId, redirectUris) => t.api("/clients/redirects", { clientId, redirectUris, confirm: "CONFIRM REDIRECTS " + clientId });

  // A client outside the realm cannot be pointed at a realm host: that host registers explicitly.
  for (const uri of ["https://shop.realm.test/cb", "https://realm.test/cb"]) {
    const refused = await change("outside", ["https://outside.example.test/cb", uri]);
    assert.equal(refused.status, 409, uri);
    assert.match(refused.error.message, /domain-wide SSO flow/);
  }

  assert.equal((await t.api("/clients/logout", { clientId: "outside", endSession: true, postLogoutRedirectUris: ["https://shop.realm.test/bye"] })).status, 409);
  assert.equal((await t.api("/clients/logout", { clientId: "outside", endSession: true, postLogoutRedirectUris: ["https://shop.realm.test./bye"] })).status, 409);
  // A realm host the client already has may stay while its other URIs change; a new realm host may not come in.
  assert.equal((await change("already", ["https://legacy.realm.test/cb", "https://legacy.realm.test/cb2"])).status, 200);
  assert.equal((await change("already", ["https://legacy.realm.test/cb", "https://other.realm.test/cb"])).status, 409);

  // The realm client: one callback, on its registered hostname, with a literal path; the registration follows.
  for (const uris of [["https://other.realm.test/auth/callback"], ["https://outside.example.test/cb"], ["https://app.realm.test/a", "https://app.realm.test/b"],
    ["https://app.realm.test/cb?x=1"], ["https://app.realm.test/a/../b"], ["https://app.realm.test/"], ["http://app.realm.test/cb"]]) {
    const refused = await change("realm-web", uris);
    assert.equal(refused.status, 409, JSON.stringify(uris) + refused.text);
  }

  assert.equal(t.rows("SELECT callback_uri FROM nathan_realm_clients WHERE hostname='app.realm.test'")[0].callback_uri, "https://app.realm.test/auth/callback");
  const moved = await change("realm-web", ["https://app.realm.test/api/auth/callback/nathan"]);
  assert.equal(moved.status, 200, moved.text);
  assert.equal(t.rows("SELECT callback_uri FROM nathan_realm_clients WHERE hostname='app.realm.test'")[0].callback_uri, "https://app.realm.test/api/auth/callback/nathan");
  assert.equal(t.row("realm-web").redirectUris, '["https://app.realm.test/api/auth/callback/nathan"]');
  // A realm gateway keeps the gateway callback.
  assert.match((await change("realm-gateway", ["https://gw.realm.test/auth/callback"])).error.message, /__nathan\/callback/);

  // Deleting a realm client releases its hostname for a new registration.
  assert.equal((await t.api("/clients/delete", { clientId: "realm-web", confirm: "CONFIRM DELETE realm-web" })).status, 200);
  assert.deepEqual(t.rows("SELECT hostname FROM nathan_realm_clients ORDER BY hostname"), [{ hostname: "gw.realm.test" }]);

  // A realm that is configured but no longer verified refuses the change instead of skipping the check.
  t.run("PRAGMA foreign_keys=OFF"); t.run("DELETE FROM nathan_domain_realms"); t.run("PRAGMA foreign_keys=ON");
  assert.match((await change("outside", ["https://outside.example.test/cb2"])).error.message, /realm configuration/);
});

test("a pairwise client can change its callback path and preserves its subject sector", async () => {
  const t = await setup();
  await t.client("pairwise", { redirectUris: ["https://same.example.test/callback"] });
  t.run('UPDATE "oauthClient" SET "subjectType"=? WHERE "clientId"=?', "pairwise", "pairwise");
  const change = redirectUris => t.api("/clients/redirects", { clientId: "pairwise", redirectUris, confirm: "CONFIRM REDIRECTS pairwise" });
  assert.equal((await change(["https://changed.example.test/callback"])).status, 409);
  assert.equal((await change(["https://same.example.test/callback", "https://changed.example.test/callback"])).status, 409);
  assert.equal((await change(["https://same.example.test/new-callback"])).status, 200);
});

test("a redirect change that races another one is refused and rolls back", async () => {
  const t = await setup();
  await t.client("web");
  t.grant("web");
  const facts = await lifecycle.clientFacts(t.env, "web");
  // Someone else changes the list between this request's read and its write.
  const original = t.env.DB.batch.bind(t.env.DB);
  t.env.DB.batch = async statements => {
    t.env.DB.batch = original;
    t.run('UPDATE "oauthClient" SET "redirectUris"=? WHERE "clientId"=\'web\'', '["https://winner.example.test/cb"]');

    return original(statements);
  };

  const result = await t.api("/clients/redirects", { clientId: "web", redirectUris: ["https://loser.example.test/cb"], confirm: "CONFIRM REDIRECTS web" });
  assert.equal(result.status, 409);
  assert.match(result.error.message, /changed while this was being prepared/);
  assert.equal(t.row("web").redirectUris, '["https://winner.example.test/cb"]');
  assert.deepEqual(t.granted("web"), { consents: 1, refresh: 1, access: 1, codes: 1 }, "the rolled-back batch revoked nothing");
  assert.deepEqual(t.audit("client_redirects").map(r => r.outcome), ["attempted", "refused"]);
  assert.deepEqual(facts.redirectUris, ["https://web.example.test/callback"]);
});

// ---- Sign-out settings --------------------------------------------------------------------------

test("post-logout redirect URIs are exact, need end-session, and can be cleared", async () => {
  const t = await setup();
  await t.client("web");
  const set = body => t.api("/clients/logout", { clientId: "web", ...body });

  for (const bad of ["http://web.example.test/bye", "https://*.example.test/bye", "https://web.example.test/bye#x", "https://web.example.test"])
    assert.equal((await set({ endSession: true, postLogoutRedirectUris: [bad] })).status, 409, bad);
  assert.match((await set({ endSession: false, postLogoutRedirectUris: ["https://web.example.test/sign-in"] })).error.message, /need end-session/);
  assert.equal(t.row("web").postLogoutRedirectUris, null);

  const on = await set({ endSession: true, postLogoutRedirectUris: ["https://web.example.test/sign-in"] });
  assert.equal(on.status, 200, on.text);
  assert.deepEqual(on.data.previous, { postLogoutRedirectUris: [], endSession: false });
  assert.equal(t.row("web").postLogoutRedirectUris, '["https://web.example.test/sign-in"]');
  assert.equal(t.row("web").enableEndSession, 1);
  assert.equal(t.audit("client_logout").at(-1).target, 'web endSession=true from=[] to=["https://web.example.test/sign-in"]');
  assert.equal((await set({ endSession: true, postLogoutRedirectUris: ["https://web.example.test/sign-in"] })).error.message, "The sign-out settings are unchanged");

  // Off again: both columns are NULL, as before sign-out was ever configured.
  assert.equal((await set({ endSession: false, postLogoutRedirectUris: [] })).status, 200);
  assert.equal(t.row("web").postLogoutRedirectUris, null);
  assert.equal(t.row("web").enableEndSession, null);
  assert.equal((await t.api("/clients/logout", { clientId: "web", endSession: "yes", postLogoutRedirectUris: [] })).status, 400, "schema");
});

// ---- Secret rotation ----------------------------------------------------------------------------

test("rotation returns the new secret once, stores it hashed, and the old one is gone at once", async () => {
  const t = await setup();
  await t.client("web");
  await t.client("machine", { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null });
  await t.client("agent", { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null });
  t.run("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES ('agent','agent','u-admin')");
  t.run("INSERT INTO nathan_mcp_secret_handoffs(id,client_id,key_thumbprint,sealed,created_by,expires_at) VALUES ('nh_old','web','k','sealed-old-secret','u-admin',unixepoch()+600)");
  t.grant("web");
  const oldHash = await hashClientSecret(OLD_SECRET);

  for (const confirm of ["CONFIRM ROTATE machine", "CONFIRM DELETE web", undefined]) {
    const refused = await t.api("/clients/rotate", { clientId: "web", confirm });
    assert.ok(refused.status === 409 || refused.status === 400, String(confirm));
    assert.equal(t.row("web").clientSecret, oldHash, "a refused rotation leaves the secret");
  }

  const secrets = [OLD_SECRET];

  for (const id of ["web", "machine", "agent"]) {
    const rotated = await t.api("/clients/rotate", { clientId: id, confirm: "CONFIRM ROTATE " + id });
    assert.equal(rotated.status, 200, rotated.text);
    // The same keys as Better Auth's create response.
    assert.equal(rotated.data.client_id, id);
    assert.match(rotated.data.client_secret, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(t.row(id).clientSecret, await hashClientSecret(rotated.data.client_secret), "stored as Better Auth's hash of the new secret");
    assert.notEqual(t.row(id).clientSecret, oldHash, "the old secret's hash is replaced in the same statement");
    assert.ok(!JSON.stringify(t.row(id)).includes(rotated.data.client_secret), "never stored in the clear");
    secrets.push(rotated.data.client_secret);
  }

  assert.notEqual(secrets[1], secrets[2]);
  assert.equal(t.rows("SELECT 1 FROM nathan_mcp_secret_handoffs").length, 0, "a sealed copy of the old secret is dropped");
  assert.deepEqual(t.granted("web"), { consents: 1, refresh: 1, access: 1, codes: 1 }, "rotation does not sign anyone out");
  assert.deepEqual(t.audit("client_rotate").filter(r => r.outcome === "succeeded").map(r => r.target), ["web", "machine", "agent"]);
  // Not in any later read, error or audit row.
  const again = await t.api("/clients/rotate", { clientId: "web", confirm: "wrong" });
  await assertNoSecret(t, secrets, again.text);
});

test("a client with a secret and no stored auth method is confidential: it rotates", async () => {
  const t = await setup();
  // A row written by a deploy script or an older Nathan: a secret, and no token endpoint auth method.
  await t.client("legacy", { authMethod: null });
  assert.equal((await t.api("/clients/detail?id=legacy")).data.capabilities.rotate.allowed, true);
  const rotated = await t.api("/clients/rotate", { clientId: "legacy", confirm: "CONFIRM ROTATE legacy" });
  assert.equal(rotated.status, 200, rotated.text);
  assert.equal(t.row("legacy").clientSecret, await hashClientSecret(rotated.data.client_secret));
});

test("a concurrent secret rotation returns success to the request that updated the checked secret", async () => {
  const t = await setup();
  await t.client("web");
  const previous = t.row("web").clientSecret;
  const original = t.env.DB.batch.bind(t.env.DB);
  t.env.DB.batch = async statements => {
    t.env.DB.batch = original;
    t.run('UPDATE "oauthClient" SET "clientSecret"=? WHERE "clientId"=?', "another-rotation", "web");

    return original(statements);
  };

  const result = await t.api("/clients/rotate", { clientId: "web", confirm: "CONFIRM ROTATE web" });
  assert.equal(result.status, 409);
  assert.notEqual(t.row("web").clientSecret, previous);
  assert.equal(t.row("web").clientSecret, "another-rotation");
});

test("a client that lost its secret between the check and the write is not given one", async () => {
  const t = await setup();
  await t.client("web");
  const original = t.env.DB.batch.bind(t.env.DB);
  t.env.DB.batch = async statements => {
    t.env.DB.batch = original;
    t.run('UPDATE "oauthClient" SET "clientSecret"=NULL, "tokenEndpointAuthMethod"=\'none\' WHERE "clientId"=\'web\'');

    return original(statements);
  };

  const result = await t.api("/clients/rotate", { clientId: "web", confirm: "CONFIRM ROTATE web" });
  assert.equal(result.status, 409);
  assert.equal(result.data, undefined, "no secret is returned for a rotation that did not happen");
  assert.equal(t.row("web").clientSecret, null);
});

// ---- Delete -------------------------------------------------------------------------------------

test("delete takes the client's tokens, consents, resource links, registrations, principal kind and application link with it", async () => {
  const t = await setup();
  t.run('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (\'r-api\',\'https://api.example.test\',\'api\',\'0\')');
  await t.client("doomed", { resources: ["https://api.example.test"] });
  await t.client("kept", { resources: ["https://api.example.test"] });

  for (const id of ["doomed", "kept"]) {
    t.grant(id);
    t.run("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES (?,'agent','u-admin')", id);
    t.run("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES (?,'billing','u-admin')", id);
    t.run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by) VALUES (?,?,'t','u-admin')", id + "/staging", id);
    t.run("INSERT INTO nathan_client_registrations(registration_id,requested_by,redirect_uri,client_id) VALUES (?,?,?,?)", "reg-" + id, ADMIN.id, "https://x.example.test/cb", id);
    t.run("INSERT INTO nathan_mcp_secret_handoffs(id,client_id,key_thumbprint,sealed,created_by,expires_at) VALUES (?,?,'k','sealed','u-admin',unixepoch()+600)", "nh_" + id, id);
    t.run("INSERT INTO nathan_review_logins(client_id,email,code_hash,created_by,expires_at) VALUES (?,?,?,?,unixepoch()+3600)", id, "reviewer@example.test", "h".repeat(43), ADMIN.id);
  }

  const tables = { '"oauthClient"': '"clientId"', '"oauthConsent"': '"clientId"', '"oauthRefreshToken"': '"clientId"', '"oauthAccessToken"': '"clientId"',
    '"oauthClientResource"': '"clientId"', nathan_client_principals: "client_id", nathan_application_clients: "client_id",
    nathan_mcp_client_registrations: "client_id", nathan_client_registrations: "client_id", nathan_mcp_secret_handoffs: "client_id" };

  const count = id => Object.fromEntries(Object.entries(tables).map(([table, column]) => [table, t.rows("SELECT 1 FROM " + table + " WHERE " + column + "=?", id).length]));

  for (const confirm of ["CONFIRM DELETE kept", "DELETE doomed", ""])
    assert.equal((await t.api("/clients/delete", { clientId: "doomed", confirm })).status, 409, confirm);
  assert.ok(Object.values(count("doomed")).every(n => n === 1), "a refused delete removes nothing");

  const deleted = await t.api("/clients/delete", { clientId: "doomed", confirm: "CONFIRM DELETE doomed" });
  assert.equal(deleted.status, 200, deleted.text);
  assert.deepEqual(deleted.data.removed, { consents: 1, refreshTokens: 1, accessTokens: 1, people: 1, resources: 1, application: "billing",
    registration: "doomed/staging", realmHostname: null });
  assert.ok(Object.values(count("doomed")).every(n => n === 0), JSON.stringify(count("doomed")));
  assert.deepEqual(t.granted("doomed"), { consents: 0, refresh: 0, access: 0, codes: 0 });
  assert.ok(Object.values(count("kept")).every(n => n === 1), "another client is untouched: " + JSON.stringify(count("kept")));
  assert.deepEqual(t.granted("kept"), { consents: 1, refresh: 1, access: 1, codes: 1 });
  // App Review logins for it can no longer sign anyone in; their history stays.
  assert.deepEqual(t.rows("SELECT client_id, revoked_at IS NOT NULL AS revoked FROM nathan_review_logins ORDER BY client_id"),
    [{ client_id: "doomed", revoked: 1 }, { client_id: "kept", revoked: 0 }]);
  assert.equal(t.audit("client_delete").at(-1).target, "doomed origin=mcp-registered app=billing registration=doomed/staging");
  assert.equal((await t.api("/clients/delete", { clientId: "doomed", confirm: "CONFIRM DELETE doomed" })).status, 404);
  assert.deepEqual(t.db.prepare("PRAGMA foreign_key_check").all(), []);
});

test("machine and agent clients are deleted through the same service", async () => {
  const t = await setup();
  t.run('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (\'r-api\',\'https://api.example.test\',\'api\',\'0\')');

  for (const id of ["machine", "agent"]) await t.client(id, { redirectUris: [], grantTypes: ["client_credentials"], applicationType: null, resources: ["https://api.example.test"] });
  t.run("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES ('agent','agent','u-admin')");

  for (const id of ["machine", "agent"]) assert.equal((await t.api("/clients/delete", { clientId: id, confirm: "CONFIRM DELETE " + id })).status, 200);

  for (const table of ['"oauthClient"', '"oauthClientResource"', "nathan_client_principals"]) assert.equal(t.rows("SELECT 1 FROM " + table).length, 0, table);
});

// ---- Impact, detail and list reads --------------------------------------------------------------

test("impact counts consents and live refresh tokens only", async () => {
  const t = await setup();
  await t.client("web");
  t.grant("web", "u-bob"); t.grant("web", "u-eve");
  const past = new Date(Date.now() - 1000).toISOString(), later = new Date(Date.now() + 3600_000).toISOString();
  // Not live: expired, revoked (rotated), and an epoch-millisecond expiry in the past. Live: epoch milliseconds in the future.
  t.run('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","scopes") VALUES (\'x1\',\'x1\',\'web\',\'u-bob\',?,?,\'[]\')', past, past);
  t.run('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","revoked","scopes") VALUES (\'x2\',\'x2\',\'web\',\'u-bob\',?,?,?,\'[]\')', later, past, past);
  t.run('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","scopes") VALUES (\'x3\',\'x3\',\'web\',\'u-bob\',?,?,\'[]\')', Date.now() - 1000, past);
  t.run('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","scopes") VALUES (\'x4\',\'x4\',\'web\',\'u-admin\',?,?,\'[]\')', Date.now() + 3600_000, past);
  const impact = (await t.api("/clients/impact?id=web")).data;
  assert.deepEqual({ consents: impact.consents, refreshTokens: impact.refreshTokens, accessTokens: impact.accessTokens, people: impact.people, resources: impact.resources },
    { consents: 2, refreshTokens: 3, accessTokens: 2, people: 3, resources: 0 });
  assert.deepEqual(impact.confirm, { redirects: "CONFIRM REDIRECTS web", rotate: "CONFIRM ROTATE web", delete: "CONFIRM DELETE web" });
});

test("the detail read describes the client and never holds its secret or its hash", async () => {
  const t = await setup();
  await t.client("web", { metadata: JSON.stringify({ appearance: { wordmark: "Billing" }, nathan_client_registration: "r1" }) });
  t.run("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES ('web','billing','u-admin')");
  t.run("UPDATE nathan_applications SET display_name='Billing portal' WHERE id='billing'");
  const detail = await t.api("/clients/detail?id=web");
  assert.equal(detail.status, 200);
  const { client } = detail.data;
  assert.deepEqual({ id: client.id, origin: client.origin, public: client.public, hasSecret: client.hasSecret, disabled: client.disabled, interactive: client.interactive,
    redirectUris: client.redirectUris, application: client.application, appearance: client.appearance, endSession: client.endSession },
  { id: "web", origin: "studio", public: false, hasSecret: true, disabled: false, interactive: true, redirectUris: ["https://web.example.test/callback"],
    application: { id: "billing", name: "Billing portal" }, appearance: { wordmark: "Billing" }, endSession: false });
  assert.ok(!detail.text.includes(await hashClientSecret(OLD_SECRET)) && !detail.text.includes(OLD_SECRET));
  assert.ok(!("clientSecret" in client) && !("redirectUrisStored" in client));
  assert.equal(detail.data.impact.clientId, "web");
});

test("GET /clients is unchanged without list parameters, and searches and pages with them", async () => {
  const t = await setup();

  for (let i = 1; i <= 7; i++) {
    await t.client("app-" + i, { name: i === 3 ? "Payroll" : "App " + i });
    t.run('UPDATE "oauthClient" SET "createdAt"=? WHERE "clientId"=?', "2026-02-0" + i, "app-" + i);
  }

  t.run("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES ('app-1','billing','u-admin'),('app-2','support','u-admin')");

  // The original response: exactly the original keys, newest first, no page object.
  const legacy = await t.api("/clients");
  assert.deepEqual(Object.keys(legacy.data), ["clients"]);
  assert.deepEqual(Object.keys(legacy.data.clients[0]).sort(), ["authMethod", "disabled", "id", "name", "redirectUris"]);
  assert.deepEqual(legacy.data.clients.map(c => c.id), ["app-7", "app-6", "app-5", "app-4", "app-3", "app-2", "app-1"]);
  assert.deepEqual((await t.api("/clients?unrelated=1")).data, legacy.data, "an unknown parameter does not change the response");

  const first = await t.api("/clients?limit=3");
  assert.deepEqual(first.data.clients.map(c => c.id), ["app-7", "app-6", "app-5"]);
  assert.deepEqual(first.data.page, { offset: 0, limit: 3, total: 7, nextOffset: 3 });
  const last = await t.api("/clients?limit=3&offset=6");
  assert.deepEqual(last.data.clients.map(c => c.id), ["app-1"]);
  assert.equal(last.data.page.nextOffset, null);

  // The legacy keys are still there, plus what a list needs.
  for (const key of ["id", "name", "redirectUris", "disabled", "authMethod", "origin", "application", "linkable", "public"]) assert.ok(key in first.data.clients[0], key);

  assert.deepEqual((await t.api("/clients?q=payroll")).data.clients.map(c => c.id), ["app-3"], "by name, case-insensitive");
  assert.deepEqual((await t.api("/clients?q=APP-4")).data.clients.map(c => c.id), ["app-4"], "by client ID");
  assert.deepEqual((await t.api("/clients?q=app-5.example.test")).data.clients.map(c => c.id), ["app-5"], "by redirect URI");
  assert.equal((await t.api("/clients?q=%25")).data.page.total, 0, "the search text is not a pattern");
  assert.deepEqual((await t.api("/clients?link=linked")).data.clients.map(c => c.id), ["app-2", "app-1"]);
  assert.equal((await t.api("/clients?link=unlinked")).data.page.total, 5);
  assert.deepEqual((await t.api("/clients?app=billing")).data.clients.map(c => [c.id, c.application.id]), [["app-1", "billing"]]);

  for (const bad of ["limit=0", "limit=101", "limit=abc", "offset=-1", "link=maybe", "app=NOT%20AN%20ID"])
    assert.equal((await t.api("/clients?" + bad)).status, 400, bad);
});

// ---- Creation -----------------------------------------------------------------------------------

test("creation accepts 1 to 5 exact redirect URIs, and several still start disabled in the insert", async () => {
  const t = await setup();
  const uris = ["https://fab.example.test/api/auth/callback/nathan", "https://beta.fab.example.test/api/auth/callback/nathan"];
  const many = await t.api("/clients", { name: "FabForge", kind: "external", redirectUris: uris, startDisabled: true });
  assert.equal(many.status, 200, many.text);
  assert.equal(many.data.disabled, true);
  assert.deepEqual(t.created[0].body.redirect_uris, uris);
  assert.equal(t.row("created-1").disabled, 1);
  assert.deepEqual(t.rows("SELECT redirect_uri, client_id FROM nathan_client_registrations"), [{ redirect_uri: JSON.stringify(uris), client_id: "created-1" }]);
  assert.deepEqual(t.audit("client_create").map(r => [r.target, r.outcome]),
    [["external:https://fab.example.test +1", "attempted"], ["external:https://fab.example.test +1", "succeeded_disabled"]]);

  const refuse = async (body, status = 409) => {
    const before = t.created.length;
    const result = await t.api("/clients", { name: "X", kind: "external", ...body });
    assert.equal(result.status, status, JSON.stringify(body) + result.text);
    assert.equal(t.created.length, before, "nothing was created for " + JSON.stringify(body));
  };

  await refuse({ redirectUri: uris[0], redirectUris: uris }, 400);
  await refuse({}, 400);
  await refuse({ redirectUris: [] }, 400);
  await refuse({ redirectUris: Array.from({ length: 6 }, (_, i) => "https://x.example.test/cb" + i) }, 400);
  await refuse({ redirectUris: [uris[0], uris[0]] });
  await refuse({ redirectUris: ["https://x.example.test"] });
  await refuse({ redirectUris: ["https://*.example.test/cb"] });
  await refuse({ redirectUris: ["https://x.example.test/cb", "http://x.example.test/cb"] });
  await refuse({ kind: "gateway", redirectUris: ["https://a.example.test/__nathan/callback", "https://b.example.test/__nathan/callback"] });
  await refuse({ kind: "native", publicClient: true, redirectUris: ["io.example.mobile:/a", "http://127.0.0.1:8000/b"] });
  // A reservation for several URIs does not disable a client created with a different list.
  assert.equal(t.rows("SELECT 1 FROM nathan_client_registrations WHERE client_id IS NULL").length, 0, "refused requests leave no reservation behind");
});

test("creation can link the new client to an application, and never to one that does not exist", async () => {
  const t = await setup();
  const linked = await t.api("/clients", { name: "Billing web", kind: "external", redirectUri: "https://billing.example.test/callback", application: "billing" });
  assert.equal(linked.status, 200, linked.text);
  assert.equal(linked.data.application, "billing");
  assert.deepEqual(t.rows("SELECT client_id, app_id, linked_by FROM nathan_application_clients"), [{ client_id: "created-1", app_id: "billing", linked_by: ADMIN.id }]);
  assert.deepEqual(t.audit("client_app_link").map(r => [r.target, r.outcome]), [["created-1 app=billing", "succeeded"]]);

  for (const body of [{ application: "nope" }, { application: "billing", kind: "mcp" }]) {
    const before = t.created.length;
    const refused = await t.api("/clients", { name: "X", kind: "external", redirectUri: "https://x.example.test/callback", ...body });
    assert.equal(refused.status, 409, JSON.stringify(body));
    assert.equal(t.created.length, before, "no client is created for a link that cannot be made");
  }

  assert.equal((await t.api("/clients", { name: "X", kind: "external", redirectUri: "https://x.example.test/callback", application: "Not An Id" })).status, 400);
  // Without `application` the response and the tables are as before.
  const plain = await t.api("/clients", { name: "Plain", kind: "external", redirectUri: "https://plain.example.test/callback" });
  assert.ok(!("application" in plain.data));
  assert.equal(t.rows("SELECT 1 FROM nathan_application_clients").length, 1);
});

// ---- Applications -------------------------------------------------------------------------------

test("a client is on an application's page only through the explicit link, never through its hostname", async () => {
  const t = await setup();
  // Its redirect host is exactly the application's hostname, and a subdomain of it: still no link.
  await t.client("same-host", { redirectUris: ["https://billing.example.test/callback"] });
  await t.client("sub-host", { redirectUris: ["https://app.billing.example.test/callback"] });
  await t.client("gateway", { redirectUris: ["https://billing.example.test/__nathan/callback"], backchannel: "https://billing.example.test/__nathan/backchannel", endSession: 1 });
  let detail = (await t.api("/applications/detail?id=billing")).data;
  assert.deepEqual(detail.clients, []);
  assert.equal(detail.unlinkedClients, 3);
  assert.equal(t.rows("SELECT 1 FROM nathan_application_clients").length, 0, "no read creates a link");
  assert.equal((await t.api("/clients?link=unlinked")).data.page.total, 3);

  const link = await t.api("/applications/clients", { op: "link", clientId: "same-host", app: "billing" });
  assert.deepEqual(link.data, { clientId: "same-host", application: "billing", linked: true });
  detail = (await t.api("/applications/detail?id=billing")).data;
  assert.deepEqual(detail.clients.map(c => c.id), ["same-host"]);
  assert.equal(detail.unlinkedClients, 2);
  assert.deepEqual((await t.api("/applications/detail?id=support")).data.clients, []);

  // One application per client; unknown applications and Nathan's own clients are refused.
  assert.match((await t.api("/applications/clients", { op: "link", clientId: "same-host", app: "billing" })).error.message, /already linked/);
  assert.match((await t.api("/applications/clients", { op: "link", clientId: "same-host", app: "support" })).error.message, /another application/);
  assert.equal((await t.api("/applications/clients", { op: "link", clientId: "sub-host", app: "nope" })).error.message, "Unknown application");
  assert.match((await t.api("/applications/clients", { op: "unlink", clientId: "sub-host", app: "billing" })).error.message, /not linked/);
  assert.match((await t.api("/applications/clients", { op: "unlink", clientId: "same-host", app: "support" })).error.message, /not linked/);
  assert.equal(t.rows("SELECT 1 FROM nathan_application_clients").length, 1);

  assert.deepEqual((await t.api("/applications/clients", { op: "unlink", clientId: "same-host", app: "billing" })).data, { clientId: "same-host", application: "billing", linked: false });
  assert.equal(t.rows("SELECT 1 FROM nathan_application_clients").length, 0);
  assert.deepEqual(t.audit().filter(r => r.action.startsWith("client_app_") && r.outcome === "succeeded").map(r => [r.action, r.target]),
    [["client_app_link", "same-host app=billing"], ["client_app_unlink", "same-host app=billing"]]);
  assert.equal((await t.api("/applications/clients", { op: "move", clientId: "same-host", app: "billing" })).status, 400);
});

test("the application detail gathers its clients, access summary, audiences, MCP server and SAML service providers", async () => {
  const t = await setup();
  const { applyRbacOperation } = await import("../src/auth/rbac.ts");
  await applyRbacOperation(t.env, { op: "permission.upsert", app: "billing", key: "invoices:read" }, ADMIN.id);
  await applyRbacOperation(t.env, { op: "role.upsert", app: "billing", key: "viewer", permissions: ["invoices:read"] }, ADMIN.id);
  await applyRbacOperation(t.env, { op: "grant.create", app: "billing", role: "viewer", principalType: "user", email: "bob@example.test" }, ADMIN.id);

  for (const [id, identifier] of [["r-api", "https://api.billing.example.test"], ["r-other", "https://api.support.example.test"]])
    t.run('INSERT INTO "oauthResource"("id","identifier","name","accessTokenTtl","createdAt") VALUES (?,?,?,900,\'0\')', id, identifier, identifier);
  t.run("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES ('https://api.billing.example.test','billing','u-admin'),('https://api.support.example.test','support','u-admin'),('https://mcp.billing.example.test/mcp','billing','u-admin')");
  t.run("INSERT INTO nathan_mcp_resources(identifier,app_id,name,created_by) VALUES ('https://mcp.billing.example.test/mcp','billing','Billing MCP','u-admin')");
  t.run("INSERT INTO nathan_saml_service_providers(id,name,entity_id,app_id,acs_urls,acs_indexes,created_by,updated_by) VALUES ('aws','AWS','urn:aws','billing','[\"https://aws.example/acs\"]','[0]','u-admin','u-admin')");
  await t.client("web"); await t.client("worker", { resources: ["https://api.billing.example.test"] }); await t.client("elsewhere", { resources: ["https://api.support.example.test"] });
  t.run("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES ('web','billing','u-admin')");
  assert.equal((await t.api("/applications/name", { id: "billing", name: "Billing portal" })).status, 200);

  const detail = await t.api("/applications/detail?id=billing");
  assert.equal(detail.status, 200, detail.text);
  const d = detail.data;
  assert.deepEqual({ id: d.application.id, name: d.application.name, hostname: d.application.hostname, enabled: d.application.enabled, accessMode: d.application.accessMode },
    { id: "billing", name: "Billing portal", hostname: "billing.example.test", enabled: false, accessMode: "approved" });
  assert.deepEqual(d.clients.map(c => c.id), ["web"]);
  assert.deepEqual({ mode: d.access.mode, permissions: d.access.permissions, roles: d.access.roles, grants: d.access.grants }, { mode: "approved", permissions: 1, roles: 1, grants: { users: 1, groups: 0 } });
  assert.deepEqual(d.access.roleList, [{ key: "viewer", description: "", permissions: 1, grants: 1 }]);
  // The audience lists the clients linked to it, and says which application each belongs to (none here).
  assert.deepEqual(d.audiences, [{ identifier: "https://api.billing.example.test", accessTokenTtl: 900, disabled: false, clients: [{ id: "worker", name: "worker", application: null }] }]);
  assert.deepEqual(d.mcpServers, [{ identifier: "https://mcp.billing.example.test/mcp", name: "Billing MCP", enabled: true, connections: 0, clients: 0 }]);
  assert.deepEqual(d.samlServiceProviders.map(sp => [sp.id, sp.entityId, sp.enabled]), [["aws", "urn:aws", false]]);
  assert.equal(d.unlinkedClients, 2);
  assert.ok(!detail.text.includes(await hashClientSecret(OLD_SECRET)));

  const list = (await t.api("/applications")).data;
  assert.deepEqual(list.applications.map(a => [a.id, a.name, a.counts]), [
    ["billing", "Billing portal", { clients: 1, audiences: 2, mcpServers: 1, samlServiceProviders: 1, roles: 1, grants: 1 }],
    ["support", null, { clients: 0, audiences: 1, mcpServers: 0, samlServiceProviders: 0, roles: 0, grants: 0 }]]);
  assert.deepEqual(list.page, { offset: 0, limit: 50, total: 2, nextOffset: null });
  assert.equal(list.unlinkedClients, 2);
  assert.deepEqual((await t.api("/applications?q=portal")).data.applications.map(a => a.id), ["billing"], "by display name");
  assert.deepEqual((await t.api("/applications?q=support.example")).data.applications.map(a => a.id), ["support"], "by hostname");
  assert.deepEqual((await t.api("/applications?limit=1&offset=1")).data.applications.map(a => a.id), ["support"]);
  assert.equal((await t.api("/applications/detail?id=nope")).status, 404);
  assert.equal((await t.api("/applications/detail?id=NOT%20AN%20ID")).status, 400);
  // The existing application list is unchanged.
  assert.deepEqual(Object.keys((await t.api("/apps")).data.applications[0]).sort(), ["accessMode", "created_at", "enabled", "hostname", "id", "updated_at"]);
});

test("an application's display name is set, cleared and audited; unknown applications are refused", async () => {
  const t = await setup();
  assert.deepEqual((await t.api("/applications/name", { id: "billing", name: " Billing portal " })).data, { id: "billing", name: "Billing portal" });
  assert.equal(t.rows("SELECT display_name FROM nathan_applications WHERE id='billing'")[0].display_name, "Billing portal");
  assert.deepEqual((await t.api("/applications/name", { id: "billing", name: null })).data, { id: "billing", name: null });
  assert.equal(t.rows("SELECT display_name FROM nathan_applications WHERE id='billing'")[0].display_name, null);

  for (const name of ["<script>", "a\u0000b", "   "]) assert.equal((await t.api("/applications/name", { id: "billing", name })).status, 409, JSON.stringify(name));
  assert.equal((await t.api("/applications/name", { id: "billing", name: "x".repeat(101) })).status, 400);
  const unknown = await t.api("/applications/name", { id: "nope", name: "Nope" });
  assert.equal(unknown.status, 409);
  assert.equal(unknown.error.message, "Unknown application");
  assert.deepEqual(t.audit("application_rename").map(r => [r.target, r.outcome]),
    [['billing name="Billing portal"', "succeeded"], ["billing name=null", "succeeded"], ["nope", "refused"]]);
});

// ---- Admin MCP clients --------------------------------------------------------------------------

test("Studio registers an admin MCP client: public, PKCE, exact redirects, linked to /mcp only, created disabled", async () => {
  const t = await setup();
  const redirectUris = ["http://127.0.0.1:3773/oauth/mcp-client/callback", "https://desk.t3coderelay.example/oauth/mcp-client/callback"];
  // What the row looks like the moment Better Auth's insert returns, before the service touches it.
  const create = t.auth.api.adminCreateOAuthClient;
  let disabledByInsert;
  t.auth.api.adminCreateOAuthClient = async input => {
    const client = await create(input);
    disabledByInsert = t.row(client.client_id).disabled;

    return client;
  };

  const result = await t.api("/clients/admin-mcp", { name: "T3 Code", redirectUris });
  assert.equal(result.status, 200, result.text);
  assert.deepEqual({ created: result.data.created, clientId: result.data.clientId, disabled: result.data.disabled, resource: result.data.resource, method: result.data.tokenEndpointAuthMethod },
    { created: true, clientId: "created-1", disabled: true, resource: ISSUER + "/mcp", method: "none" });
  const body = t.created[0].body;
  assert.equal(body.token_endpoint_auth_method, "none");
  assert.equal(body.application_type, "native");
  assert.equal(body.require_pkce, true);
  assert.equal(body.skip_consent, false, "consent is never skipped");
  assert.deepEqual(body.grant_types, ["authorization_code", "refresh_token"]);
  assert.deepEqual(body.resources, [ISSUER + "/mcp"], "the /mcp resource and nothing else");
  assert.deepEqual(body.scope.split(" ").sort(), ["nathan:admin", "nathan:read", "offline_access", "openid"]);
  assert.deepEqual(body.redirect_uris, redirectUris);
  assert.equal(t.created[0].secret, undefined, "no secret exists");
  assert.equal(disabledByInsert, 1, "disabled by the start-disabled reservation, in the insert itself");
  assert.equal(t.row("created-1").disabled, 1);
  assert.deepEqual(t.rows("SELECT client_id FROM nathan_client_registrations"), [{ client_id: "created-1" }]);
  assert.deepEqual(t.rows('SELECT "resourceId" FROM "oauthClientResource" WHERE "clientId"=\'created-1\''), [{ resourceId: ISSUER + "/mcp" }]);
  assert.deepEqual(t.audit("admin_mcp_client_register").map(r => r.outcome), ["attempted", "succeeded_disabled"]);

  // It has no MCP registration. Enabling it still requires a person's passkey approval.
  const principal = { actor: ADMIN.id, scopes: ["nathan:admin"], sessionId: "s-admin" };
  assert.equal(t.rows("SELECT 1 FROM nathan_mcp_client_registrations").length, 0);
  await assert.rejects(updateRedirects(t.env, principal, { clientId: "created-1", redirectUris: ["https://attacker.example/cb"] }), /Identity Studio/);
  await assert.rejects(deleteClient(t.env, principal, { clientId: "created-1" }), /Identity Studio/);
  const approval = await setOAuthClientDisabledWithMcp(t.env, "created-1", false, ADMIN.id);
  assert.equal(approval.approvalRequired, true);
  assert.equal(t.row("created-1").disabled, 1);

  // Listed with the built-in client, which appears once its row exists.
  let list = (await t.api("/clients/admin-mcp")).data;
  assert.deepEqual(list.clients.map(c => [c.id, c.firstParty, c.linkedToResource, c.disabled]), [["created-1", false, true, true]]);
  assert.deepEqual(list.builtIn, { clientId: "nathan-mcp", present: false, deploymentEnabled: true });
  await ensureNathanMcpClient(t.env);
  await t.client("ordinary");
  list = (await t.api("/clients/admin-mcp")).data;
  assert.deepEqual(list.clients.map(c => c.id).sort(), ["created-1", "nathan-mcp"], "an ordinary client is not listed");
  assert.equal(list.builtIn.present, true);
  assert.equal(list.clients.find(c => c.firstParty).capabilities.delete.allowed, false);
});

test("an admin MCP registration refuses inexact redirects, and a client the insert did not disable is disabled before it returns", async () => {
  const t = await setup();

  for (const uri of ["http://127.0.0.1:3773/", "http://127.0.0.1:3773/cb?x=1", "http://localhost:3773/cb", "https://*.t3coderelay.example/cb", ISSUER + "/cb",
    "https://relay.example/cb#frag", "http://relay.example/cb", "https://u:p@relay.example/cb"]) {
    const refused = await t.api("/clients/admin-mcp", { name: "T3 Code", redirectUris: [uri] });
    assert.equal(refused.status, 409, uri);
  }

  assert.equal((await t.api("/clients/admin-mcp", { name: "<b>", redirectUris: ["https://relay.example/cb"] })).status, 409);
  assert.equal((await t.api("/clients/admin-mcp", { name: "T3", redirectUris: [] })).status, 400);
  assert.equal(t.created.length, 0, "nothing was created");
  assert.equal(t.rows("SELECT 1 FROM nathan_client_registrations").length, 0);

  // A stand-in that drops the metadata, so the trigger cannot act: the service still leaves it disabled.
  const original = t.auth.api.adminCreateOAuthClient;
  t.auth.api.adminCreateOAuthClient = input => original({ ...input, body: { ...input.body, metadata: undefined } });
  const result = await t.api("/clients/admin-mcp", { name: "T3 Code", redirectUris: ["https://relay.example/cb"] });
  assert.equal(result.status, 200, result.text);
  assert.equal(t.row("created-1").disabled, 1);

  // A failed creation leaves no client and no reservation.
  t.auth.api.adminCreateOAuthClient = async () => { throw Error("upstream failure with internal detail"); };

  const failed = await t.api("/clients/admin-mcp", { name: "Another", redirectUris: ["https://relay2.example/cb"] });
  assert.equal(failed.status, 409);
  assert.equal(failed.error.message, "Client change rejected", "an unexpected error is not shown");
  assert.equal(t.rows("SELECT 1 FROM nathan_client_registrations WHERE client_id IS NULL").length, 0);
  assert.equal(t.audit("admin_mcp_client_register").at(-1).outcome, "failed");

  // On a shared issuer with Cloudflare Access the admin MCP does not exist.
  t.env.NATHAN_ADMIN_ORIGIN = "https://admin.login.example.test";
  const access = await handleStudioApiV1(new Request(ISSUER + STUDIO_API_V1 + "/clients/admin-mcp", { method: "POST", body: "{}", headers: { Cookie: "admin", Origin: ISSUER, "Content-Type": "application/json" } }), t.env, t.auth);
  assert.notEqual(access.status, 200);
  await assert.rejects(lifecycle.registerAdminMcpClient(t.auth, t.env, new Headers(), { name: "T3", redirectUris: ["https://relay.example/cb"] }, ADMIN.id), /disabled on a shared issuer/);
});

// ---- Appearance ---------------------------------------------------------------------------------

test("a client's appearance is the validated object only: no free-form CSS, no remote asset", async () => {
  const t = await setup();
  await t.client("web", { metadata: JSON.stringify({ nathan_client_registration: "r1" }) });
  const set = appearance => t.api("/clients/appearance", { clientId: "web", appearance });
  const good = { variables: { colorPrimary: "#0B5FFF", borderRadius: 8 }, layout: { socialButtonsVariant: "iconButton" }, wordmark: "Billing" };
  const ok = await set(good);
  assert.equal(ok.status, 200, ok.text);
  assert.deepEqual(JSON.parse(t.row("web").metadata), { nathan_client_registration: "r1", appearance: good }, "other metadata is kept");
  assert.match(t.audit("client_appearance").at(-1).target, /^web set \{"variables"/);

  for (const bad of [
    { elements: { card: "background:url(https://evil.example/x.png)" } },             // Clerk's free-form CSS hook
    { variables: { colorPrimary: "url(https://evil.example/x)" } },                   // not a #rrggbb colour
    { variables: { colorPrimary: "#0B5FFF", css: "body{display:none}" } },            // unknown variable
    { variables: { colorBackground: "#777777" } },                                    // Kumo text unreadable on it
    { variables: { fontFamily: "https://fonts.example/x.woff2" } },                   // remote font
    { layout: { platePlacement: "left" } },                                           // a plate without a plate colour
    { logo: "https://evil.example/logo.png" }, { wordmark: "<img src=x>" }, { style: "x" }, "body{}", 7, []
  ]) {
    const refused = await set(bad);
    assert.ok(refused.status === 409 || refused.status === 400, JSON.stringify(bad) + " " + refused.text);
    assert.deepEqual(JSON.parse(t.row("web").metadata).appearance, good, "a refused appearance is not stored: " + JSON.stringify(bad));
  }

  // An invalid instance appearance refuses the change instead of validating against nothing.
  t.env.NATHAN_APPEARANCE = "{not json";
  assert.match((await set({ wordmark: "Other" })).error.message, /instance appearance/);
  delete t.env.NATHAN_APPEARANCE;

  assert.equal((await set(null)).status, 200);
  assert.equal(t.row("web").metadata, '{"nathan_client_registration":"r1"}');
  assert.match((await set(null)).error.message, /no appearance to clear/);
  await t.client("bare");
  assert.equal((await t.api("/clients/appearance", { clientId: "bare", appearance: { wordmark: "Bare" } })).status, 200);
  assert.equal((await t.api("/clients/appearance", { clientId: "bare", appearance: null })).status, 200);
  assert.equal(t.row("bare").metadata, null, "clearing the only key leaves no metadata");
});

test("hosted pages take a client's appearance only from a signed authorization, never from a bare client_id", async () => {
  const t = await setup();
  await t.client("web", { metadata: JSON.stringify({ appearance: { wordmark: "Billing" } }) });
  // No instance appearance and nothing signed: stock Kumo.
  assert.equal(await hostedAppearance(t.env, ""), undefined);
  assert.equal(await hostedAppearance(t.env, "?client_id=web"), undefined);
  assert.equal(await hostedAppearance(t.env, "?client_id=web&ba_param=client_id&sig=forged"), undefined, "a forged signature selects nothing");
  // The instance layer applies to every request; an unsigned client_id still adds nothing to it.
  t.env.NATHAN_APPEARANCE = JSON.stringify({ wordmark: "gmacko" });
  assert.equal((await hostedAppearance(t.env, "")).wordmark, "gmacko");
  assert.equal((await hostedAppearance(t.env, "?client_id=web&ba_param=client_id&sig=forged")).wordmark, "gmacko");
  // A broken instance appearance must not break the credential page.
  t.env.NATHAN_APPEARANCE = "{not json";
  assert.equal(await hostedAppearance(t.env, ""), undefined);
  t.env.NATHAN_APPEARANCE = JSON.stringify({ variables: { colorBackground: "#777777" } });
  assert.equal(await hostedAppearance(t.env, ""), undefined);
});
