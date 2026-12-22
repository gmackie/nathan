/**
 * MCP server management (src/auth/mcp-management.ts) through the real Studio API router, and the
 * grant check behind the SDK gate (mcpGrantStatus), against every migration on node:sqlite.
 *
 * Covered: the per-server reads; scope, alias and Full access operations and the rules
 * validateResourceConfig keeps; the tool catalog, its flags and its enforcement switch; what the
 * grant check answers for a token; the gate's check-in without a write per request; removing a
 * client and revoking its connections; the consent preview; and the manifest import.
 */
import "./fixtures/ts-modules.mjs";
import test, { before } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { handleStudioApiV1, STUDIO_API_V1 } = await import("../src/auth/studio-api/index.ts");
const { mcpGrantStatus, mcpOverview } = await import("../src/auth/mcp-oauth.ts");
const { mcpConfirmations } = await import("../src/auth/mcp-management.ts");
const { MCP_GATE_CHECKIN_SECONDS, MAX_TOOLS } = await import("../src/shared/mcp-tools.mjs");

const ORIGIN = "https://login.example.test";
const R = "https://notes.example.test/mcp";
const ADMIN = { id: "u-admin", email: "admin@example.test", emailVerified: true, role: "admin", name: "Admin" };
const SESSIONS = { admin: { user: ADMIN, session: { id: "s-admin" } }, user: { user: { id: "u-alice", email: "alice@example.test", emailVerified: true, role: "user", name: "Alice" }, session: { id: "s-alice" } } };

const CATALOG = {
  name: "Notes", full: "notes:full", aliases: { "notes:basic": ["notes:read", "notes:write"] },
  scopes: {
    "notes:read": { label: "Read notes", description: "List and read your notes.", group: "notes" },
    "notes:write": { label: "Write notes", description: "Create and edit notes.", group: "notes", requires: ["notes:read"] },
    "notes:export": { label: "Export every note", description: "Download all notes at once.", group: "bulk", sensitive: true }
  }
};

let privateKey, jwks;

before(async () => {
  const pair = await generateKeyPair("ES256"); privateKey = pair.privateKey;
  jwks = { keys: [{ ...await exportJWK(pair.publicKey), alg: "ES256", kid: "k1", use: "sig" }] };
});

async function setup(t) {
  const db = migratedDatabase(); t.after(() => db.close());
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const all = (sql, ...params) => db.prepare(sql).all(...params).map(r => ({ ...r }));
  const user = (id, email, role = "user") => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,?)', id, id, email, role);
  user(ADMIN.id, ADMIN.email, "admin"); user("u-alice", "alice@example.test"); user("u-bob", "bob@example.test");

  for (const { session, user: owner } of Object.values(SESSIONS))
    run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (?,?,?,unixepoch()+3600,unixepoch(),unixepoch())', session.id, session.id, owner.id);
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf-1',?,?,'complete')", ADMIN.email, ADMIN.id);
  run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (\'pk1\',\'k\',?,\'cred\',0,\'singleDevice\',0)', ADMIN.id);
  run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf1\',\'s\',\'[]\',?,1)', ADMIN.id);
  run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-admin',?,'passkey')", ADMIN.id);
  run("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('notes','notes.example.test',1,'approved')");

  for (const key of ["notes:read", "notes:write", "notes:export"]) run("INSERT INTO nathan_rbac_permissions(app_id,key,description,source) VALUES ('notes',?,?,'code')", key, "Permission " + key);
  run("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('notes','editor')");

  for (const key of ["notes:read", "notes:write", "notes:export"]) run("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('notes','editor',?)", key);
  run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g1','notes','editor','user','u-alice','test')");

  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN, NATHAN_ADMIN_EMAILS: ADMIN.email, NATHAN_BOOTSTRAP_REQUIRED: "true",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true", ENTERPRISE_SSO: "false", ENABLE_PASSWORD: "false" };

  const auth = { api: { getSession: async ({ headers }) => SESSIONS[headers.get("Cookie") ?? ""] ?? null, getJwks: async () => jwks } };

  const call = async (path, { method = "GET", session = "admin", body } = {}) => {
    const headers = new Headers({ Cookie: session });

    if (method !== "GET") { headers.set("Origin", ORIGIN); headers.set("Content-Type", "application/json"); }

    const response = await handleStudioApiV1(new Request(ORIGIN + STUDIO_API_V1 + path, { method, headers, body: method === "GET" ? undefined : JSON.stringify(body ?? {}) }), env, auth);

    return { status: response.status, json: await response.json() };
  };

  const post = (path, body, session) => call(path, { method: "POST", body, session });

  const ok = async (path, body) => {
    const r = await post(path, body); assert.equal(r.status, 200, path + " " + JSON.stringify(r.json));

    return r.json.data;
  };

  const refused = async (path, body, message) => {
    const r = await post(path, body); assert.equal(r.status, 409, path + " " + JSON.stringify(r.json)); assert.match(r.json.error.message, message);

    return r.json.error.message;
  };

  const audits = (action) => all("SELECT actor,action,target,outcome FROM nathan_security_audit" + (action ? " WHERE action=?" : "") + " ORDER BY rowid", ...(action ? [action] : []));
  const detail = async () => (await call("/mcp/servers/detail?identifier=" + encodeURIComponent(R))).json.data;
  await ok("/mcp", { op: "resource.register", identifier: R, app: "notes", ...CATALOG });

  let clients = 0;

  /** A dynamically registered client with a live connection of `userId` to the server, and its access token. */
  const connect = async (userId, scope, { name = "Agent", resource = R } = {}) => {
    const clientId = "nmcp_" + String(++clients).padStart(24, "c");
    const grantId = "nmcp_g_" + String(clients).padStart(43, "g");
    run("INSERT INTO nathan_mcp_clients(client_id,client_name,redirect_uris,created_at,expires_at,first_grant_at) VALUES (?,?,?,unixepoch(),unixepoch()+86400,unixepoch())",
      clientId, name + " " + clients, '["http://127.0.0.1:33418/callback"]');
    run("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,created_at,updated_at,expires_at) VALUES (?,?,?,?,?,unixepoch(),unixepoch(),unixepoch()+86400)",
      grantId, userId, clientId, resource, scope);
    const now = Math.floor(Date.now() / 1000);

    const token = await new SignJWT({ sub: userId, client_id: clientId, azp: clientId, scope, principal_kind: "agent", nathan_grant: grantId, jti: "j" + clients })
      .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "at+jwt" }).setIssuer(ORIGIN + "/api/auth").setAudience(resource).setIssuedAt(now).setExpirationTime(now + 300).sign(privateKey);

    return { clientId, grantId, token };
  };

  const status = (token, checkIn) => mcpGrantStatus(env, auth, token, R, undefined, checkIn);

  return { db, run, all, env, auth, call, post, ok, refused, audits, detail, connect, status };
}

const tools = (path, body) => ["/mcp/servers/tools", { identifier: R, ...body }];

test("the mounted site's member write scope remains explicit in stored and draft catalogs", async t => {
  const s = await setup(t);
  s.env.NATHAN_MCP_SITE_ENABLED = "true";
  const identifier = ORIGIN + "/mcp";
  s.run("INSERT INTO nathan_rbac_permissions(app_id,key,description,source) VALUES ('notes','groups:manage','Manage groups','code')");
  const server = { op: "resource.register", identifier, app: "notes", name: "Notes", full: "notes:all" };
  await s.refused("/mcp", { ...server, aliases: { "notes:basic": ["groups:manage"] } }, /sensitive/);
  await s.ok("/mcp", server);
  const query = "/mcp/servers/detail?identifier=" + encodeURIComponent(identifier);
  assert.equal((await s.call(query)).json.data.scopes.find(s => s.scope === "groups:manage").sensitive, true);
  await s.refused("/mcp/servers/scopes", { op: "scope.update", identifier, scope: "notes:read", requires: ["groups:manage"] }, /sensitive/);
  await s.refused("/mcp/servers/consent-preview", { identifier, draft: { aliases: { "notes:basic": ["groups:manage"] } } }, /sensitive/);
  await s.refused("/mcp/servers/scopes", { op: "scope.update", identifier, scope: "groups:manage", sensitive: false }, /must remain sensitive/);
  assert.equal((await s.call(query)).json.data.scopes.find(s => s.scope === "groups:manage").sensitive, true);
  const preview = await s.ok("/mcp/servers/consent-preview", { identifier, scope: "notes:read groups:manage" });
  assert.ok(preview.view.offered.includes("groups:manage"));
  assert.deepEqual(preview.view.checked, ["notes:read"]);
});

test("the server list and detail carry what a page per server needs", async t => {
  const s = await setup(t);
  const list = (await s.call("/mcp/servers")).json.data;
  assert.equal(list.issuer, ORIGIN + "/mcp-oauth");
  assert.deepEqual({ total: list.total, offset: list.offset, limit: list.limit }, { total: 1, offset: 0, limit: 25 });
  assert.deepEqual(list.servers[0], {
    identifier: R, app: "notes", name: "Notes", enabled: true, endpoint: R, applicationRoot: "https://notes.example.test",
    counts: { scopes: 3, tools: 0, clients: 0, connections: 0 },
    catalog: { state: "empty", tools: 0, callable: 0, off: 0, unmapped: 0, missingScope: 0, unavailable: 0, servedNotInCatalog: 0 },
    enforcement: { enabled: false, gate: "never", gateSeenAt: null, state: "off" },
    updatedAt: list.servers[0].updatedAt
  });
  const d = await s.detail();
  assert.deepEqual(d.address, {
    endpoint: R, origin: "https://notes.example.test", applicationRoot: "https://notes.example.test", conventional: true,
    protectedResourceMetadataUrl: "https://notes.example.test/.well-known/oauth-protected-resource/mcp",
    protectedResourceMetadataUrls: ["https://notes.example.test/.well-known/oauth-protected-resource/mcp", "https://notes.example.test/.well-known/oauth-protected-resource"],
    protectedResourceMetadata: { resource: R, authorization_servers: [ORIGIN + "/mcp-oauth"] },
    authorizationServer: ORIGIN + "/mcp-oauth", authorizationServerMetadataUrl: ORIGIN + "/.well-known/oauth-authorization-server/mcp-oauth",
    tokenIssuer: ORIGIN + "/api/auth", jwksUri: ORIGIN + "/api/auth/jwks", applicationHostname: "notes.example.test", hostMatchesApplication: true
  });
  assert.deepEqual(d.application, { id: "notes", hostname: "notes.example.test", enabled: true, accessMode: "approved" });
  assert.deepEqual(d.scopes.map(x => [x.scope, x.sensitive, x.hasMetadata, x.permissionSource]), [["notes:export", true, true, "code"], ["notes:read", false, true, "code"], ["notes:write", false, true, "code"]]);
  assert.deepEqual({ full: d.full, aliases: d.aliases }, { full: "notes:full", aliases: { "notes:basic": ["notes:read", "notes:write"] } });
  assert.deepEqual(d.enforcement, { enabled: false, gate: "never", gateSeenAt: null, state: "off" });
  assert.deepEqual(d.served, { notInCatalog: [], names: [], updatedAt: null, trusted: false, limit: 200 });
  // An application below a path prefix, and one whose endpoint is not <root>/mcp.
  s.run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('billing','billing.example.test',1)");
  await s.ok("/mcp", { op: "resource.register", identifier: "https://apps.example.test/billing/mcp", app: "billing", name: "Billing" });
  await s.ok("/mcp", { op: "resource.register", identifier: "https://billing.example.test/rpc", app: "billing", name: "Alpha RPC" });
  const prefixed = (await s.call("/mcp/servers/detail?identifier=" + encodeURIComponent("https://apps.example.test/billing/mcp"))).json.data.address;
  assert.deepEqual([prefixed.applicationRoot, prefixed.conventional, prefixed.protectedResourceMetadataUrl, prefixed.hostMatchesApplication],
    ["https://apps.example.test/billing", true, "https://apps.example.test/.well-known/oauth-protected-resource/billing/mcp", false]);
  const other = (await s.call("/mcp/servers/detail?identifier=" + encodeURIComponent("https://billing.example.test/rpc"))).json.data.address;
  assert.deepEqual([other.applicationRoot, other.conventional], ["https://billing.example.test", false]);
  // Paging and search; wildcards are literal.
  const paged = (await s.call("/mcp/servers?limit=2&offset=1")).json.data;
  assert.deepEqual([paged.total, paged.servers.map(x => x.name)], [3, ["Billing", "Notes"]]);
  assert.deepEqual((await s.call("/mcp/servers?q=BILL")).json.data.servers.map(x => x.name), ["Alpha RPC", "Billing"]);
  assert.deepEqual((await s.call("/mcp/servers?q=%25")).json.data.servers, []);

  for (const bad of ["/mcp/servers?limit=51", "/mcp/servers?limit=0", "/mcp/servers?offset=-1", "/mcp/servers?q=" + "x".repeat(101), "/mcp/servers/detail", "/mcp/servers/connections"])
    assert.equal((await s.call(bad)).status, 400, bad);
  const unknown = await s.call("/mcp/servers/detail?identifier=" + encodeURIComponent("https://nope.example.test/mcp"));
  assert.deepEqual([unknown.status, unknown.json.error.code], [404, "not_found"]);
  assert.equal((await s.call("/mcp/servers/detail?identifier=http%3A%2F%2Fnotes.example.test%2Fmcp")).status, 400, "not an https identifier");
  assert.equal((await s.call("/mcp/servers", { session: "user" })).status, 403);
  // The original overview keeps its shape.
  const overview = await mcpOverview(s.env);
  assert.deepEqual(Object.keys(overview).sort(), ["grants", "issuer", "metadata", "resources"]);
  assert.deepEqual(Object.keys(overview.resources.find(r => r.identifier === R)).sort(), ["aliases", "app", "enabled", "excludedScopes", "full", "identifier", "name", "scopes"]);
});

test("clients and connections are paged and searchable per server", async t => {
  const s = await setup(t);
  s.run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g2','notes','editor','user','u-bob','test')");
  const a = await s.connect("u-alice", "notes:read", { name: "Claude" });
  const b = await s.connect("u-bob", "notes:read notes:write", { name: "Editor" });
  await s.connect("u-alice", "notes:write", { name: "Editor" });
  s.run("INSERT INTO nathan_mcp_clients(client_id,client_name,redirect_uris,created_at,expires_at) VALUES ('nmcp_unusedunusedunusedunused','Never used','[]',unixepoch(),unixepoch()+86400)");
  s.run("INSERT INTO nathan_mcp_clients(client_id,client_name,redirect_uris,created_at,expires_at) VALUES ('nmcp_expiredexpiredexpiredexp','Expired','[]',0,1)");
  const q = "/mcp/servers/connections?identifier=" + encodeURIComponent(R);
  const all = (await s.call(q)).json.data;
  assert.equal(all.total, 3);
  assert.deepEqual(Object.keys(all.connections[0]).sort(), ["clientId", "clientName", "createdAt", "email", "expiresAt", "id", "name", "scope", "updatedAt", "userId"]);
  assert.deepEqual((await s.call(q + "&q=BOB%40")).json.data.connections.map(c => c.email), ["bob@example.test"]);
  assert.deepEqual((await s.call(q + "&q=editor")).json.data.connections.map(c => c.email).sort(), ["alice@example.test", "bob@example.test"]);
  assert.deepEqual((await s.call(q + "&client=" + a.clientId)).json.data.connections.map(c => c.id), [a.grantId]);
  assert.deepEqual((await s.call(q + "&q=%25")).json.data.connections, [], "wildcards are literal");
  assert.equal((await s.call(q + "&q=nmcp_")).json.data.total, 3, "an underscore matches itself (every client id has one)");
  assert.deepEqual((await s.call(q + "&q=a_ice")).json.data.connections, [], "and nothing else");
  const page = (await s.call(q + "&limit=2&offset=2")).json.data;
  assert.deepEqual([page.connections.length, page.total, page.offset, page.limit], [1, 3, 2, 2]);
  assert.equal((await s.call(q + "&client=not-a-client")).status, 400);

  const forServer = (await s.call("/mcp/servers/clients?identifier=" + encodeURIComponent(R))).json.data;
  assert.equal(forServer.total, 3);
  assert.deepEqual(forServer.clients.map(c => [c.connections, c.nameVerified]), [[1, false], [1, false], [1, false]]);
  assert.deepEqual(forServer.clients[0].redirectUris, ["http://127.0.0.1:33418/callback"]);
  const everyone = (await s.call("/mcp/servers/clients")).json.data;
  assert.equal(everyone.total, 4, "every live registration, including one that never connected");
  assert.equal(everyone.clients.find(c => c.clientName === "Never used").connections, 0);
  assert.deepEqual((await s.call("/mcp/servers/clients?q=claude")).json.data.clients.map(c => c.clientId), [a.clientId]);
  assert.equal((await s.call("/mcp/servers")).json.data.servers[0].counts.clients, 3);
  assert.deepEqual((await s.detail()).counts, { scopes: 3, tools: 0, clients: 3, connections: 3 });
  assert.equal(b.clientId.startsWith("nmcp_"), true);
});

test("creating a scope creates the application permission the way the RBAC service does, with its consent metadata", async t => {
  const s = await setup(t);
  const before = s.env.DB.statements;

  const created = await s.ok("/mcp/servers/scopes", { op: "scope.create", identifier: R, scope: "notes:share", label: "Share notes",
    description: "Share notes with other people.", group: "notes", requires: ["notes:write"] });

  assert.deepEqual(created.scope, { scope: "notes:share", label: "Share notes", description: "Share notes with other people.", group: "notes", requires: ["notes:write"], sensitive: false, adminOnly: false });
  assert.deepEqual(s.all("SELECT key, description, source FROM nathan_rbac_permissions WHERE app_id='notes' AND key='notes:share'"),
    [{ key: "notes:share", description: "Share notes with other people.", source: "studio" }]);
  assert.deepEqual(s.all("SELECT kind, app_id, detail, actor FROM nathan_rbac_changes WHERE kind='permission.upserted'"),
    [{ kind: "permission.upserted", app_id: "notes", detail: '{"key":"notes:share"}', actor: ADMIN.id }], "the RBAC change feed has the permission");
  assert.deepEqual(s.audits().slice(-2), [
    { actor: ADMIN.id, action: "rbac_permission_upsert", target: "notes:notes:share", outcome: "succeeded" },
    { actor: ADMIN.id, action: "mcp_scope_create", target: R + " scope=notes:share requires=notes:write", outcome: "succeeded" }]);
  assert.ok(s.env.DB.statements - before >= 6, "one batch holds the permission, its change, both audit rows and the metadata");
  assert.deepEqual((await s.detail()).scopes.find(x => x.scope === "notes:share").permissionSource, "studio");

  for (const [body, message] of [
    [{ scope: "notes:share" }, /already has this permission/],
    [{ scope: "nathan:admin" }, /reserved/], [{ scope: "openid" }, /reserved/], [{ scope: "Notes:X" }, /Invalid scope/],
    [{ scope: "notes:full" }, /Full access marker/], [{ scope: "notes:basic" }, /alias/i],
    [{ scope: "notes:all", requires: ["notes:export"] }, /sensitive and never implied/],
    [{ scope: "notes:all", requires: ["notes:missing"] }, /Unknown required scope/],
    [{ scope: "notes:all", requires: ["notes:all"] }, /itself/],
    [{ scope: "notes:all", group: "Bad Group" }, /group/],
    [{ scope: "notes:all", label: "a\u0000b" }, /label/],
    [{ scope: "notes:all", permissionDescription: "x".repeat(201) }, /Input does not match|description/]
  ]) {
    const r = await s.post("/mcp/servers/scopes", { op: "scope.create", identifier: R, ...body });
    assert.ok([400, 409].includes(r.status), JSON.stringify(body) + " " + JSON.stringify(r.json));
    assert.match(r.json.error.message, message, JSON.stringify(body));
  }

  assert.equal(s.all("SELECT count(*) AS n FROM nathan_rbac_permissions WHERE app_id='notes'")[0].n, 4, "no refused scope left a permission behind");
  assert.deepEqual(s.audits("mcp_scope_create").map(a => a.outcome).filter(o => o === "rejected").length, 11, "service refusals are audited as rejected");
  assert.equal(s.audits("mcp.servers.scopes.apply").at(-1).outcome, "refused_schema");
  assert.equal((await s.post("/mcp/servers/scopes", { op: "scope.create", identifier: "https://nope.example.test/mcp", scope: "a:b" })).status, 409);
  assert.equal((await s.post("/mcp/servers/scopes", { op: "scope.create", identifier: R, scope: "a:b" }, "user")).status, 403);
  // An administrators-only scope is sensitive, and the permission description defaults sensibly.
  const admin = await s.ok("/mcp/servers/scopes", { op: "scope.create", identifier: R, scope: "notes:purge", label: "Purge", adminOnly: true, permissionDescription: "Delete everything" });
  assert.deepEqual([admin.scope.sensitive, admin.scope.adminOnly], [true, true]);
  assert.equal(s.all("SELECT description FROM nathan_rbac_permissions WHERE key='notes:purge'")[0].description, "Delete everything");
});

test("editing one scope at a time keeps the catalog rules: a sensitive scope is never implied", async t => {
  const s = await setup(t);
  const scopes = body => ["/mcp/servers/scopes", { identifier: R, ...body }];
  // notes:read is in the notes:basic alias and required by notes:write: it cannot become sensitive.
  await s.refused(...scopes({ op: "scope.update", scope: "notes:read", sensitive: true }), /sensitive and never implied/);
  await s.refused(...scopes({ op: "scope.update", scope: "notes:read", adminOnly: true }), /sensitive and never implied/);
  await s.refused(...scopes({ op: "scope.update", scope: "notes:write", requires: ["notes:export"] }), /sensitive and never implied/);
  await s.refused(...scopes({ op: "alias.set", alias: "notes:all", scopes: ["notes:read", "notes:export"] }), /sensitive and never implied/);
  await s.refused(...scopes({ op: "alias.set", alias: "notes:read", scopes: ["notes:write"] }), /alias/i);
  await s.refused(...scopes({ op: "alias.set", alias: "notes:x", scopes: ["notes:missing"] }), /Unknown scope/);
  await s.refused(...scopes({ op: "full.set", full: "notes:read", confirm: mcpConfirmations.fullChange(R) }), /Full access marker/);
  await s.refused(...scopes({ op: "full.set", full: "openid", confirm: mcpConfirmations.fullChange(R) }), /Full access marker/);
  await s.refused(...scopes({ op: "scope.update", scope: "notes:missing", label: "x" }), /Unknown scope/);
  assert.deepEqual((await s.detail()).scopes.map(x => [x.scope, x.sensitive]), [["notes:export", true], ["notes:read", false], ["notes:write", false]], "nothing changed");

  const updated = await s.ok(...scopes({ op: "scope.update", scope: "notes:read", label: "Read all notes" }));
  assert.deepEqual(updated.scope, { scope: "notes:read", label: "Read all notes", description: "List and read your notes.", group: "notes", requires: [], sensitive: false, adminOnly: false },
    "fields that were not sent keep their stored values");
  // Making a scope less protected needs the typed confirmation; making it more protected does not.
  await s.refused(...scopes({ op: "scope.update", scope: "notes:export", sensitive: false }), /Explicit confirmation required/);
  await s.refused(...scopes({ op: "scope.update", scope: "notes:export", sensitive: false, confirm: "CONFIRM RELAX MCP SCOPE " + R + " notes:read" }), /Explicit confirmation/);
  assert.equal((await s.detail()).scopes.find(x => x.scope === "notes:export").sensitive, true);
  await s.ok(...scopes({ op: "scope.update", scope: "notes:export", sensitive: false, confirm: "CONFIRM RELAX MCP SCOPE " + R + " notes:export" }));
  await s.ok(...scopes({ op: "scope.update", scope: "notes:export", adminOnly: true }));
  await s.refused(...scopes({ op: "scope.update", scope: "notes:export", adminOnly: false, sensitive: true }), /Explicit confirmation required/);

  await s.ok(...scopes({ op: "alias.set", alias: "notes:reader", scopes: ["notes:read"] }));
  assert.deepEqual((await s.detail()).aliases, { "notes:basic": ["notes:read", "notes:write"], "notes:reader": ["notes:read"] });
  assert.equal((await s.post(...scopes({ op: "alias.remove", alias: "notes:reader" }))).status, 400, "the schema already requires the confirmation");
  await s.refused(...scopes({ op: "alias.remove", alias: "notes:nope", confirm: "CONFIRM REMOVE MCP ALIAS " + R + " notes:nope" }), /Unknown alias/);
  await s.ok(...scopes({ op: "alias.remove", alias: "notes:reader", confirm: "CONFIRM REMOVE MCP ALIAS " + R + " notes:reader" }));
  await s.refused(...scopes({ op: "full.set", full: "notes:everything" }), /Explicit confirmation required to change the Full access marker/);
  assert.equal((await s.ok(...scopes({ op: "full.set", full: "notes:full" }))).changed, false);
  assert.equal((await s.ok(...scopes({ op: "full.set", full: "notes:everything", confirm: "CONFIRM CHANGE MCP FULL ACCESS " + R }))).full, "notes:everything");
  assert.equal((await s.ok(...scopes({ op: "full.set", full: null, confirm: "CONFIRM CHANGE MCP FULL ACCESS " + R }))).full, null);
  assert.equal((await s.ok(...scopes({ op: "full.set", full: "notes:full" }))).changed, true, "setting a marker where there is none needs no confirmation");
  assert.deepEqual(s.audits().filter(a => /^mcp_(alias|full|scope_update)/.test(a.action) && a.outcome === "succeeded").map(a => a.action),
    ["mcp_scope_update", "mcp_scope_update", "mcp_scope_update", "mcp_alias_set", "mcp_alias_remove", "mcp_full_set", "mcp_full_set", "mcp_full_set"]);
  // resource.register still replaces the whole catalog, as before.
  const again = await s.ok("/mcp", { op: "resource.register", identifier: R, app: "notes", ...CATALOG });
  assert.deepEqual(again.scopes.map(x => [x.scope, x.sensitive]), [["notes:export", true], ["notes:read", false], ["notes:write", false]]);
});

test("a scope or alias edit preserves catalog changes committed after its read", async t => {
  const s = await setup(t);
  const scopeEdit = body => ["/mcp/servers/scopes", { identifier: R, ...body }];
  const batch = s.env.DB.batch.bind(s.env.DB);
  let beforeWrite;
  s.env.DB.batch = async statements => {
    if (beforeWrite && statements.some(statement => statement.sql.startsWith("INSERT INTO nathan_security_audit"))) {
      const mutate = beforeWrite;
      beforeWrite = undefined;
      mutate();
    }

    return batch(statements);
  };

  const restrictScope = scope => s.run("INSERT INTO nathan_mcp_scopes(resource,scope,label,description,sensitive,admin_only) " +
    "VALUES (?,?,'Administrators','',1,1) ON CONFLICT(resource,scope) DO UPDATE SET sensitive=1,admin_only=1", R, scope);

  // A label edit may start with stored metadata or with a plain application permission.
  await s.ok(...scopeEdit({ op: "scope.update", scope: "notes:export", sensitive: false, confirm: mcpConfirmations.scopeRelax(R, "notes:export") }));
  s.run("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('notes','notes:archive')");

  for (const scope of ["notes:export", "notes:archive"]) {
    beforeWrite = () => restrictScope(scope);
    await s.refused(...scopeEdit({ op: "scope.update", scope, label: "New label" }), /reload the current catalog/);
    const current = (await s.detail()).scopes.find(entry => entry.scope === scope);
    assert.equal(current.adminOnly, true);
    assert.notEqual(current.label, "New label");
  }

  beforeWrite = () => {
    s.run("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('notes','notes:purge')");
    restrictScope("notes:purge");
  };

  await s.refused(...scopeEdit({ op: "scope.create", scope: "notes:purge", label: "Purge notes" }), /reload the current catalog/);
  assert.equal((await s.detail()).scopes.find(entry => entry.scope === "notes:purge").adminOnly, true);

  beforeWrite = () => s.run("UPDATE nathan_mcp_resources SET aliases='{}' WHERE identifier=?", R);
  await s.refused(...scopeEdit({ op: "alias.set", alias: "notes:reader", scopes: ["notes:read"] }), /reload the current catalog/);
  assert.deepEqual((await s.detail()).aliases, {});
  assert.equal(s.audits("mcp_alias_set").at(-1).outcome, "failed");
});

test("the tool catalog is bounded, flags tools that cannot be called, and is authoritative for the grant check", async t => {
  const s = await setup(t);
  const made = await s.ok(...tools("", { op: "tool.create", name: "notes_list", title: "List notes", description: "Lists your notes.", effect: "read", scopes: ["notes:read"] }));
  assert.deepEqual(made.tool, { name: "notes_list", title: "List notes", description: "Lists your notes.", effect: "read", provider: "app", scopes: ["notes:read"],
    enabled: true, source: "studio", state: "ok", callable: true, missingScopes: [] });
  await s.ok(...tools("", { op: "tool.create", name: "notes_write", effect: "write", scopes: ["notes:read", "notes:write"] }));
  await s.ok(...tools("", { op: "tool.create", name: "notes_export", effect: "destructive", scopes: ["notes:export"], enabled: false }));
  await s.ok(...tools("", { op: "tool.create", name: "whoami" }));

  for (const [body, message] of [
    [{ name: "notes_list" }, /already in the catalog/], [{ name: "bad name" }, /tool name/], [{ name: "a", provider: "nathan" }, /reserved for Nathan's own identity tools/],
    [{ name: "a", scopes: ["notes:delete"] }, /Unknown scope notes:delete/], [{ name: "a", scopes: ["notes:full"] }, /Unknown scope/], [{ name: "a", scopes: ["notes:basic"] }, /Unknown scope/],
    [{ name: "a", scopes: ["openid"] }, /Invalid scope/], [{ name: "a", title: "a‮b" }, /title/], [{ name: "a", description: "a\u0000b" }, /description/],
    [{ name: "a", effect: "admin" }, /Input does not match/], [{ name: "a", title: "x".repeat(81) }, /Input does not match/], [{ name: "a".repeat(129) }, /Input does not match/],
    [{ name: "a", scopes: Array.from({ length: 21 }, (_, i) => "notes:s" + i) }, /Input does not match/]
  ]) {
    const r = await s.post("/mcp/servers/tools", { op: "tool.create", identifier: R, ...body });
    assert.ok([400, 409].includes(r.status), JSON.stringify(body));
    assert.match(r.json.error.message, message, JSON.stringify(body));
  }

  let d = await s.detail();
  assert.deepEqual(d.tools.map(x => [x.name, x.state, x.callable]), [["notes_export", "off", false], ["notes_list", "ok", true], ["notes_write", "ok", true], ["whoami", "unmapped", false]]);
  assert.deepEqual(d.catalog, { state: "attention", tools: 4, callable: 2, off: 1, unmapped: 1, missingScope: 0, unavailable: 0, servedNotInCatalog: 0 });
  assert.deepEqual(d.scopes.find(x => x.scope === "notes:read").tools, ["notes_list", "notes_write"]);

  // Enforcement is off for an existing server: the grant check says so and still reports the catalog's answer.
  const reader = await s.connect("u-alice", "notes:read");
  const everything = await s.connect("u-alice", "notes:read notes:write notes:export");
  const off = await s.status(reader.token);
  assert.deepEqual({ active: off.active, scopes: off.scopes, tools: off.tools }, { active: true, scopes: ["notes:read"],
    tools: { enforced: false, allowed: ["notes_list"], needScopes: { notes_write: ["notes:read", "notes:write"] } } });
  assert.deepEqual(Object.keys(off).sort(), ["active", "clientId", "exp", "grantId", "principalKind", "resource", "scope", "scopes", "sub", "tools"], "everything the check answered before is still there");

  await s.refused(...tools("", { op: "enforcement.set", enabled: true, confirm: "CONFIRM STOP ENFORCING MCP TOOLS " + R }), /Explicit confirmation required/);
  assert.deepEqual(s.audits("mcp_tool_enforcement"), [{ actor: ADMIN.id, action: "mcp_tool_enforcement", target: R, outcome: "rejected" }], "a refusal is logged under the action its success would have");
  const on = await s.ok(...tools("", { op: "enforcement.set", enabled: true, confirm: "CONFIRM ENFORCE MCP TOOLS " + R }));
  assert.deepEqual(on.enforcement, { enabled: true, gate: "never", gateSeenAt: null, state: "unverified" }, "on, but no gate has checked in yet");
  assert.deepEqual((await s.status(reader.token)).tools, { enforced: true, allowed: ["notes_list"], needScopes: { notes_write: ["notes:read", "notes:write"] } });
  assert.deepEqual((await s.status(everything.token)).tools, { enforced: true, allowed: ["notes_list", "notes_write"], needScopes: {} },
    "a tool that is off or unmapped is allowed for nobody, whatever the token holds");

  // Studio changes are in the very next check.
  await s.ok(...tools("", { op: "tool.update", name: "notes_list", enabled: false }));
  await s.ok(...tools("", { op: "tool.update", name: "notes_export", enabled: true }));
  await s.ok(...tools("", { op: "tool.update", name: "whoami", scopes: ["notes:read"] }));
  assert.deepEqual((await s.status(everything.token)).tools.allowed, ["notes_export", "notes_write", "whoami"]);
  assert.deepEqual((await s.status(reader.token)).tools, { enforced: true, allowed: ["whoami"], needScopes: { notes_export: ["notes:export"], notes_write: ["notes:read", "notes:write"] } });
  assert.equal((await s.post(...tools("", { op: "tool.delete", name: "whoami" }))).status, 400, "the schema already requires the confirmation");
  await s.refused(...tools("", { op: "tool.delete", name: "whoami", confirm: "CONFIRM DELETE MCP TOOL " + R + " notes_list" }), /Explicit confirmation required/);
  await s.ok(...tools("", { op: "tool.delete", name: "whoami", confirm: "CONFIRM DELETE MCP TOOL " + R + " whoami" }));
  assert.deepEqual((await s.status(reader.token)).tools.allowed, [], "a tool that is not in the catalog is denied");
  await s.refused(...tools("", { op: "tool.update", name: "whoami", enabled: true }), /Unknown tool/);
  assert.equal((await s.ok(...tools("", { op: "tool.update", name: "notes_write", effect: "write" }))).changed, false, "nothing to change writes nothing");

  const off2 = await s.ok(...tools("", { op: "enforcement.set", enabled: false, confirm: "CONFIRM STOP ENFORCING MCP TOOLS " + R }));
  assert.equal(off2.enforcement.state, "off");
  assert.equal((await s.status(reader.token)).tools.enforced, false);
  assert.deepEqual(s.audits().filter(a => /^mcp_tool/.test(a.action) && a.outcome === "succeeded").map(a => [a.action, a.target.replace(R + " ", "")]), [
    ["mcp_tool_create", "tool=notes_list scopes=notes:read effect=read on"],
    ["mcp_tool_create", "tool=notes_write scopes=notes:read,notes:write effect=write on"],
    ["mcp_tool_create", "tool=notes_export scopes=notes:export effect=destructive off"],
    ["mcp_tool_create", "tool=whoami scopes=none effect=read on"],
    ["mcp_tool_enforcement", "enforced=true tools=4 callable=2"],
    ["mcp_tool_update", "tool=notes_list scopes=notes:read effect=read off source=studio"],
    ["mcp_tool_update", "tool=notes_export scopes=notes:export effect=destructive on source=studio"],
    ["mcp_tool_update", "tool=whoami scopes=notes:read effect=read on source=studio"],
    ["mcp_tool_delete", "tool=whoami"],
    ["mcp_tool_enforcement", "enforced=false tools=3 callable=2"]]);

  // The count is bounded.
  for (let i = 0; i < MAX_TOOLS - 3; i++) s.run("INSERT INTO nathan_mcp_tools(resource,name,created_by) VALUES (?,?,'test')", R, "filler_" + i);
  await s.refused(...tools("", { op: "tool.create", name: "one_more" }), /Too many tools/);
  assert.equal((await s.detail()).tools.length, MAX_TOOLS);
});

test("a catalog edit preserves a concurrent tool switch-off and reports its conflict", async t => {
  const s = await setup(t);
  await s.ok(...tools("", { op: "tool.create", name: "notes_list", scopes: ["notes:read"] }));
  const batch = s.env.DB.batch.bind(s.env.DB);
  s.env.DB.batch = async statements => {
    if (statements.some(statement => statement.sql.startsWith("UPDATE nathan_mcp_tools SET title"))) {
      s.run("UPDATE nathan_mcp_tools SET enabled=0 WHERE resource=? AND name='notes_list'", R);
    }

    return batch(statements);
  };

  await s.refused(...tools("", { op: "tool.update", name: "notes_list", title: "Read notes" }), /reload the current catalog/);
  const [tool] = (await s.detail()).tools;
  assert.equal(tool.enabled, false);
  assert.equal(tool.title, "");
  assert.equal(s.audits("mcp_tool_update").at(-1).outcome, "failed");
});

test("deleting a scope never leaves a tool callable without it", async t => {
  const s = await setup(t);
  await s.ok(...tools("", { op: "tool.create", name: "notes_write", scopes: ["notes:read", "notes:write"] }));
  await s.ok(...tools("", { op: "tool.create", name: "notes_list", scopes: ["notes:read"] }));
  await s.ok(...tools("", { op: "enforcement.set", enabled: true, confirm: "CONFIRM ENFORCE MCP TOOLS " + R }));
  const c = await s.connect("u-alice", "notes:read notes:write");
  assert.deepEqual((await s.status(c.token)).tools.allowed, ["notes_list", "notes_write"]);
  await s.refused("/mcp/servers/scopes", { op: "scope.delete", identifier: R, scope: "notes:write", confirm: "CONFIRM DELETE MCP SCOPE " + R + " notes:read" }, /Explicit confirmation required/);
  const deleted = await s.ok("/mcp/servers/scopes", { op: "scope.delete", identifier: R, scope: "notes:write", confirm: "CONFIRM DELETE MCP SCOPE " + R + " notes:write" });
  assert.deepEqual({ deleted: deleted.deleted, roles: deleted.roles, toolsBlocked: deleted.toolsBlocked }, { deleted: "notes:write", roles: ["editor"], toolsBlocked: [{ server: R, tool: "notes_write" }] });
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_rbac_permissions WHERE key='notes:write'")[0].n, 0);
  assert.deepEqual(s.all("SELECT kind, detail FROM nathan_rbac_changes WHERE kind='permission.deleted'"), [{ kind: "permission.deleted", detail: '{"key":"notes:write"}' }]);
  // The connection held notes:write, so the deletion also drops it from the grant (re-check LOW-2).
  // The deleted scope's own consent texts are reset (its protection kept), so a permission created
  // later under the name never shows them.
  assert.deepEqual(s.audits().slice(-4).map(a => [a.action, a.outcome]),
    [["rbac_permission_delete", "succeeded"], ["mcp_grant_normalize", "succeeded"], ["mcp_scope_metadata_reset", "succeeded"], ["mcp_scope_delete", "succeeded"]]);
  const d = await s.detail();
  assert.deepEqual(d.tools.map(x => [x.name, x.scopes, x.state, x.missingScopes]), [["notes_list", ["notes:read"], "ok", []], ["notes_write", ["notes:read", "notes:write"], "missing_scope", ["notes:write"]]],
    "the tool keeps the requirement and is flagged");
  assert.deepEqual(d.aliases, { "notes:basic": ["notes:read"] }, "the alias no longer names it");
  assert.equal(d.catalog.state, "attention");
  const now = await s.status(c.token);
  assert.deepEqual([now.scopes, now.tools.allowed, now.tools.needScopes], [["notes:read"], ["notes_list"], {}], "blocked, and no challenge asks for a scope that cannot be granted");
  // The same holds when the permission is deleted in Roles and access instead.
  await s.ok("/rbac", { op: "permission.delete", app: "notes", key: "notes:read" });
  assert.equal((await s.status(c.token)).active, false, "nothing left to hold");
  assert.deepEqual((await s.detail()).tools.map(x => x.state), ["missing_scope", "missing_scope"]);
  // Editing a blocked tool keeps the missing scope unless the administrator removes it.
  const edited = await s.ok(...tools("", { op: "tool.update", name: "notes_write", title: "Write" }));
  assert.deepEqual(edited.tool.scopes, ["notes:read", "notes:write"]);
  await s.refused(...tools("", { op: "tool.update", name: "notes_write", scopes: ["notes:other"] }), /Unknown scope notes:other/);
  const remapped = await s.ok(...tools("", { op: "tool.update", name: "notes_write", scopes: ["notes:export"] }));
  assert.equal(remapped.tool.state, "ok");
});

test("the gate's check-in and the names it saw are stored without a write per request", async t => {
  const s = await setup(t);
  const c = await s.connect("u-alice", "notes:read");
  const row = () => s.all("SELECT gate_seen_at AS seen, observed_tools AS names, observed_at AS at FROM nathan_mcp_resources WHERE identifier=?", R)[0];

  const writes = async run => {
    const before = s.all("SELECT total_changes() AS n")[0].n; await run();

    return s.all("SELECT total_changes() AS n")[0].n - before;
  };

  assert.equal(await writes(() => s.status(c.token)), 0, "a check without a gate records nothing");
  assert.equal(row().seen, null);
  assert.equal(await writes(() => s.status(c.token, { gate: 1 })), 1);
  const first = row().seen;
  assert.ok(first > 0);

  for (let i = 0; i < 5; i++) assert.equal(await writes(() => s.status(c.token, { gate: 1 })), 0, "no write for a check-in within ten minutes of the last");
  s.run("UPDATE nathan_mcp_resources SET gate_seen_at=? WHERE identifier=?", first - MCP_GATE_CHECKIN_SECONDS - 1, R);
  assert.equal(await writes(() => s.status(c.token, { gate: "1" })), 1, "the HTTPS form sends strings");
  assert.equal((await s.detail()).enforcement.gate, "recent");

  assert.equal(await writes(() => s.status(c.token, { gate: 1, seen: ["notes_list", "bad name", "a‮b", "<b>", "notes_export"] })), 1);
  assert.equal(row().names, '["notes_export","notes_list"]', "only valid tool names are kept");
  assert.equal(await writes(() => s.status(c.token, { gate: 1, seen: ["notes_list"] })), 0, "a known name is not written again");
  assert.equal(await writes(() => s.status(c.token, { gate: 1, seen: "notes_list whoami" })), 1, "a new name is");
  await s.ok(...tools("", { op: "tool.create", name: "notes_list", scopes: ["notes:read"] }));
  assert.deepEqual((await s.detail()).served, { notInCatalog: ["notes_export", "whoami"], names: ["notes_export", "notes_list", "whoami"], updatedAt: row().at, trusted: false, limit: 200 });
  assert.equal((await s.call("/mcp/servers")).json.data.servers[0].catalog.servedNotInCatalog, 2);

  // Bounded: a report holds at most 100 names, the server at most 200.
  for (let n = 0; n < 4; n++) await s.status(c.token, { gate: 1, seen: Array.from({ length: 300 }, (_, i) => "t" + n + "_" + i) });
  assert.equal(JSON.parse(row().names).length, 200);
  assert.equal(await writes(() => s.status(c.token, { gate: 1, seen: ["one_more_name"] })), 0, "a full list ignores further names");
  // Nothing is recorded for a caller that is not a live connection, or that sends no usable gate version.
  s.run("UPDATE nathan_mcp_resources SET gate_seen_at=NULL, observed_tools='[]' WHERE identifier=?", R);

  for (const [token, checkIn] of [["a.b.c", { gate: 1, seen: ["x"] }], [c.token, { gate: 0, seen: ["x"] }], [c.token, { gate: "abc", seen: ["x"] }], [c.token, { seen: ["x"] }], [c.token, { gate: -1 }], [c.token, { gate: 1e9 }]])
    assert.equal(await writes(() => s.status(token, checkIn)), 0, JSON.stringify(checkIn));
  s.run("DELETE FROM nathan_mcp_grants WHERE id=?", c.grantId);
  assert.equal(await writes(() => s.status(c.token, { gate: 1, seen: ["x"] })), 0, "a revoked connection records nothing");
  assert.deepEqual([row().seen, row().names], [null, "[]"]);
  const cleared = await s.connect("u-alice", "notes:read");
  await s.status(cleared.token, { gate: 1, seen: ["served_tool"] });
  assert.equal((await s.ok(...tools("", { op: "served.clear" }))).cleared, 1);
  assert.deepEqual((await s.detail()).served.names, []);
  assert.equal((await s.detail()).enforcement.gate, "recent", "clearing names keeps the check-in");
});

test("removing a client ends its connections; its tokens fail the grant check", async t => {
  const s = await setup(t);
  s.run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('billing','billing.example.test',1)");
  const other = "https://billing.example.test/mcp";
  await s.ok("/mcp", { op: "resource.register", identifier: other, app: "billing", name: "Billing" });
  const a = await s.connect("u-alice", "notes:read");
  const b = await s.connect("u-alice", "notes:read");
  s.run("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,created_at,updated_at,expires_at) VALUES ('nmcp_g_elsewhere',?,?,?,'x:y',unixepoch(),unixepoch(),unixepoch()+86400)", "u-alice", a.clientId, other);
  s.run("INSERT INTO nathan_mcp_artifacts(hash,kind,grant_id,data,expires_at) VALUES ('h1','refresh',?,'{}',unixepoch()+86400)", a.grantId);
  assert.equal((await s.status(a.token)).active, true);

  // Revoke one client's connections on one server: the registration and its other connections stay.
  await s.refused("/mcp/servers/clients", { op: "client.revoke", identifier: R, clientId: a.clientId, confirm: "CONFIRM REVOKE MCP CLIENT " + b.clientId + " ON " + R }, /Explicit confirmation required/);
  const revoked = await s.ok("/mcp/servers/clients", { op: "client.revoke", identifier: R, clientId: a.clientId, confirm: "CONFIRM REVOKE MCP CLIENT " + a.clientId + " ON " + R });
  assert.deepEqual(revoked, { clientId: a.clientId, identifier: R, revoked: true, connectionsEnded: 1 });
  assert.equal((await s.status(a.token)).active, false, "its token fails the grant check");
  assert.equal((await s.status(b.token)).active, true, "another client is untouched");
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_artifacts WHERE grant_id=?", a.grantId)[0].n, 0, "its refresh tokens went with the connection");
  assert.deepEqual(s.all("SELECT resource FROM nathan_mcp_grants WHERE client_id=?", a.clientId), [{ resource: other }]);
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_clients WHERE client_id=?", a.clientId)[0].n, 1);

  // Remove the client: every connection it has, on every server.
  await s.refused("/mcp/servers/clients", { op: "client.remove", clientId: b.clientId, confirm: "CONFIRM REMOVE MCP CLIENT " + a.clientId }, /Explicit confirmation required/);
  assert.equal((await s.status(b.token)).active, true);
  const removed = await s.ok("/mcp/servers/clients", { op: "client.remove", clientId: a.clientId, confirm: "CONFIRM REMOVE MCP CLIENT " + a.clientId });
  assert.deepEqual(removed, { clientId: a.clientId, removed: true, connectionsEnded: 1 });
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_clients WHERE client_id=?", a.clientId)[0].n, 0);
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_grants WHERE client_id=?", a.clientId)[0].n, 0);
  await s.ok("/mcp/servers/clients", { op: "client.remove", clientId: b.clientId, confirm: "CONFIRM REMOVE MCP CLIENT " + b.clientId });
  assert.equal((await s.status(b.token)).active, false, "a removed client's token fails the grant check");
  await s.refused("/mcp/servers/clients", { op: "client.remove", clientId: b.clientId, confirm: "CONFIRM REMOVE MCP CLIENT " + b.clientId }, /Unknown MCP client/);
  await s.refused("/mcp/servers/clients", { op: "client.remove", clientId: "client-1", confirm: "CONFIRM REMOVE MCP CLIENT client-1" }, /Invalid MCP client id/);
  await s.refused("/mcp/servers/clients", { op: "client.revoke", identifier: "https://nope.example.test/mcp", clientId: a.clientId, confirm: "CONFIRM REVOKE MCP CLIENT " + a.clientId + " ON https://nope.example.test/mcp" }, /Unknown MCP resource/);
  assert.deepEqual(s.audits().filter(x => /^mcp_client/.test(x.action)).map(x => [x.action, x.outcome, x.target.replace(a.clientId, "A").replace(b.clientId, "B")]), [
    ["mcp_client_revoke", "rejected", R + " A"], ["mcp_client_revoke", "succeeded", "A resource=" + R + " connections=1"],
    ["mcp_client_remove", "rejected", "B"], ["mcp_client_remove", "succeeded", "A connections=1"], ["mcp_client_remove", "succeeded", "B connections=1"],
    ["mcp_client_remove", "rejected", "B"], ["mcp_client_remove", "rejected", "client-1"], ["mcp_client_revoke", "rejected", "https://nope.example.test/mcp A"]]);
});

test("the consent preview is built by the real page's function and issues no ticket", async t => {
  const s = await setup(t);
  const { buildConsentView } = await import("../src/auth/mcp-oauth.ts");
  const source = (await import("node:fs")).readFileSync("src/auth/mcp-oauth.ts", "utf8");
  assert.match(source, /async function consentView\([^]*?return buildConsentView\(/, "the real consent page builds its view with buildConsentView");
  assert.match((await import("node:fs")).readFileSync("src/auth/mcp-management.ts", "utf8"), /buildConsentView\(/);
  assert.ok(buildConsentView instanceof Function);

  const stored = await s.ok("/mcp/servers/consent-preview", { identifier: R });
  assert.deepEqual({ preview: stored.preview, ticket: stored.ticket, viewer: stored.viewer, wouldShow: stored.wouldShow }, { preview: true, ticket: null, viewer: { kind: "member", email: null }, wouldShow: true });
  assert.deepEqual(Object.keys(stored.view).sort(), ["checked", "clientId", "clientName", "email", "entries", "error", "full", "issuer", "offered", "redirectOrigin", "resource", "resourceName", "unavailable"].filter(k => k !== "error"));
  assert.deepEqual([stored.view.resourceName, stored.view.resource, stored.view.clientName, stored.view.redirectOrigin, stored.view.issuer, stored.view.full],
    ["Notes", R, "Example MCP client", "http://127.0.0.1", "login.example.test", "notes:full"]);
  assert.deepEqual(stored.view.offered, ["notes:export", "notes:read", "notes:write"]);
  assert.deepEqual(stored.view.checked, ["notes:export", "notes:read", "notes:write"], "a client that names every scope sees them preselected, as on the real page");

  // A draft: a new sensitive scope, asked for through Full access and an alias, is offered but not preselected.
  const draft = { permissions: { "notes:purge": "Delete everything" }, scopes: { ...CATALOG.scopes, "notes:purge": { label: "Purge", sensitive: true } }, name: "Notes (draft)" };
  const preview = await s.ok("/mcp/servers/consent-preview", { identifier: R, draft, scope: "notes:full notes:basic", clientName: "Claude", redirectUri: "https://claude.example/callback" });
  assert.deepEqual([preview.view.resourceName, preview.view.clientName, preview.view.redirectOrigin], ["Notes (draft)", "Claude", "https://claude.example"]);
  assert.deepEqual(preview.view.offered, ["notes:export", "notes:purge", "notes:read", "notes:write"]);
  assert.deepEqual(preview.view.checked, ["notes:full", "notes:read", "notes:write"]);
  assert.equal(preview.view.entries.find(e => e.scope === "notes:purge").sensitive, true);
  // Administrators-only scopes are offered to administrators only.
  const adminOnly = { scopes: { ...CATALOG.scopes, "notes:export": { adminOnly: true } } };
  assert.deepEqual((await s.ok("/mcp/servers/consent-preview", { identifier: R, draft: adminOnly })).view.offered, ["notes:read", "notes:write"]);
  assert.deepEqual((await s.ok("/mcp/servers/consent-preview", { identifier: R, draft: adminOnly })).view.unavailable, ["notes:export"]);
  assert.deepEqual((await s.ok("/mcp/servers/consent-preview", { identifier: R, draft: adminOnly, viewer: "administrator" })).view.offered, ["notes:export", "notes:read", "notes:write"]);
  // A real person sees what they hold now.
  const alice = await s.ok("/mcp/servers/consent-preview", { identifier: R, email: "Alice@example.test" });
  assert.deepEqual([alice.viewer, alice.view.email, alice.view.offered.length], [{ kind: "person", email: "alice@example.test" }, "alice@example.test", 3]);
  const bob = await s.ok("/mcp/servers/consent-preview", { identifier: R, email: "bob@example.test" });
  assert.deepEqual([bob.wouldShow, bob.view.offered, bob.view.unavailable], [false, [], ["notes:export", "notes:read", "notes:write"]]);

  // The draft is validated like a real change.
  for (const [body, message] of [
    [{ draft: { aliases: { "notes:all": ["notes:export"] } } }, /sensitive and never implied/],
    [{ draft: { scopes: { ...CATALOG.scopes, "notes:read": { requires: ["notes:export"] } } } }, /sensitive and never implied/],
    [{ draft: { scopes: { "notes:new": { label: "x" } } } }, /Unknown permission notes:new/],
    [{ draft: { permissions: { "nathan:admin": "x" } } }, /reserved/],
    [{ draft: { full: "notes:read" } }, /Full access marker/],
    [{ scope: "notes:delete" }, /not offered by this MCP server/],
    [{ clientName: "a‮b" }, /client_name/], [{ redirectUri: "http://evil.example/cb" }, /redirect URIs/],
    [{ email: "nobody@example.test" }, /Unknown person/], [{ identifier: "https://nope.example.test/mcp" }, /Unknown MCP resource/]
  ]) await s.refused("/mcp/servers/consent-preview", { identifier: R, ...body }, message);
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_artifacts")[0].n, 0, "no ticket, code or token was stored");
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_rbac_permissions WHERE key='notes:purge'")[0].n, 0, "the draft created nothing");
  assert.deepEqual((await s.detail()).scopes.map(x => x.scope), ["notes:export", "notes:read", "notes:write"]);
  assert.equal(s.audits().filter(a => /consent/.test(a.action)).length, 0);
});

test("the manifest import through Studio: dry run, attempted first, prune and relax need their confirmations", async t => {
  const s = await setup(t);

  const manifest = {
    notes_list: { title: "List notes", effect: "read", scopes: ["notes:read"] },
    notes_write: { title: "Write a note", effect: "write", scopes: ["notes:write"] },
    notes_export: { title: "Export", effect: "destructive", scopes: ["notes:export"], enabled: false }
  };

  await s.ok(...tools("", { op: "tool.create", name: "studio_only", scopes: ["notes:read"] }));
  const dry = await s.ok(...tools("", { op: "sync", tools: manifest, dryRun: true }));
  assert.deepEqual([dry.dryRun, dry.ops.map(o => o.op + ":" + o.name), dry.differences.map(x => x.name)],
    [true, ["tool.create:notes_export", "tool.create:notes_list", "tool.create:notes_write"], ["studio_only"]]);
  assert.equal((await s.detail()).tools.length, 1, "a dry run writes nothing");
  assert.equal(s.audits("mcp_tools_sync").length, 0);

  const applied = await s.ok(...tools("", { op: "sync", tools: manifest }));
  assert.equal(applied.applied, 3);
  assert.deepEqual(s.audits("mcp_tools_sync").map(a => [a.outcome, a.target]), [["attempted", R], ["succeeded", R + " created=3 updated=0 deleted=0"]]);
  assert.deepEqual((await s.detail()).tools.map(x => [x.name, x.source, x.enabled]), [["notes_export", "manifest", false], ["notes_list", "manifest", true], ["notes_write", "manifest", true], ["studio_only", "studio", true]]);
  assert.deepEqual((await s.ok(...tools("", { op: "sync", tools: manifest }))).applied, 0, "idempotent");
  assert.equal(s.audits("mcp_tools_sync").length, 2, "nothing to do is not an attempt");

  // Studio adds a scope and uses the switch: the tool stays the import's, and the import undoes neither.
  await s.ok(...tools("", { op: "tool.update", name: "notes_list", scopes: ["notes:read", "notes:write"], enabled: false }));
  assert.equal((await s.detail()).tools.find(x => x.name === "notes_list").source, "manifest");
  const again = await s.ok(...tools("", { op: "sync", tools: { ...manifest, notes_list: { ...manifest.notes_list, title: "List every note" } } }));
  assert.deepEqual(again.ops.map(o => [o.name, o.changes]), [["notes_list", ["title"]]]);
  const kept = (await s.detail()).tools.find(x => x.name === "notes_list");
  assert.deepEqual([kept.title, kept.scopes, kept.enabled], ["List every note", ["notes:read", "notes:write"], false], "its title follows the manifest; Studio's scope and switch stay");
  // Studio retitles a tool: it becomes Studio's, and the import leaves it alone.
  await s.ok(...tools("", { op: "tool.update", name: "notes_write", title: "Save a note" }));
  assert.equal((await s.detail()).tools.find(x => x.name === "notes_write").source, "studio");
  const reported = await s.ok(...tools("", { op: "sync", tools: manifest, dryRun: true }));
  assert.deepEqual(reported.differences.filter(x => x.name === "notes_write").map(x => [x.field, x.reason]), [["title", "managed in Identity Studio"]]);
  await s.ok(...tools("", { op: "tool.update", name: "notes_write", source: "manifest" }));
  assert.deepEqual((await s.ok(...tools("", { op: "sync", tools: manifest }))).ops.map(o => o.name).sort(), ["notes_list", "notes_write"], "handed back, it follows the manifest again");

  // Loosening and deleting need their flags and their typed confirmations.
  const relax = { op: "sync", tools: manifest, removeScopes: true, enable: true };
  await s.refused(...tools("", relax), /Explicit confirmation required to remove a required scope or switch a tool on/);
  await s.refused(...tools("", { ...relax, confirmRelax: "CONFIRM PRUNE MCP TOOLS " + R }), /Explicit confirmation/);
  const relaxed = await s.ok(...tools("", { ...relax, confirmRelax: "CONFIRM RELAX MCP TOOLS " + R }));
  assert.deepEqual(relaxed.ops.map(o => [o.name, o.changes]), [["notes_list", ["scope-notes:write", "on"]]]);
  assert.equal((await s.detail()).tools.find(x => x.name === "notes_export").enabled, false, "the manifest says off, so --enable leaves it off");
  const prune = { op: "sync", tools: { notes_list: manifest.notes_list }, prune: true };
  await s.refused(...tools("", prune), /Explicit confirmation required to prune tools/);
  const pruned = await s.ok(...tools("", { ...prune, confirmPrune: "CONFIRM PRUNE MCP TOOLS " + R }));
  assert.deepEqual(pruned.ops.map(o => o.op + ":" + o.name), ["tool.delete:notes_export", "tool.delete:notes_write"]);
  assert.deepEqual((await s.detail()).tools.map(x => x.name), ["notes_list", "studio_only"], "a tool created in Studio is never pruned");
  await s.refused(...tools("", { op: "sync", tools: { x: { scopes: ["notes:missing"] } } }), /Unknown scope notes:missing required by tool x/);
  await s.refused(...tools("", { op: "sync", tools: { x: { provider: "nathan" } } }), /reserved/);
  assert.equal((await s.post("/mcp/servers/tools", { op: "sync", identifier: R, tools: [] })).status, 400);
});
