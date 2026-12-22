/**
 * Admin MCP app-access tools (src/auth/mcp-access.ts): register an application, sync its
 * permissions and roles as code, grant and revoke roles, and register a remote MCP server, through
 * Studio's own services against every migration on node:sqlite.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { z } from "zod";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { READ_TOOLS, WRITE_TOOLS, requiredConfirm, isWriteTool } from "../src/mcp/protocol.mjs";

const { registerApp, syncAppRbac, grantRole, revokeRole, readAppAccess, registerMcpResource, setMcpResourceEnabled, listMcpResources } =
  await import("../src/auth/mcp-access.ts");

const { applyMcpOperation } = await import("../src/auth/mcp-oauth.ts");
const { validateAudience } = await import("../src/shared/token-claims.mjs");
const ORIGIN = "https://id.example.test";
const ADMIN = "u-admin";
const RESOURCE = "https://mail.example.test/mcp";
const MANIFEST = {
  permissions: { "mail:metadata": "List mail", "mail:read": "Read mail", "mail:otp:read": "Read codes" },
  roles: { reader: { description: "Read", permissions: ["mail:metadata", "mail:read"] },
    owner: { description: "All", permissions: ["mail:metadata", "mail:read", "mail:otp:read"] } }
};
const CATALOG = {
  "mail:metadata": { label: "See mailboxes", group: "mail" },
  "mail:read": { label: "Read mail", group: "mail", requires: ["mail:metadata"] },
  "mail:otp:read": { label: "Read codes", group: "sensitive", sensitive: true, requires: ["mail:read"] }
};

function setup() {
  const db = migratedDatabase();
  db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,\'admin\')')
    .run(ADMIN, "Admin", "admin@example.test");
  db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,0,0)')
    .run("u-reader", "Reader", "reader@example.test");
  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN };
  const rows = (sql, ...p) => db.prepare(sql).all(...p).map(r => ({ ...r }));
  return { db, env, rows };
}

test("tool catalog: reads are read-only, writes need an exact confirmation and valid schemas", () => {
  for (const name of ["nathan_app_access_get", "nathan_mcp_resources_list"]) {
    assert.ok(READ_TOOLS.some(t => t.name === name && t.annotations.readOnlyHint), name);
    assert.equal(isWriteTool(name), false);
  }
  for (const name of ["nathan_app_register", "nathan_app_rbac_sync", "nathan_role_grant", "nathan_role_revoke",
    "nathan_mcp_resource_register", "nathan_mcp_resource_set_enabled", "nathan_token_audience_register", "nathan_machine_client_create", "nathan_directory_client_create"]) {
    const tool = WRITE_TOOLS.find(t => t.name === name);
    assert.ok(tool && isWriteTool(name), name);
    assert.ok(tool.inputSchema.required.includes("confirm"), name);
    assert.doesNotThrow(() => z.fromJSONSchema(tool.inputSchema), name);
  }
  assert.equal(requiredConfirm("nathan_app_register", { id: "mailroom" }), "CONFIRM REGISTER APP mailroom");
  assert.equal(requiredConfirm("nathan_app_rbac_sync", { app: "mailroom" }), "CONFIRM RBAC SYNC mailroom");
  assert.equal(requiredConfirm("nathan_role_grant", { app: "mailroom", role: "owner", principalType: "user", email: " Reader@Example.test " }),
    "CONFIRM GRANT mailroom/owner reader@example.test");
  assert.equal(requiredConfirm("nathan_role_grant", { app: "mailroom", role: "owner", principalType: "group", group: "ops" }),
    "CONFIRM GRANT mailroom/owner ops");
  assert.equal(requiredConfirm("nathan_role_revoke", { grantId: "g1" }), "CONFIRM REVOKE GRANT g1");
  assert.equal(requiredConfirm("nathan_token_audience_register", { identifier: RESOURCE, app: "mailroom" }), "CONFIRM REGISTER AUDIENCE " + RESOURCE + " FOR mailroom");
  assert.equal(requiredConfirm("nathan_directory_client_create", { name: " Atlas staging " }), "CONFIRM DIRECTORY CLIENT Atlas staging");
  assert.equal(requiredConfirm("nathan_machine_client_create", { name: " Codes reader ", audience: RESOURCE }), "CONFIRM MACHINE CLIENT Codes reader FOR " + RESOURCE);
  assert.equal(WRITE_TOOLS.find(t => t.name === "nathan_app_rbac_sync").inputSchema.properties.confirmAnySignedIn, undefined);
  assert.equal(requiredConfirm("nathan_mcp_resource_register", { identifier: RESOURCE }), "CONFIRM REGISTER MCP " + RESOURCE);
  assert.equal(requiredConfirm("nathan_mcp_resource_set_enabled", { identifier: RESOURCE, enabled: false }), "CONFIRM DISABLE MCP " + RESOURCE);
  const total = READ_TOOLS.length + WRITE_TOOLS.length;
  assert.equal(new Set([...READ_TOOLS, ...WRITE_TOOLS].map(t => t.name)).size, total);
});

test("app register creates a disabled app once and never repoints an existing hostname", async () => {
  const t = setup();
  const first = await registerApp(t.env, { id: "mailroom", hostname: "mail.example.test" }, ADMIN);
  assert.equal(first.created, true);
  assert.equal(first.enabled, false);
  assert.deepEqual(t.rows("SELECT enabled, access_mode AS mode FROM nathan_applications WHERE id='mailroom'"), [{ enabled: 0, mode: "approved" }]);
  const again = await registerApp(t.env, { id: "mailroom", hostname: "mail.example.test" }, ADMIN);
  assert.equal(again.created, false);
  await assert.rejects(registerApp(t.env, { id: "mailroom", hostname: "evil.example.test" }, ADMIN), /another hostname/);
  assert.equal(t.rows("SELECT hostname FROM nathan_applications WHERE id='mailroom'")[0].hostname, "mail.example.test");
  assert.ok(t.rows("SELECT target FROM nathan_security_audit WHERE action='application_upsert' AND outcome='rejected'").length === 1);
  await assert.rejects(registerApp(t.env, { id: "Bad_Id", hostname: "x.example.test" }, ADMIN), /Invalid application id/);
  await assert.rejects(registerApp(t.env, { id: "other", hostname: "https://x.example.test/" }, ADMIN), /Invalid hostname/);
});

test("rbac sync previews, applies, and keeps Studio's prune and any-signed-in confirmations", async () => {
  const t = setup();
  await registerApp(t.env, { id: "mailroom", hostname: "mail.example.test" }, ADMIN);
  const plan = await syncAppRbac(t.env, { app: "mailroom", manifest: MANIFEST, dryRun: true }, ADMIN);
  assert.equal(plan.dryRun, true);
  assert.ok(plan.ops.length > 0);
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_rbac_permissions WHERE app_id='mailroom'")[0].n, 0);
  const applied = await syncAppRbac(t.env, { app: "mailroom", manifest: MANIFEST }, ADMIN);
  assert.equal(applied.applied, plan.ops.length);
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_rbac_permissions WHERE app_id='mailroom'")[0].n, 3);
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_rbac_roles WHERE app_id='mailroom'")[0].n, 2);
  assert.ok(t.rows("SELECT action FROM nathan_security_audit WHERE action='rbac_manifest_sync' AND outcome='succeeded'").length >= 1);

  const smaller = { ...MANIFEST, roles: { reader: MANIFEST.roles.reader } };
  await assert.rejects(syncAppRbac(t.env, { app: "mailroom", manifest: smaller, prune: true }, ADMIN), /Explicit confirmation required to prune/);
  await syncAppRbac(t.env, { app: "mailroom", manifest: smaller, prune: true, confirmPrune: "CONFIRM PRUNE mailroom" }, ADMIN);
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_rbac_roles WHERE app_id='mailroom'")[0].n, 1);

  const open = { ...MANIFEST, accessMode: "any_signed_in" };
  await assert.rejects(syncAppRbac(t.env, { app: "mailroom", manifest: open }, ADMIN), /decided in Identity Studio/);
  await assert.rejects(syncAppRbac(t.env, { app: "mailroom", manifest: open, confirmAnySignedIn: "CONFIRM ANY SIGNED IN mailroom" }, ADMIN), /decided in Identity Studio/);
  assert.equal(t.rows("SELECT access_mode AS m FROM nathan_applications WHERE id='mailroom'")[0].m, "approved");

  await assert.rejects(syncAppRbac(t.env, { app: "nope", manifest: MANIFEST }, ADMIN), /Unknown application/);
  await assert.rejects(syncAppRbac(t.env, { app: "mailroom", manifest: { ...MANIFEST, grants: [] } }, ADMIN), /Invalid RBAC manifest/);
});

test("role grant and revoke go through Studio's service, are idempotent and audited", async () => {
  const t = setup();
  await registerApp(t.env, { id: "mailroom", hostname: "mail.example.test" }, ADMIN);
  await syncAppRbac(t.env, { app: "mailroom", manifest: MANIFEST }, ADMIN);
  const grant = await grantRole(t.env, { app: "mailroom", role: "owner", principalType: "user", email: "Reader@Example.test" }, ADMIN);
  assert.equal(grant.created, true);
  assert.equal(grant.principalId, "u-reader");
  assert.equal((await grantRole(t.env, { app: "mailroom", role: "owner", principalType: "user", email: "reader@example.test" }, ADMIN)).created, false);
  await assert.rejects(grantRole(t.env, { app: "mailroom", role: "ghost", principalType: "user", email: "reader@example.test" }, ADMIN), /Unknown role/);
  await assert.rejects(grantRole(t.env, { app: "mailroom", role: "owner", principalType: "user", email: "nobody@example.test" }, ADMIN), /User not found|Select an existing user/);
  await assert.rejects(grantRole(t.env, { app: "mailroom", role: "owner", principalType: "user", group: "ops" }, ADMIN), /Give email/);

  const access = await readAppAccess(t.env, { app: "mailroom" });
  assert.equal(access.grants.length, 1);
  assert.equal(access.grants[0].id, grant.id);

  await assert.rejects(revokeRole(t.env, { app: "other", grantId: grant.id }, ADMIN), /Unknown grant/);
  const revoked = await revokeRole(t.env, { app: "mailroom", grantId: grant.id }, ADMIN);
  assert.equal(revoked.revoked, true);
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_rbac_grants")[0].n, 0);
  const actions = t.rows("SELECT action, outcome FROM nathan_security_audit WHERE action LIKE 'rbac_grant_%'").map(r => r.action + ":" + r.outcome);
  assert.ok(actions.includes("rbac_grant_create:succeeded") && actions.includes("rbac_grant_revoke:succeeded"), actions.join(","));
});

test("remote MCP register validates the catalog against the app's permissions and never moves a resource", async () => {
  const t = setup();
  await registerApp(t.env, { id: "mailroom", hostname: "mail.example.test" }, ADMIN);
  await registerApp(t.env, { id: "other", hostname: "other.example.test" }, ADMIN);
  await assert.rejects(registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail", scopes: CATALOG }, ADMIN), /Unknown permission/);
  await syncAppRbac(t.env, { app: "mailroom", manifest: MANIFEST }, ADMIN);
  const registered = await registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail", scopes: CATALOG,
    aliases: { "mail:basic": ["mail:metadata", "mail:read"] } }, ADMIN);
  assert.equal(registered.identifier, RESOURCE);
  assert.equal(registered.protectedResourceMetadata.authorization_servers.length, 1);
  assert.equal(t.rows("SELECT sensitive FROM nathan_mcp_scopes WHERE resource=? AND scope='mail:otp:read'", RESOURCE)[0].sensitive, 1);
  // An alias cannot smuggle in a sensitive scope.
  // Replacing an existing catalog needs the update confirmation and reports what it replaced.
  await assert.rejects(registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail 2", scopes: CATALOG }, ADMIN), /confirmUpdate/);
  assert.equal((await listMcpResources(t.env)).resources[0].name, "Mail");
  const updated = await registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail 2", scopes: CATALOG,
    confirmUpdate: "CONFIRM UPDATE MCP " + RESOURCE }, ADMIN);
  assert.equal(updated.updated, true);
  assert.equal(updated.previous.name, "Mail");
  // An alias cannot smuggle in a sensitive scope.
  await assert.rejects(registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail", scopes: CATALOG,
    aliases: { "mail:all": ["mail:otp:read"] }, confirmUpdate: "CONFIRM UPDATE MCP " + RESOURCE }, ADMIN));
  // The trailing-slash twin of a registered identifier is refused.
  await assert.rejects(registerMcpResource(t.env, { identifier: RESOURCE + "/", app: "other", name: "Twin" }, ADMIN), /already registered/);
  await assert.rejects(registerMcpResource(t.env, { identifier: RESOURCE, app: "other", name: "Mail", scopes: {}, confirmUpdate: "CONFIRM UPDATE MCP " + RESOURCE }, ADMIN), /another application/);
  assert.ok(t.rows("SELECT target FROM nathan_security_audit WHERE action='mcp_resource_register' AND outcome='rejected'").some(r => r.target === RESOURCE));
  await assert.rejects(registerMcpResource(t.env, { identifier: "http://mail.example.test/mcp", app: "mailroom", name: "Mail" }, ADMIN), /Invalid|MCP change rejected/);

  const listed = await listMcpResources(t.env);
  assert.equal(listed.resources.length, 1);
  assert.equal(registered.enabled, false);
  assert.equal(listed.resources[0].enabled, false);
  await setMcpResourceEnabled(t.env, { identifier: RESOURCE, enabled: true }, ADMIN);
  await registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail 3", scopes: CATALOG,
    confirmUpdate: "CONFIRM UPDATE MCP " + RESOURCE }, ADMIN);
  assert.equal((await listMcpResources(t.env)).resources[0].enabled, true);
  await setMcpResourceEnabled(t.env, { identifier: RESOURCE, enabled: false }, ADMIN);
  assert.equal((await listMcpResources(t.env)).resources[0].enabled, false);
  assert.ok(t.rows("SELECT action FROM nathan_security_audit WHERE action='mcp_resource_register'").length >= 1);
});

test("the resource service itself refuses a move or an unexpected update under a race", async () => {
  const t = setup();
  for (const id of ["mailroom", "other"]) {
    await registerApp(t.env, { id, hostname: id + ".example.test" }, ADMIN);
    await syncAppRbac(t.env, { app: id, manifest: MANIFEST }, ADMIN);
  }
  await registerMcpResource(t.env, { identifier: RESOURCE, app: "mailroom", name: "Mail", scopes: CATALOG }, ADMIN);
  // As if another writer registered it between the MCP layer's read and the service's write.
  await assert.rejects(applyMcpOperation(t.env, { op: "resource.register", identifier: RESOURCE, app: "other", name: "Taken", keepOwner: true }, ADMIN), /another application|changed while/);
  await assert.rejects(applyMcpOperation(t.env, { op: "resource.register", identifier: RESOURCE, app: "mailroom", name: "Taken", expectNew: true }, ADMIN), /changed while/);
  const row = t.rows("SELECT app_id, name FROM nathan_mcp_resources WHERE identifier=?", RESOURCE)[0];
  assert.deepEqual(row, { app_id: "mailroom", name: "Mail" });
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_mcp_scopes WHERE resource=?", RESOURCE)[0].n, 3);
  assert.equal(t.rows("SELECT count(*) AS n FROM nathan_security_audit WHERE outcome IS NULL")[0].n, 0);
});

test("agent approval binds MCP exclusions, registration policy and the exact server generation", async () => {
  const t = setup();
  const { stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
  await registerApp(t.env, { id: "mailroom", hostname: "mail.example.test" }, ADMIN);
  await syncAppRbac(t.env, { app: "mailroom", manifest: MANIFEST }, ADMIN);
  const args = { identifier: RESOURCE, app: "mailroom", name: "Mail" };
  const result = await registerMcpResource(t.env, { ...args, excludedScopes: ["mail:otp:read"] }, ADMIN);

  assert.equal(result.enabled, false);
  assert.deepEqual(result.excludedScopes, ["mail:otp:read"]);

  const fingerprints = () => Promise.all(["nathan_mcp_resource_register", "nathan_mcp_resource_set_enabled"]
    .map(tool => stepFingerprint(t.env, tool, args)));

  let before = await fingerprints();

  for (const change of ["excluded_scopes='[]'", "registered_clients_only=1", "rowid=rowid+1"]) {
    t.db.prepare("UPDATE nathan_mcp_resources SET " + change + " WHERE identifier=?").run(RESOURCE);
    const after = await fingerprints();

    for (const [i, fingerprint] of after.entries()) assert.notEqual(fingerprint, before[i], change);
    before = after;
  }
});

test("a catalog edit cannot recreate a deleted resource or reclaim an audience moved before commit", async () => {
  for (const race of ["delete", "move"]) {
    const t = setup();

    for (const id of ["mailroom", "other"]) await registerApp(t.env, { id, hostname: id + ".example.test" }, ADMIN);
    const args = { identifier: RESOURCE, app: "mailroom", name: "Mail" };
    await registerMcpResource(t.env, args, ADMIN);
    const batch = t.env.DB.batch.bind(t.env.DB);
    t.env.DB.batch = async statements => {
      t.env.DB.batch = batch;
      t.db.prepare(race === "delete" ? "DELETE FROM nathan_token_audiences WHERE identifier=?" :
        "UPDATE nathan_token_audiences SET app_id='other' WHERE identifier=?").run(RESOURCE);

      return batch(statements);
    };

    await assert.rejects(registerMcpResource(t.env, { ...args, name: "Edited", confirmUpdate: "CONFIRM UPDATE MCP " + RESOURCE }, ADMIN), /changed while/);
    assert.deepEqual(t.rows("SELECT app_id FROM nathan_token_audiences WHERE identifier=?", RESOURCE), race === "delete" ? [] : [{ app_id: "other" }]);
    assert.deepEqual(t.rows("SELECT name FROM nathan_mcp_resources WHERE identifier=?", RESOURCE), race === "delete" ? [] : [{ name: "Mail" }]);
    assert.equal(t.rows("SELECT id FROM nathan_security_audit WHERE action='mcp_resource_register' AND outcome LIKE 'succeeded%'").length, 1);
  }
});

test("reserved issuer paths are refused with or without a trailing slash", () => {
  for (const path of ["/mcp", "/mcp/", "/directory", "/directory/", "/people", "/people/"])
    assert.throws(() => validateAudience(ORIGIN + path, ORIGIN), /reserved/);
});

test("disabled registration has its own confirmation and only accepts literal false", () => {
  const name = "nathan_mcp_resource_register";
  const args = { app: "policy", identifier: RESOURCE, name: "Policy", enabled: false, confirm: "CONFIRM REGISTER DISABLED MCP " + RESOURCE };
  const schema = z.fromJSONSchema(WRITE_TOOLS.find(t => t.name === name).inputSchema);

  assert.equal(requiredConfirm(name, args), args.confirm);
  assert.equal(schema.parse(args).enabled, false);

  for (const enabled of [true, "false", 0, null]) assert.equal(schema.safeParse({ ...args, enabled }).success, false);
});

test("a private policy audience is disabled on insert, stays disabled on edit and only activates explicitly", async () => {
  const t = setup();
  const app = "gatekeeper-runway", identifier = "https://gatekeeper-runway.example.test/mcp";
  await registerApp(t.env, { id: app, hostname: "gatekeeper-runway.example.test" }, ADMIN);
  await syncAppRbac(t.env, { app, manifest: { permissions: { "authzen:evaluate": "Evaluate" }, roles: {} } }, ADMIN);
  const args = { identifier, app, name: "Policy", scopes: { "authzen:evaluate": { sensitive: true } } };
  // An enabled insert followed by an immediate disable would still fire this trigger.
  t.db.exec("CREATE TRIGGER no_enabled_insert BEFORE INSERT ON nathan_mcp_resources WHEN NEW.enabled=1 BEGIN SELECT RAISE(ABORT, 'enabled insert'); END");
  const created = await registerMcpResource(t.env, { ...args, enabled: false }, ADMIN);
  assert.equal(created.created, true);
  assert.equal(created.enabled, false);
  t.db.exec("DROP TRIGGER no_enabled_insert");
  const read = async () => (await listMcpResources(t.env)).resources.find(r => r.identifier === identifier);
  assert.equal((await read()).enabled, false);
  assert.deepEqual((await read()).scopes.map(s => [s.scope, s.sensitive]), [["authzen:evaluate", true]]);
  assert.equal(t.rows("SELECT actor FROM nathan_security_audit WHERE action='mcp_resource_register' AND outcome='succeeded_disabled'")[0].actor, ADMIN);
  assert.equal(t.rows("SELECT * FROM nathan_mcp_grants").length, 0);
  const edit = { ...args, name: "Edited", confirmUpdate: "CONFIRM UPDATE MCP " + identifier };
  assert.equal((await registerMcpResource(t.env, edit, ADMIN)).enabled, false);
  assert.equal((await read()).enabled, false);
  await setMcpResourceEnabled(t.env, { identifier, enabled: true }, ADMIN);
  await assert.rejects(registerMcpResource(t.env, { ...edit, enabled: false, name: "Replace" }, ADMIN), /already registered|new resource/);
  assert.equal((await read()).enabled, true);
  assert.equal((await read()).name, "Edited");
  assert.equal((await registerMcpResource(t.env, { ...edit, name: "New label" }, ADMIN)).enabled, true);
  assert.equal((await read()).enabled, true);
  assert.equal(t.rows("SELECT enabled FROM nathan_applications WHERE id=?", app)[0].enabled, 0);
});

test("disabled registration cannot replace an audience created concurrently", async () => {
  const t = setup();
  await registerApp(t.env, { id: "policy", hostname: "policy.example.test" }, ADMIN);
  const body = { op: "resource.registerDisabled", identifier: RESOURCE, app: "policy", name: "Policy" };
  const attempts = await Promise.allSettled(["First", "Second"].map(name => applyMcpOperation(t.env, { ...body, name }, ADMIN)));
  const winners = attempts.filter(r => r.status === "fulfilled");
  assert.equal(winners.length, 1);
  assert.deepEqual(t.rows("SELECT name, enabled FROM nathan_mcp_resources"), [{ name: winners[0].value.name, enabled: 0 }]);
  assert.equal(t.rows("SELECT * FROM nathan_security_audit WHERE action='mcp_resource_register'").length, 1);
});

test("disabled registration refuses ambiguous input and rolls back if its audit write fails", async () => {
  const t = setup();
  await registerApp(t.env, { id: "policy", hostname: "policy.example.test" }, ADMIN);
  const body = { identifier: RESOURCE, app: "policy", name: "Policy" };
  await assert.rejects(applyMcpOperation(t.env, { ...body, op: "resource.register", enabled: false }, ADMIN), /registerDisabled/);
  t.db.exec("CREATE TRIGGER reject_audit BEFORE INSERT ON nathan_security_audit WHEN NEW.action='mcp_resource_register' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END");
  await assert.rejects(registerMcpResource(t.env, { ...body, enabled: false }, ADMIN), /^Error: MCP change rejected$/);
  assert.deepEqual(t.rows("SELECT identifier FROM nathan_token_audiences WHERE identifier=?", RESOURCE), []);
  assert.deepEqual(t.rows("SELECT identifier FROM nathan_mcp_resources WHERE identifier=?", RESOURCE), []);
});

test("a plain token audience and a disabled MCP server cannot both claim one identifier", async () => {
  const { applyTokenOperation } = await import("../src/auth/tokens.ts");

  for (const first of ["plain", "mcp"]) {
    const t = setup();
    await registerApp(t.env, { id: "policy", hostname: "policy.example.test" }, ADMIN);
    const mcp = () => applyMcpOperation(t.env, { op: "resource.registerDisabled", identifier: RESOURCE, app: "policy", name: "Policy" }, ADMIN);
    const insertOAuth = body => t.db.prepare("INSERT INTO oauthResource(id,identifier,name,disabled) VALUES ('api',?,?,0)").run(body.identifier, body.name);

    const plain = () => applyTokenOperation({ api: { adminCreateOAuthResource: async ({ body }) => {
      await mcp();

      insertOAuth(body);
    } } }, t.env, new Headers(), { op: "audience.register", identifier: RESOURCE }, ADMIN);

    if (first === "plain") {
      // Interleave after the MCP service's preflight reads, immediately before its transaction.
      const batch = t.env.DB.batch.bind(t.env.DB);
      t.env.DB.batch = async statements => {
        t.env.DB.batch = batch;
        // Better Auth has created its resource but has yet to write the Nathan binding.
        insertOAuth({ identifier: RESOURCE, name: RESOURCE });

        return batch(statements);
      };

      await assert.rejects(mcp(), /already a token audience/);
    } else await assert.rejects(plain(), /already an MCP server/);

    assert.deepEqual(t.rows("SELECT app_id FROM nathan_token_audiences WHERE identifier=?", RESOURCE), first === "mcp" ? [{ app_id: "policy" }] : []);
    assert.deepEqual(t.rows("SELECT enabled FROM nathan_mcp_resources WHERE identifier=?", RESOURCE), first === "mcp" ? [{ enabled: 0 }] : []);
    assert.equal(t.rows("SELECT id FROM oauthResource WHERE identifier=?", RESOURCE).length, first === "plain" ? 1 : 0);
  }
});

test("leaving mounted-site mode can seed Nathan's own MCP policy but never an API audience", async () => {
  const t = setup();
  const identifier = ORIGIN + "/mcp";
  await registerApp(t.env, { id: "site", hostname: "site.example.test" }, ADMIN);
  await applyMcpOperation({ ...t.env, NATHAN_MCP_SITE_ENABLED: "true" },
    { op: "resource.register", identifier, app: "site", name: "Site" }, ADMIN);
  const seed = t.db.prepare("INSERT INTO oauthResource(id, identifier, name, accessTokenTtl, allowedScopes) VALUES (?,?,?,?,?)");
  const admin = ["nathan:read", "nathan:admin", "offline_access"];
  seed.run("admin", ORIGIN + "/admin/mcp", "Admin", 300, JSON.stringify(admin));
  assert.throws(() => seed.run("api", identifier, "Plain", 900, '["nathan:api"]'), /already an MCP server/);
  seed.run("legacy", identifier, "Nathan", 300, JSON.stringify([...admin, "nathan:member", "nathan:groups.manage"]));
  assert.equal(t.rows("SELECT app_id FROM nathan_mcp_resources WHERE identifier=?", identifier)[0].app_id, "site");

  // After remounting, the issuer's own OAuth policy coexists with the site's catalog.
  const env = { ...t.env, NATHAN_MCP_SITE_ENABLED: "true" };
  const edit = { identifier, app: "site", name: "Edited", confirmUpdate: "CONFIRM UPDATE MCP " + identifier };

  for (const enabled of [true, false]) {
    if (!enabled) await setMcpResourceEnabled(env, { identifier, enabled }, ADMIN);
    const result = await registerMcpResource(env, { ...edit, name: "Site " + enabled }, ADMIN);
    assert.equal(result.updated, true);
    assert.equal(result.enabled, enabled);
    assert.deepEqual(t.rows("SELECT app_id,name,enabled FROM nathan_mcp_resources WHERE identifier=?", identifier),
      [{ app_id: "site", name: "Site " + enabled, enabled: Number(enabled) }]);
    assert.deepEqual(t.rows("SELECT id FROM oauthResource WHERE identifier=?", identifier), [{ id: "legacy" }]);
  }
});

test("a new mounted catalog can follow only the built-in legacy OAuth seed and remains disabled", async () => {
  for (const policy of ["legacy", "plain", "missing-admin"]) {
    const t = setup();
    const env = { ...t.env, NATHAN_MCP_SITE_ENABLED: "true" };
    const identifier = ORIGIN + "/mcp";
    await registerApp(env, { id: "site", hostname: "site.example.test" }, ADMIN);
    const seed = t.db.prepare("INSERT INTO oauthResource(id,identifier,name,accessTokenTtl,allowedScopes) VALUES (?,?,?,?,?)");
    const admin = ["nathan:read", "nathan:admin", "offline_access"];

    if (policy !== "missing-admin") seed.run("admin", ORIGIN + "/admin/mcp", "Admin", 300, JSON.stringify(admin));
    seed.run("legacy", identifier, "Nathan", 300, JSON.stringify(policy === "plain" ? ["nathan:api"] : [...admin, "nathan:member", "nathan:groups.manage"]));
    const add = () => registerMcpResource(env, { identifier, app: "site", name: "Site" }, ADMIN);

    if (policy === "legacy") {
      assert.equal((await add()).enabled, false);
      assert.deepEqual(t.rows("SELECT enabled FROM nathan_mcp_resources WHERE identifier=?", identifier), [{ enabled: 0 }]);
    } else {
      await assert.rejects(add());
      assert.deepEqual(t.rows("SELECT app_id FROM nathan_token_audiences WHERE identifier=?", identifier), []);
    }

    assert.deepEqual(t.rows("SELECT id FROM oauthResource WHERE identifier=?", identifier), [{ id: "legacy" }]);
  }
});

test("a failed success audit rolls back app registration", async () => {
  const t = setup();
  t.db.exec("CREATE TRIGGER reject_creation BEFORE INSERT ON nathan_security_audit WHEN NEW.action='application_upsert' BEGIN SELECT RAISE(ABORT,'audit down'); END");
  await assert.rejects(registerApp(t.env, { id: "site", hostname: "site.example.test" }, ADMIN), /audit down/);
  assert.deepEqual(t.rows("SELECT id FROM nathan_applications WHERE id='site'"), []);
});
