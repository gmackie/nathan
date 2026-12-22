/**
 * The gateway's `groups` claim and role definitions for an app with a claim profile (tenants).
 * resolveAccess over the pinned NathanVerifier binding must keep #155's groups and roleDefinitions
 * in upstream's appProfile branch, and count a group with an active tenant grant on this app's
 * tenants alongside groups with an app-level grant. Revoked grants, disabled tenants and another
 * app's tenants never count.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { bundle, migrate, randomKey, start, COMPAT } from "./helpers.mjs";

const HOST = "login.example.test";
const SECRET = randomKey() + randomKey();

const PROBE = 'export default { async fetch(request, env) {\n' +
  '  const { method, args } = await request.json();\n' +
  '  try { return Response.json({ ok: true, result: await env.NATHAN[method](...args) }); }\n' +
  '  catch (error) { return Response.json({ ok: false, error: String(error && error.message || error) }); }\n' +
  '} };';

const probe = (name, app) => ({ name, modules: true, ...COMPAT, script: PROBE,
  serviceBindings: { NATHAN: { name: "auth", entrypoint: "NathanVerifier", props: { applicationId: app } } } });

let mf, db;

const sql = (statement, ...params) => db.prepare(statement).bind(...params).run();

before(async () => {
  mf = await start({
    workers: [
      probe("tracker-app", "tracker"),
      probe("board-app", "board"),
      {
        name: "auth", modules: true, ...COMPAT, scriptPath: bundle("auth"),
        d1Databases: { DB: "tenant-groups-db" },
        durableObjects: { SCIM_DIRECTORY: { className: "NathanScimDirectory", useSQLite: true } },
        bindings: {
          NATHAN_ISSUER: "https://" + HOST, NATHAN_ADMIN_EMAILS: "admin@example.test",
          NATHAN_SECURITY_PROFILE: "business", NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_INSTALL_ACTIVE: "true",
          NATHAN_MCP_WRITE_ENABLED: "false", NATHAN_REALM_APEX: "", ENABLE_PASSWORD: "false", ENTERPRISE_SSO: "false",
          NATHAN_ADMIN_STEPUP_REQUIRED: "true", BETTER_AUTH_SECRET: SECRET, NATHAN_CONFIG_KEY: randomKey()
        }
      }
    ]
  });
  db = await mf.getD1Database("DB", "auth");

  for (const file of readdirSync("migrations").filter(f => f.endsWith(".sql")).sort()) await migrate(db, "migrations/" + file);

  const now = new Date().toISOString();

  for (const id of ["u-app", "u-tenant", "u-both", "u-revoked", "u-elsewhere", "u-disabled"])
    await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,?,?)', id, id, id + "@example.test", now, now);

  for (const app of ["tracker", "board"]) {
    await sql("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES (?,?,1,'approved')", app, app + ".example.test");
    await sql("INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order) VALUES (?,'kanbanger','workspaces','instance_admin',?)",
      app, JSON.stringify(["owner", "admin", "member", "guest"]));
    await sql("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES (?,'items:read')", app);
    await sql("INSERT INTO nathan_rbac_roles(app_id,key) VALUES (?,'user')", app);
    await sql("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES (?,'user','items:read')", app);

    for (const role of ["owner", "admin", "member", "guest"]) await sql("INSERT INTO nathan_rbac_roles(app_id,key,scope) VALUES (?,?,'tenant')", app, role);

    await sql("INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES (?,'acme','Acme','test')", app);
    await sql("INSERT INTO nathan_app_tenants(app_id,key,name,disabled,created_by) VALUES (?,'gone','Gone',1,'test')", app);
  }

  for (const group of ["g-app", "g-tenant", "g-both", "g-revoked", "g-elsewhere", "g-disabled"])
    await sql("INSERT INTO nathan_groups(id,name,created_by) VALUES (?,?,'test')", group, group);

  const member = (group, user) => sql("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES (?,?,'test')", group, user);
  const appGrant = (id, group) => sql("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES (?,'tracker','user','group',?,'test')", id, group);
  const tenantGrant = (app, tenant, group) => sql("INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by) VALUES (?,?,'member','group',?,'studio','test')", app, tenant, group);

  await member("g-app", "u-app");
  await appGrant("ga", "g-app");

  await member("g-tenant", "u-tenant");
  await tenantGrant("tracker", "acme", "g-tenant");

  await member("g-both", "u-both");
  await appGrant("gb", "g-both");
  await tenantGrant("tracker", "acme", "g-both");

  await member("g-revoked", "u-revoked");
  await member("g-app", "u-revoked");
  await tenantGrant("tracker", "acme", "g-revoked");
  await sql("DELETE FROM nathan_rbac_tenant_grants WHERE principal_id='g-revoked'");

  await member("g-elsewhere", "u-elsewhere");
  await member("g-app", "u-elsewhere");
  await tenantGrant("board", "acme", "g-elsewhere");

  await member("g-disabled", "u-disabled");
  await member("g-app", "u-disabled");
  await tenantGrant("tracker", "gone", "g-disabled");
});

after(() => mf?.dispose());

async function access(app, subject) {
  const response = await (await mf.getWorker(app + "-app")).fetch("http://probe/", {
    method: "POST", body: JSON.stringify({ method: "resolveAccess", args: [{ applicationId: app, subject }] })
  });

  const body = await response.json();

  assert.ok(body.ok, body.error);

  return body.result;
}

test("an app-level group grant on a claim-profile app keeps its groups and role definitions", async () => {
  const result = await access("tracker", "u-app");

  assert.equal(result.allowed, true);
  assert.deepEqual(result.roles, ["user"]);
  assert.deepEqual(result.groups, ["g-app"]);
  assert.deepEqual(result.roleDefinitions, [{ role: "user", permissions: ["items:read"] }]);
});

test("a tenant-only person is allowed with no roles and gets the group that holds the tenant grant", async () => {
  const result = await access("tracker", "u-tenant");

  assert.equal(result.allowed, true);
  assert.deepEqual(result.roles, []);
  assert.deepEqual(result.groups, ["g-tenant"]);
  assert.deepEqual(result.roleDefinitions, []);
});

test("a group with both an app grant and a tenant grant appears once", async () => {
  const result = await access("tracker", "u-both");

  assert.deepEqual(result.groups, ["g-both"]);
});

test("a revoked tenant grant, a disabled tenant and another app's tenant never count", async () => {
  for (const subject of ["u-revoked", "u-disabled", "u-elsewhere"]) {
    const result = await access("tracker", subject);

    assert.deepEqual(result.groups, ["g-app"], subject);
  }

  const elsewhere = await access("board", "u-elsewhere");

  assert.deepEqual(elsewhere.groups, ["g-elsewhere"], "the other app sees its own tenant group");
});

test("groups are sorted, de-duplicated and capped at 64", async () => {
  const now = new Date().toISOString();

  await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,?,?)', "u-many", "u-many", "u-many@example.test", now, now);

  for (let i = 0; i < 70; i++) {
    const group = "g-many-" + String(i).padStart(2, "0");

    await sql("INSERT INTO nathan_groups(id,name,created_by) VALUES (?,?,'test')", group, group);
    await sql("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES (?,?,'test')", group, "u-many");
    await sql("INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by) VALUES ('tracker','acme','member','group',?,'studio','test')", group);

    if (i % 2 === 0) await sql("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES (?,'tracker','user','group',?,'test')", "gm" + i, group);
  }

  const result = await access("tracker", "u-many");

  assert.equal(result.groups.length, 64);
  assert.deepEqual(result.groups, [...result.groups].sort());
  assert.equal(new Set(result.groups).size, 64);
  assert.equal(result.groups[0], "g-many-00");
});
