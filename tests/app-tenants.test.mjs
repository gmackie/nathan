import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { projectAppClaim } from "../src/shared/app-claim.mjs";
import { evaluateAccess } from "../src/shared/policy.mjs";

test("an applicable tenant grant admits the user without granting app-wide roles or permissions", () => {
  const input = {
    app: { id: "tracker", enabled: true, accessMode: "approved" },
    user: { id: "alice", banned: false },
    groups: ["team"],
    grants: [],
    roles: [{ key: "owner", permissions: ["tracker:write"] }],
    tenantGrants: [{ tenant: "acme", role: "owner", principalType: "group", principalId: "team" }]
  };

  assert.deepEqual(evaluateAccess(input), { allowed: true, reason: "granted", roles: [], permissions: [] });
  assert.equal(evaluateAccess({ ...input, groups: [] }).allowed, false);
  assert.equal(evaluateAccess({ ...input, user: { ...input.user, banned: true } }).allowed, false);
});

test("migration keeps legacy app roles and isolates tenant roles and grant sources", t => {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const files = readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort();

  for (const file of files.filter(f => f < "0063")) db.exec(readFileSync("migrations/" + file, "utf8"));
  db.exec(`
    INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('tracker','tracker.example.test','[]',1);
    INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('tracker','user');
    INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES ('alice','Alice','alice@example.test',1,0,0);
  `);
  db.exec(readFileSync("migrations/0063_app_tenants.sql", "utf8"));
  assert.equal(db.prepare("SELECT scope FROM nathan_rbac_roles WHERE key='user'").get().scope, "app");
  db.exec(`
    INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order) VALUES ('tracker','kanbanger','workspaces','instance_admin','["owner","admin","member","guest"]');
    INSERT INTO nathan_rbac_roles(app_id,key,scope) VALUES ('tracker','owner','tenant');
    INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('tracker','acme','Acme','studio');
    INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by)
      VALUES ('tracker','acme','owner','user','alice','studio','studio');
  `);
  assert.throws(() => db.exec("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g','tracker','owner','user','alice','t')"), /app role required/);
  assert.throws(() => db.exec("UPDATE nathan_rbac_roles SET scope='app' WHERE key='owner'"), /role scope/);
  assert.equal(db.prepare("SELECT user_id FROM nathan_effective_tenant_grants").get().user_id, "alice");
  db.exec('DELETE FROM "user" WHERE id=\'alice\'');
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_tenant_grants").get().n, 0);
  assert.equal(db.prepare("SELECT kind FROM nathan_rbac_changes WHERE kind='tenant_grant.revoked'").get().kind, "tenant_grant.revoked");
  assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
});

test("the claim selects one role per workspace and gates admin on session evidence", () => {
  const grants = [{ tenant: "ops", role: "guest" }, { tenant: "ops", role: "owner" }, { tenant: "acme", role: "member" }];
  const decision = { allowed: true, roles: ["instance_admin"] };
  assert.deepEqual(projectAppClaim(decision, grants, false), {
    v: 1, admin: false, admin_step_up: true, workspaces: { ops: "owner", acme: "member" }
  });
  assert.equal(projectAppClaim(decision, grants, true).admin, true);
  assert.deepEqual(projectAppClaim({ ...decision, allowed: false }, grants, true), { v: 1, admin: false, workspaces: {} });
  const overflow = Array.from({ length: 201 }, (_, index) => ({ tenant: "team-" + index, role: "guest" }));
  assert.throws(() => projectAppClaim(decision, overflow, true), /membership limit/);
});
