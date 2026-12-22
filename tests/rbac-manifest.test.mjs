import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { validateManifest, currentStateQueries, currentState, planSync, syncStatements } from "../src/shared/rbac-manifest.mjs";
import { accessQueries, decideFromRows } from "../src/shared/rbac-store.mjs";

const manifest = {
  permissions: { "invoices:read": "Read invoices", "invoices:write": "Create and edit invoices" },
  roles: {
    viewer: { description: "Read-only", permissions: ["invoices:read"] },
    editor: { description: "Edit invoices", permissions: ["invoices:read", "invoices:write"] }
  }
};

function database() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");
  for (const file of readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort()) db.exec(readFileSync("migrations/" + file, "utf8"));
  db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,?,?,?)').run("u1", "U", "u1@example.test", 1, 0, 0);
  db.prepare("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('billing','billing.example.test',1)").run();
  return db;
}
const run = (db, statements) => statements.map(s => db.prepare(s.sql).all(...s.params));
const state = db => currentState(run(db, currentStateQueries("billing")));
const sync = (db, value, options = {}) => {
  const ops = planSync(state(db), validateManifest(value), options);
  run(db, syncStatements("billing", ops, "cli:test"));
  return ops;
};

test("manifest validation accepts the documented format and normalizes it", () => {
  const normalized = validateManifest({ ...manifest, accessMode: "approved" });
  assert.equal(normalized.accessMode, "approved");
  assert.deepEqual(normalized.permissions.map(p => p.key), ["invoices:read", "invoices:write"]);
  assert.deepEqual(normalized.roles.find(r => r.key === "editor").permissions, ["invoices:read", "invoices:write"]);
  assert.equal(validateManifest({ permissions: {}, roles: {} }).accessMode, undefined);
});

test("manifest validation rejects anything ambiguous", () => {
  const bad = [
    null, [], "x", {},
    { permissions: [], roles: {} },
    { permissions: { "Invoices:Write": "x" }, roles: {} },
    { permissions: { "invoices:*": "x" }, roles: {} },
    { permissions: { "a:b": 7 }, roles: {} },
    { permissions: { "a:b": "bad\u0000desc" }, roles: {} },
    { permissions: { "a:b": "x".repeat(201) }, roles: {} },
    { permissions: {}, roles: { Admin: { permissions: [] } } },
    { permissions: {}, roles: { admin: { permissions: ["undeclared:perm"] } } },
    { permissions: {}, roles: { admin: { permissions: "a:b" } } },
    { permissions: {}, roles: {}, accessMode: "everyone" },
    { permissions: {}, roles: {}, grants: [] },
    { permissions: Object.fromEntries(Array.from({ length: 257 }, (_, i) => ["p" + i + ":x", ""])), roles: {} }
  ];
  for (const value of bad) assert.throws(() => validateManifest(value), /manifest/i, JSON.stringify(value)?.slice(0, 80));
});

test("sync creates permissions and roles as code, audits and records the change feed", () => {
  const db = database();
  const ops = sync(db, manifest);
  assert.deepEqual(ops.map(o => o.op), ["permission.upsert", "permission.upsert", "role.upsert", "role.upsert"]);
  assert.deepEqual(db.prepare("SELECT key, source FROM nathan_rbac_roles ORDER BY key").all().map(r => [r.key, r.source]), [["editor", "code"], ["viewer", "code"]]);
  db.exec("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g','billing','editor','user','u1','t')");
  assert.deepEqual(decideFromRows(run(db, accessQueries("billing", "u1"))).permissions, ["invoices:read", "invoices:write"]);
  const audit = db.prepare("SELECT actor, action, target, outcome FROM nathan_security_audit WHERE action='rbac_manifest_sync'").all();
  assert.deepEqual(audit.map(a => ({ ...a })), [{ actor: "cli:test", action: "rbac_manifest_sync", target: "billing", outcome: "succeeded" }]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_changes WHERE app_id='billing' AND actor='cli:test'").get().n, 4);
});

test("sync is idempotent and only changes what differs", () => {
  const db = database();
  sync(db, manifest);
  assert.deepEqual(planSync(state(db), validateManifest(manifest)), []);
  const changed = structuredClone(manifest);
  changed.roles.viewer.permissions = ["invoices:read", "invoices:write"];
  changed.permissions["invoices:read"] = "View invoices";
  const ops = sync(db, changed);
  assert.deepEqual(ops.map(o => o.op + ":" + o.key), ["permission.upsert:invoices:read", "role.upsert:viewer"]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_role_permissions WHERE role_key='viewer'").get().n, 2);
  assert.deepEqual(planSync(state(db), validateManifest(changed)), []);
});

test("removed entries are pruned only with prune, and only when they came from code", () => {
  const db = database();
  sync(db, manifest);
  db.exec("INSERT INTO nathan_rbac_roles(app_id,key,source) VALUES ('billing','studio-made','studio')");
  db.exec("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('g','billing','editor','user','u1','t')");
  const smaller = { permissions: { "invoices:read": "Read invoices" }, roles: { viewer: manifest.roles.viewer } };
  assert.deepEqual(planSync(state(db), validateManifest(smaller)), []);
  const ops = sync(db, smaller, { prune: true });
  assert.deepEqual(ops.map(o => o.op + ":" + o.key), ["role.delete:editor", "permission.delete:invoices:write"]);
  assert.deepEqual(db.prepare("SELECT key FROM nathan_rbac_roles ORDER BY key").all().map(r => r.key), ["studio-made", "viewer"]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_grants").get().n, 0, "a pruned role takes its grants with it");
});

test("access mode changes only when the manifest states it", () => {
  const db = database();
  sync(db, manifest);
  assert.equal(db.prepare("SELECT access_mode AS m FROM nathan_applications").get().m, "approved");
  const ops = sync(db, { ...manifest, accessMode: "any_signed_in" });
  assert.deepEqual(ops, [{ op: "access_mode", key: "any_signed_in", accessMode: "any_signed_in" }]);
  assert.equal(db.prepare("SELECT access_mode AS m FROM nathan_applications").get().m, "any_signed_in");
  assert.deepEqual(planSync(state(db), validateManifest(manifest)), [], "omitting accessMode leaves it alone");
});

test("planning for an unknown application fails", () => {
  const db = database();
  assert.throws(() => planSync(currentState(run(db, currentStateQueries("missing"))), validateManifest(manifest)), /not registered/);
});

test("the Kanbanger manifest registers the profile and scopes the workspace roles", t => {
  const db = database();
  t.after(() => db.close());
  const template = JSON.parse(readFileSync("templates/apps/kanbanger.json", "utf8"));
  sync(db, template.rbac);
  assert.deepEqual(db.prepare("SELECT key,scope FROM nathan_rbac_roles ORDER BY key").all().map(row => [row.key, row.scope]),
    [["admin", "tenant"], ["guest", "tenant"], ["instance_admin", "app"], ["member", "tenant"], ["owner", "tenant"], ["user", "app"]]);
  assert.equal(db.prepare("SELECT claim_name FROM nathan_app_claim_profiles").get().claim_name, "kanbanger");
  assert.deepEqual(sync(db, template.rbac), []);
  assert.throws(() => validateManifest({ ...template.rbac, claim: { ...template.rbac.claim, adminRole: "owner" } }), /Invalid RBAC manifest/);
});

test("a Kanbanger claim refuses account invitations unless workspace creation is limited to administrators", async () => {
  const { claimProfileUpsert } = await import("../src/shared/app-claim.mjs");
  const template = JSON.parse(readFileSync(new URL("../templates/apps/kanbanger.json", import.meta.url), "utf8")).rbac;
  const manifest = claim => ({ ...template, claim: { ...template.claim, ...claim } });

  assert.throws(() => validateManifest(manifest({ tenantCreation: "any_user", accountInvitations: true })), /tenantCreation "admins"/);
  assert.equal(validateManifest(manifest({ accountInvitations: true, tenantCreation: undefined })).claim.tenantCreation, "admins",
    "a missing tenantCreation defaults to admins, which allows account invitations");
  assert.equal(validateManifest(manifest({ tenantCreation: "admins", accountInvitations: true })).claim.accountInvitations, true);
  assert.equal(validateManifest(manifest({ tenantCreation: "any_user", accountInvitations: false })).claim.tenantCreation, "any_user");
  assert.throws(() => claimProfileUpsert("kanbanger", "any_user", true, "cli:test"), /tenantCreation "admins"/, "the shared statement builder refuses too (CLI, sync, Studio)");
  assert.ok(claimProfileUpsert("kanbanger", "admins", true, "cli:test").at(-1).sql.startsWith("INSERT INTO nathan_app_claim_profiles"));
});

test("repairing a legacy profile cannot revive old or detached admissions or revoke independent ones", async t => {
  const { claimInvitation, openInvitation } = await import("../src/auth/admission-policy.mjs");
  const db = database();
  t.after(() => db.close());
  const { rbac } = JSON.parse(readFileSync("templates/apps/kanbanger.json", "utf8"));
  sync(db, rbac);
  db.exec(`
    UPDATE nathan_app_claim_profiles SET tenant_creation='any_user',account_invitations=1 WHERE app_id='billing';
    INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('other','other.example.test',1);
    INSERT INTO nathan_app_claim_profiles SELECT 'other',claim_name,tenants_field,admin_role,tenant_role_order,'admins',1
      FROM nathan_app_claim_profiles WHERE app_id='billing';
    INSERT INTO nathan_rbac_roles(app_id,key,description,scope) VALUES ('other','member','Member','tenant');
    INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('billing','acme','Acme','test'),('other','acme','Acme','test');
  `);
  const insert = db.prepare("INSERT INTO nathan_invitations(id,email,created_by,expires_at,tenant_managed) VALUES (?,?,'test',unixepoch()+600,?)");

  const link = db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,admission_id,created_by) " +
    "VALUES (?,'acme',?,'member',unixepoch()+600,?,'test')");

  const email = id => id + "@example.test";

  for (const id of ["legacy", "detached", "shared", "direct"]) {
    insert.run(id, email(id), Number(id !== "direct"));
    link.run("billing", email(id), ["legacy", "shared"].includes(id) ? id : null);
  }

  link.run("other", email("shared"), "shared");
  const d1 = { prepare: sql => ({ bind: (...args) => ({ first: () => db.prepare(sql).get(...args) ?? null }) }) };
  assert.equal(await openInvitation(d1, email("legacy")), null);
  const repair = { ...rbac, claim: { ...rbac.claim, tenantCreation: "admins", accountInvitations: true } };
  sync(db, repair);
  assert.equal(await openInvitation(d1, email("legacy")), null);
  assert.equal(await claimInvitation(d1, email("legacy"), "password"), null);
  assert.deepEqual(db.prepare("SELECT id FROM nathan_invitations WHERE revoked_at IS NOT NULL ORDER BY id").all().map(r => r.id),
    ["detached", "legacy"]);
  const audit = db.prepare("SELECT actor,target FROM nathan_security_audit WHERE action='tenant_admission_revoked'").all();
  assert.equal(audit.length, 1);
  assert.equal(audit[0].actor, "cli:test");
  assert.match(audit[0].target, /^billing admissions=2 /);
  assert.equal((await openInvitation(d1, email("direct"))).id, "direct");
  assert.equal((await openInvitation(d1, email("shared"))).id, "shared");
  db.exec("DELETE FROM nathan_app_tenant_invitations WHERE app_id='other'");
  assert.equal(await openInvitation(d1, email("shared")), null, "the repaired profile cannot inherit another app's admission");
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_app_tenant_invitations WHERE app_id='billing'").get().n, 4);
});
