import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { validateConfig } from "../scripts/lib/config.mjs";
import { syncApplicationRbac } from "../scripts/lib/rbac-wizard.mjs";
import { gatewayChecklist } from "../scripts/lib/protect-wizard.mjs";

const example = JSON.parse(readFileSync("nathan.config.example.json", "utf8"));
const dashboard = example.applications.find(a => a.id === "dashboard");

/** A Cloudflare D1 REST stand-in backed by node:sqlite with the real migrations. */
function fakeApi() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");
  for (const file of readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort()) db.exec(readFileSync("migrations/" + file, "utf8"));
  const queries = [];
  return {
    db, queries,
    async queryDatabase(_id, sql, params = []) {
      assert.ok(sql.length <= 5000 && params.length <= 10, "within the D1 REST helper's limits");
      queries.push(sql);
      return db.prepare(sql).all(...params);
    }
  };
}

test("the example config declares permissions and roles as code and validates", () => {
  assert.deepEqual(validateConfig(example), []);
  assert.ok(dashboard.rbac.permissions["invoices:write"]);
});

test("config validation reports invalid RBAC manifests per application", () => {
  const broken = structuredClone(example);
  broken.applications.find(a => a.id === "dashboard").rbac.roles.editor.permissions.push("undeclared:perm");
  assert.match(validateConfig(broken).join(" "), /dashboard: Invalid RBAC manifest/);
});

test("rbac plan is read-only; sync registers a missing app disabled and applies the plan as the CLI actor", async () => {
  const api = fakeApi();
  const planned = await syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: false });
  assert.equal(planned.registered, false);
  assert.ok(planned.ops.length > 0);
  assert.ok(api.queries.every(q => /^SELECT/i.test(q)), "plan never writes");

  const applied = await syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => true });
  assert.equal(applied.registered, true);
  const app = api.db.prepare("SELECT enabled, access_mode AS m FROM nathan_applications WHERE id='dashboard'").get();
  assert.deepEqual({ ...app }, { enabled: 0, m: "approved" }, "registered disabled and deny-by-default");
  assert.deepEqual(api.db.prepare("SELECT key FROM nathan_rbac_roles WHERE app_id='dashboard' ORDER BY key").all().map(r => r.key), ["editor", "viewer"]);
  assert.deepEqual(api.db.prepare("SELECT outcome FROM nathan_security_audit WHERE actor='cli:acct' AND action='rbac_manifest_sync' ORDER BY rowid").all().map(r => r.outcome),
    ["attempted", "succeeded"]);
  const again = await syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => true });
  assert.deepEqual(again.ops, [], "idempotent");
});

test("sync stops without writing when the operator declines, and never grants access", async () => {
  const api = fakeApi();
  await assert.rejects(() => syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => false }), /Cancelled/);
  assert.equal(api.db.prepare("SELECT count(*) AS n FROM nathan_rbac_roles").get().n, 0);
  assert.equal(api.db.prepare("SELECT count(*) AS n FROM nathan_applications").get().n, 0);
  await syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => true });
  assert.equal(api.db.prepare("SELECT count(*) AS n FROM nathan_rbac_grants").get().n, 0);
});

test("an app without an rbac section or hostname cannot be synced", async () => {
  await assert.rejects(() => syncApplicationRbac({ api: fakeApi(), databaseId: "db", app: { id: "x", kind: "worker" }, actor: "cli:a", apply: false }), /rbac/);
  await assert.rejects(() => syncApplicationRbac({ api: fakeApi(), databaseId: "db", app: { id: "x", kind: "worker", rbac: dashboard.rbac }, actor: "cli:a", apply: true, confirm: async () => true }), /hostname/);
});

test("the protect checklist names the signed principal and the upstream secrets", () => {
  const plan = gatewayChecklist({ hostname: "login.example.com" }, dashboard);
  assert.equal(plan.principal.header, "X-Nathan-Principal");
  assert.deepEqual(plan.principal.upstreamBindings, ["NATHAN_PRINCIPAL_KEY (secret)", "NATHAN_APPLICATION_ID=dashboard", "NATHAN_GATEWAY_ORIGIN=https://app.example.com"]);
  assert.match(plan.principal.next, /rbac sync dashboard/);
});

test("a generated gateway config pins its NATHAN binding to the gateway's application", async () => {
  const { createGeneratedConfig } = await import("../scripts/lib/wrangler.mjs");
  const path = await createGeneratedConfig({ name: "acme", accountId: "a".repeat(32), hostname: "login.example.com" }, "00000000-0000-0000-0000-000000000000",
    { ...dashboard, oidcClientId: "client" });
  const generated = JSON.parse(readFileSync(path, "utf8"));
  const binding = generated.services.find(s => s.binding === "NATHAN");
  assert.deepEqual(binding, { binding: "NATHAN", service: "acme-auth", entrypoint: "NathanVerifier", props: { applicationId: "dashboard" } });
  assert.equal(generated.vars.APPLICATION_ID, "dashboard");
  assert.match(gatewayChecklist({ name: "acme", hostname: "login.example.com" }, dashboard).principal.gatewayBindings[0], /"applicationId":"dashboard"/);
});

test("a sync that fails part-way leaves an attempted and a partial audit, then rethrows", async () => {
  const api = fakeApi();
  const writes = [];
  const query = api.queryDatabase;
  // The REST API runs one statement per call, so a sync cannot be one transaction: fail the 4th write.
  api.queryDatabase = async (id, sql, params) => {
    if (!/^SELECT/i.test(sql)) {
      writes.push(sql);
      if (writes.length === 4) throw Error("Cloudflare API rejected request: 7500: network");
    }
    return query(id, sql, params);
  };
  await assert.rejects(() => syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => true }), /7500/);
  assert.match(writes[0], /INTO nathan_security_audit/, "the attempt is audited before any change");
  const audits = api.db.prepare("SELECT outcome, target FROM nathan_security_audit WHERE actor='cli:acct' ORDER BY rowid").all().map(r => ({ ...r }));
  assert.equal(audits[0].outcome, "attempted");
  assert.equal(audits.at(-1).outcome, "partial");
  assert.match(audits.at(-1).target, /^dashboard \(2 of \d+ statements applied\)$/);
  assert.equal(audits.filter(a => a.outcome === "succeeded" && /rbac/.test(a.target)).length, 0);
  // Re-running converges.
  api.queryDatabase = query;
  await syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => true });
  assert.deepEqual((await syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: false })).ops, []);
});

test("a sync whose first change fails is audited as failed", async () => {
  const api = fakeApi();
  const query = api.queryDatabase;
  let writes = 0;
  api.queryDatabase = async (id, sql, params) => {
    if (!/^SELECT/i.test(sql) && ++writes === 2) throw Error("boom");
    return query(id, sql, params);
  };
  await assert.rejects(() => syncApplicationRbac({ api, databaseId: "db", app: dashboard, actor: "cli:acct", apply: true, confirm: async () => true }), /boom/);
  assert.deepEqual(api.db.prepare("SELECT outcome FROM nathan_security_audit WHERE actor='cli:acct' ORDER BY rowid").all().map(r => r.outcome), ["attempted", "failed"]);
  assert.equal(api.db.prepare("SELECT count(*) AS n FROM nathan_applications").get().n, 0);
});

test("Kanbanger membership import previews, applies atomically, and refuses to overwrite a role", async () => {
  const { importTenantMemberships } = await import("../scripts/lib/kanbanger-command.mjs");
  const api = fakeApi();
  // Node's SQLite driver binds ?NNN through named bindings. D1's REST interface uses arrays.

  const statementArgs = (sql, params) => /\?\d/.test(sql)
    ? [Object.fromEntries(params.map((value, index) => [index + 1, value]))] : params;

  api.queryDatabase = async (_id, sql, params = []) => api.db.prepare(sql).all(...statementArgs(sql, params));
  api.batchDatabase = async (_id, statements) => {
    api.db.exec("BEGIN");

    try {
      const result = statements.map(({ sql, params }) => api.db.prepare(sql).all(...statementArgs(sql, params)));
      api.db.exec("COMMIT");

      return result;
    } catch (error) {
      api.db.exec("ROLLBACK");
      throw error;
    }
  };

  try {
    const app = JSON.parse(readFileSync("templates/apps/kanbanger.json", "utf8"));
    assert.deepEqual(validateConfig({ ...example, applications: [app] }), []);
    await syncApplicationRbac({ api, databaseId: "db", app, actor: "cli:test", apply: true, confirm: async () => true });
    api.db.exec(`INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES ('member','Member','member@example.test',1,0,0)`);
    const memberships = [{ key: "acme", email: "member@example.test", role: "owner" }];
    const args = { api, databaseId: "db", app: app.id, actor: "cli:test", memberships };
    const plan = await importTenantMemberships(args);
    assert.deepEqual(plan, { app: app.id, workspaces: ["acme"], memberships: 1, applied: false });
    assert.equal(api.db.prepare("SELECT count(*) AS n FROM nathan_app_tenants").get().n, 0);
    assert.equal((await importTenantMemberships({ ...args, apply: true, confirm: async () => true })).applied, true);
    const grant = api.db.prepare("SELECT role_key,source FROM nathan_rbac_tenant_grants").get();
    assert.deepEqual({ ...grant }, { role_key: "owner", source: "app" });
    await assert.rejects(importTenantMemberships({ ...args, memberships: [{ ...memberships[0], role: "guest" }] }), /existing_role_differs/);
    await assert.rejects(importTenantMemberships({ ...args, memberships: [{ ...memberships[0], email: "missing@example.test" }] }), /missing_verified_user/);
  } finally {
    api.db.close();
  }
});

test("the CLI rolls back legacy admission cleanup and its audit if profile repair fails", async t => {
  const api = fakeApi();
  const { db } = api;
  t.after(() => db.close());
  const app = JSON.parse(readFileSync("templates/apps/kanbanger.json", "utf8"));
  const apply = () => syncApplicationRbac({ api, databaseId: "db", app, actor: "cli:repair", apply: true, confirm: async () => true });

  api.batchDatabase = async (_id, statements) => {
    db.exec("BEGIN");

    try {
      const result = statements.map(({ sql, params }) => db.prepare(sql).all(...params));
      db.exec("COMMIT");

      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  };

  await apply();
  db.exec(`
    UPDATE nathan_app_claim_profiles SET tenant_creation='any_user',account_invitations=1;
    INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('kanbanger','acme','Acme','test');
    INSERT INTO nathan_invitations(id,email,created_by,expires_at,tenant_managed)
      VALUES ('old','old@example.test','test',unixepoch()+600,1);
    INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,admission_id,created_by)
      VALUES ('kanbanger','acme','old@example.test','member',unixepoch()+600,'old','test');
    CREATE TRIGGER stop_repair BEFORE UPDATE ON nathan_app_claim_profiles BEGIN SELECT RAISE(ABORT,'stop repair'); END;
  `);
  app.rbac.claim.accountInvitations = true;
  const audit = () => db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_admission_revoked'").get().n;
  await assert.rejects(apply(), /stop repair/);
  assert.equal(db.prepare("SELECT revoked_at FROM nathan_invitations WHERE id='old'").get().revoked_at, null);
  assert.equal(db.prepare("SELECT admission_id FROM nathan_app_tenant_invitations").get().admission_id, "old");
  assert.equal(audit(), 0);
  db.exec("DROP TRIGGER stop_repair");
  await apply();
  assert.ok(db.prepare("SELECT revoked_at FROM nathan_invitations WHERE id='old'").get().revoked_at);
  assert.equal(audit(), 1);
  assert.deepEqual((await apply()).ops, []);
});
