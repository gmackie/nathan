import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityMigrationNames, PINNED_IDENTITY_MIGRATIONS } from "../scripts/lib/identity-migrations.mjs";

const tenants = "0063_app_tenants.sql";
const fleet = "0063_fleet_owner_start.sql";
const isolation = "0064_app_admin_upstream_isolation.sql";

test("only the two historical 0063 filenames may share a number, and 0063-0067 are pinned", async t => {
  const names = await identityMigrationNames("migrations");
  assert.deepEqual(names.slice(62, 65), [tenants, fleet, isolation]);
  assert.deepEqual(names.slice(62, 68), PINNED_IDENTITY_MIGRATIONS);
  const dir = mkdtempSync(join(tmpdir(), "nathan-history-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const add = file => writeFileSync(join(dir, file), "");

  for (const name of names.slice(0, 68)) add(name);

  for (const missing of PINNED_IDENTITY_MIGRATIONS) {
    rmSync(join(dir, missing));
    await assert.rejects(identityMigrationNames(dir), /migration/i);
    add(missing);
  }

  for (const extra of ["0063_other.sql", "0064_other.sql", "0065_other.sql", "0066_other.sql", "0067_other.sql", "0069_gap.sql"]) {
    add(extra);
    await assert.rejects(identityMigrationNames(dir), /migration/i);
    rmSync(join(dir, extra));
  }

  // The old numbering (#159's file at 0065, the fence at 0066) is refused.
  rmSync(join(dir, "0066_mcp_registered_clients.sql"));
  add("0065_mcp_registered_clients.sql");
  await assert.rejects(identityMigrationNames(dir), /migration/i);
  rmSync(join(dir, "0065_mcp_registered_clients.sql"));
  add("0066_mcp_registered_clients.sql");

  add("0068_next.sql");
  assert.equal((await identityMigrationNames(dir)).at(-1), "0068_next.sql");
});

test("fresh, 0062, fleet, tenant and released 0067 databases converge by full D1 migration name", async () => {
  const names = await identityMigrationNames("migrations");
  const prefix = names.slice(0, 62);
  const schema = db => db.prepare("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name").all();
  let expected;

  for (const prior of [[], prefix, [...prefix, fleet], [...prefix, tenants], [...prefix, tenants, isolation], names.slice(0, 68)]) {
    const db = new DatabaseSync(":memory:");

    try {
      db.exec("PRAGMA foreign_keys=ON; CREATE TABLE d1_migrations(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)");

      const apply = name => {
        db.exec(readFileSync(join("migrations", name), "utf8"));
        db.prepare("INSERT INTO d1_migrations(name) VALUES (?)").run(name);
      };

      prior.forEach(apply);
      const pending = () => names.filter(name => !db.prepare("SELECT 1 FROM d1_migrations WHERE name=?").get(name));

      if (prior.length) {
        db.exec(`INSERT INTO oauthClient(id,clientId,disabled,redirectUris,requirePKCE)
          VALUES ('pending','pending',1,'["https://app.example.test/callback"]',1)`);
      }

      if (prior.includes(fleet)) db.exec(`INSERT INTO nathan_fleet_owner_start
        VALUES ('primary',hex(zeroblob(32)),'issuer','parent','subject','owner','seed',601,1)`);
      const clients = () => db.prepare("SELECT * FROM oauthClient ORDER BY id").all();
      const before = prior.length ? clients() : [];
      const initial = schema(db);
      db.exec("SAVEPOINT rehearsal");
      pending().forEach(apply);
      db.exec("ROLLBACK TO rehearsal; RELEASE rehearsal");
      assert.deepEqual(schema(db), initial);
      assert.deepEqual(pending(), names.filter(name => !prior.includes(name)));
      pending().forEach(apply);
      assert.deepEqual(pending(), []);
      assert.deepEqual(clients(), before);
      // The 0067 baseline has no agent state. Backfill one fresh revision for
      // each client without enabling it, even after a rolled-back upgrade.
      assert.deepEqual(db.prepare("SELECT client_id FROM nathan_agent_client_revisions WHERE length(revision)=32 ORDER BY client_id")
        .all().map(row => row.client_id), before.map(row => row.clientId));
      assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_fleet_owner_start").get().n, Number(prior.includes(fleet)));
      assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
      assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
      expected ??= schema(db);
      assert.deepEqual(schema(db), expected);
    } finally { db.close(); }
  }
});
