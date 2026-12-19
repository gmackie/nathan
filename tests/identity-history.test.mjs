import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityMigrationNames } from "../scripts/lib/identity-migrations.mjs";

const tenants = "0063_app_tenants.sql";
const fleet = "0063_fleet_owner_start.sql";
const isolation = "0064_app_admin_upstream_isolation.sql";

test("only the two historical 0063 filenames may share a number", async t => {
  const names = await identityMigrationNames("migrations");
  assert.deepEqual(names.slice(62, 65), [tenants, fleet, isolation]);
  const dir = mkdtempSync(join(tmpdir(), "nathan-history-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const add = file => writeFileSync(join(dir, file), "");
  for (const name of names.slice(0, 65)) add(name);
  for (const missing of [tenants, fleet, isolation]) {
    rmSync(join(dir, missing));
    await assert.rejects(identityMigrationNames(dir), /migration/i);
    add(missing);
  }
  for (const extra of ["0063_other.sql", "0064_other.sql", "0066_gap.sql"]) {
    add(extra);
    await assert.rejects(identityMigrationNames(dir), /migration/i);
    rmSync(join(dir, extra));
  }
  add("0065_next.sql");
  assert.equal((await identityMigrationNames(dir)).at(-1), "0065_next.sql");
});

test("fresh, 0062, fleet and tenant databases converge by full D1 migration name", async () => {
  const names = await identityMigrationNames("migrations");
  const prefix = names.slice(0, 62);
  const schema = db => db.prepare("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name").all();
  let expected;
  for (const prior of [[], prefix, [...prefix, fleet], [...prefix, tenants], [...prefix, tenants, isolation]]) {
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
      assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_fleet_owner_start").get().n, Number(prior.includes(fleet)));
      assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
      assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
      expected ??= schema(db);
      assert.deepEqual(schema(db), expected);
    } finally { db.close(); }
  }
});
