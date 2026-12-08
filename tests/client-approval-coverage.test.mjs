/**
 * NATH-68 review S2: a pending client enable approval is bound to every "oauthClient" column except
 * "disabled", "createdAt" and "updatedAt", and to the client's resource links. Two mechanisms carry
 * that, and both must keep up with the table (Better Auth upgrades add columns):
 * - the void-on-update trigger (migration 0055) compares a fixed column list, so this test fails when
 *   the table, as every migration leaves it, has a column the trigger doesn't compare;
 * - the fingerprint (clientSnapshot, src/auth/client-approval.ts) reads the whole row, so a change
 *   to any covered column, and to no excluded one, changes it.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { FINGERPRINT_EXCLUDED_COLUMNS, clientSnapshot } = await import("../src/auth/client-approval.ts");

const columns = db => db.prepare('PRAGMA table_info("oauthClient")').all().map(c => ({ name: c.name, type: String(c.type).toLowerCase() }));

test("the 0055 void trigger compares every oauthClient column but disabled, createdAt and updatedAt", () => {
  const db = migratedDatabase();
  const all = columns(db).map(c => c.name);
  for (const excluded of FINGERPRINT_EXCLUDED_COLUMNS) assert.ok(all.includes(excluded), "excluded column " + excluded + " no longer exists");
  const { sql } = db.prepare("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='nathan_oauth_client_approval_void_update'").get();
  assert.match(sql, /AFTER UPDATE ON "oauthClient"\s/, "the trigger fires on every update, not only on listed columns");
  const compared = new Set([...sql.matchAll(/OLD\."([A-Za-z0-9_]+)" IS NOT NEW\."\1"/g)].map(m => m[1]));
  const missing = all.filter(c => !FINGERPRINT_EXCLUDED_COLUMNS.includes(c) && !compared.has(c));
  assert.deepEqual(missing, [], "add these columns to the void trigger in a new migration");
  const extra = [...compared].filter(c => !all.includes(c) || FINGERPRINT_EXCLUDED_COLUMNS.includes(c));
  assert.deepEqual(extra, [], "the trigger compares columns it must not");
  // DELETE and resource link changes are covered by 0054's triggers.
  const triggers = db.prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'nathan_oauth_client_approval_void_%' ORDER BY name").all().map(r => r.name);
  assert.deepEqual(triggers, ["nathan_oauth_client_approval_void_delete", "nathan_oauth_client_approval_void_resource_delete",
    "nathan_oauth_client_approval_void_resource_insert", "nathan_oauth_client_approval_void_resource_update", "nathan_oauth_client_approval_void_update"]);
});

test("the approval fingerprint changes with every covered column and resource link, and with no excluded column", async () => {
  const db = migratedDatabase();
  const env = { DB: d1(db), NATHAN_ISSUER: "https://id.example.test" };
  for (const id of ["u-1", "u-2"])
    db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,0,0)').run(id, id, id + "@example.test");
  db.prepare('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (?,?,?,?)').run("r-1", "https://api.example.test", "api", "0");
  const cols = columns(db);
  const initial = Object.fromEntries(cols.map(c => [c.name, c.name === "userId" ? "u-1" : c.type.includes("int") ? 0 : "v-" + c.name]));
  initial.clientId = "c-1";
  db.prepare('INSERT INTO "oauthClient"(' + cols.map(c => '"' + c.name + '"').join(",") + ") VALUES (" + cols.map(() => "?").join(",") + ")")
    .run(...cols.map(c => initial[c.name]));
  db.prepare('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (?,?,?,?)').run("l-1", "c-1", "https://api.example.test", "0");
  const fingerprint = async () => (await clientSnapshot(env, "c-1")).fingerprint;
  const base = await fingerprint();

  for (const { name, type } of cols) {
    if (name === "clientId") continue; // renaming the client makes it another client (the trigger still voids)
    const changed = name === "userId" ? "u-2" : type.includes("int") ? 1 : "changed-" + name;
    db.prepare('UPDATE "oauthClient" SET "' + name + '"=? WHERE "clientId"=?').run(changed, "c-1");
    const after = await fingerprint();
    if (FINGERPRINT_EXCLUDED_COLUMNS.includes(name)) assert.equal(after, base, name + " must not change the fingerprint");
    else assert.notEqual(after, base, name + " must change the fingerprint");
    db.prepare('UPDATE "oauthClient" SET "' + name + '"=? WHERE "clientId"=?').run(initial[name], "c-1");
    assert.equal(await fingerprint(), base);
  }
  db.prepare('UPDATE "oauthClientResource" SET "metadata"=? WHERE "id"=?').run("{}", "l-1");
  assert.notEqual(await fingerprint(), base, "resource link metadata");
  db.prepare('UPDATE "oauthClientResource" SET "metadata"=NULL WHERE "id"=?').run("l-1");
  db.prepare('DELETE FROM "oauthClientResource" WHERE "id"=?').run("l-1");
  assert.notEqual(await fingerprint(), base, "resource link removed");
});
