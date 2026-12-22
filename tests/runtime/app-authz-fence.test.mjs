/**
 * The /apps/v1 write fence (migration 0063: nathan_app_authz_revision and its guard) must also
 * move when the API's own authentication inputs change: the client's link to the app's
 * /entitlements resource ("oauthClientResource") and that resource's row ("oauthResource",
 * notably "disabled"). Migration 0067 adds those triggers, so a write that raced an unlink or a
 * disable fails its guard instead of committing.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { authWorker } from "./helpers.mjs";

let mf, db;

before(async () => {
  mf = await authWorker("login.example.test");
  db = await mf.getD1Database("DB");
});

after(() => mf?.dispose());

const revision = async () => Number(await db.prepare("SELECT revision FROM nathan_app_authz_revision WHERE id=1").first("revision"));
const run = (sql, ...params) => db.prepare(sql).bind(...params).run();

/** The guard row the handler writes inside its mutation batch (src/auth/app-entitlements.ts commit). */
const guard = (read) => db.prepare("INSERT INTO nathan_app_authz_guard(valid) VALUES (COALESCE((SELECT revision=? AND unixepoch()<? FROM nathan_app_authz_revision WHERE id=1),0))")
  .bind(read, Math.floor(Date.now() / 1000) + 300);

test("linking, unlinking or disabling the entitlements resource moves the authz revision", async () => {
  const now = new Date().toISOString();

  await run('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","createdAt","updatedAt") VALUES (\'c1\',\'client-1\',\'Client\',\'[]\',?,?)', now, now);
  await run('INSERT INTO "oauthResource"("id","identifier","name","createdAt","updatedAt") VALUES (\'r1\',\'https://app.example.test/entitlements\',\'Entitlements\',?,?)', now, now);

  let before = await revision();

  await run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (\'l1\',\'client-1\',\'https://app.example.test/entitlements\',?)', now);
  assert.ok(await revision() > before, "a new link moves the revision");

  before = await revision();
  await run('UPDATE "oauthResource" SET "disabled"=1 WHERE "id"=\'r1\'');
  assert.ok(await revision() > before, "disabling the resource moves the revision");

  before = await revision();
  await run('UPDATE "oauthClientResource" SET "metadata"=\'{}\' WHERE "id"=\'l1\'');
  assert.ok(await revision() > before, "changing a link moves the revision");

  before = await revision();
  await run('DELETE FROM "oauthClientResource" WHERE "id"=\'l1\'');
  assert.ok(await revision() > before, "removing the link moves the revision");

  before = await revision();
  await run('DELETE FROM "oauthResource" WHERE "id"=\'r1\'');
  assert.ok(await revision() > before, "deleting the resource moves the revision");
});

test("a write that read the revision before an unlink fails its guard", async () => {
  const now = new Date().toISOString();

  await run('INSERT INTO "oauthResource"("id","identifier","name","createdAt","updatedAt") VALUES (\'r2\',\'https://app2.example.test/entitlements\',\'Entitlements\',?,?)', now, now);
  await run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (\'l2\',\'client-1\',\'https://app2.example.test/entitlements\',?)', now);

  const read = await revision();

  await run('DELETE FROM "oauthClientResource" WHERE "id"=\'l2\'');
  await assert.rejects(db.batch([guard(read)]), /app_authority_changed|CHECK constraint/, "the stale write is refused");

  const fresh = await revision();

  await db.batch([guard(fresh), db.prepare("DELETE FROM nathan_app_authz_guard")]);
});

test("a tenant write loses authorization when app admission, invitations or passkey ownership change", async () => {
  await run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('wiki','wiki.example.test',1)");
  await run(`INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES
    ('reader','Reader','reader@example.test',1,0,0),('other','Other','other@example.test',1,0,0)`);

  const staleAfter = async sql => {
    const read = await revision();
    await run(sql);
    await assert.rejects(db.batch([guard(read)]), /app_authority_changed|CHECK constraint/, sql);
  };

  await staleAfter("INSERT INTO nathan_app_admission(app_id,mode,domains,updated_by) VALUES ('wiki','open','[]','admin')");
  await staleAfter(`INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp)
    VALUES ('key','key','reader','cred',0,'singleDevice',0)`);
  const current = await revision();

  await run("UPDATE passkey SET counter=counter+1 WHERE id='key'");
  await db.batch([guard(current), db.prepare("DELETE FROM nathan_app_authz_guard")]);

  await staleAfter("UPDATE nathan_app_admission SET mode='invite' WHERE app_id='wiki'");
  await staleAfter(`INSERT INTO nathan_app_invitations(id,app_id,email,created_by,expires_at,user_id)
    VALUES ('invite','wiki','reader@example.test','admin',unixepoch()+600,'reader')`);
  await staleAfter("UPDATE nathan_app_invitations SET revoked_at=unixepoch() WHERE id='invite'");
  await staleAfter("DELETE FROM nathan_app_invitations WHERE id='invite'");
  await staleAfter("UPDATE passkey SET userId='other' WHERE id='key'");
  await staleAfter("DELETE FROM passkey WHERE id='key'");
  await staleAfter("DELETE FROM nathan_app_admission WHERE app_id='wiki'");
});
