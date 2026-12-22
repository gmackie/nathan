import "./fixtures/ts-modules.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { checkRunwayOwner } = await import("../src/auth/runway-owner.ts");

const issuer = "https://nathan-stg.gmac.io/api/auth";
const input = { issuer, subject: "owner", challenge: "ab".repeat(32) };
const binding = { authority: "openapproval", stage: "staging", issuer, subject: "owner" };

function fixture(t) {
  const db = migratedDatabase();
  t.after(() => db.close());

  db.exec(`INSERT INTO "user"(id,name,email,emailVerified,role,banned,createdAt,updatedAt)
    VALUES ('owner','Private','owner@example.test',1,'admin',0,0,0);
    INSERT INTO nathan_bootstrap_status(cloudflare_user_id,admin_email,admin_user_id,state,completed_at)
    VALUES ('operator','owner@example.test','owner','complete',unixepoch())`);
  let sessions = 0, reads = 0;

  const env = {
    DB: { withSession(mode) {
      assert.equal(mode, "first-primary");
      sessions++;

      return { prepare(sql) {
        reads++;

        return d1(db).prepare(sql);
      } };
    } },
    NATHAN_ISSUER: "https://nathan-stg.gmac.io", NATHAN_INSTALL_ACTIVE: "true",
    NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_EMAILS: "other@example.test, Owner@example.test",
    NATHAN_RUNWAY_OWNER_STAGE: "staging", NATHAN_RUNWAY_OWNER_ISSUER: issuer, NATHAN_RUNWAY_OWNER_SUBJECT: "owner"
  };

  let sequence = 0;
  const check = () => checkRunwayOwner(env, binding, { ...input, challenge: (++sequence).toString(16).padStart(64, "0") });

  return { db, env, check, calls: () => [sessions, reads] };
}

test("one primary snapshot per operation, exact response and stable opaque generation", async t => {
  const { env, check, calls } = fixture(t);
  const first = await checkRunwayOwner(env, binding, input);
  assert.match(first.revision, /^[\w-]{32,}$/);
  assert.deepEqual(first, { ...input, eligible: true, revision: first.revision });
  assert.equal((await check()).revision, first.revision);
  assert.deepEqual(calls(), [2, 2]);
  const production = "https://id.gmac.io/api/auth";

  const result = await checkRunwayOwner({
    ...env, NATHAN_ISSUER: "https://id.gmac.io", NATHAN_RUNWAY_OWNER_STAGE: "production", NATHAN_RUNWAY_OWNER_ISSUER: production
  }, { ...binding, stage: "production", issuer: production }, { ...input, issuer: production });

  assert.equal(result.eligible, true);
  assert.notEqual(result.revision, first.revision);
});

test("unpublished, disabled and unverified accounts exclude the owner even between two reads", async t => {
  const { db, check } = fixture(t);
  const before = await check();

  const join = `INSERT INTO "user"(id,name,email,emailVerified,banned,createdAt,updatedAt)
    VALUES ('other','Other','other@example.test',0,1,0,0)`;

  const leave = `DELETE FROM "user" WHERE id='other'`;
  db.exec(join);
  const denied = await check();
  assert.deepEqual(denied, { ...input, challenge: "2".padStart(64, "0"), eligible: false, revision: denied.revision });
  assert.notEqual(denied.revision, before.revision);
  db.exec(leave);
  const restored = await check();
  assert.equal(restored.eligible, true);
  assert.notEqual(restored.revision, before.revision);
  db.exec(join + ";" + leave);
  assert.notEqual((await check()).revision, restored.revision);
});

test("bootstrap, verified primary email, allowed admin, ban and SCIM state must all agree", async t => {
  const { db, env, check } = fixture(t);

  for (const mutation of [
    "DELETE FROM nathan_bootstrap_status", "UPDATE nathan_bootstrap_status SET state='identity_verified'",
    "UPDATE nathan_bootstrap_status SET completed_at=NULL", "UPDATE nathan_bootstrap_status SET admin_user_id='another'",
    "UPDATE nathan_bootstrap_status SET admin_email='other@example.test'",
    "UPDATE user SET email='other@example.test'", "UPDATE user SET emailVerified=0", "UPDATE user SET role='user'",
    "UPDATE user SET banned=1", "UPDATE user SET banned=1,banExpires='invalid'", "UPDATE user SET banned=2",
    `INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('conn','example.test','test');
     INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_name,active,user_id,link_state)
       VALUES ('conn','1','1','owner@example.test',0,'owner','deprovisioned')`,
    "DELETE FROM user"
  ]) {
    db.exec("SAVEPOINT identity");
    db.exec(mutation);
    assert.equal((await check()).eligible, false, mutation);
    db.exec("ROLLBACK TO identity; RELEASE identity");
  }

  env.NATHAN_ADMIN_EMAILS = "other@example.test";
  assert.equal((await check()).eligible, false);
});

test("the real SCIM unlink denies the enrolled owner even after feed pruning and unrelated links", async t => {
  const { db, env, check } = fixture(t);
  const { scimUserOperation } = await import("../src/auth/scim/reviews.ts");
  const { pruneChangeStatements } = await import("../src/shared/rbac-store.mjs");
  const lifecycle = { ...env, DB: d1(db) };
  const scimId = crypto.randomUUID();

  db.exec(`INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('acme','example.test','test');
    INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES
      ('other','test','scim_user_unlink','acme:another:owner','succeeded'),
      ('failed','test','scim_user_unlink','acme:owner','failed')`);
  assert.equal((await check()).eligible, true);

  db.prepare(`INSERT INTO nathan_scim_users
    (connection_id,scim_id,external_id,user_name,active,user_id,link_state,linked_email)
    VALUES ('acme',?,'original','renamed@example.test',1,'owner','linked','owner@example.test')`).run(scimId);
  assert.equal((await check()).eligible, true);

  await scimUserOperation(lifecycle, {
    op: "unlink", connection: "acme", scimId, confirm: "CONFIRM UNLINK owner@example.test"
  }, "owner");
  assert.ok(db.prepare(`SELECT 1 FROM nathan_scim_users WHERE scim_id=? AND user_id IS NULL
    AND linked_email IS NULL AND link_state='unlinked'`).get(scimId));
  assert.equal((await check()).eligible, false);

  // Isolate the feed evidence in the in-memory fixture, then restore the real audit.
  db.exec(`SAVEPOINT feed_only;
    DELETE FROM nathan_security_audit WHERE action='scim_user_unlink' AND outcome='succeeded'`);
  assert.equal((await check()).eligible, false);
  db.exec("ROLLBACK TO feed_only; RELEASE feed_only");

  // The change feed is temporary. Its normal maintenance must not erase this denial.
  db.exec("UPDATE nathan_rbac_changes SET created_at=unixepoch()-40*86400");
  await lifecycle.DB.batch(pruneChangeStatements().map(({ sql, params }) => lifecycle.DB.prepare(sql).bind(...params)));
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_changes").get().n, 0);
  assert.equal((await check()).eligible, false);

  db.exec(`INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_name,active)
      VALUES ('acme','other','other','owner@example.test',1);
    INSERT INTO nathan_security_audit(id,actor,action,target,outcome,created_at)
      VALUES ('later','test','scim_user_link','acme:other:approved','succeeded',unixepoch()+1)`);
  assert.equal((await check()).eligible, false);

  // Even an active replacement link cannot clear the prior subject-specific unlink.
  db.exec("UPDATE nathan_scim_users SET user_id='owner',link_state='linked' WHERE scim_id='other'");
  assert.equal((await check()).eligible, false);
});

test("wrong private binding, issuer, stage, subject or input shape never reaches the directory", async t => {
  const { env, calls } = fixture(t);

  for (const props of [undefined, null, {}, { ...binding, authority: "runway" }, { ...binding, stage: "production" },
    { ...binding, issuer: issuer + "/" }, { ...binding, subject: "other" }, { ...binding, extra: true }])
    await assert.rejects(checkRunwayOwner(env, props, input), /unavailable/);

  for (const override of [
    { NATHAN_INSTALL_ACTIVE: "false" }, { NATHAN_BOOTSTRAP_REQUIRED: "false" }, { NATHAN_ADMIN_EMAILS: "" },
    { NATHAN_ADMIN_EMAILS: "owner@example.test,malformed" }, { NATHAN_RUNWAY_OWNER_SUBJECT: undefined }, { NATHAN_RUNWAY_OWNER_ISSUER: undefined },
    { NATHAN_RUNWAY_OWNER_STAGE: undefined }, { NATHAN_RUNWAY_OWNER_STAGE: "production" },
    { NATHAN_ISSUER: "https://id.gmac.io" }
  ]) await assert.rejects(checkRunwayOwner({ ...env, ...override }, binding, input), /unavailable/);

  for (const bad of [null, [], {}, Object.create(input), { ...input, caller: "openapproval" },
    { ...input, subject: ["owner"] }, { ...input, subject: "owner " }, { ...input, issuer: issuer + "/" },
    ...[null, 1, "ab", "A".repeat(64), "g".repeat(64), input.challenge + "\n", [input.challenge]].map(challenge => ({ ...input, challenge }))])
    await assert.rejects(checkRunwayOwner(env, binding, bad), /unavailable/);
  assert.deepEqual(calls(), [0, 0]);
});

test("no stale fallback, fabricated revision, rounding or database error details", async t => {
  const { db, env, check } = fixture(t);
  db.exec("UPDATE nathan_app_authz_revision SET revision=9007199254740992");
  const large = await check();
  db.exec("UPDATE nathan_app_authz_revision SET revision=revision+1");
  assert.notEqual((await check()).revision, large.revision);

  for (const sql of [
    "UPDATE nathan_app_authz_revision SET revision=-1", "UPDATE nathan_app_authz_revision SET revision=1.5",
    "DELETE FROM nathan_app_authz_revision", "DROP TABLE nathan_app_authz_revision",
    "DROP TRIGGER nathan_app_revision_user_insert", "DROP TRIGGER nathan_app_revision_user_delete"
  ]) {
    db.exec("SAVEPOINT revision");
    db.exec(sql);
    await assert.rejects(check(), { message: "Runway owner check unavailable" });
    db.exec("ROLLBACK TO revision; RELEASE revision");
  }

  for (const meta of [{ served_by_primary: false }, { served_by_primary: "true" }]) {
    env.DB = { withSession: () => ({ prepare: () => ({ bind: () => ({
      all: async () => ({ success: true, results: [{ generation: "1", eligible: 1 }], meta })
    }) }) }) };
    await assert.rejects(check(), /unavailable/);
  }

  env.DB = d1(db);
  await assert.rejects(check(), /unavailable/);
  env.DB = { withSession() { throw Error("PRIVATE DETAILS"); } };
  await assert.rejects(check(), { message: "Runway owner check unavailable" });
});
