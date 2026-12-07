import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import "./fixtures/ts-modules.mjs";
import { d1 } from "./fixtures/d1-sqlite.mjs";
import { installStatements, readStage, receiptId } from "../deploy/classcheck-id/bootstrap.mjs";

function database(lastMigration = "9999") {
  const db = new DatabaseSync(":memory:");
  const dir = new URL("../migrations/", import.meta.url);
  for (const name of readdirSync(dir).filter(name => name.endsWith(".sql") && name.slice(0,4) <= lastMigration).sort())
    db.exec(readFileSync(new URL(name, dir), "utf8"));
  return db;
}

function apply(db, batch) {
  db.exec("BEGIN");
  try {
    for (const { sql, params } of batch) db.prepare(sql).run(...params);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

test("upgrading pins a unique original owner invitation and leaves replacement histories for operator review", () => {
  const migration = readFileSync(new URL("../migrations/0044_management_totp.sql", import.meta.url), "utf8");
  for (const reissued of [false, true]) {
    const db = database("0029");
    db.exec(`INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state)
      VALUES ('primary','installer','owner@example.test','pending');
      INSERT INTO nathan_invitations(id,email,created_by,expires_at)
      VALUES ('original','owner@example.test','installer',unixepoch()+3600)`);
    if (reissued) db.exec(`UPDATE nathan_invitations SET revoked_at=unixepoch() WHERE id='original';
      INSERT INTO nathan_invitations(id,email,created_by,expires_at)
      VALUES ('replacement','owner@example.test','installer',unixepoch()+3600)`);
    db.exec(migration);
    assert.equal(db.prepare("SELECT owner_invitation_id FROM nathan_bootstrap_status").get().owner_invitation_id, reissued ? null : "original");
    db.close();
  }
});

test("upgrading keeps enrolled authenticators and lets unfinished duplicate enrollments start again", async () => {
  // Every migration before 0044, as on an installation upgrading to it.
  const db = database("0043");
  const user = db.prepare("INSERT INTO user(id,name,email,emailVerified,twoFactorEnabled,createdAt,updatedAt) VALUES (?1,'',?1||'@example.test',1,?2,0,0)");
  const factor = db.prepare("INSERT INTO twoFactor(id,userId,secret,backupCodes,verified) VALUES (?1,?2,'fixture','fixture',?3)");
  for (const [id, enabled, factors] of [
    ["legacy",1,[null]], ["mixed",1,[0,null]], ["pending",0,[null]],
    ["restart",0,[0,0]], ["ambiguous",1,[null,null]], ["enrolled",1,[1,0]], ["inconsistent",1,[0,0]]
  ]) {
    user.run(id, enabled);
    factors.forEach((verified, i) => factor.run(id + i, id, verified));
  }
  db.exec(`INSERT INTO nathan_admin_totp_assurance(factor_id,code_tag,user_id,session_id)
    VALUES ('enrolled0',X'01','enrolled','existing-session')`);
  db.exec(readFileSync(new URL("../migrations/0044_management_totp.sql", import.meta.url), "utf8"));
  const states = id => db.prepare("SELECT verified FROM twoFactor WHERE userId=? ORDER BY id").all(id).map(f => f.verified);
  assert.deepEqual(states("legacy"), [1]);
  assert.deepEqual(states("mixed"), [1]);
  assert.deepEqual(states("pending"), [null]);
  assert.deepEqual(states("restart"), []);
  assert.deepEqual(states("enrolled"), [1]);
  assert.equal(db.prepare("SELECT invalidated FROM nathan_admin_totp_assurance WHERE session_id='existing-session'").get().invalidated, 0);
  assert.deepEqual(states("ambiguous"), [null,null]);
  assert.deepEqual(states("inconsistent"), [0,0]);
  const { bootstrapStatus, mayEnrollManagementFactor } = await import("../src/auth/bootstrap.ts");
  const { managementEmail } = await import("../src/auth/env.ts");
  db.exec("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES ('primary','installer','operator@example.test','complete')");
  // A dedicated installation, as deployed: management TOTP applies only with NATHAN_APP_ORIGIN set.
  const env = { DB: d1(db), [managementEmail]: "operator@example.test", NATHAN_MANAGEMENT_AUTHENTICATORS: "passkey-or-totp",
    NATHAN_APP_ORIGIN: "https://app.example.test" };
  for (const id of ["ambiguous", "inconsistent"]) {
    const status = await bootstrapStatus(env, id);
    assert.equal(status.requiresFactorRecovery, true);
    assert.equal(status.ready, false);
    for (const path of ["/passkey/generate-register-options", "/passkey/verify-registration", "/two-factor/enable"])
      assert.equal(await mayEnrollManagementFactor(env, id, "session", path), false, path);
  }
  assert.equal((await bootstrapStatus(env, "pending")).pendingLegacyTotp, true);
  // Management TOTP never applies on a shared issuer's admin host, nor without a dedicated app origin.
  const { managementAllowsTotp } = await import("../src/auth/security-policy.ts");
  assert.equal(managementAllowsTotp(env), true);
  assert.equal(managementAllowsTotp({ ...env, NATHAN_ADMIN_ORIGIN: "https://admin.example.test" }), false);
  assert.equal(managementAllowsTotp({ ...env, NATHAN_APP_ORIGIN: undefined }), false);
  factor.run("new", "restart", 0);
  assert.throws(() => factor.run("duplicate", "restart", 0));
  assert.throws(() => db.exec("UPDATE twoFactor SET verified=0,secret='replacement' WHERE id='legacy0'"));
  assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
  db.close();
});

for (const stage of ["staging", "production"]) {
  test("install seeds only the dedicated " + stage + " issuer and preserves management enrollment", async () => {
    const spec = await readStage(stage);
    assert.equal(spec.worker.vars.NATHAN_MANAGEMENT_AUTHENTICATORS, "passkey-or-totp");
    assert.equal(spec.worker.vars.NATHAN_ADMIN_STEPUP_REQUIRED, "true");
    assert.equal(spec.worker.vars.EMAIL_FROM, "ClassCheck <noreply@classcheck.io>");
    assert.equal(spec.worker.workers_dev, false);
    assert.equal(spec.worker.preview_urls, false);
    assert.deepEqual(spec.worker.routes, []);
    const db = database();
    const secret = randomBytes(40).toString("base64url");
    const owner = "operator@example.test";
    const batch = installStatements(spec, owner, secret);
    assert.equal(JSON.stringify(batch).includes(secret), false);
    apply(db, batch);
    const client = db.prepare("SELECT * FROM oauthClient").get();
    assert.equal(client.clientId, "classcheck-web-" + stage);
    assert.deepEqual(JSON.parse(client.redirectUris), [spec.origin + "/auth/callback"]);
    assert.equal(client.clientSecret, createHash("sha256").update(secret).digest("base64url"));
    assert.equal(client.requirePKCE, 1);
    assert.equal(client.skipConsent, 0);
    assert.equal(client.tokenEndpointAuthMethod, "client_secret_basic");
    assert.equal(client.subjectType, "public");
    assert.equal(db.prepare("SELECT app_id FROM nathan_token_audiences WHERE identifier=?").get(spec.origin + "/api").app_id, "classcheck");
    assert.deepEqual(JSON.parse(db.prepare("SELECT allowedScopes FROM oauthResource WHERE identifier=?").get(spec.origin + "/api").allowedScopes),
      ["openid", "profile", "email", "offline_access", "nathan:api"]);
    assert.equal(JSON.parse(client.scopes).includes("nathan:api"), false);
    assert.equal(db.prepare("SELECT count(*) AS n FROM user").get().n, 0);
    assert.equal(db.prepare("SELECT state FROM nathan_bootstrap_status WHERE admin_email=?").get(owner).state, "pending");
    assert.equal(db.prepare("SELECT uses FROM nathan_invitations WHERE email=? AND expires_at>unixepoch()").get(owner).uses, 0);
    assert.equal(db.prepare("SELECT i.email FROM nathan_invitations i JOIN nathan_bootstrap_status b ON b.owner_invitation_id=i.id").get().email, owner);
    assert.equal(db.prepare("SELECT * FROM nathan_rbac_grants").all().length, 0);
    assert.deepEqual(db.prepare("SELECT permission_key FROM nathan_rbac_role_permissions WHERE role_key='member'").all().map(v => v.permission_key), ["profile:read"]);
    assert.equal(db.prepare("SELECT outcome FROM nathan_security_audit WHERE id=?").get(receiptId(stage)).outcome, "succeeded");
    db.prepare("UPDATE oauthClient SET disabled=1").run();
    assert.throws(() => apply(db, batch));
    assert.equal(db.prepare("SELECT disabled FROM oauthClient").get().disabled, 1);
    db.close();
  });
}

test("a conflicting registration rolls back the whole install", async () => {
  const spec = await readStage("staging");
  const db = database();
  db.prepare("INSERT INTO oauthClient(id,clientId,redirectUris) VALUES ('existing',?,'[]')").run(spec.clientId);
  assert.throws(() => apply(db, installStatements(spec, "operator@example.test", randomBytes(40).toString("base64url"))));
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_bootstrap_status").get().n, 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_applications").get().n, 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE id=?").get(receiptId(spec.stage)).n, 0);
  db.close();
});
