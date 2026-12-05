/**
 * NATH-51: a session created by "Sign in with Nathan" (the parent) never enrolls an administrator's
 * first factor or changes an administrator's credentials. Runs src/auth/bootstrap.ts against every
 * migration on node:sqlite. The recording of such sessions in the session.create hook is covered
 * end to end in tests/runtime/nathan-upstream.test.mjs.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
const { allowsAdminTotp } = await import("../src/auth/env.ts");

const { mayEnrollManagementFactor, upstreamCredentialRefused, isUpstreamSession, MANAGEMENT_FACTOR_PATHS, firstFactorGate, redeemEnrollmentCode,
  factorRemovalRefused, adminAssurance } = await import("../src/auth/bootstrap.ts");
const { grantAdmin } = await import("../src/auth/admin-service.ts");
const { ownerPromotionStatements } = await import("../scripts/lib/child.mjs");
const { newEnrollmentCode, enrollmentCodeDigest } = await import("../src/shared/enrollment-code.mjs");
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";

const FIRST_FACTOR = ["/passkey/generate-register-options", "/passkey/verify-registration", "/two-factor/enable"];
const PROFILES = {
  business: { NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true" },
  // A shared issuer where TOTP is an administrator alternative: mayEnrollManagementFactor's TOTP branch.
  totp: { NATHAN_SECURITY_PROFILE: "standard", NATHAN_ADMIN_STEPUP_REQUIRED: "true", NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp" }
};

function setup(profile = "business", { bootstrap = "complete", owner = "u-owner" } = {}) {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const user = (id, role) => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,?)', id, id, id + "@example.test", role);
  const session = (id, userId, upstream) => {
    run('INSERT INTO "session"(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?,unixepoch()+3600,0,0)', id, id, userId);
    if (upstream) run("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES (?,?,'nathan')", id, userId);
  };
  user("u-owner", bootstrap === "pending" ? "user" : "admin");
  user("u-admin", "admin");
  user("u-plain", "user");
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','u-owner@example.test',?,?)",
    bootstrap === "pending" ? null : owner, bootstrap);
  const env = { DB: d1(db), NATHAN_ISSUER: "https://id.child.example.test", NATHAN_ADMIN_EMAILS: "u-owner@example.test",
    NATHAN_BOOTSTRAP_REQUIRED: "true", ENTERPRISE_SSO: "false", ENABLE_PASSWORD: "false", ...PROFILES[profile] };
  assert.equal(allowsAdminTotp(env), profile === "totp");
  return { db, run, env, session };
}

test("migration 0039 records parent sessions only for provider nathan and drops them with the session", () => {
  const t = setup();
  t.session("s-up", "u-plain", true);
  assert.throws(() => t.run("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES ('s-up2','u-plain','google')"), /CHECK|FOREIGN/);
  t.run('DELETE FROM "session" WHERE id=?', "s-up");
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_upstream_sessions").get().n, 0);
});

for (const profile of Object.keys(PROFILES)) {
  test(`${profile}: an administrator's parent session is refused the first factor`, async () => {
    const t = setup(profile);
    t.session("s-up", "u-admin", true);
    assert.equal(await isUpstreamSession(t.env.DB, "s-up"), true);
    assert.equal(await upstreamCredentialRefused(t.env, "u-admin", "s-up"), true);
    for (const path of FIRST_FACTOR)
      assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-up", path), false, path);
    // The same administrator with no factor on an ordinary local session keeps today's first-factor rule.
    t.session("s-local", "u-admin", false);
    assert.equal(await upstreamCredentialRefused(t.env, "u-admin", "s-local"), false);
    if (profile === "totp") assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-local", "/two-factor/enable"), true);
  });

  test(`${profile}: an ordinary user may still enroll a passkey from a parent session`, async () => {
    const t = setup(profile);
    t.session("s-up", "u-plain", true);
    assert.equal(await upstreamCredentialRefused(t.env, "u-plain", "s-up"), false);
  });
}

test("the bound bootstrap owner is refused on a parent session, even before the admin role is visible", async () => {
  const t = setup("business");
  t.run('UPDATE "user" SET role=\'user\' WHERE id=\'u-owner\'');
  t.session("s-up", "u-owner", true);
  assert.equal(await upstreamCredentialRefused(t.env, "u-owner", "s-up"), true);
  assert.equal(await mayEnrollManagementFactor(t.env, "u-owner", "s-up", "/passkey/generate-register-options"), false);
});

test("the pending (unpromoted) bootstrap owner may enroll a first factor from a parent session", async () => {
  // Deliberate: before promotion the owner is an ordinary user. `child promote` deletes whatever factor
  // the account holds and issues an operator enrollment code (review B1; see the swap test below).
  const t = setup("business", { bootstrap: "pending" });
  t.session("s-up", "u-owner", true);
  assert.equal(await upstreamCredentialRefused(t.env, "u-owner", "s-up"), false);
  // Promotion (migration 0030's trigger) binds the owner and grants the role; the parent session is then refused.
  t.run("UPDATE nathan_bootstrap_status SET admin_user_id='u-owner',state='identity_verified'");
  t.run('UPDATE "user" SET role=\'admin\' WHERE id=\'u-owner\'');
  assert.equal(await upstreamCredentialRefused(t.env, "u-owner", "s-up"), true);
});

test("an enrolled administrator: a passkey session is unaffected; a parent session needs local step-up", async () => {
  const t = setup("totp");
  t.run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (\'pk1\',\'k\',\'u-admin\',\'cred\',0,\'singleDevice\',0)');
  t.run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf1\',\'s\',\'[]\',\'u-admin\',1)');
  t.session("s-passkey", "u-admin", false);
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-passkey','u-admin','passkey')");
  for (const path of MANAGEMENT_FACTOR_PATHS)
    assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-passkey", path), true, path);

  t.session("s-up", "u-admin", true);
  for (const path of MANAGEMENT_FACTOR_PATHS)
    assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-up", path), false, path);
  // Better Auth doesn't challenge TOTP on a redirect sign-in: a code from the already enrolled
  // authenticator, verified in this same session, is local evidence.
  t.run("INSERT INTO nathan_admin_totp_assurance(factor_id,code_tag,user_id,session_id) VALUES ('tf1',?,'u-admin','s-up')", Buffer.from("code"));
  assert.equal(await upstreamCredentialRefused(t.env, "u-admin", "s-up"), false);
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-up", "/passkey/generate-register-options"), true);
});

// ---- NATH-51 review B1: the operator, not the parent, vouches for the first factor ---------------
const passkey = (t, id, userId) => t.run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,\'k\',?,?,0,\'singleDevice\',0)', id, userId, "cred-" + id);
const totp = (t, id, userId) => t.run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (?,\'s\',\'["x"]\',?,1)', id, userId);
const linkParent = (t, userId) => t.run('INSERT INTO "account"("id","accountId","providerId","userId","createdAt","updatedAt") VALUES (?,?,\'nathan\',?,0,0)', "acc-" + userId, "https://parent/api/auth#" + userId, userId);
const codeAudits = t => t.db.prepare("SELECT outcome FROM nathan_security_audit WHERE action='admin_enrollment_code' ORDER BY rowid").all().map(r => r.outcome);
const ENROLL = ["/passkey/generate-register-options", "/passkey/verify-registration", "/two-factor/enable"];

for (const profile of Object.keys(PROFILES)) {
  test(`${profile}: B1 swap: a parent's pre-promotion factor never survives, and only the code's session enrolls the first factor`, async () => {
    const t = setup(profile, { bootstrap: "pending" });
    linkParent(t, "u-owner");
    // Before promotion a compromised parent signs in as the pending owner, swaps in its own factors and leaves.
    t.session("s-parent-1", "u-owner", true);
    assert.equal(await upstreamCredentialRefused(t.env, "u-owner", "s-parent-1"), false, "the pending owner is an ordinary user");
    passkey(t, "pk-parent", "u-owner");
    totp(t, "tf-parent", "u-owner");
    t.session("s-owner-old", "u-owner", false);

    // child promote: one batch binds the owner, deletes every factor and session, issues the code.
    const code = newEnrollmentCode();
    for (const { sql, params } of ownerPromotionStatements({ userId: "u-owner", email: "u-owner@example.test", seed: "cf", codeDigest: await enrollmentCodeDigest(code) }))
      t.db.prepare(sql).run(...params);
    assert.equal(t.db.prepare("SELECT (SELECT count(*) FROM passkey) + (SELECT count(*) FROM twoFactor) + (SELECT count(*) FROM session) AS n").get().n, 0);
    assert.equal(t.db.prepare('SELECT role FROM "user" WHERE id=\'u-owner\'').get().role, "admin");

    // The parent signs in again: no code, no first factor, by any path.
    t.session("s-parent-2", "u-owner", true);
    assert.equal(await firstFactorGate(t.env, "u-owner", "s-parent-2"), "code_required");
    for (const path of ENROLL) assert.equal(await mayEnrollManagementFactor(t.env, "u-owner", "s-parent-2", path), false, path);
    // Guessing fails closed and is audited (never with the code).
    assert.deepEqual(await redeemEnrollmentCode(t.env, "u-owner", "s-parent-2", newEnrollmentCode()), { ok: false, reason: "invalid" });
    assert.deepEqual(await redeemEnrollmentCode(t.env, "u-owner", "s-parent-2", "not a code"), { ok: false, reason: "invalid" });
    assert.equal(t.db.prepare("SELECT failed_attempts FROM nathan_enrollment_codes").get().failed_attempts, 2);

    // The owner signs in (through the parent too: a parent-only child) and enters the code.
    t.session("s-owner", "u-owner", true);
    assert.deepEqual(await redeemEnrollmentCode(t.env, "u-owner", "s-owner", code.toLowerCase()), { ok: true });
    assert.equal(await firstFactorGate(t.env, "u-owner", "s-owner"), "granted");
    for (const path of ENROLL) assert.equal(await mayEnrollManagementFactor(t.env, "u-owner", "s-owner", path), true, path);
    // Bound to that one session: the parent's session still can't, and the code is spent.
    assert.equal(await firstFactorGate(t.env, "u-owner", "s-parent-2"), "code_required");
    assert.deepEqual(await redeemEnrollmentCode(t.env, "u-owner", "s-parent-2", code), { ok: false, reason: "invalid" });
    assert.deepEqual(await redeemEnrollmentCode(t.env, "u-owner", "s-owner", code), { ok: false, reason: "not_required" });
    // Once enrolled, the gate is out of the way and the ordinary parent-session refusal applies to everyone else.
    passkey(t, "pk-owner", "u-owner");
    assert.equal(await firstFactorGate(t.env, "u-owner", "s-parent-2"), "none");
    for (const path of MANAGEMENT_FACTOR_PATHS) assert.equal(await mayEnrollManagementFactor(t.env, "u-owner", "s-parent-2", path), false, path);
    assert.deepEqual(codeAudits(t), ["issued", "failed", "failed", "succeeded", "failed", "refused_already_redeemed"]);
    assert.ok(!JSON.stringify(t.db.prepare("SELECT * FROM nathan_security_audit").all()).includes(code.slice(0, 5) + "-"), "the code is never audited");
  });
}

test("B1: a local session needs the code too; expired, used, voided and rate-limited codes fail closed", async () => {
  const t = setup("business");
  linkParent(t, "u-admin");
  t.session("s-local", "u-admin", false);
  // Linked to the parent with no factor: even a local session needs the operator's code.
  assert.equal(await firstFactorGate(t.env, "u-admin", "s-local"), "code_required");
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-local", "/passkey/generate-register-options"), false);
  const issue = async (ttl = 1800) => {
    const code = newEnrollmentCode();
    t.run("INSERT INTO nathan_enrollment_codes(user_id,code_digest,issued_by,expires_at) VALUES ('u-admin',?,'test',unixepoch()+?) " +
      "ON CONFLICT(user_id) DO UPDATE SET code_digest=excluded.code_digest,expires_at=excluded.expires_at,created_at=unixepoch(),used_at=NULL,session_id=NULL,failed_attempts=0",
      await enrollmentCodeDigest(code), ttl);
    return code;
  };
  const expired = await issue(1);
  t.run("UPDATE nathan_enrollment_codes SET created_at=created_at-10, expires_at=expires_at-10");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-admin", "s-local", expired), { ok: false, reason: "invalid" });
  // Five wrong codes void the outstanding one, even for the right code afterwards.
  const voided = await issue();
  for (let i = 0; i < 5; i++) t.run("UPDATE nathan_enrollment_codes SET failed_attempts=failed_attempts+1");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-admin", "s-local", voided), { ok: false, reason: "invalid" });
  // A redeemed grant lasts 30 minutes.
  const good = await issue();
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-admin", "s-local", good), { ok: true });
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-local", "/passkey/generate-register-options"), true);
  t.run("UPDATE nathan_enrollment_codes SET used_at=used_at-1801");
  assert.equal(await firstFactorGate(t.env, "u-admin", "s-local"), "code_required");
  // Rate limit: five attempts a minute per user, then refused before any lookup.
  await issue();
  for (let i = 0; i < 3; i++) await redeemEnrollmentCode(t.env, "u-admin", "s-local", "x");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-admin", "s-local", "x"), { ok: false, reason: "rate_limited" });
  assert.equal(codeAudits(t).at(-1), "refused_rate_limited");
});

test("B1: an administrator the parent can't reach keeps the installation's first-factor rules; ordinary users are never gated", async () => {
  const t = setup("totp");
  t.session("s-local", "u-admin", false);
  assert.equal(await firstFactorGate(t.env, "u-admin", "s-local"), "none");
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-local", "/two-factor/enable"), true);
  linkParent(t, "u-plain");
  t.session("s-plain", "u-plain", true);
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-plain"), "none");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-plain", "s-plain", newEnrollmentCode()), { ok: false, reason: "not_required" });
});

test("B1: on a passkey-only shared issuer the code stands in for the required first passkey, never for TOTP", async () => {
  const t = setup("totp");
  t.run("INSERT INTO nathan_security_overrides(id,require_recent_admin_passkey,modified_by) VALUES ('primary',1,'test') ON CONFLICT(id) DO UPDATE SET require_recent_admin_passkey=1");
  linkParent(t, "u-admin");
  t.session("s", "u-admin", true);
  const code = newEnrollmentCode();
  t.run("INSERT INTO nathan_enrollment_codes(user_id,code_digest,issued_by,expires_at) VALUES ('u-admin',?,'test',unixepoch()+600)", await enrollmentCodeDigest(code));
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s", "/passkey/generate-register-options"), false);
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-admin", "s", code), { ok: true });
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s", "/passkey/generate-register-options"), true);
  assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s", "/two-factor/enable"), false);
});

// ---- Review S1: an administrator grant ---------------------------------------------------------
async function grantFixture({ upstream }) {
  const t = setup("business");
  t.run('UPDATE "user" SET "twoFactorEnabled"=1 WHERE id=\'u-plain\'');
  passkey(t, "pk-plain", "u-plain");
  totp(t, "tf-plain", "u-plain");
  t.session("s-plain", "u-plain", false);
  if (upstream) t.run("INSERT INTO nathan_oauth_providers(id,client_id,config,secret_fields,updated_by) VALUES ('nathan','child','{}','{\"clientSecret\":\"x\"}','test')");
  const result = await grantAdmin(t.env, { email: "u-plain@example.test", confirm: "CONFIRM GRANT ADMIN u-plain@example.test" }, "u-admin");
  return { t, result };
}

test("S1: a grant signs the grantee out; with the Nathan upstream configured it also wipes their factors and issues a code", async () => {
  const plain = await grantFixture({ upstream: false });
  assert.equal(plain.result.enrollmentCode, undefined);
  assert.equal(plain.t.db.prepare('SELECT count(*) AS n FROM "session" WHERE userId=\'u-plain\'').get().n, 0, "signed out everywhere");
  assert.equal(plain.t.db.prepare('SELECT count(*) AS n FROM passkey WHERE userId=\'u-plain\'').get().n, 1, "factors kept without a parent");

  const reach = await grantFixture({ upstream: true });
  const { t, result } = reach;
  assert.match(result.enrollmentCode, /^[0-9A-Z]{5}(-[0-9A-Z]{5}){4}$/);
  assert.equal(t.db.prepare('SELECT role, "twoFactorEnabled" AS tfa FROM "user" WHERE id=\'u-plain\'').get().role, "admin");
  assert.equal(t.db.prepare("SELECT (SELECT count(*) FROM passkey WHERE userId='u-plain') + (SELECT count(*) FROM twoFactor WHERE userId='u-plain') + (SELECT count(*) FROM session WHERE userId='u-plain') AS n").get().n, 0);
  assert.equal(t.db.prepare('SELECT "twoFactorEnabled" AS tfa FROM "user" WHERE id=\'u-plain\'').get().tfa, 0);
  assert.equal(t.db.prepare("SELECT code_digest FROM nathan_enrollment_codes WHERE user_id='u-plain'").get().code_digest, await enrollmentCodeDigest(result.enrollmentCode));
  assert.ok(!JSON.stringify(t.db.prepare("SELECT * FROM nathan_security_audit").all()).includes(result.enrollmentCode));
  assert.ok(codeAudits(t).includes("issued"));
  // The grantee's next session, whatever its origin, needs that code for a first factor.
  t.session("s-new", "u-plain", false);
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-new"), "code_required");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-plain", "s-new", result.enrollmentCode), { ok: true });
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-new"), "granted");
});

// ---- Review S2: a parent session always needs local step-up --------------------------------------
test("S2: adminAssurance forces recent verification for a parent session whatever NATHAN_ADMIN_STEPUP_REQUIRED says", async () => {
  const t = setup("totp");
  t.env.NATHAN_ADMIN_STEPUP_REQUIRED = "false";
  passkey(t, "pk-admin", "u-admin");
  t.session("s-local", "u-admin", false);
  t.session("s-up", "u-admin", true);
  assert.deepEqual(await adminAssurance(t.env, "u-admin", "s-local"), { ok: true });
  assert.deepEqual(await adminAssurance(t.env, "u-admin", "s-up"), { ok: false, reason: "step_up_required" });
  t.env.NATHAN_BOOTSTRAP_REQUIRED = "false";
  assert.deepEqual(await adminAssurance(t.env, "u-admin", "s-up"), { ok: false, reason: "step_up_required" }, "not even a legacy installation");
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-up','u-admin','passkey')");
  assert.deepEqual(await adminAssurance(t.env, "u-admin", "s-up"), { ok: true });
});

// ---- Review N3: the last other factor goes only with a passkey ------------------------------------
test("N3: removing the last passkey or the authenticator app needs a recent passkey verification", async () => {
  const t = setup("totp");
  passkey(t, "pk1", "u-admin");
  totp(t, "tf1", "u-admin");
  t.session("s-totp", "u-admin", false);
  t.run("INSERT INTO nathan_admin_totp_assurance(factor_id,code_tag,user_id,session_id) VALUES ('tf1',?,'u-admin','s-totp')", Buffer.from("c"));
  for (const path of ["/passkey/delete-passkey", "/two-factor/disable"]) {
    assert.equal(await factorRemovalRefused(t.env, "u-admin", "s-totp", path), true, path);
    assert.equal(await mayEnrollManagementFactor(t.env, "u-admin", "s-totp", path), false, path);
  }
  passkey(t, "pk2", "u-admin");
  assert.equal(await factorRemovalRefused(t.env, "u-admin", "s-totp", "/passkey/delete-passkey"), false, "not the last passkey");
  t.session("s-pk", "u-admin", false);
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-pk','u-admin','passkey')");
  t.run("DELETE FROM passkey WHERE id='pk2'");
  for (const path of ["/passkey/delete-passkey", "/two-factor/disable"])
    assert.equal(await factorRemovalRefused(t.env, "u-admin", "s-pk", path), false, path);
  assert.equal(await factorRemovalRefused(t.env, "u-plain", "s-totp", "/two-factor/disable"), false, "ordinary users are not affected");
});

// ---- Review S4: migration 0040 ends sessions the parent created before 0039 recorded them ----------
test("S4: migration 0040 deletes every session of an account linked to the parent, and only those", () => {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");
  const files = readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort();
  for (const file of files.filter(f => f < "0040")) db.exec(readFileSync("migrations/" + file, "utf8"));
  for (const id of ["linked", "plain"]) {
    db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,0,0)').run(id, id, id + "@example.test");
    db.prepare('INSERT INTO "session"(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?,unixepoch()+3600,0,0)').run("s-" + id, "t-" + id, id);
  }
  db.prepare('INSERT INTO "account"("id","accountId","providerId","userId","createdAt","updatedAt") VALUES (\'a\',\'x\',\'nathan\',\'linked\',0,0)').run();
  for (const file of files.filter(f => f >= "0040")) db.exec(readFileSync("migrations/" + file, "utf8"));
  assert.deepEqual(db.prepare('SELECT userId FROM "session"').all().map(r => r.userId), ["plain"]);
});
