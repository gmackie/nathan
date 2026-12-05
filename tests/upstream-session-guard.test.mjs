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

const { mayEnrollManagementFactor, upstreamCredentialRefused, isUpstreamSession, MANAGEMENT_FACTOR_PATHS } = await import("../src/auth/bootstrap.ts");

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
  // Deliberate: on a parent-only child this is the owner's only way to a first factor. `child promote`
  // lists the factor, requires typed confirmation and revokes every session (docs/child-provisioning.md).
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
