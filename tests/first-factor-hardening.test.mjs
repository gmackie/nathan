/**
 * NATH-51 final security review: B1 (the hosted installer never binds a first administrator through
 * the Nathan upstream), S1 (migration 0041: the database refuses a first factor while an enrollment
 * code is unredeemed), S2 (`nathan admin promote` refuses accounts the upstream can reach) and nits
 * 1, 3 and 4. Runs against every migration on node:sqlite; the S1 race between a registration in flight
 * and the promote batch is also covered in workerd (tests/runtime/nathan-upstream.test.mjs).
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import {
  PROVIDER_IDS, FIRST_ADMIN_PROVIDER_IDS, FIRST_ADMIN_UPSTREAM_REFUSAL, firstAdminProvider, installerRegistry
} from "../src/shared/providers.mjs";
import { refuseUpstreamReachableOwner } from "../scripts/lib/admin-wizard.mjs";
import { ownerPromotionStatements } from "../scripts/lib/child.mjs";
import { newEnrollmentCode, enrollmentCodeDigest } from "../src/shared/enrollment-code.mjs";

const { validateProvider } = await import("../src/installer/deploy.ts");
const { grantAdmin, revokeAdminGrant, AdminGrantRefusal } = await import("../src/auth/admin-service.ts");
const { firstFactorGate, redeemEnrollmentCode } = await import("../src/auth/bootstrap.ts");
const { routes: adminRoutes } = await import("../src/auth/studio-api/admins.ts");
const { SecretOnce } = await import("../src/ui/pages/studio/kit.tsx");
const { enrollmentGuardedD1, ENROLLMENT_CODE_REQUIRED_MESSAGE } = await import("../src/auth/enrollment-code-guard.ts");

const UPSTREAM = { issuer: "https://id.example.com/api/auth", clientId: "parentClient123", clientSecret: "pArEnTsEcReT0123456789abcdefXYZ",
  displayName: "Example ID", trustEmailVerified: "true" };
const GITHUB = { clientId: "Ov23liAbCdEfGhIjKlMn", clientSecret: "0123456789abcdef0123456789abcdef01234567" };

function setup() {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const user = (id, role) => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,?)', id, id, id + "@example.test", role);
  user("u-owner", "admin");
  user("u-admin", "admin");
  user("u-plain", "user");
  user("u-other", "user");
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','u-owner@example.test','u-owner','complete')");
  const env = { DB: d1(db), NATHAN_ISSUER: "https://id.child.example.test", NATHAN_ADMIN_EMAILS: "u-owner@example.test",
    NATHAN_BOOTSTRAP_REQUIRED: "true", ENTERPRISE_SSO: "false", ENABLE_PASSWORD: "false",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true" };
  const session = (id, userId) => run('INSERT INTO "session"(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?,unixepoch()+3600,0,0)', id, id, userId);
  return { db, run, env, session };
}
const passkey = (t, id, userId) => t.run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,\'k\',?,?,0,\'singleDevice\',0)', id, userId, "cred-" + id);
const totp = (t, id, userId, verified = 1) => t.run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (?,\'s\',\'["x"]\',?,?)', id, userId, verified);
const issue = async (t, userId, ttl = 1800) => {
  const code = newEnrollmentCode();
  t.run("INSERT INTO nathan_enrollment_codes(user_id,code_digest,issued_by,expires_at) VALUES (?,?,'test',unixepoch()+?)", userId, await enrollmentCodeDigest(code), ttl);
  return code;
};
const codeRow = (t, userId) => t.db.prepare("SELECT used_at, session_id FROM nathan_enrollment_codes WHERE user_id=?").get(userId);
const count = (t, table, userId) => t.db.prepare(`SELECT count(*) AS n FROM "${table}" WHERE "userId"=?`).get(userId).n;
const REFUSED = /ENROLLMENT_CODE_REQUIRED/;

// ---- B1: the installer's first administrator never signs in through the Nathan upstream ----------
test("B1: the installer and CLI setup offer every provider except the Nathan upstream", () => {
  assert.deepEqual(FIRST_ADMIN_PROVIDER_IDS, PROVIDER_IDS.filter(id => id !== "nathan"));
  assert.deepEqual(installerRegistry().providers.map(p => p.id), FIRST_ADMIN_PROVIDER_IDS);
  assert.throws(() => firstAdminProvider("nathan"), e => e.publicMessage === FIRST_ADMIN_UPSTREAM_REFUSAL);
  for (const bad of ["facebook", "", undefined, null, 7]) assert.throws(() => firstAdminProvider(bad), e => /supported login provider/.test(e.publicMessage));
  for (const id of FIRST_ADMIN_PROVIDER_IDS) assert.equal(firstAdminProvider(id), id);
  // The CLI setup wizard validates its choices through the same function.
  const cli = readFileSync("scripts/nathan.mjs", "utf8");
  assert.match(cli, /firstAdminProvider\(provider\)/);
  assert.match(cli, /firstAdminProvider\(second\)/);
  assert.doesNotMatch(cli, /\bPROVIDER_IDS\b/);
});

test("B1: the installer's server refuses nathan whatever the form sends, and still accepts the social providers", async () => {
  await assert.rejects(validateProvider({ provider: "nathan", ...UPSTREAM }), e => e.message === FIRST_ADMIN_UPSTREAM_REFUSAL);
  await assert.rejects(validateProvider({ provider: "nathan", fields: UPSTREAM }), e => e.message === FIRST_ADMIN_UPSTREAM_REFUSAL);
  await assert.rejects(validateProvider(null), /supported login provider/);
  assert.deepEqual(await validateProvider({ provider: "github", ...GITHUB }), { name: "github", values: GITHUB });
  // The bootstrap stage refuses to bind an account the upstream can reach (it wipes nothing).
  const deploy = readFileSync("src/installer/deploy.ts", "utf8");
  assert.match(deploy, /"providerId"=\\'nathan\\'[\s\S]{0,200}nathan_oauth_providers WHERE id='nathan'/);
});

// ---- S1: migration 0041 -------------------------------------------------------------------------
test("S1: while a user's code is unredeemed, no passkey or authenticator app can be added, moved or verified", async () => {
  const t = setup();
  totp(t, "tf-pending", "u-plain", 0); // An app enrollment started before the code was issued.
  passkey(t, "pk-other", "u-other");
  await issue(t, "u-plain");
  assert.throws(() => passkey(t, "pk-late", "u-plain"), REFUSED);
  // A second app row is also refused by 0044's one-authenticator trigger, whichever fires first;
  // 0041's own refusal of a first row is asserted below, once tf-pending is gone.
  assert.throws(() => totp(t, "tf-late", "u-plain", 0), /ENROLLMENT_CODE_REQUIRED|Authenticator setup already exists/);
  assert.throws(() => totp(t, "tf-late", "u-plain", 1), /ENROLLMENT_CODE_REQUIRED|Authenticator setup already exists/);
  assert.throws(() => t.run('UPDATE "twoFactor" SET verified=1 WHERE id=\'tf-pending\''), REFUSED);
  assert.throws(() => t.run('UPDATE "passkey" SET "userId"=\'u-plain\' WHERE id=\'pk-other\''), REFUSED);
  totp(t, "tf-other", "u-other", 0);
  // 0044 refuses moving any authenticator to another user; 0041's move check is shown by the passkey above.
  assert.throws(() => t.run('UPDATE "twoFactor" SET "userId"=\'u-plain\' WHERE id=\'tf-other\''), /ENROLLMENT_CODE_REQUIRED|Authenticator enrollment changed/);
  assert.equal(count(t, "passkey", "u-plain"), 0);
  assert.equal(t.db.prepare('SELECT verified FROM "twoFactor" WHERE id=\'tf-pending\'').get().verified, 0);
  // Other users are unaffected; so are changes that add nothing (a failed-attempt counter, a deletion).
  passkey(t, "pk-other-2", "u-other");
  t.run('UPDATE "twoFactor" SET "failedVerificationCount"=1 WHERE id=\'tf-pending\'');
  t.run('DELETE FROM "twoFactor" WHERE id=\'tf-pending\'');
  assert.throws(() => totp(t, "tf-late", "u-plain", 0), REFUSED, "even the unverified first step");
  assert.throws(() => totp(t, "tf-late", "u-plain", 1), REFUSED);
  // An expired or voided code that was never redeemed keeps refusing until a new one is issued.
  t.run("UPDATE nathan_enrollment_codes SET created_at=created_at-3600, expires_at=created_at-3599");
  assert.throws(() => passkey(t, "pk-expired", "u-plain"), REFUSED);
  t.run("UPDATE nathan_enrollment_codes SET created_at=unixepoch(), expires_at=unixepoch()+600, failed_attempts=5");
  assert.throws(() => passkey(t, "pk-voided", "u-plain"), REFUSED);
});

test("S1: a factor that lands after the promote batch is refused; the redeemed-code passkey enrollment still works (nit 3: the spent code is deleted)", async () => {
  const t = setup();
  const code = newEnrollmentCode();
  t.run('INSERT INTO "account"("id","accountId","providerId","userId","createdAt","updatedAt") VALUES (\'a\',\'https://parent/api/auth#p\',\'nathan\',\'u-plain\',0,0)');
  for (const { sql, params } of ownerPromotionStatements({ userId: "u-plain", email: "u-plain@example.test", seed: "cli:x", codeDigest: await enrollmentCodeDigest(code) })) {
    // Statements touching nathan_operator_owner_claim belong to the bootstrap owner, already bound here.
    if (sql.includes("nathan_operator_owner_claim")) continue;
    t.db.prepare(sql).run(...params);
  }
  // A registration that passed the request gate before the batch inserts its passkey now.
  assert.throws(() => passkey(t, "pk-in-flight", "u-plain"), REFUSED);
  assert.throws(() => totp(t, "tf-in-flight", "u-plain", 1), REFUSED);
  assert.equal(count(t, "passkey", "u-plain") + count(t, "twoFactor", "u-plain"), 0);

  t.run('UPDATE "user" SET role=\'admin\' WHERE id=\'u-plain\'');
  t.session("s-owner", "u-plain");
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-owner"), "code_required");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-plain", "s-owner", code), { ok: true });
  assert.equal(codeRow(t, "u-plain").session_id, "s-owner");
  passkey(t, "pk-owner", "u-plain");
  assert.equal(count(t, "passkey", "u-plain"), 1);
  assert.equal(codeRow(t, "u-plain"), undefined, "the spent code row is deleted with the first factor");
});

test("S1: the redeemed-code authenticator app enrollment works; only its verification spends the code", async () => {
  const t = setup();
  const code = await issue(t, "u-admin");
  t.session("s", "u-admin");
  assert.equal(await firstFactorGate(t.env, "u-admin", "s"), "code_required");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-admin", "s", code), { ok: true });
  totp(t, "tf", "u-admin", 0); // /two-factor/enable
  assert.ok(codeRow(t, "u-admin"), "an unverified app doesn't spend the code");
  assert.equal(await firstFactorGate(t.env, "u-admin", "s"), "granted");
  t.run('UPDATE "twoFactor" SET verified=1 WHERE id=\'tf\''); // /two-factor/verify-totp
  assert.equal(codeRow(t, "u-admin"), undefined);
  assert.equal(await firstFactorGate(t.env, "u-admin", "s"), "none");
});

test("nit 3: once the code is spent, removing the upstream and re-granting doesn't strand the user at code_required", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_oauth_providers(id,client_id,config,secret_fields,updated_by) VALUES ('nathan','child','{}','{\"clientSecret\":\"x\"}','test')");
  const granted = await grantAdmin(t.env, { email: "u-plain@example.test", confirm: "CONFIRM GRANT ADMIN u-plain@example.test" }, "u-admin");
  t.session("s-plain", "u-plain");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-plain", "s-plain", granted.enrollmentCode), { ok: true });
  passkey(t, "pk-plain", "u-plain");
  assert.equal(codeRow(t, "u-plain"), undefined);
  // The upstream goes away; the administrator is revoked and granted again without it, and has no factor.
  t.run("DELETE FROM nathan_oauth_providers WHERE id='nathan'");
  await revokeAdminGrant(t.env, { id: "u-plain", confirm: "CONFIRM REVOKE ADMIN u-plain" }, "u-admin");
  t.run('DELETE FROM "passkey" WHERE "userId"=\'u-plain\'');
  const again = await grantAdmin(t.env, { email: "u-plain@example.test", confirm: "CONFIRM GRANT ADMIN u-plain@example.test" }, "u-admin");
  assert.equal(again.enrollmentCode, undefined);
  t.session("s-plain-2", "u-plain");
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-plain-2"), "none");
});

// A ban that has lapsed but whose flag Better Auth has not cleared yet (banned=1, past banExpires) is
// eligible for a grant. The factor wipe and the stored code must land with that grant, never without it.
test("S1: granting a user whose ban has lapsed still wipes their factors and stores the code it shows", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_oauth_providers(id,client_id,config,secret_fields,updated_by) VALUES ('nathan','child','{}','{\"clientSecret\":\"x\"}','test')");
  passkey(t, "pk-parent", "u-plain"); // A factor enrolled before the grant, e.g. from a parent session.
  t.run('UPDATE "user" SET banned=1, banExpires=? WHERE id=\'u-plain\'', Date.now() - 3_600_000);
  const granted = await grantAdmin(t.env, { email: "u-plain@example.test", confirm: "CONFIRM GRANT ADMIN u-plain@example.test" }, "u-admin");
  assert.ok(granted.enrollmentCode, "the grant shows a code");
  assert.equal(count(t, "passkey", "u-plain"), 0, "the earlier factor was wiped");
  assert.equal(t.db.prepare("SELECT code_digest FROM nathan_enrollment_codes WHERE user_id='u-plain' AND used_at IS NULL").get()?.code_digest,
    await enrollmentCodeDigest(granted.enrollmentCode), "the code shown is the code stored");
  t.session("s-plain", "u-plain");
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-plain"), "code_required");
});

// ---- nit 4: re-granting an active administrator the upstream can reach -----------------------------
test("nit 4: re-granting an active administrator when a code would be due is refused with a clear code; revoke then grant works", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_oauth_providers(id,client_id,config,secret_fields,updated_by) VALUES ('nathan','child','{}','{\"clientSecret\":\"x\"}','test')");
  t.run("INSERT INTO nathan_security_overrides(id,require_recent_admin_passkey,protect_last_passkey,modified_by) VALUES ('primary',1,1,'test') " +
    "ON CONFLICT(id) DO UPDATE SET require_recent_admin_passkey=1, protect_last_passkey=1");
  const input = { email: "u-plain@example.test", confirm: "CONFIRM GRANT ADMIN u-plain@example.test" };
  const first = await grantAdmin(t.env, input, "u-admin");
  t.session("s-plain", "u-plain");
  assert.deepEqual(await redeemEnrollmentCode(t.env, "u-plain", "s-plain", first.enrollmentCode), { ok: true });
  passkey(t, "pk-plain", "u-plain");
  // The last-passkey trigger would abort the wipe with a generic error; the grant refuses plainly first.
  const refusal = await grantAdmin(t.env, input, "u-admin").then(() => null, e => e);
  assert.ok(refusal instanceof AdminGrantRefusal);
  assert.equal(refusal.code, "admin_reenrollment_conflict");
  assert.match(refusal.message, /already an administrator[\s\S]*revoke their grant first/);
  assert.equal(count(t, "passkey", "u-plain"), 1, "nothing changed");
  assert.equal(t.db.prepare("SELECT outcome FROM nathan_security_audit WHERE action='admin_grant' ORDER BY rowid DESC LIMIT 1").get().outcome, "failed");
  // Studio API v1 reports it with its own code.
  const route = adminRoutes.find(r => r.path === "/admins/grant");
  const mapped = route.refusal(refusal);
  assert.deepEqual({ status: mapped.status, code: mapped.code, message: mapped.message }, { status: 409, code: "admin_reenrollment_conflict", message: refusal.message });
  assert.equal(route.refusal(Error("x")).code, "operation_rejected");
  // Revoke, then grant again: the wipe and a new code.
  await revokeAdminGrant(t.env, { id: "u-plain", confirm: "CONFIRM REVOKE ADMIN u-plain" }, "u-admin");
  const regrant = await grantAdmin(t.env, input, "u-admin");
  assert.match(regrant.enrollmentCode, /^[0-9A-Z]{5}(-[0-9A-Z]{5}){4}$/);
  assert.equal(count(t, "passkey", "u-plain"), 0);
});

// ---- S2: `nathan admin promote` -----------------------------------------------------------------
function fakeApi(t, { workers = ["nathan-auth"], secrets = [], secretError = false, listError = false } = {}) {
  return {
    queryDatabase: async (_id, sql, params = []) => t.db.prepare(sql).all(...params),
    workers: async () => { if (listError) throw Error("boom"); return workers.map(id => ({ id })); },
    workerSecretNames: async () => { if (secretError) throw Error("boom"); return secrets; }
  };
}
const NAMES = ["nathan-auth", "nathan"];

test("S2: admin promote binds only an owner the Nathan upstream can't reach", async () => {
  const t = setup();
  await refuseUpstreamReachableOwner(fakeApi(t), "db", NAMES, "u-plain");
  await refuseUpstreamReachableOwner(fakeApi(t, { workers: ["nathan"], secrets: ["GOOGLE_CLIENT_SECRET"] }), "db", NAMES, "u-plain");

  const refused = (pattern) => e => /admin promote refused/.test(e.message) && pattern.test(e.message) && /child promote/.test(e.message);
  await assert.rejects(refuseUpstreamReachableOwner(fakeApi(t, { secrets: ["NATHAN_PROVIDER_NATHAN"] }), "db", NAMES, "u-plain"),
    refused(/Worker secret NATHAN_PROVIDER_NATHAN/));
  await assert.rejects(refuseUpstreamReachableOwner(fakeApi(t, { workers: ["nathan"], secrets: ["NATHAN_PROVIDER_NATHAN"] }), "db", NAMES, "u-plain"),
    refused(/NATHAN_PROVIDER_NATHAN/), "an embedded install's Worker too");
  // Fails closed when the secret inventory can't be read.
  for (const options of [{ workers: [] }, { secretError: true }, { listError: true }])
    await assert.rejects(refuseUpstreamReachableOwner(fakeApi(t, options), "db", NAMES, "u-plain"), /can't read the secret names/);

  t.run("INSERT INTO nathan_oauth_providers(id,client_id,config,secret_fields,updated_by) VALUES ('nathan','child','{}','{\"clientSecret\":\"x\"}','test')");
  await assert.rejects(refuseUpstreamReachableOwner(fakeApi(t), "db", NAMES, "u-plain"), refused(/configured in Identity Studio/));
  t.run("DELETE FROM nathan_oauth_providers");
  t.run('INSERT INTO "account"("id","accountId","providerId","userId","createdAt","updatedAt") VALUES (\'a\',\'https://parent/api/auth#p\',\'nathan\',\'u-plain\',0,0)');
  await assert.rejects(refuseUpstreamReachableOwner(fakeApi(t), "db", NAMES, "u-plain"), refused(/linked to the parent Nathan/));
  await refuseUpstreamReachableOwner(fakeApi(t), "db", NAMES, "u-other");
  // adminCommand runs the check before asking to bind.
  const wizard = readFileSync("scripts/lib/admin-wizard.mjs", "utf8");
  assert.ok(wizard.indexOf("await refuseUpstreamReachableOwner(api, dbId") < wizard.indexOf('yesNo("Bind " + email + " as owner'));
});

// ---- nit 1: the one-time view of an enrollment code -----------------------------------------------
test("nit 1: Studio's one-time view tells the administrator to hand an enrollment code over in person, not to store it", () => {
  const code = renderToStaticMarkup(createElement(SecretOnce, { value: { id: "u", enrollmentCode: "ABCDE-FGHJK-MNPQR-STVWX-YZ012" }, onDone() {} }));
  assert.match(code, /in person, or through a trusted channel/);
  assert.match(code, /expires in 30 minutes/);
  assert.match(code, /I handed it over/);
  assert.doesNotMatch(code, /secrets manager/);
  const secret = renderToStaticMarkup(createElement(SecretOnce, { value: { client_secret: "s3cret" }, onDone() {} }));
  assert.match(secret, /secrets manager/);
  assert.doesNotMatch(secret, /in person/);
});

// ---- Re-review SF-1: an unredeemed code never outlives the grant that issued it --------------------
const UPSTREAM_ROW = "INSERT INTO nathan_oauth_providers(id,client_id,config,secret_fields,updated_by) VALUES ('nathan','child','{}','{\"clientSecret\":\"x\"}','test')";
const grantInput = { email: "u-plain@example.test", confirm: "CONFIRM GRANT ADMIN u-plain@example.test" };
const revokeInput = { id: "u-plain", confirm: "CONFIRM REVOKE ADMIN u-plain" };

test("SF-1 A: grant, don't redeem, revoke, then enroll: the ordinary user adds a passkey and an authenticator app", async () => {
  const t = setup();
  t.run(UPSTREAM_ROW);
  const granted = await grantAdmin(t.env, grantInput, "u-admin");
  assert.ok(granted.enrollmentCode);
  assert.ok(codeRow(t, "u-plain"), "the grant issued a code");
  assert.throws(() => passkey(t, "pk-early", "u-plain"), REFUSED, "while the grant stands, 0041 still refuses");
  await revokeAdminGrant(t.env, revokeInput, "u-admin");
  assert.equal(codeRow(t, "u-plain"), undefined, "the revoke deletes the unredeemed code");
  t.session("s-plain", "u-plain");
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-plain"), "none");
  passkey(t, "pk-plain", "u-plain");
  totp(t, "tf-plain", "u-plain", 0);
  t.run('UPDATE "twoFactor" SET verified=1 WHERE id=\'tf-plain\'');
  assert.equal(count(t, "passkey", "u-plain") + count(t, "twoFactor", "u-plain"), 2);
});

test("SF-1 B: an unredeemed grant, then the upstream is removed and the user re-granted: no code, and the stale row is gone", async () => {
  const t = setup();
  t.run(UPSTREAM_ROW);
  await grantAdmin(t.env, grantInput, "u-admin");
  t.run("DELETE FROM nathan_oauth_providers WHERE id='nathan'");
  // Still an active administrator; without the upstream a grant issues no code and wipes nothing.
  const again = await grantAdmin(t.env, grantInput, "u-admin");
  assert.equal(again.enrollmentCode, undefined);
  assert.equal(codeRow(t, "u-plain"), undefined);
  t.session("s-plain", "u-plain");
  assert.equal(await firstFactorGate(t.env, "u-plain", "s-plain"), "none");
  passkey(t, "pk-plain", "u-plain");
  assert.equal(count(t, "passkey", "u-plain"), 1);
});

test("SF-1 B: a code row left over from before this fix is cleared by a grant that issues no code", async () => {
  const t = setup();
  await issue(t, "u-plain"); // stale, never redeemed; the user is an ordinary user
  const granted = await grantAdmin(t.env, grantInput, "u-admin");
  assert.equal(granted.enrollmentCode, undefined);
  assert.equal(codeRow(t, "u-plain"), undefined);
  assert.equal(await firstFactorGate(t.env, "u-plain", "s"), "none");
  passkey(t, "pk-plain", "u-plain");
  // A grant that fails eligibility leaves another user's code alone.
  await issue(t, "u-other");
  t.run('UPDATE "user" SET banned=1 WHERE id=\'u-other\'');
  await assert.rejects(grantAdmin(t.env, { email: "u-other@example.test", confirm: "CONFIRM GRANT ADMIN u-other@example.test" }, "u-admin"));
  assert.ok(codeRow(t, "u-other"));
});

test("PR #60 review: a grant the policy refuses leaves a stale code row in place", async () => {
  const t = setup();
  Object.assign(t.env, { NATHAN_SECURITY_PROFILE: "standard", NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp" });
  t.run("INSERT INTO nathan_security_overrides(id,require_recent_admin_passkey,protect_last_passkey,modified_by) VALUES ('primary',1,0,'test') " +
    "ON CONFLICT(id) DO UPDATE SET require_recent_admin_passkey=1");
  await issue(t, "u-plain"); // stale, unredeemed; u-plain has no passkey, so the policy refuses the grant
  await assert.rejects(grantAdmin(t.env, grantInput, "u-admin"), /required passkey enrollment/);
  assert.ok(codeRow(t, "u-plain"), "the refused grant didn't delete the code");
});

test("SF-1: a 0041 abort through Better Auth's D1 binding is a 403 ENROLLMENT_CODE_REQUIRED; other errors pass through", async () => {
  const t = setup();
  const db = enrollmentGuardedD1(t.env.DB);
  await issue(t, "u-plain");
  const refusal = e => e?.status === "FORBIDDEN" && e?.statusCode === 403 && e?.body?.code === "ENROLLMENT_CODE_REQUIRED" &&
    e?.body?.message === ENROLLMENT_CODE_REQUIRED_MESSAGE;
  const insertPasskey = id => db.prepare('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,\'k\',?,?,0,\'singleDevice\',0)')
    .bind(id, "u-plain", "cred-" + id);
  for (const method of ["run", "all", "first"]) await assert.rejects(insertPasskey("pk-" + method)[method](), refusal, method);
  await assert.rejects(db.batch([insertPasskey("pk-batch")]), refusal);
  await assert.rejects(db.prepare('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (?,\'s\',\'[]\',?,0)').bind("tf", "u-plain").run(), refusal);
  await assert.rejects(db.prepare("SELECT * FROM no_such_table").all(), e => !refusal(e) && /no such table/.test(e.message));
  // Ordinary reads and writes, single and batched, work through the wrapper.
  assert.equal((await db.prepare("SELECT count(*) AS n FROM passkey WHERE userId=?").bind("u-plain").first()).n, 0);
  await db.batch([db.prepare('UPDATE "user" SET name=? WHERE id=?').bind("Other", "u-other")]);
  assert.equal((await db.prepare("SELECT name FROM user WHERE id='u-other'").first()).name, "Other");
  for (const key of ["batch", "exec", "prepare"]) assert.equal(key in db, key in t.env.DB, "Better Auth detects D1 by these: " + key);
  // Only 0041's exact abort is translated: another error that mentions the code passes through.
  t.run("CREATE TABLE probe(x)");
  t.run("CREATE TRIGGER probe_abort BEFORE INSERT ON probe BEGIN SELECT RAISE(ABORT, 'ENROLLMENT_CODE_REQUIRED is mentioned here'); END");
  await assert.rejects(db.prepare("INSERT INTO probe(x) VALUES (1)").run(),
    e => !refusal(e) && /mentioned here/.test(e.message));
});
