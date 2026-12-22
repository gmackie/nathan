import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { softwarePasskey } from "./runtime/passkey-authenticator.mjs";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { managementEmail } = await import("../src/auth/env.ts");
const { requestProvisionApproval, handleProvisionApproval } = await import("../src/auth/provision-approval.tsx");
const origin = "https://id.example.test";
const request = { app: "school", hostname: "school.example.test", key: "local", sub: "reader", revision: 1, roles: '["member","platform_admin"]' };

async function setup(count = 1) {
  const db = migratedDatabase();
  const run = (sql, ...args) => db.prepare(sql).run(...args);

  const env = {
    DB: d1(db), NATHAN_ISSUER: origin, NATHAN_APP_ID: "school", NATHAN_APP_ORIGIN: "https://school.example.test",
    NATHAN_ACCESS_TEAM_DOMAIN: "operators.cloudflareaccess.com", NATHAN_ACCESS_AUD: "a".repeat(64), NATHAN_CONFIG_KEY: "x".repeat(43),
    NATHAN_INSTALL_ACTIVE: "true", NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_STEPUP_REQUIRED: "true",
    NATHAN_SECURITY_PROFILE: "standard", BETTER_AUTH_SECRET: "unused-in-production-fixture-only"
  };

  db.exec(`
    INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('school','school.example.test',1);
    INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('school','platform_admin'),('school','member');
    INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES ('reader','Reader','reader@example.test',1,0,0);
    INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email)
      VALUES ('school','local','hash','reader','reader@example.test');`);

  const operators = Array.from({ length: count }, (_, index) => {
    const device = softwarePasskey();
    const id = "admin-" + index;
    const email = id + "@example.test";
    run("INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,role,twoFactorEnabled) VALUES (?,?,?,1,0,0,'admin',1)", id,id,email);
    run("INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled) VALUES (?,?,'test',1)", id,email);
    run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES (?,?,?,?,0,'singleDevice',0)", id,device.publicKey,id,device.credentialId);
    run("INSERT INTO twoFactor(id,secret,backupCodes,userId,verified) VALUES (?,'x','x',?,1)", id,id);
    run("INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?,unixepoch()+3600,0,0)", id,id,id);
    run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')", id,id);
    const user = { id, email, emailVerified: true, role: "admin" };
    const auth = { api: { getSession: async () => ({ user, session: { id } }) } };

    return { id, email, device, auth };
  });

  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf',?,?,'complete')",
    operators[0].email, operators[0].id);
  const queue = () => requestProvisionApproval(env, request);
  const { approvalUrl } = await queue();

  const visit = (index, data, from = origin, url = approvalUrl) => {
    const { email, auth } = operators[index];
    const req = data ? new Request(url, { method: "POST", body: new URLSearchParams(data), headers: { Origin: from } }) : new Request(url);

    return handleProvisionApproval(req, { ...env, [managementEmail]: email }, auth);
  };

  const sign = async (index, decision = "approve") => {
    const { id, device } = operators[index];
    const page = await visit(index);
    const html = await page.text();
    assert.equal(page.status, 200, html.slice(-700));
    assert.match(html, /platform_admin/);
    const challenge = new RegExp('data-' + decision + '="([^"]+)"').exec(html)[1];

    return { csrf: /name="csrf" value="([^"]+)"/.exec(html)[1], issued: /name="issued" value="([^"]+)"/.exec(html)[1],
      decision, assertion: JSON.stringify(device.assert(challenge, origin, "id.example.test", id)) };
  };

  const revision = () => db.prepare("SELECT grant_revision AS n FROM nathan_app_provisions").get().n;

  return { db, run, queue, revision, sign, visit, approvalUrl };
}

test("a fresh passkey binds the exact requested grants, origin, user and choice, once", async () => {
  const { db, queue, revision, sign, visit, approvalUrl } = await setup();
  assert.equal((await queue()).approvalUrl, approvalUrl);
  assert.equal(revision(), 0);
  const signed = await sign(0);
  assert.equal((await visit(0, signed, "https://other.test")).status, 403);
  assert.equal((await visit(0, { ...signed, csrf: "wrong" })).status, 403);
  assert.equal((await visit(0, { ...signed, decision: "deny" })).status, 403);
  const results = await Promise.all([visit(0,signed), visit(0,signed)]);
  assert.deepEqual(results.map(r => r.status).sort(), [200,410]);
  assert.equal(revision(), 1);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_grants WHERE role_key='platform_admin'").get().n,1);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='app_grants_decision' AND outcome='approved'").get().n,1);
});

test("two eligible administrators require two distinct live votes, never two taps by one person", async () => {
  const { revision, sign, visit } = await setup(2);
  const first = await sign(0);
  assert.equal((await visit(0, first)).status, 202);
  assert.equal((await visit(0, first)).status, 410);
  assert.equal(revision(), 0);
  assert.equal((await visit(1, await sign(1))).status, 200);
  assert.equal(revision(), 1);
});

test("denial, expiry, privilege drift and a concurrent source revision all prevent execution", async () => {
  const denied = await setup();
  const vote = await denied.sign(0,"deny");
  assert.equal((await denied.visit(0, vote)).status, 200);
  assert.equal((await denied.visit(0, vote)).status, 410);
  assert.equal(denied.revision(), 0);

  for (const drift of [
    "UPDATE nathan_provision_requests SET expires_at=unixepoch()",
    "UPDATE nathan_rbac_roles SET privileged=1 WHERE key='member'",
    "UPDATE nathan_app_provisions SET grant_revision=2,desired_roles='[]'",
    "UPDATE user SET banned=1 WHERE id='reader'"
  ]) {
    const { db, run, visit, sign } = await setup();
    const assertion = await sign(0);
    run(drift);
    assert.equal((await visit(0, assertion)).status, 410, drift);
    assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_grants WHERE role_key='platform_admin'").get().n, 0);
  }
});

test("a removed first approver invalidates a second vote and does not reduce quorum", async () => {
  const { run, sign, visit, revision } = await setup(2);
  assert.equal((await visit(0, await sign(0))).status, 202);
  const second = await sign(1);
  run("DELETE FROM passkey WHERE userId='admin-0'");
  assert.equal((await visit(1, second)).status, 410);
  assert.equal(revision(), 0);
});

test("the final vote rolls back with the grants and audit on a failed source write", async () => {
  const { db, run, sign, visit, revision } = await setup();
  const proof = await sign(0);
  run("CREATE TRIGGER block_grants BEFORE UPDATE OF grant_revision ON nathan_app_provisions BEGIN SELECT RAISE(IGNORE); END");
  await assert.rejects(visit(0, proof), /provision revision changed/);
  assert.equal(revision(), 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_provision_votes").get().n, 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='app_grants_decision'").get().n, 0);
});
