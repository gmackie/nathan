import "./fixtures/ts-modules.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { decideAdmission } from "../src/auth/admission-policy.mjs";
import { directoryQueries, directoryView } from "../src/shared/rbac-store.mjs";

const { admitJustInTime } = await import("../src/auth/scim/lifecycle.ts");
const { resolveAccess } = await import("../src/auth/rbac.ts");
const { acceptVerifiedInvitations } = await import("../src/auth/app-claims.ts");
const { applyAdmissionOperation } = await import("../src/auth/admission.ts");
const { admissionInput } = await import("../src/auth/studio-api/schemas.ts");

function setup() {
  const db = migratedDatabase();
  const env = { DB: d1(db), NATHAN_BOOTSTRAP_REQUIRED: "true" };
  db.exec(`
    INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES
      ('wiki','wiki.example.test',1,'any_signed_in'),('other','other.example.test',1,'any_signed_in');
    INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES ('reader','Reader','reader@example.test',0,0,0);
    INSERT INTO nathan_admission_settings(id,mode,updated_by) VALUES ('primary','self-service','admin');`);

  const read = queries => queries.map(({ sql, params }) => db.prepare(sql).all(...params));

  const allowed = async (app = "wiki") => {
    const direct = await resolveAccess(env, app, "reader");
    const directory = directoryView({ issuer: "https://id.example.test", observedAt: "now", results: read(directoryQueries("reader")) });
    assert.equal(direct.allowed, directory.applications[app]?.allowed ?? false);

    return direct.allowed;
  };

  const change = body => applyAdmissionOperation(env, admissionInput.parse(body), "admin");

  const policy = (mode, domains = []) => change({ op: "app-policy", app: "wiki", mode, domains,
    confirm: ["CONFIRM APP ADMISSION wiki", mode, ...domains].join(" ") });

  const enroll = () => db.exec("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('key','key','reader','cred',0,'singleDevice',0)");
  const verify = () => db.exec("UPDATE user SET emailVerified=1 WHERE id='reader'");

  return { db, env, allowed, change, policy, enroll, verify };
}

test("an explicit open policy checks both issuer factors on every access, without creating grants", async () => {
  const { db, allowed, policy, enroll, verify } = setup();
  assert.equal(await allowed(), true);
  await policy("open");
  assert.equal(await allowed(), false);
  assert.equal(await allowed("other"), true);
  enroll();
  assert.equal(await allowed(), false);
  verify();
  assert.equal(await allowed(), true);
  db.exec("DELETE FROM passkey");
  assert.equal(await allowed(), false);
  enroll();
  db.exec("UPDATE nathan_applications SET access_mode='approved' WHERE id='wiki'");
  assert.equal(await allowed(), false);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_rbac_grants").get().n, 0);
});

test("approved domains are exact, apply to a pinned sign-up, and never loosen the issuer policy", async () => {
  const { env, db, allowed, policy, enroll, verify, change } = setup();
  await assert.rejects(change({ op: "app-policy", app: "wiki", mode: "open", domains: [], confirm: "CONFIRM ADMISSION open" }));
  await assert.rejects(policy("approved-domains", ["*.example.test"]));
  await policy("approved-domains", ["example.test"]);
  enroll();
  verify();
  assert.equal(await allowed(), true);
  db.exec("UPDATE user SET email='reader@sub.example.test'");
  assert.equal(await allowed(), false);
  const signup = email => decideAdmission(env.DB, { ...env, NATHAN_APP_ID: "wiki" }, { email, emailVerified: true, method: "social:id-token" });
  assert.equal((await signup("new@EXAMPLE.test")).admitted, true);
  assert.equal((await signup("new@sub.example.test")).admitted, false);
  const jit = await admitJustInTime({ ...env, NATHAN_APP_ID: "wiki" }, { jit: true, id: "scim" }, "new@sub.example.test", "reader");
  assert.equal(jit.admitted, false);
  db.exec("UPDATE nathan_admission_settings SET mode='invitation-only'");
  assert.equal((await signup("new@example.test")).admitted, false);
});

test("app invites bind one verified account and cannot be reused across apps or after revocation", async () => {
  const { db, allowed, policy, enroll, verify, change } = setup();
  await policy("invite");
  await change({ op: "app-policy", app: "other", mode: "invite", domains: [], confirm: "CONFIRM APP ADMISSION other invite" });

  const invitation = await change({ op: "app-invite", app: "wiki", email: "reader@example.test", days: 7,
    confirm: "CONFIRM APP INVITE wiki reader@example.test 7" });

  verify();
  assert.equal(await allowed(), false);
  enroll();
  assert.equal(await allowed(), true);
  assert.equal(await allowed("other"), false);
  db.exec("UPDATE nathan_app_invitations SET expires_at=unixepoch()-1");
  assert.equal(await allowed(), true, "acceptance survives the invitation deadline");
  await change({ op: "app-revoke", app: "wiki", id: invitation.id, confirm: "CONFIRM APP REVOKE wiki " + invitation.id });
  assert.equal(await allowed(), false);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action LIKE 'app_admission_%' AND outcome='succeeded'").get().n, 4);
});

test("a tenant invitation checks the invited user against both app admission and active provisioning", async () => {
  const { db, env, allowed, policy, enroll, verify } = setup();
  db.exec(`
    INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order)
      VALUES ('wiki','kanbanger','workspaces','instance_admin','["owner","admin","member","guest"]');
    INSERT INTO nathan_rbac_roles(app_id,key,scope) VALUES ('wiki','guest','tenant');
    INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('wiki','acme','Acme','admin');
    INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,created_by)
      VALUES ('wiki','acme','reader@example.test','guest',unixepoch()+600,'admin');`);
  await policy("open");
  verify();

  const accept = async () => {
    await acceptVerifiedInvitations(env, "wiki", "reader");

    return db.prepare("SELECT count(*) AS n FROM nathan_rbac_tenant_grants WHERE app_id='wiki' AND principal_id='reader'").get().n;
  };

  assert.equal(await accept(), 0, "the invitation waits for the user's passkey");
  enroll();
  db.exec(`INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email,desired_roles)
    VALUES ('wiki','key','sub','reader','reader@example.test','[]')`);
  assert.equal(await allowed(), false);
  assert.equal(await accept(), 0, "a suspended user cannot accept a workspace invitation");
  db.exec("DELETE FROM nathan_app_provisions WHERE user_id='reader'");
  assert.equal(await allowed(), true);
  assert.equal(await accept(), 1);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_app_tenant_invitations").get().n, 0);
});

test("an explicit administrator action can raise an application's role classification", async () => {
  const { db, change } = setup();
  db.exec("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('wiki','staff'),('other','staff')");
  const input = { op: "app-restrict-role", app: "wiki", role: "staff" };
  await assert.rejects(change({ ...input, confirm: "CONFIRM RESTRICT ROLE other staff" }));
  await change({ ...input, confirm: "CONFIRM RESTRICT ROLE wiki staff" });
  assert.equal(db.prepare("SELECT privileged FROM nathan_rbac_roles WHERE app_id='wiki'").get().privileged, 1);
  assert.equal(db.prepare("SELECT privileged FROM nathan_rbac_roles WHERE app_id='other'").get().privileged, 0);
});
