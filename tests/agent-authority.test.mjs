import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { appOwnerAssertion, eligibleApprovers, ownedApp } = await import("../src/auth/agents/authority.ts");
const step = (tool, args) => ({ tool, arguments: args, tier: "high" });
const enable = step("nathan_app_set_enabled", { id: "wiki", enabled: true });
const role = (name, app = "wiki") => step("nathan_role_grant", { app, role: name, principalType: "user", email: "reader@example.test" });
const revoke = (grantId, app = "wiki") => step("nathan_role_revoke", { app, grantId });
const registration = { app: "wiki", stage: "production", purpose: "sign-in", redirectUris: ["https://wiki.example.test/callback"] };

function fixture(restricted = false) {
  const db = migratedDatabase();
  db.exec(`
    INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('wiki','wiki.example.test',0),('other','other.example.test',1);
    INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES
      ('admin','Admin','admin@example.test',1,0,0,'admin'),('author','Owner','owner@example.test',1,0,0,'user'),
      ('reader','Reader','reader@example.test',1,0,0,'user'),('other','Other','other@example.test',1,0,0,'user');
    INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled) VALUES ('admin','admin@example.test','bootstrap',1);
    INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp)
      SELECT id,id,id,id,0,'singleDevice',0 FROM user;
    INSERT INTO nathan_rbac_roles(app_id,key,privileged) VALUES
      ('wiki','owner',0),('wiki','member',0),('wiki','staff',1),('wiki','platform_admin',0),('other','owner',0),('other','member',0);
    INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES
      ('first','wiki','owner','user','author','test'),('second','other','owner','user','other','test'),
      ('third','wiki','member','user','reader','test'),('privileged','wiki','staff','user','reader','test');
  `);

  if (!restricted) db.exec("DELETE FROM nathan_rbac_roles WHERE app_id='wiki' AND key IN ('platform_admin','staff')");
  const env = { DB: d1(db), NATHAN_ISSUER: "https://id.example.test" };

  const authorized = () => {
    const { sql, params } = appOwnerAssertion("author", "wiki");

    return db.prepare("SELECT " + sql + " AS authorized").get(...params).authorized === 1;
  };

  return { env, db, authorized };
}

test("only direct, active, verified app owners can approve ordinary changes to a single app", async () => {
  const { env, db, authorized } = fixture();
  assert.equal(await ownedApp(env, [enable, role("member"), revoke("third")]), "wiki");
  assert.deepEqual(await eligibleApprovers(env, [enable]), { adminIds: ["admin"], eligibleApproverIds: ["admin", "author"] });
  assert.equal(authorized(), true);
  db.exec("UPDATE user SET banned=1 WHERE id='author'");
  assert.equal(authorized(), false);
  db.exec("UPDATE user SET banned=0,emailVerified=0 WHERE id='author'");
  assert.equal(authorized(), false);
  db.exec("UPDATE user SET emailVerified=1 WHERE id='author'");
  assert.equal(authorized(), true);
  db.exec("DELETE FROM passkey WHERE userId='author'");
  assert.equal(authorized(), false);
  db.exec("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('author','x','author','k',0,'singleDevice',0)");
  assert.equal(authorized(), true);
  db.exec("DELETE FROM nathan_rbac_grants WHERE id='first'");
  assert.equal(authorized(), false);
  assert.deepEqual((await eligibleApprovers(env,[enable])).eligibleApproverIds, ["admin"]);
});

test("a mixed or privileged plan never borrows app ownership, including revocation by foreign grant id", async () => {
  const { env } = fixture(true);
  assert.equal(await ownedApp(env, [enable]), null, "enabling a privileged app requires an administrator");

  for (const plan of [[], [role("member"),role("member","other")], [role("staff")], [role("owner")], [role("platform_admin")],
    [revoke("privileged")], [revoke("first")], [revoke("third","other")], [revoke("missing")], [{ ...role("member"), tier: "critical" }],
    [step("nathan_app_register", { id: "wiki" })], [step("nathan_directory_client_create", { app: "wiki" })],
    [step("nathan_admin_grant", { app: "wiki" })], [step("unknown_tool", { app: "wiki" })]]) {
    assert.equal(await ownedApp(env, plan), null, JSON.stringify(plan));
  }
});

test("the claim profile's administrator role requires quorum and tenant roles cannot be granted app-wide", async () => {
  const { env, db } = fixture();
  const { effectiveTier, stepRefusal } = await import("../src/auth/agents/plan-steps.ts");
  db.exec(`
    INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order)
      VALUES ('wiki','kanbanger','workspaces','instance_admin','[]');
    INSERT INTO nathan_rbac_roles(app_id,key,scope) VALUES ('wiki','instance_admin','app'),('wiki','viewer','tenant');`);
  const grant = role("instance_admin");
  assert.equal(await effectiveTier(env, grant.tool, grant.arguments), "critical");
  assert.match(await stepRefusal(env, grant.tool, grant.arguments), /critical/);
  assert.equal(await stepRefusal({ ...env, NATHAN_PLAN_PROVIDER: "openapproval" }, grant.tool, grant.arguments), null);
  assert.equal(await ownedApp(env, [grant]), null);
  assert.equal(await ownedApp(env, [enable]), null);
  assert.equal(await ownedApp(env, [role("member")]), "wiki");
  assert.equal(await ownedApp(env, [role("viewer")]), null);
  assert.match(await stepRefusal(env, grant.tool, role("viewer").arguments), /tenant/i);
});

test("creating a client requires an administrator even in a plan of ordinary owner changes", async () => {
  const { env, db } = fixture();
  const create = step("nathan_client_register", registration);
  const admins = { adminIds: ["admin"], eligibleApproverIds: ["admin"] };
  assert.deepEqual(await eligibleApprovers(env, [create]), admins);
  assert.deepEqual(await eligibleApprovers(env, [role("member"), create, enable]), admins);
  db.exec("INSERT INTO nathan_mcp_client_registrations(registration_key,purpose,claim_token,requested_by) VALUES ('wiki/production','sign-in','held','test')");
  assert.deepEqual(await eligibleApprovers(env, [create]), admins, "an unlinked claim still requires creation");
});

test("only same-host sign-in clients with an authoritative registration qualify for owner control", async () => {
  const { env, db } = fixture();
  const register = args => ownedApp(env, [step("nathan_client_register", { ...registration, ...args })]);
  const change = args => ownedApp(env, [step("nathan_client_update_redirects", { clientId: "web", redirectUris: registration.redirectUris, ...args })]);
  assert.equal(await register({ purpose: "admin-mcp" }), null);
  assert.equal(await register({ redirectUris: ["https://wiki.example.test.other/callback"] }), null);
  db.exec(`
    INSERT INTO oauthClient(id,clientId,redirectUris,grantTypes,scopes,requirePKCE)
      VALUES ('id','web','["https://wiki.example.test/callback"]','["authorization_code"]','["openid"]',1);
    INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES ('web','wiki','test');`);
  assert.equal(await change({}), null, "a display link is not an authorization binding");
  db.exec("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,purpose,claim_token,requested_by) VALUES ('wiki/production','web','sign-in','token','test')");
  assert.equal(await register({}), "wiki", "an idempotent retry uses the linked sign-in client");
  assert.equal(await ownedApp(env, [enable, step("nathan_client_set_disabled", { clientId: "web", disabled: true })]), "wiki");
  assert.equal(await change({}), "wiki");
  const { stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
  const fingerprint = () => stepFingerprint(env, "nathan_client_set_disabled", { clientId: "web", disabled: false });
  const before = await fingerprint();
  db.exec(`
    INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order)
      VALUES ('other','kanbanger','workspaces','instance_admin','[]');
    INSERT INTO nathan_client_apps(client_id,app_id,kind,bound_by) VALUES ('web','other','oidc','admin');`);
  assert.notEqual(await fingerprint(), before, "a tenant binding changes the reviewed client");
  assert.equal(await change({}), null, "a registration cannot confer control over a different app's bound client");
  db.exec("DELETE FROM nathan_client_apps WHERE client_id='web'");
  assert.equal(await change({ redirectUris: ["https://other.example.test/callback"] }), null);
  db.exec("UPDATE nathan_mcp_client_registrations SET purpose='admin-mcp'");
  assert.equal(await change({}), null);
  db.exec("UPDATE nathan_mcp_client_registrations SET purpose='sign-in'; UPDATE oauthClient SET scopes='[\"openid\",\"admin\"]'");
  assert.equal(await change({}), null);
});
