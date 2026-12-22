/**
 * NATH-18 (c): the change-feed triggers for bans (migration 0011) and Nathan's SCIM ban-change trigger
 * (0016) exist in D1, and the ban/unban feed rows are written for the SQL Better Auth itself runs:
 * - Better Auth's admin banUser/unbanUser API. The identity Worker blocks the raw /api/auth/admin/*
 *   routes (management boundary), so the same Better Auth 1.7.14 admin plugin runs here, server-side
 *   in Node, against the identity Worker's own D1 database;
 * - an expired ban lifted by Better Auth at the next sign-in, through the real identity Worker.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { betterAuth } from "better-auth";
import { admin } from "better-auth/plugins";
import { hashPassword } from "better-auth/crypto";
import { BAN_HOUR, authWorker, randomKey, insertSession, cookiesOf, lapseBan } from "./helpers.mjs";

const HOST = "login.example.test", ORIGIN = "https://" + HOST;
const SECRET = randomKey() + randomKey();
const PASSWORD = "correct horse battery staple 77";

let mf, db, nodeAuth, adminCookie;
before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET, ENABLE_PASSWORD: "true" });
  db = await mf.getD1Database("DB");
  const now = new Date().toISOString();
  const sql = (statement, ...params) => db.prepare(statement).bind(...params).run();
  await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'u-op\',\'op\',\'op@example.test\',1,?,?,\'admin\')', now, now);
  await sql('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'u-ban\',\'ban\',\'ban@example.test\',1,?,?,\'user\')', now, now);
  await sql('INSERT INTO "account"("id","accountId","providerId","userId","password","createdAt","updatedAt") VALUES (\'acc-ban\',\'u-ban\',\'credential\',\'u-ban\',?,?,?)',
    await hashPassword(PASSWORD), now, now);
  adminCookie = (await insertSession(db, SECRET, "u-op")).cookie;
  // Better Auth's own admin plugin, configured like the identity Worker (src/auth/instance.ts), on the same D1.
  const d1 = { prepare: q => db.prepare(q), batch: s => db.batch(s), exec: q => db.exec(q), dump: () => db.dump() };
  nodeAuth = betterAuth({
    database: d1, baseURL: ORIGIN, basePath: "/api/auth", secret: SECRET,
    emailAndPassword: { enabled: true, requireEmailVerification: true },
    advanced: { cookiePrefix: "nathan", useSecureCookies: true, database: { joins: false } },
    plugins: [admin()]
  });
});
after(() => mf?.dispose());

const feed = async userId => (await db.prepare("SELECT kind, actor FROM nathan_rbac_changes WHERE principal_id=? ORDER BY seq").bind(userId).all()).results;
const banOf = userId => db.prepare('SELECT "banned" AS banned, "banReason" AS reason, "banExpires" AS expires FROM "user" WHERE "id"=?').bind(userId).first();
let client = 0;
const signIn = () => mf.dispatchFetch(ORIGIN + "/api/auth/sign-in/email", {
  method: "POST", headers: { "Content-Type": "application/json", Origin: ORIGIN, "cf-connecting-ip": "192.0.2." + (++client) },
  body: JSON.stringify({ email: "ban@example.test", password: PASSWORD })
});
const asAdmin = () => new Headers({ Cookie: adminCookie });

test("D1 has the complete Nathan trigger inventory", async () => {
  const triggers = (await db.prepare("SELECT name, tbl_name AS tbl FROM sqlite_master WHERE type='trigger' ORDER BY name").all()).results;
  assert.deepEqual(triggers.filter(t => t.name.startsWith("nathan_")).map(t => t.name + " ON " + t.tbl),
    [
      "nathan_agent_activation_generation ON nathan_agents",
      "nathan_agent_cutoff ON nathan_agents",
      "nathan_agent_handoff_revoked ON oauthClient",
      "nathan_agent_initial_grant_approval ON nathan_agent_approvals",
      "nathan_agent_initial_grant_decision ON nathan_agent_decisions",
      "nathan_app_accept_on_passkey ON passkey",
      "nathan_app_accept_on_verification ON user",
      "nathan_app_grant_scope_insert ON nathan_rbac_grants",
      "nathan_app_grant_scope_update ON nathan_rbac_grants",
      "nathan_app_membership_changes ON nathan_app_provisions",
      "nathan_app_revision_admin_grant_delete ON nathan_admin_grants",
      "nathan_app_revision_admin_grant_insert ON nathan_admin_grants",
      "nathan_app_revision_admin_grant_update ON nathan_admin_grants",
      "nathan_app_revision_admission_delete ON nathan_invitations",
      "nathan_app_revision_admission_insert ON nathan_invitations",
      "nathan_app_revision_admission_mode_delete ON nathan_admission_settings",
      "nathan_app_revision_admission_mode_insert ON nathan_admission_settings",
      "nathan_app_revision_admission_mode_update ON nathan_admission_settings",
      "nathan_app_revision_admission_update ON nathan_invitations",
      "nathan_app_revision_app_admission_delete ON nathan_app_admission",
      "nathan_app_revision_app_admission_insert ON nathan_app_admission",
      "nathan_app_revision_app_admission_update ON nathan_app_admission",
      "nathan_app_revision_app_delete ON nathan_applications",
      "nathan_app_revision_app_invitation_delete ON nathan_app_invitations",
      "nathan_app_revision_app_invitation_insert ON nathan_app_invitations",
      "nathan_app_revision_app_invitation_update ON nathan_app_invitations",
      "nathan_app_revision_app_update ON nathan_applications",
      "nathan_app_revision_assurance_delete ON nathan_admin_assurance",
      "nathan_app_revision_assurance_insert ON nathan_admin_assurance",
      "nathan_app_revision_assurance_update ON nathan_admin_assurance",
      "nathan_app_revision_binding_delete ON nathan_client_apps",
      "nathan_app_revision_binding_insert ON nathan_client_apps",
      "nathan_app_revision_binding_update ON nathan_client_apps",
      "nathan_app_revision_bootstrap_delete ON nathan_bootstrap_status",
      "nathan_app_revision_bootstrap_insert ON nathan_bootstrap_status",
      "nathan_app_revision_bootstrap_update ON nathan_bootstrap_status",
      "nathan_app_revision_client_delete ON oauthClient",
      "nathan_app_revision_client_resource_delete ON oauthClientResource",
      "nathan_app_revision_client_resource_insert ON oauthClientResource",
      "nathan_app_revision_client_resource_update ON oauthClientResource",
      "nathan_app_revision_client_update ON oauthClient",
      "nathan_app_revision_grants_delete ON nathan_rbac_grants",
      "nathan_app_revision_grants_insert ON nathan_rbac_grants",
      "nathan_app_revision_grants_update ON nathan_rbac_grants",
      "nathan_app_revision_groups_delete ON nathan_group_members",
      "nathan_app_revision_groups_insert ON nathan_group_members",
      "nathan_app_revision_groups_update ON nathan_group_members",
      "nathan_app_revision_invitation_delete ON nathan_app_tenant_invitations",
      "nathan_app_revision_invitation_insert ON nathan_app_tenant_invitations",
      "nathan_app_revision_invitation_update ON nathan_app_tenant_invitations",
      "nathan_app_revision_passkey_delete ON passkey",
      "nathan_app_revision_passkey_insert ON passkey",
      "nathan_app_revision_passkey_update ON passkey",
      "nathan_app_revision_profile_delete ON nathan_app_claim_profiles",
      "nathan_app_revision_profile_insert ON nathan_app_claim_profiles",
      "nathan_app_revision_profile_update ON nathan_app_claim_profiles",
      "nathan_app_revision_provision_delete ON nathan_app_provisions",
      "nathan_app_revision_provision_insert ON nathan_app_provisions",
      "nathan_app_revision_provision_update ON nathan_app_provisions",
      "nathan_app_revision_resource_delete ON oauthResource",
      "nathan_app_revision_resource_update ON oauthResource",
      "nathan_app_revision_role_permission_delete ON nathan_rbac_role_permissions",
      "nathan_app_revision_role_permission_insert ON nathan_rbac_role_permissions",
      "nathan_app_revision_role_permission_update ON nathan_rbac_role_permissions",
      "nathan_app_revision_roles_delete ON nathan_rbac_roles",
      "nathan_app_revision_roles_insert ON nathan_rbac_roles",
      "nathan_app_revision_roles_update ON nathan_rbac_roles",
      "nathan_app_revision_scim_user_delete ON nathan_scim_users",
      "nathan_app_revision_scim_user_insert ON nathan_scim_users",
      "nathan_app_revision_scim_user_update ON nathan_scim_users",
      "nathan_app_revision_session_delete ON session",
      "nathan_app_revision_session_update ON session",
      "nathan_app_revision_tenant_delete ON nathan_app_tenants",
      "nathan_app_revision_tenant_grant_delete ON nathan_rbac_tenant_grants",
      "nathan_app_revision_tenant_grant_insert ON nathan_rbac_tenant_grants",
      "nathan_app_revision_tenant_grant_update ON nathan_rbac_tenant_grants",
      "nathan_app_revision_tenant_insert ON nathan_app_tenants",
      "nathan_app_revision_tenant_update ON nathan_app_tenants",
      "nathan_app_revision_upstream_user ON nathan_upstream_users",
      "nathan_app_revision_user_delete ON user",
      "nathan_app_revision_user_insert ON user",
      "nathan_app_revision_user_update ON user",
      "nathan_apply_provision_decision ON nathan_provision_requests",
      "nathan_capture_ending_session ON session",
      "nathan_claim_email_invitation ON user",
      "nathan_claim_owner ON nathan_operator_owner_claim",
      "nathan_cli_owner_initialized ON nathan_bootstrap_status",
      "nathan_client_starts_disabled ON oauthClient",
      "nathan_disabled_mcp_requires_unused_audience ON nathan_mcp_resources",
      "nathan_email_delivery_before_insert ON nathan_email_sign_ins",
      "nathan_enrollment_code_guard_passkey ON passkey",
      "nathan_enrollment_code_guard_passkey_move ON passkey",
      "nathan_enrollment_code_guard_totp ON twoFactor",
      "nathan_enrollment_code_guard_totp_verify ON twoFactor",
      "nathan_enrollment_code_spent_passkey ON passkey",
      "nathan_enrollment_code_spent_totp ON twoFactor",
      "nathan_enrollment_code_spent_totp_verify ON twoFactor",
      "nathan_erase_app_credentials ON user",
      "nathan_fleet_owner_armed ON nathan_fleet_owner_start",
      "nathan_group_approval_member_delete ON nathan_group_members",
      "nathan_group_approval_member_insert ON nathan_group_members",
      "nathan_group_approval_member_update ON nathan_group_members",
      "nathan_group_approval_owner_delete ON nathan_group_owners",
      "nathan_group_approval_owner_insert ON nathan_group_owners",
      "nathan_group_approval_owner_update ON nathan_group_owners",
      "nathan_group_dirty_profile_delete ON nathan_user_profiles",
      "nathan_group_dirty_profile_insert ON nathan_user_profiles",
      "nathan_group_dirty_profile_update ON nathan_user_profiles",
      "nathan_group_dirty_user_ban ON user",
      "nathan_invalidate_changed_totp ON twoFactor",
      "nathan_keep_required_admin_passkey ON passkey",
      "nathan_limit_app_tenants ON nathan_app_tenants",
      "nathan_mcp_client_approval_void_delete ON nathan_mcp_clients",
      "nathan_mcp_client_approval_void_update ON nathan_mcp_clients",
      "nathan_mcp_oidc_insert ON oauthClient",
      "nathan_mcp_resource_app_move_disables_clients ON nathan_mcp_resources",
      "nathan_mcp_resource_approval_void_delete ON nathan_mcp_resources",
      "nathan_mcp_resource_approval_void_update ON nathan_mcp_resources",
      "nathan_mcp_service_guard ON oauthClient",
      "nathan_mcp_service_insert ON oauthClient",
      "nathan_mcp_service_link_delete ON oauthClientResource",
      "nathan_mcp_service_link_insert ON oauthClientResource",
      "nathan_mcp_service_link_update ON oauthClientResource",
      "nathan_mcp_service_revision ON oauthClient",
      "nathan_mcp_service_sealed ON nathan_mcp_secret_handoffs",
      "nathan_mcp_setting_approval_void_delete ON nathan_mcp_resources",
      "nathan_mcp_setting_approval_void_update ON nathan_mcp_resources",
      "nathan_mcp_task_changed ON nathan_mcp_tasks",
      "nathan_mcp_task_created ON nathan_mcp_tasks",
      "nathan_mcp_tool_catalog_limit ON nathan_mcp_tools",
      "nathan_oauth_client_approval_void_delete ON oauthClient",
      "nathan_oauth_client_approval_void_resource_delete ON oauthClientResource",
      "nathan_oauth_client_approval_void_resource_insert ON oauthClientResource",
      "nathan_oauth_client_approval_void_resource_update ON oauthClientResource",
      "nathan_oauth_client_approval_void_update ON oauthClient",
      "nathan_onboarding_activation ON oauthClient",
      "nathan_onboarding_application ON nathan_applications",
      "nathan_onboarding_cutoff ON nathan_agents",
      "nathan_people_blocked ON user",
      "nathan_people_group_deleted ON nathan_groups",
      "nathan_people_insert ON nathan_people_publications",
      "nathan_people_scim_deprovisioned_insert ON nathan_scim_users",
      "nathan_people_scim_deprovisioned_update ON nathan_scim_users",
      "nathan_people_update ON nathan_people_publications",
      "nathan_people_user_deleted ON user",
      "nathan_plain_audience_excludes_mcp ON oauthResource",
      "nathan_rbac_feed_user_ban ON user",
      "nathan_rbac_feed_user_delete ON user",
      "nathan_realm_client_link_disabled ON nathan_realm_clients",
      "nathan_realm_client_starts_disabled ON oauthClient",
      "nathan_reconcile_app_grants ON nathan_app_provisions",
      "nathan_record_upstream_account ON account",
      "nathan_record_upstream_account_update ON account",
      "nathan_record_upstream_session ON nathan_upstream_sessions",
      "nathan_retire_app_provision ON nathan_app_provisions",
      "nathan_review_session_end ON session",
      "nathan_revoke_disabled_admission_policy ON nathan_app_claim_profiles",
      "nathan_revoke_disabled_app_invitations ON nathan_applications",
      "nathan_revoke_disabled_tenant_invitations ON nathan_app_tenants",
      "nathan_revoke_orphan_tenant_admission ON nathan_app_tenant_invitations",
      "nathan_scim_ban_changed ON user",
      "nathan_tenant_grant_scope_insert ON nathan_rbac_tenant_grants",
      "nathan_tenant_grant_scope_update ON nathan_rbac_tenant_grants",
      "nathan_tenant_remove_group ON nathan_groups",
      "nathan_tenant_remove_user ON user",
      "nathan_tenant_role_scope ON nathan_rbac_roles",
      "nathan_totp_protect_enrollment ON twoFactor",
      "nathan_totp_single_enrollment ON twoFactor",
    ]);
});

test("Better Auth's admin banUser and unbanUser write user.banned and user.unbanned to the change feed", async () => {
  assert.equal((await signIn()).status, 200, "the user can sign in before the ban");
  await nodeAuth.api.banUser({ body: { userId: "u-ban", banReason: "Policy violation" }, headers: asAdmin() });
  assert.equal((await banOf("u-ban")).banned, 1);
  assert.deepEqual((await feed("u-ban")).map(r => r.kind), ["user.banned"]);
  assert.equal((await feed("u-ban"))[0].actor, "system:user-state");
  const refused = await signIn();
  assert.equal(refused.status, 403, "a banned user cannot sign in");
  assert.equal(cookiesOf(refused)["__Secure-nathan.session_token"], undefined);
  assert.deepEqual((await feed("u-ban")).map(r => r.kind), ["user.banned"], "a refused sign-in changes nothing");
  await nodeAuth.api.unbanUser({ body: { userId: "u-ban" }, headers: asAdmin() });
  assert.deepEqual((await feed("u-ban")).map(r => r.kind), ["user.banned", "user.unbanned"]);
  // Re-banning a banned user (only the reason changes) is not a new feed event.
  await nodeAuth.api.banUser({ body: { userId: "u-ban", banReason: "first" }, headers: asAdmin() });
  await nodeAuth.api.banUser({ body: { userId: "u-ban", banReason: "second" }, headers: asAdmin() });
  assert.deepEqual((await feed("u-ban")).map(r => r.kind), ["user.banned", "user.unbanned", "user.banned"]);
  await nodeAuth.api.unbanUser({ body: { userId: "u-ban" }, headers: asAdmin() });
});

test("an expired ban lifted by Better Auth at sign-in writes user.unbanned", async () => {
  const before = (await feed("u-ban")).length;
  await nodeAuth.api.banUser({ body: { userId: "u-ban", banReason: "Cooling off", banExpiresIn: BAN_HOUR }, headers: asAdmin() });
  assert.ok((await banOf("u-ban")).expires, "the ban has an expiry");
  assert.deepEqual((await feed("u-ban")).slice(before).map(r => r.kind), ["user.banned"]);
  assert.equal((await signIn()).status, 403, "still banned before the expiry");
  await lapseBan(db, "u-ban");
  const lapsed = await banOf("u-ban");

  assert.equal(lapsed.banned, 1);
  assert.equal(lapsed.reason, "Cooling off");
  assert.ok(Date.parse(lapsed.expires) < Date.now());
  assert.deepEqual((await feed("u-ban")).slice(before).map(r => r.kind), ["user.banned"]);
  const signedIn = await signIn();
  assert.equal(signedIn.status, 200, await signedIn.clone().text());
  assert.ok(cookiesOf(signedIn)["__Secure-nathan.session_token"], "the lapsed ban no longer blocks sign-in");
  assert.deepEqual({ ...(await banOf("u-ban")) }, { banned: 0, reason: null, expires: null });
  assert.deepEqual((await feed("u-ban")).slice(before).map(r => r.kind), ["user.banned", "user.unbanned"]);
});
