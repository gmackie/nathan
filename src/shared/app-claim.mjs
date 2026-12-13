export const APP_CLAIM_NAME = "kanbanger";
export const TENANT_ROLES = Object.freeze(["owner", "admin", "member", "guest"]);
export const MAX_WORKSPACES = 200;

export const isTenantKey = value => typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(value);

export function projectAppClaim(decision, grants, passkey) {
  const workspaces = new Map();
  if (decision.allowed) {
    for (const { tenant, role } of grants) {
      const rank = TENANT_ROLES.indexOf(role);
      if (!isTenantKey(tenant) || rank < 0) throw Error("Invalid workspace grant");
      const previous = workspaces.get(tenant);
      if (previous === undefined || rank < TENANT_ROLES.indexOf(previous)) workspaces.set(tenant, role);
    }
    if (workspaces.size > MAX_WORKSPACES) throw Error("Workspace membership limit exceeded");
  }
  const holdsAdmin = decision.allowed && decision.roles.includes("instance_admin");
  return {
    v: 1,
    admin: holdsAdmin && passkey === true,
    ...(holdsAdmin && passkey === false ? { admin_step_up: true } : {}),
    workspaces: Object.fromEntries(workspaces)
  };
}

/** Shared by Studio and the declarative RBAC sync. The v1 wire shape is fixed. */
export const claimProfileUpsert = (appId, tenantCreation, accountInvitations) => ({
  sql: "INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order,tenant_creation,account_invitations) " +
    "VALUES (?,'kanbanger','workspaces','instance_admin',?,?,?) ON CONFLICT(app_id) DO UPDATE SET " +
    "tenant_creation=excluded.tenant_creation,account_invitations=excluded.account_invitations",
  params: [appId, JSON.stringify(TENANT_ROLES), tenantCreation, Number(accountInvitations)]
});
