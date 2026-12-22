import { isText } from "./security.mjs";

export const APP_CLAIM_NAME = "kanbanger";
export const TENANT_ROLES = Object.freeze(["owner", "admin", "member", "guest"]);
export const MAX_WORKSPACES = 200;

export const isTenantKey = value => isText(value) && /^[a-z0-9][a-z0-9-]{0,47}$/.test(value);

/**
 * A subject no account can have (isSubjectId refuses control characters), read in place of an
 * email or subject with no verified account, so that path does the same D1 work as one for an
 * account that doesn't use the app and its timing doesn't reveal which (review LOW 2).
 */
export const NO_SUBJECT = "\u0001no-such-subject";

/**
 * The access read for a candidate found by email or subject, done identically whether or not an
 * account exists: `related` is true only for a real candidate the app already serves.
 * @template {{ related: boolean }} A
 * @param {string | null} candidate
 * @param {(subject: string) => Promise<A>} readAccess
 * @returns {Promise<{ access: A, related: boolean }>}
 */
export async function candidateAccess(candidate, readAccess) {
  const access = await readAccess(candidate ?? NO_SUBJECT);

  return { access, related: candidate !== null && access.related === true };
}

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
    ...(holdsAdmin && passkey === false && { admin_step_up: true }),
    workspaces: Object.fromEntries(workspaces)
  };
}

/** Account invitations issue instance-wide admissions, so they need workspaces created by administrators only. */
export const ACCOUNT_INVITATIONS_REQUIRE_ADMINS = "Account invitations need workspace creation limited to administrators (tenantCreation \"admins\")";

/** @param {unknown} tenantCreation */
export const accountInvitationsAllowed = tenantCreation => tenantCreation === "admins";

/** A direct invitation or a matching, live workspace admission from an eligible app.
 * @param {string} alias the internal SQL alias of nathan_invitations
 */
export const tenantAdmissionBacked = alias => "(" + alias + ".tenant_managed=0 OR EXISTS (" +
  "SELECT 1 FROM nathan_app_tenant_invitations ti JOIN nathan_app_claim_profiles p ON p.app_id=ti.app_id " +
  "JOIN nathan_applications a ON a.id=ti.app_id JOIN nathan_app_tenants t ON t.app_id=ti.app_id AND t.key=ti.tenant_key " +
  "WHERE ti.admission_id=" + alias + ".id AND ti.email=" + alias + ".email AND ti.expires_at>unixepoch() " +
  "AND a.enabled=1 AND t.disabled=0 AND p.account_invitations=1 AND p.tenant_creation='admins'))";

// A previously unsupported profile may still have links, or a resend may
// already have cleared admission_id. Recover the latter by normalized email.
// Only a current, independently authorized workspace can keep a shared admission.
const UNSUPPORTED_PROFILE = "SELECT app_id FROM nathan_app_claim_profiles WHERE app_id=? " +
  "AND (tenant_creation<>'admins' OR account_invitations<>1)";

const LEGACY_ADMISSIONS = "FROM nathan_invitations n WHERE n.tenant_managed=1 AND n.uses=0 AND n.revoked_at IS NULL " +
  "AND n.email IN (SELECT email FROM nathan_app_tenant_invitations WHERE app_id IN (" + UNSUPPORTED_PROFILE + ")) " +
  "AND NOT " + tenantAdmissionBacked("n");

/**
 * Run these statements together before changing the old policy. Remove even
 * shared links from this profile so a repair cannot inherit the other app's
 * authorization. The workspace invitation itself survives.
 * @param {string} appId @param {string} actor
 * @returns {import("./rbac-store.mjs").Statement[]}
 */
export const legacyAdmissionRevocation = (appId, actor) => [
  { sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?," +
      "'tenant_admission_revoked',?||' admissions='||count(*)||' reason=unsupported_profile','succeeded' " + LEGACY_ADMISSIONS + " HAVING count(*)>0",
    params: [actor, appId, appId] },
  { sql: "UPDATE nathan_invitations SET revoked_at=unixepoch(),revoked_by=? WHERE id IN (SELECT n.id " + LEGACY_ADMISSIONS + ")",
    params: [actor, appId] },
  { sql: "UPDATE nathan_app_tenant_invitations SET admission_id=NULL WHERE admission_id IS NOT NULL AND app_id IN (" + UNSUPPORTED_PROFILE + ")",
    params: [appId] }
];

/**
 * Shared by Studio and the declarative RBAC sync (server, CLI and installer).
 * @param {string} appId @param {"admins"|"any_user"} tenantCreation @param {boolean} accountInvitations @param {string} actor
 * @returns {import("./rbac-store.mjs").Statement[]}
 */
export const claimProfileUpsert = (appId, tenantCreation, accountInvitations, actor) => {
  if (accountInvitations && !accountInvitationsAllowed(tenantCreation)) throw Error(ACCOUNT_INVITATIONS_REQUIRE_ADMINS);

  return [...legacyAdmissionRevocation(appId, actor), claimProfileStatement(appId, tenantCreation, accountInvitations)];
};

/** @param {string} appId @param {"admins"|"any_user"} tenantCreation @param {boolean} accountInvitations */
const claimProfileStatement = (appId, tenantCreation, accountInvitations) => ({
  sql: "INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order,tenant_creation,account_invitations) " +
    "VALUES (?,'kanbanger','workspaces','instance_admin',?,?,?) ON CONFLICT(app_id) DO UPDATE SET " +
    "tenant_creation=excluded.tenant_creation,account_invitations=excluded.account_invitations",
  params: [appId, JSON.stringify(TENANT_ROLES), tenantCreation, Number(accountInvitations)]
});
