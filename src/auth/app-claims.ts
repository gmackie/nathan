import { APIError } from "better-auth/api";
import type { OAuthProviderExtension } from "@better-auth/oauth-provider";
import type { AuthEnv } from "./env";
import { allowedCustomerSubject } from "./app-operator";
import { accessInputFromRows, accessQueries, INACTIVE_PROVISIONS, revokedMembership } from "../shared/rbac-store.mjs";
import { evaluateAccess, type AccessDecision } from "../shared/policy.mjs";
import { APP_CLAIM_NAME, MAX_WORKSPACES, projectAppClaim, TENANT_ROLES } from "../shared/app-claim.mjs";
import { evidenceClaims, liveSession } from "../shared/token-claims.mjs";

export const ENTITLEMENTS_READ = "nathan:entitlements.read";
export const TENANTS_WRITE = "nathan:tenants.write";
export const APP_API_SCOPES = [ENTITLEMENTS_READ, TENANTS_WRITE];
export const appApiResource = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin + "/entitlements";

export type Profile = {
  app_id: string;
  claim_name: string;
  tenants_field: string;
  admin_role: string;
  tenant_role_order: string;
  tenant_creation: "admins" | "any_user";
  account_invitations: number;
};

export function appProfile(env: AuthEnv, appId: string) {
  return env.DB.prepare("SELECT * FROM nathan_app_claim_profiles WHERE app_id=?").bind(appId).first<Profile>();
}

export function boundApp(env: AuthEnv, clientId: string, kind: "oidc" | "machine") {
  return env.DB.prepare(
    'SELECT p.* FROM nathan_client_apps b JOIN nathan_app_claim_profiles p ON p.app_id=b.app_id ' +
    'JOIN "oauthClient" c ON c."clientId"=b.client_id ' +
    'WHERE b.client_id=? AND b.kind=? AND COALESCE(c."disabled",0)=0'
  ).bind(clientId, kind).first<Profile>();
}

export function validProfile(profile: Profile | null): profile is Profile {
  if (!profile || profile.claim_name !== APP_CLAIM_NAME || profile.tenants_field !== "workspaces" || profile.admin_role !== "instance_admin") return false;
  const roles = JSON.parse(profile.tenant_role_order);
  return Array.isArray(roles) && roles.length === TENANT_ROLES.length && TENANT_ROLES.every((role, index) => role === roles[index]);
}

export function sessionEvidence(env: AuthEnv, userId: string, sessionId?: string) {
  return env.DB.prepare(
    'SELECT s."id" AS id,s."userId" AS userId,s."expiresAt" AS expiresAt,a.session_id,a.user_id,a.method,a.verified_at,' +
    'EXISTS(SELECT 1 FROM nathan_upstream_users f WHERE f.user_id=s."userId") AS upstreamReachable ' +
    'FROM "session" s LEFT JOIN nathan_admin_assurance a ON a.session_id=s."id" AND a.user_id=s."userId" ' +
    'WHERE s."id"=? AND s."userId"=?'
  ).bind(sessionId ?? "", userId);
}

export function passkeySession(row: unknown, userId: string, sessionId?: string): boolean {
  return liveSession(row, { userId, sessionId }) &&
    (row as { upstreamReachable: number }).upstreamReachable === 0 &&
    evidenceClaims(row, { userId, sessionId }).nathan_acr !== undefined;
}

type User = { id: string; email: string; emailVerified: number; banned: number | null };
type TenantGrant = { tenant: string; role: string; principalType: "user" | "group"; principalId: string };
export async function appAccess(env: AuthEnv, appId: string, userId: string, sessionId?: string) {
  const observedAt = new Date().toISOString();
  const base = accessQueries(appId, userId).map(s => env.DB.prepare(s.sql).bind(...s.params));
  const rows = (await env.DB.batch([
    ...base,
    env.DB.prepare('SELECT id,email,emailVerified,banned FROM "user" WHERE id=?').bind(userId),
    env.DB.prepare(INACTIVE_PROVISIONS + " AND p.app_id=?").bind(userId, appId),
    env.DB.prepare(
      "SELECT tenant_key AS tenant,role_key AS role,principal_type AS principalType,principal_id AS principalId " +
      "FROM nathan_effective_tenant_grants WHERE app_id=? AND user_id=?"
    ).bind(appId, userId),
    sessionEvidence(env, userId, sessionId)
  ])).map(result => result.results ?? []);
  const input = accessInputFromRows(rows.slice(0, 5) as Parameters<typeof accessInputFromRows>[0]);
  const user = rows[5][0] as User | undefined;
  const grants = rows[7] as TenantGrant[];
  const tenantGrants = grants.filter(grant => TENANT_ROLES.includes(grant.role));
  const related = input.app?.accessMode === "any_signed_in" || input.grants.length > 0 || grants.length > 0 || rows[6].length > 0;
  const customerDenied = env.NATHAN_APP_ORIGIN && appId === env.NATHAN_APP_ID && !await allowedCustomerSubject(env, userId);
  const decision: AccessDecision = rows[6].length || customerDenied
    ? revokedMembership()
    : evaluateAccess({ ...input, tenantGrants });
  const session = rows[8][0] as { upstreamReachable: number } | undefined;
  return { decision, user, related, tenantGrants, observedAt,
    sessionLive: liveSession(session, { userId, sessionId }),
    hasPasskey: session?.upstreamReachable === 1 ? undefined : passkeySession(session, userId, sessionId) };
}

/** Reserve a local app administrator's identity before implicit upstream email linking. */
export async function allowsUpstreamAppEmail(env: AuthEnv, email: string): Promise<boolean> {
  const reserved = await env.DB.prepare(`
    SELECT 1 FROM "user" u JOIN nathan_rbac_grants g ON
      (g.principal_type='user' AND g.principal_id=u.id) OR
      (g.principal_type='group' AND g.principal_id IN (SELECT group_id FROM nathan_group_members WHERE user_id=u.id))
    JOIN nathan_app_claim_profiles p ON p.app_id=g.app_id AND p.admin_role=g.role_key
    WHERE lower(u.email)=? AND NOT EXISTS (SELECT 1 FROM nathan_upstream_users f WHERE f.user_id=u.id) LIMIT 1
  `).bind(email).first();
  return !reserved;
}

const denied = () => new APIError("BAD_REQUEST", { error: "invalid_grant", error_description: "The account cannot use the application" });

/** Claim resolution also enforces bound-client access before token rotation. */
export async function boundUserClaim(env: AuthEnv, clientId: string, userId: string, sessionId?: string) {
  const profile = await boundApp(env, clientId, "oidc");
  if (!profile) return null;
  if (!validProfile(profile) || !sessionId || !liveSession(await sessionEvidence(env, userId, sessionId).first(), { userId, sessionId })) throw denied();
  await acceptVerifiedInvitations(env, profile.app_id, userId);
  const access = await appAccess(env, profile.app_id, userId, sessionId);
  if (!access.decision.allowed || access.user?.emailVerified !== 1 || !access.sessionLive) throw denied();
  try {
    return projectAppClaim(access.decision, access.tenantGrants, access.hasPasskey);
  } catch {
    throw denied();
  }
}

export function appClaimExtension(env: AuthEnv): OAuthProviderExtension {
  return {
    claims: {
      async idToken({ client, user, sessionId }) {
        const claim = user && await boundUserClaim(env, client.clientId, user.id, sessionId);
        return claim ? { [APP_CLAIM_NAME]: claim } : {};
      },
      async userInfo({ client, user, jwt }) {
        const claim = client && await boundUserClaim(env, client.clientId, user.id, typeof jwt.sid === "string" ? jwt.sid : undefined);
        return claim ? { [APP_CLAIM_NAME]: claim } : {};
      }
    }
  };
}

function invitationSelection() {
  return `FROM nathan_app_tenant_invitations i
    JOIN nathan_app_tenants t ON t.app_id=i.app_id AND t.key=i.tenant_key AND t.disabled=0
    JOIN nathan_applications a ON a.id=i.app_id AND a.enabled=1
    JOIN "user" u ON u.id=?2 AND lower(u.email)=i.email AND u.emailVerified=1 AND COALESCE(u.banned,0)=0
    WHERE i.app_id=?1 AND i.expires_at>unixepoch()
    AND (SELECT count(*) FROM "user" same WHERE lower(same.email)=i.email AND same.emailVerified=1)=1
    AND NOT EXISTS (${INACTIVE_PROVISIONS.replace("p.user_id=?", "p.user_id=?2")} AND p.app_id=?1) `;
}

const invitationCap = ` AND (SELECT count(*) FROM (
    SELECT x.tenant_key FROM nathan_effective_tenant_grants x WHERE x.app_id=?1 AND x.user_id=?2
    UNION
    SELECT pending.tenant_key FROM nathan_app_tenant_invitations pending
    JOIN nathan_app_tenants current ON current.app_id=pending.app_id AND current.key=pending.tenant_key AND current.disabled=0
    WHERE pending.app_id=?1 AND pending.email=i.email AND pending.expires_at>unixepoch()
  )) <= ${MAX_WORKSPACES}`;
export async function canAuthorizeBoundApp(env: AuthEnv, appId: string, userId: string) {
  const access = await appAccess(env, appId, userId);
  if (access.user?.emailVerified !== 1) return false;
  if (access.decision.allowed) return true;
  if (access.decision.reason !== "no_grant") return false;
  return Boolean(await env.DB.prepare("SELECT 1 " + invitationSelection() + invitationCap + " LIMIT 1").bind(appId, userId).first());
}

/** Match and consume within the write batch, even when sign-in and revocation race. */
export async function acceptVerifiedInvitations(env: AuthEnv, appId: string, userId: string) {
  const eligible = invitationSelection();
  // Keep entitlement reads read-only for users with no pending invitation.
  if (!await env.DB.prepare("SELECT 1 " + eligible + invitationCap + " LIMIT 1").bind(appId, userId).first()) return;
  const hasGrant = "AND EXISTS (SELECT 1 FROM nathan_rbac_tenant_grants g WHERE g.app_id=i.app_id " +
    "AND g.tenant_key=i.tenant_key AND g.principal_id=u.id AND g.source='app')";
  await env.DB.batch([
    env.DB.prepare(`INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by)
      SELECT i.app_id,i.tenant_key,i.role_key,'user',u.id,'app',i.created_by ${eligible} ${invitationCap} ON CONFLICT DO NOTHING`).bind(appId, userId),
    env.DB.prepare(`INSERT INTO nathan_rbac_changes(kind,app_id,principal_type,principal_id,detail,actor)
      SELECT 'tenant_invitation.accepted',i.app_id,'user',u.id,json_object('key',i.tenant_key,'role',i.role_key),'system:tenant-invitation'
      ${eligible}
      ${hasGrant}`).bind(appId, userId),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT lower(hex(randomblob(16))),'system:tenant-invitation','tenant_invitation_accepted',i.app_id||':'||i.tenant_key||':'||u.id,'succeeded'
      ${eligible}
      ${hasGrant}`).bind(appId, userId),
    env.DB.prepare(`DELETE FROM nathan_app_tenant_invitations WHERE app_id=?1 AND (tenant_key,email) IN (
      SELECT i.tenant_key,i.email ${eligible}
      ${hasGrant})`).bind(appId, userId)
  ]);
}
