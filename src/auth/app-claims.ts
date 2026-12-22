import { APIError } from "better-auth/api";
import type { OAuthProviderExtension } from "@better-auth/oauth-provider";
import type { AuthEnv } from "./env";
import { allowedCustomerSubject } from "./app-operator";
import { accessInputFromRows, accessQueries, INACTIVE_PROVISIONS, inactiveProvisionsFor, revokedMembership } from "../shared/rbac-store.mjs";
import { evaluateAccess, type AccessDecision } from "../shared/policy.mjs";
import { APP_CLAIM_NAME, MAX_WORKSPACES, projectAppClaim, TENANT_ROLES } from "../shared/app-claim.mjs";
import { isText } from "../shared/security.mjs";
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

/** A row of {@link sessionEvidence}: the session, its assurance evidence and whether the user is upstream-reachable. */
export type SessionEvidenceRow = { upstreamReachable: number } & Record<string, string | number | null>;

export function passkeySession(row: SessionEvidenceRow | undefined, userId: string, sessionId?: string): boolean {
  return liveSession(row, { userId, sessionId }) &&
    row?.upstreamReachable === 0 &&
    evidenceClaims(row, { userId, sessionId }).nathan_acr !== undefined;
}

type User = { id: string; email: string; emailVerified: number; banned: number | null; provisioned: number };

export type TenantGrant = { tenant: string; role: string; principalType: "user" | "group"; principalId: string };

export async function appAccess(env: AuthEnv, appId: string, userId: string, sessionId?: string) {
  const observedAt = new Date().toISOString();
  const base = accessQueries(appId, userId).map(s => env.DB.prepare(s.sql).bind(...s.params));

  const rows = (await env.DB.batch([
    ...base,
    env.DB.prepare(`SELECT u.id,u.email,u.emailVerified,u.banned,
      EXISTS(SELECT 1 FROM nathan_app_provisions p WHERE p.app_id=? AND p.user_id=u.id) AS provisioned
      FROM "user" u WHERE u.id=?`).bind(appId, userId),
    env.DB.prepare(INACTIVE_PROVISIONS + " AND p.app_id=?").bind(userId, appId),
    env.DB.prepare(
      "SELECT tenant_key AS tenant,role_key AS role,principal_type AS principalType,principal_id AS principalId " +
      "FROM nathan_effective_tenant_grants WHERE app_id=? AND user_id=?"
    ).bind(appId, userId),
    sessionEvidence(env, userId, sessionId)
  ])).map(result => result.results ?? []);

  // SAFETY: the rows come from the batch above in query order: accessQueries' five reads, then the
  // user, inactive provisions, effective tenant grants and session evidence, with these columns.
  const input = accessInputFromRows(rows.slice(0, 5) as Parameters<typeof accessInputFromRows>[0]);
  // SAFETY: the sixth read selects the user columns and a numeric provisioned flag.
  const user = rows[5][0] as User | undefined;
  // SAFETY: the eighth read aliases nathan_effective_tenant_grants to TenantGrant's fields.
  const grants = rows[7] as TenantGrant[];
  const tenantGrants = grants.filter(grant => TENANT_ROLES.includes(grant.role));
  // A withdrawn provision still belongs to the app. Its admission policy can also
  // deny unrelated accounts, so a denial alone must never identify a member.
  const related = input.app?.accessMode === "any_signed_in" || input.grants.length > 0 || grants.length > 0 || user?.provisioned === 1;
  const customerDenied = env.NATHAN_APP_ORIGIN && appId === env.NATHAN_APP_ID && !await allowedCustomerSubject(env, userId);

  const decision: AccessDecision = rows[6].length || customerDenied
    ? revokedMembership()
    : evaluateAccess({ ...input, tenantGrants });

  // SAFETY: the ninth read of the batch is sessionEvidence, whose columns SessionEvidenceRow names.
  const session = rows[8][0] as SessionEvidenceRow | undefined;
  // `input` carries the app-level grants and role definitions for the gateway's groups and roleDefinitions.

  return { decision, user, related, tenantGrants, input, observedAt,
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
        const claim = client && await boundUserClaim(env, client.clientId, user.id, isText(jwt.sid) ? jwt.sid : undefined);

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
    AND NOT EXISTS (${inactiveProvisionsFor("?2")} AND p.app_id=?1) `;
}

const invitedWorkspaceCount = `(SELECT count(*) FROM (
    SELECT x.tenant_key FROM nathan_effective_tenant_grants x WHERE x.app_id=?1 AND x.user_id=?2
    UNION
    SELECT pending.tenant_key FROM nathan_app_tenant_invitations pending
    JOIN nathan_app_tenants current ON current.app_id=pending.app_id AND current.key=pending.tenant_key AND current.disabled=0
    WHERE pending.app_id=?1 AND pending.email=i.email AND pending.expires_at>unixepoch()
  ))`;

const invitationCap = ` AND ${invitedWorkspaceCount} <= ${MAX_WORKSPACES}`;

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

  const hasGrant = "AND EXISTS (SELECT 1 FROM nathan_rbac_tenant_grants g WHERE g.app_id=i.app_id " +
    "AND g.tenant_key=i.tenant_key AND g.principal_id=u.id AND g.source='app')";

  // Keep entitlement reads read-only for users with no actionable invitation: one within the
  // workspace cap, or one for a workspace the person already belongs to (that grants nothing new,
  // so the cap doesn't hold it back; its acceptance is recorded with cap_reached when the cap
  // would have blocked a new grant).
  if (!await env.DB.prepare("SELECT 1 " + eligible + " AND ((" + invitationCap.replace(/^ AND /, "") + ") OR EXISTS (SELECT 1 " +
      "FROM nathan_rbac_tenant_grants g WHERE g.app_id=i.app_id AND g.tenant_key=i.tenant_key AND g.principal_id=u.id AND g.source='app')) LIMIT 1")
    .bind(appId, userId).first()) return;

  const noGrant = hasGrant.replace("AND EXISTS", "AND NOT EXISTS");
  // The role actually stored: an earlier app-source grant on the tenant keeps its role
  // (ON CONFLICT DO NOTHING), so the feed and audit record that role, not the invitation's.

  const storedRole = "(SELECT g.role_key FROM nathan_rbac_tenant_grants g WHERE g.app_id=i.app_id " +
    "AND g.tenant_key=i.tenant_key AND g.principal_id=u.id AND g.source='app')";

  // Whether the workspace cap would block a new grant (only reported when a grant already exists).
  const capReached = `${invitedWorkspaceCount} >= ${MAX_WORKSPACES}`;

  const feed = (role: string, kept: string, cap: string) => `INSERT INTO nathan_rbac_changes(kind,app_id,principal_type,principal_id,detail,actor)
      SELECT 'tenant_invitation.accepted',i.app_id,'user',u.id,
        json_object('key',i.tenant_key,'role',${role},'invitedRole',i.role_key,'keptExistingRole',json(${kept}),'capReached',json(${cap})),
        'system:tenant-invitation' `;

  const auditRow = (target: string) => `INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT lower(hex(randomblob(16))),'system:tenant-invitation','tenant_invitation_accepted',${target},'succeeded' `;

  // The feed and audit are written before the grant, so they can tell a grant that already existed
  // (the person already held a role there: nothing new is granted, even when it is the same role,
  // and the cap is reported if it would have blocked a new grant) from one this acceptance creates.
  await env.DB.batch([
    env.DB.prepare(feed(storedRole, "'true'", `CASE WHEN ${capReached} THEN 'true' ELSE 'false' END`) + eligible + hasGrant).bind(appId, userId),
    env.DB.prepare(auditRow(`i.app_id||':'||i.tenant_key||':'||u.id||' role='||${storedRole}||' kept_existing_role invited='||i.role_key||` +
      `CASE WHEN ${capReached} THEN ' cap_reached' ELSE '' END`) + eligible + hasGrant).bind(appId, userId),
    env.DB.prepare(feed("i.role_key", "'false'", "'false'") + eligible + noGrant + invitationCap).bind(appId, userId),
    env.DB.prepare(auditRow("i.app_id||':'||i.tenant_key||':'||u.id||' role='||i.role_key") + eligible + noGrant + invitationCap).bind(appId, userId),
    env.DB.prepare(`INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by)
      SELECT i.app_id,i.tenant_key,i.role_key,'user',u.id,'app',i.created_by ${eligible} ${invitationCap} ON CONFLICT DO NOTHING`).bind(appId, userId),
    env.DB.prepare(`DELETE FROM nathan_app_tenant_invitations WHERE app_id=?1 AND (tenant_key,email) IN (
      SELECT i.tenant_key,i.email ${eligible}
      ${hasGrant})`).bind(appId, userId)
  ]);
}
