import { APPROVAL_SCOPE } from "./agents/mobile-client";
import { sha256 } from "./client-approval";
import { isAdminPrincipal, isBootstrapOwner } from "./admin-service";
import { adminAssurance, bootstrapStatus } from "./bootstrap";
import { allowsAdminTotp, type AuthEnv } from "./env";
import { adminOnlyMcpResource, GROUP_OWNER_MCP_SCOPE, MEMBER_MCP_SCOPE, roleMcpEnabled } from "./mcp-endpoints";
import { recentPasskeyOnLiveSession } from "./member-mcp-tools";
import { ADMIN_MCP_SCOPES } from "./tokens";

export type ConsentCheck = { passkey: boolean; totp: boolean; owner?: "claim" | "register" | "complete" | "restart" | "wrong" };

type Session = { user: { id: string }; session: { id: string } };

export function consentScopes(scope: string, resources: string[]) {
  const scopes = scope.split(/\s+/);

  return { resources, mobile: scopes.includes(APPROVAL_SCOPE), write: scopes.includes("nathan:admin"), member: scopes.includes(MEMBER_MCP_SCOPE), admin: scopes.some(s => ADMIN_MCP_SCOPES.includes(s)), group: scopes.includes(GROUP_OWNER_MCP_SCOPE) };
}

// Check the same session that will be bound to the grant. A successful WebAuthn
// sign-in creates a new session, so the page and Allow both re-evaluate it.
export async function consentCheck(env: AuthEnv, context: Session | null, scopes: ReturnType<typeof consentScopes>): Promise<ConsentCheck | null> {
  const groupWrite = roleMcpEnabled(env) && scopes.group;
  const admin = scopes.admin;

  if (!admin && !groupWrite && !scopes.mobile) return null;
  const keyOnly = { passkey: true, totp: false };

  if (!context) return keyOnly;
  const { user, session } = context;

  if ((groupWrite || scopes.mobile) && !(await recentPasskeyOnLiveSession(env, user.id, session.id)).verified) return keyOnly;

  if (scopes.mobile && !(await adminAssurance(env, user.id, session.id, true)).ok) return keyOnly;

  // A member token is never elevated by requesting administrator scopes.
  if (!admin) return null;

  if (!await isAdminPrincipal(user, env)) {
    // Legacy /mcp read tokens also serve the SDK bearer path for regular users.
    const dedicated = scopes.resources.includes(adminOnlyMcpResource(env));

    if (!dedicated && (!scopes.write || (roleMcpEnabled(env) && scopes.member))) return null;
    const blocked = { passkey: false, totp: false };

    if (env.NATHAN_FLEET_OWNER_SETUP === "true" && env.NATHAN_FLEET_PARENT_ISSUER) {
      const status = await bootstrapStatus(env, user.id, session.id);

      if (!status.requirements.totp && status.state === "pending" && await env.DB.prepare(
        "SELECT 1 FROM user u JOIN nathan_bootstrap_status b ON b.admin_email=lower(u.email) " +
        "WHERE u.id=? AND u.emailVerified=1 AND b.id='primary' AND b.state='pending'").bind(user.id).first())
        return { ...blocked, owner: "claim" };

      if (status.state === "identity_verified" && await isBootstrapOwner(user, env)) {
        if (status.ready && status.passkeys) return { ...blocked, owner: "complete" };

        if (!status.requirements.totp && !status.passkeys && !status.totpVerified)
          return { ...blocked, owner: status.enrollmentCode === "granted" ? "register" : "claim" };
      }
    }

    return { ...blocked, owner: "wrong" };
  }

  const check = await adminAssurance(env, user.id, session.id);

  if (check.ok) return null;

  if (check.reason === "session_required") return keyOnly;

  if (check.reason === "enrollment_incomplete") return { passkey: false, totp: false };
  const status = await bootstrapStatus(env, user.id);

  return { passkey: Boolean(status.passkeys), totp: !groupWrite && allowsAdminTotp(env) &&
    status.requirements.stepUp === "passkey-or-totp" && status.totpVerified === true };
}

// Only call after Better Auth verifies the signed query, including its expiry.
// A passkey sign-in rotates the session. Keep the first viewer's immutable user
// ID across reloads, and never let an Allow POST establish or replace a binding.
export async function consentSubject(env: AuthEnv, query: URLSearchParams, userId: string, firstView = false) {
  const id = "nathan-consent:" + await sha256(JSON.stringify([env.NATHAN_ISSUER, query.get("sig")]));
  const expires = new Date(Number(query.get("exp")) * 1000).toISOString();

  if (firstView) {
    await env.DB.prepare(
      `INSERT INTO verification(id,identifier,value,expiresAt,createdAt,updatedAt)
       VALUES(?1,?1,?2,?3,datetime('now'),datetime('now')) ON CONFLICT(id) DO NOTHING`
    ).bind(id, userId, expires).run();
  }

  return Boolean(await env.DB.prepare(
    "SELECT 1 FROM verification WHERE id=?1 AND identifier=?1 AND value=?2 AND expiresAt=?3 AND unixepoch(expiresAt)>unixepoch()"
  ).bind(id, userId, expires).first());
}
