import { isAdminPrincipal } from "./admin-service";
import { adminAssurance, bootstrapStatus } from "./bootstrap";
import { allowsAdminTotp, type AuthEnv } from "./env";
import { GROUP_OWNER_MCP_SCOPE, roleMcpEnabled } from "./mcp-endpoints";
import { recentPasskeyOnLiveSession } from "./member-mcp-tools";
import { ADMIN_MCP_SCOPES } from "./tokens";

export type ConsentCheck = { passkey: boolean; totp: boolean };
type Session = { user: { id: string }; session: { id: string } };

export function consentScopes(scope: string) {
  const scopes = scope.split(/\s+/);
  return { admin: scopes.some(s => ADMIN_MCP_SCOPES.includes(s)), group: scopes.includes(GROUP_OWNER_MCP_SCOPE) };
}

// Check the same session that will be bound to the grant. A successful WebAuthn
// sign-in creates a new session, so the page and Allow both re-evaluate it.
export async function consentCheck(env: AuthEnv, context: Session | null, scopes: ReturnType<typeof consentScopes>): Promise<ConsentCheck | null> {
  const groupWrite = roleMcpEnabled(env) && scopes.group;
  const admin = scopes.admin;
  if (!admin && !groupWrite) return null;
  const keyOnly = { passkey: true, totp: false };
  if (!context) return keyOnly;
  const { user, session } = context;
  if (groupWrite && !(await recentPasskeyOnLiveSession(env, user.id, session.id)).verified) return keyOnly;
  // A member token is never elevated by requesting administrator scopes.
  if (!admin || !await isAdminPrincipal(user, env)) return null;
  const check = await adminAssurance(env, user.id, session.id);
  if (check.ok) return null;
  if (check.reason === "session_required") return keyOnly;
  if (check.reason === "enrollment_incomplete") return { passkey: false, totp: false };
  const status = await bootstrapStatus(env, user.id);
  return { passkey: Boolean(status.passkeys), totp: !groupWrite && allowsAdminTotp(env) &&
    status.requirements.stepUp === "passkey-or-totp" && status.totpVerified === true };
}
