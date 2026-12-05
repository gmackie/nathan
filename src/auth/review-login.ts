import { constantTimeEqual } from "../shared/security.mjs";
import { reviewCodeHash } from "../shared/review-login.mjs";
import { isOperatorAddress } from "./app-operator";
import { emailTarget, type EmailFlow } from "./email-sign-in-policy";
import type { AuthEnv } from "./env";

/** Compared when no row exists, so a missing review login costs the same hash and comparison. */
const ABSENT = "-".repeat(43);

/**
 * The current subject a review code may sign in, or null. Evaluated at every redemption and again
 * in the session.create hook, never trusted from configuration time. It applies the emailed-code
 * eligibility (emailTarget: bans, SCIM deprovisioning, enterprise SSO, app membership) and then
 * refuses, fail closed, every operator or administrator identity, any non-user role, enrolled
 * second factors, an unverified mailbox, a subject without an active app provision, and a client
 * that is not an enabled public native registration or whose review login is no longer active.
 */
export async function reviewSubject(env: AuthEnv, clientId: string, email: string, userId?: string) {
  if (await isOperatorAddress(env, email)) return null;
  const target = await emailTarget(env.DB, email, env);
  if (!target?.subject_id || target.invitation_id || (userId && target.subject_id !== userId)) return null;
  const row = await env.DB.prepare('SELECT u.id FROM "user" u JOIN oauthClient c ON c.clientId=? AND COALESCE(c.disabled,0)=0 ' +
    "AND c.applicationType='native' AND c.tokenEndpointAuthMethod='none' AND c.clientSecret IS NULL " +
    "JOIN nathan_review_logins r ON r.client_id=c.clientId AND r.email=u.email AND r.revoked_at IS NULL AND r.expires_at>unixepoch() " +
    "WHERE u.id=? AND u.email=? AND u.emailVerified=1 AND COALESCE(u.role,'user')='user' AND COALESCE(u.banned,0)=0 " +
    "AND COALESCE(u.twoFactorEnabled,0)=0 AND NOT EXISTS(SELECT 1 FROM twoFactor WHERE userId=u.id) " +
    "AND NOT EXISTS(SELECT 1 FROM passkey WHERE userId=u.id) " +
    "AND EXISTS(SELECT 1 FROM nathan_active_app_provisions WHERE user_id=u.id) " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_admin_grants WHERE user_id=u.id OR email=u.email COLLATE NOCASE) " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_bootstrap_status WHERE admin_user_id=u.id OR admin_email=u.email COLLATE NOCASE)")
    .bind(clientId, target.subject_id, email).first<{ id: string }>();
  return row?.id ?? null;
}

/**
 * The client a session completed with a review code is bound to, or null for any other session.
 * A review session may authorize, consent to and receive tokens for that one client only, and may
 * never manage credentials. A missing client yields "", which matches no request.
 */
export async function reviewSessionClient(env: AuthEnv, sessionId: string | null | undefined) {
  if (!sessionId) return null;
  const row = await env.DB.prepare("SELECT review_client_id FROM nathan_email_otp_sessions WHERE session_id=? AND method='review_code'")
    .bind(sessionId).first<{ review_client_id: string | null }>();
  return row ? row.review_client_id ?? "" : null;
}

/**
 * Check a review code submitted on a hosted email flow. The flow's client comes only from its
 * issuer-signed OIDC query, already verified by the caller. Returns the subject on success.
 * Every refusal writes one audit row (no code, digest or address) and returns null; the caller
 * then takes the same failing credential path as a wrong emailed code.
 */
export async function checkReviewCode(env: AuthEnv, flow: EmailFlow, clientId: string | null, code: string) {
  const row = clientId ? await env.DB.prepare("SELECT code_hash, (revoked_at IS NULL AND expires_at>unixepoch()) AS active " +
    "FROM nathan_review_logins WHERE client_id=? AND email=?").bind(clientId, flow.email).first<{ code_hash: string; active: number }>() : null;
  const matches = constantTimeEqual(await reviewCodeHash(clientId ?? "", flow.email, code), row?.code_hash ?? ABSENT) && Boolean(row);
  let outcome = "rejected";
  if (matches && !row!.active) outcome = "refused_inactive";
  else if (matches) {
    const subject = await reviewSubject(env, clientId!, flow.email);
    if (subject && flow.subject_id === subject && !flow.invitation_id) return subject;
    outcome = "refused_ineligible";
  }
  await env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,'system:review-login','review_code_sign_in',?,?)")
    .bind(crypto.randomUUID(), clientId ?? "unbound", outcome).run();
  return null;
}
