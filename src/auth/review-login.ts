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
 * SQL (bound to one session id) for a session completed with a review code: its client, and whether
 * it still counts. A review session counts only while its review login is unrevoked and unexpired and
 * still has the code the session was created with, so re-adding or rotating a code ends every
 * session from an earlier one, including a redemption that raced the change.
 */
export const REVIEW_SESSION_SQL = "SELECT e.review_client_id AS client, EXISTS(SELECT 1 FROM nathan_review_logins r " +
  'JOIN "user" u ON u.id=e.user_id AND u.email=r.email WHERE r.client_id=e.review_client_id AND r.revoked_at IS NULL ' +
  "AND r.expires_at>unixepoch() AND r.code_hash=e.review_code_hash) AS active " +
  "FROM nathan_email_otp_sessions e WHERE e.session_id=? AND e.method='review_code'";

/**
 * A session completed with an App Review code, or null for any other session. It may sign in,
 * sign out and use the OIDC endpoints for its one native client only, never manage credentials
 * or reach another Nathan surface. A missing client yields "", which matches no request.
 */
export async function reviewSession(env: AuthEnv, sessionId: string | null | undefined) {
  if (!sessionId) return null;
  const row = await env.DB.prepare(REVIEW_SESSION_SQL).bind(sessionId).first<{ client: string | null; active: number }>();
  return row ? { client: row.client ?? "", active: row.active === 1 } : null;
}

/** For handlers outside Better Auth's hooks (MCP OAuth, SAML IdP, app cookies): a review session counts as signed out. */
export async function withoutReviewSession<T extends { session?: { id?: string } } | null | undefined>(env: AuthEnv, session: T): Promise<T | null> {
  return session?.session?.id && await reviewSession(env, session.session.id) ? null : session;
}

/**
 * A review code only completes an authorization that names at least one resource, each linked to
 * the client. Every grant is then a JWT grant that accessTokenClaims re-checks on issue and refresh;
 * an opaque grant without a resource would skip that check and outlive the review login.
 */
export async function linkedResources(env: AuthEnv, clientId: string, requested: string | null | readonly string[]) {
  const resources = [...new Set(typeof requested === "string" || requested === null ? new URLSearchParams(requested ?? "").getAll("resource") : requested)];
  if (!resources.length || resources.length > 8) return false;
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM "oauthClientResource" WHERE "clientId"=? AND "resourceId" IN (' +
    resources.map(() => "?").join(",") + ")").bind(clientId, ...resources).first<{ n: number }>();
  return row?.n === resources.length;
}

/**
 * Whether `code` is the live review code for this client and address. No audit and no account
 * lookup: it reads only the review login row, and always hashes, so its timing does not depend on
 * whether the address has an account. (Whether the row exists can differ by a few microseconds; that
 * reveals at most that an address is a review address for the client, never eligibility.) Used before
 * a flow is published, where only a caller that already holds a matching code may wait for publication.
 */
export async function reviewCodeMatches(env: AuthEnv, clientId: string, email: string, code: string) {
  const row = await env.DB.prepare("SELECT code_hash FROM nathan_review_logins WHERE client_id=? AND email=? " +
    "AND revoked_at IS NULL AND expires_at>unixepoch()").bind(clientId, email).first<{ code_hash: string }>();
  return constantTimeEqual(await reviewCodeHash(clientId, email, code), row?.code_hash ?? ABSENT) && Boolean(row);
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
  else if (matches && !await linkedResources(env, clientId!, flow.oauth_query)) outcome = "refused_resource";
  else if (matches) {
    const subject = await reviewSubject(env, clientId!, flow.email);
    if (subject && flow.subject_id === subject && !flow.invitation_id) return { subject, codeHash: row!.code_hash };
    outcome = "refused_ineligible";
  }
  await env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,'system:review-login','review_code_sign_in',?,?)")
    .bind(crypto.randomUUID(), clientId ?? "unbound", outcome).run();
  return null;
}

/**
 * Scheduled: end review sessions that no longer count (revoked, expired or replaced code), and
 * revoke their OAuth tokens, so natural expiry needs no operator action.
 */
export async function pruneReviewSessions(env: AuthEnv) {
  const dead = "SELECT e.session_id FROM nathan_email_otp_sessions e WHERE e.method='review_code' AND NOT EXISTS(" +
    'SELECT 1 FROM nathan_review_logins r JOIN "user" u ON u.id=e.user_id AND u.email=r.email WHERE r.client_id=e.review_client_id ' +
    "AND r.revoked_at IS NULL AND r.expires_at>unixepoch() AND r.code_hash=e.review_code_hash)";
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare("UPDATE oauthRefreshToken SET revoked=? WHERE revoked IS NULL AND sessionId IN (" + dead + ")").bind(now),
    env.DB.prepare("UPDATE oauthAccessToken SET revoked=? WHERE revoked IS NULL AND sessionId IN (" + dead + ")").bind(now),
    env.DB.prepare('DELETE FROM "session" WHERE id IN (' + dead + ")")
  ]);
}
