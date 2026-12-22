import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { isText, makeCookie, parseCookie } from "../../shared/security.mjs";
import { audit } from "../admin-service";
import { readBoundedText } from "../bounded-body.mjs";
import { sha256 } from "../client-approval";
import type { AuthEnv } from "../env";
import type { createAuth } from "../instance";
import { FIRST_PARTY_MARKER, firstPartyMcpClientEnabled, NATHAN_MCP_CLIENT_ID } from "../first-party-mcp-client";
import { epochSeconds, verifiedManagementUser } from "../management-storage";
import { adminOnlyMcpResource } from "../mcp-endpoints";
import { withoutReviewSession } from "../review-login";
import { effectiveAdminPolicy } from "../security-policy";
import { allowRequests } from "../request-limit";

export const fleetOwnerCookie = "__Host-nathan-fleet-start";
const random = /^[A-Za-z0-9_-]{43}$/;

const refused = () =>
  Response.json(
    { error: "Restart onboarding from the operator MCP client." },
    { status: 403, headers: { "Cache-Control": "no-store" } }
  );

function binding(env: AuthEnv, query: URLSearchParams, proof: string | null) {
  const one = (key: string) => (query.getAll(key).length === 1 ? query.get(key)! : "");
  const challenge = one("code_challenge");
  const redirect = one("redirect_uri");

  if (
    !proof ||
    !random.test(proof) ||
    !random.test(challenge) ||
    one("code_challenge_method") !== "S256" ||
    one("response_type") !== "code" ||
    one("client_id") !== NATHAN_MCP_CLIENT_ID ||
    one("resource") !== adminOnlyMcpResource(env) ||
    !one("scope").split(" ").includes("nathan:admin") ||
    !/^http:\/\/127\.0\.0\.1:\d{1,5}\/callback$/.test(redirect) ||
    !random.test(one("state"))
  )
    return null;

  return sha256(["fleet-owner-v1", proof, challenge, one("state"), redirect].join("|"));
}

/** Only the local, independently authorized operator may put the proof into this browser.
 * It travels in a form body and a host-only HttpOnly cookie, never the OAuth request. */
export async function fleetOwner(request: Request, env: AuthEnv, auth: ReturnType<typeof createAuth>, start: boolean) {
  if (
    env.NATHAN_FLEET_OWNER_SETUP !== "true" ||
    env.NATHAN_SECURITY_PROFILE !== "standard" ||
    request.method !== "POST" ||
    env.NATHAN_ADMIN_ORIGIN ||
    env.NATHAN_APP_ORIGIN ||
    env.NATHAN_BOOTSTRAP_REQUIRED !== "true" ||
    !env.NATHAN_FLEET_PARENT_ISSUER ||
    !firstPartyMcpClientEnabled(env) ||
    (await effectiveAdminPolicy(env)).requireBothAuthenticators
  )
    return refused();
  const origin = new URL(env.NATHAN_ISSUER).origin;
  const source = request.headers.get("Origin");
  const type = request.headers.get("Content-Type")?.split(";")[0];

  if (
    start
      ? !source || !/^http:\/\/127\.0\.0\.1:\d+$/.test(source) || type !== "application/x-www-form-urlencoded"
      : source !== origin || request.headers.get("Sec-Fetch-Site") === "cross-site" || type !== "application/json"
  )
    return refused();
  const raw = await readBoundedText(request, 8192);

  if (!raw) return refused();
  const form = new URLSearchParams(raw);
  const proof = start ? form.get("proof") : parseCookie(request.headers.get("Cookie"), fleetOwnerCookie);
  let query: string;

  try {
    query = start ? form.get("query")! : JSON.parse(raw).query;
  } catch {
    return refused();
  }

  if (!isText(query) || (!start && !(await verifyOAuthQueryParams(query, env.BETTER_AUTH_SECRET))))
    return refused();
  const params = new URLSearchParams(query);
  const digest = await binding(env, params, proof);

  if (!digest || !proof) return refused();
  const match = "digest=?1 AND issuer=?2 AND parent=?3 AND expires_at>unixepoch()";
  const values = [digest, origin + "/api/auth", env.NATHAN_FLEET_PARENT_ISSUER];

  if (start) {
    if (
      params.get("redirect_uri") !== source + "/callback" ||
      !(await env.DB.prepare("SELECT 1 FROM nathan_fleet_owner_start WHERE " + match)
        .bind(...values)
        .first())
    )
      return refused();

    return new Response(null, {
      status: 303,
      headers: {
        Location: origin + "/api/auth/oauth2/authorize?" + params.toString(),
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Set-Cookie": makeCookie(fleetOwnerCookie, proof, { maxAge: 600 })
      }
    });
  }

  const current = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));

  if (!current?.user?.id || !(await allowRequests(env, "fleet-owner", current.user.id, 5))) return refused();
  const { user, session } = current;
  const email = user.email.trim().toLowerCase();

  if (!env.NATHAN_ADMIN_EMAILS.split(",").some((e) => e.trim().toLowerCase() === email)) return refused();

  // Consume, issue the session-specific grant, bind via migration 0030 and audit
  // in ONE transaction. No wiping, adopting previous factors, or replacing a
  // manual recovery code. An interrupted first enrollment can get a fresh grant.
  const issuedBy = "fleet-owner";

  const [used] = await env.DB.batch([
    env.DB.prepare(
      `DELETE FROM nathan_fleet_owner_start WHERE ${match} AND owner=?4
      AND EXISTS(SELECT 1 FROM nathan_bootstrap_status b JOIN user u ON lower(u.email)=b.admin_email
        JOIN session s ON s.userId=u.id JOIN nathan_upstream_sessions p ON p.session_id=s.id AND p.user_id=u.id
        WHERE b.id='primary' AND b.admin_email=?4 AND b.cloudflare_user_id=nathan_fleet_owner_start.seed
        AND ((b.state='pending' AND b.admin_user_id IS NULL AND COALESCE(u.role,'user')='user')
          OR (b.state='identity_verified' AND b.admin_user_id=u.id AND u.role='admin' AND EXISTS(
            SELECT 1 FROM nathan_enrollment_codes WHERE user_id=u.id AND issued_by=?7)))
        AND u.id=?5 AND s.id=?6 AND s.impersonatedBy IS NULL AND ${epochSeconds("s.expiresAt")}>unixepoch()
        AND ${verifiedManagementUser} AND COALESCE(u.banned,0)=0 AND COALESCE(u.twoFactorEnabled,0)=0
        AND NOT EXISTS(SELECT 1 FROM nathan_email_otp_sessions WHERE session_id=s.id)
        AND (SELECT count(*) FROM account WHERE userId=u.id)=1
        AND EXISTS(SELECT 1 FROM account WHERE userId=u.id AND providerId='nathan'
          AND accountId=nathan_fleet_owner_start.parent||'#'||nathan_fleet_owner_start.parent_subject)
        AND NOT EXISTS(SELECT 1 FROM passkey WHERE userId=u.id)
        AND NOT EXISTS(SELECT 1 FROM twoFactor WHERE userId=u.id)
        AND NOT EXISTS(SELECT 1 FROM nathan_enrollment_codes WHERE user_id=u.id AND issued_by<>?7)
        AND NOT EXISTS(SELECT 1 FROM session other WHERE other.userId=u.id AND other.id<>s.id
          AND ${epochSeconds("other.expiresAt")}>unixepoch())
        AND EXISTS(SELECT 1 FROM oauthClient WHERE clientId='nathan-mcp' AND disabled=0 AND metadata=?8))`
    ).bind(...values, email, user.id, session.id, issuedBy, FIRST_PARTY_MARKER),
    env.DB.prepare(
      `INSERT INTO nathan_enrollment_codes(user_id,code_digest,issued_by,expires_at,used_at,session_id)
      SELECT ?,?,?,unixepoch()+600,unixepoch(),? WHERE changes()=1
      ON CONFLICT(user_id) DO UPDATE SET code_digest=excluded.code_digest,created_at=unixepoch(),
        expires_at=excluded.expires_at,used_at=unixepoch(),session_id=excluded.session_id`
    ).bind(user.id, digest, issuedBy, session.id),
    env.DB.prepare(
      `INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT ?,?,'fleet_owner_claim',?,'granted' WHERE changes()=1`
    ).bind(crypto.randomUUID(), user.id, user.id),
    env.DB.prepare(
      `INSERT INTO nathan_operator_owner_claim(user_id,email,seed,audit_id)
      SELECT ?,admin_email,cloudflare_user_id,? FROM nathan_bootstrap_status WHERE id='primary' AND changes()=1`
    ).bind(user.id, crypto.randomUUID())
  ]);

  if (!used.meta.changes) {
    await audit(env, user.id, "fleet_owner_claim", "primary", "refused");

    return refused();
  }

  return Response.json(
    { claimed: true },
    { headers: { "Cache-Control": "no-store", "Set-Cookie": makeCookie(fleetOwnerCookie, "", { deleteCookie: true }) } }
  );
}
