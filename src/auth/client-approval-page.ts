/**
 * NATH-68: /approve/oauth-client/<token>, where a person approves enabling a client an agent asked
 * for over admin MCP. The rules are in ./client-approval.ts. This file is the page handler only, so
 * admin-service.ts can depend on the approval core without pulling in the pages.
 */
import type { AuthEnv } from "./env";
import { browserOrigin, mayUseAdminSurface } from "./env";
import { isAdminPrincipal } from "./admin-service";
import { adminAssurance } from "./bootstrap";
import { withoutReviewSession } from "./review-login";
import { constantTimeEqual } from "../shared/security.mjs";
import { APPROVAL_PATH, AUDIT_ACTION, REASONS, STEP_UP_SECONDS, auditStatement, b64url, clearStudioEnableSql, clientSnapshot, list, sha256,
  type Reason } from "./client-approval";
import { approvalDetailsPage, approvalOutcomePage, approvalStepUpPage, type ClientApprovalView } from "./client-approval-pages.tsx";

const TOKEN = /^[A-Za-z0-9_-]{43}$/;

type Approver = { kind: "ok"; userId: string; email: string; sessionId: string; verifiedAt: number } | { kind: "step_up" | "not_admin" | "enrollment" };
type ApprovalRow = { client_id: string; fingerprint: string; requested_by: string; created_at: number; expires_at: number;
  requester_client_id: string | null; reasons: string; previous_redirect_uris: string | null };

/** When this session's passkey verification happened, if it is fresh; null otherwise. */
async function freshPasskey(env: AuthEnv, userId: string, sessionId: string): Promise<number | null> {
  const row = await env.DB.prepare(
    "SELECT a.verified_at FROM nathan_admin_assurance a WHERE a.session_id=? AND a.user_id=? AND a.method='passkey' " +
    "AND a.verified_at BETWEEN unixepoch()-? AND unixepoch() AND EXISTS(SELECT 1 FROM passkey p WHERE p.userId=a.user_id)"
  ).bind(sessionId, userId, STEP_UP_SECONDS).first<{ verified_at: number }>();
  return typeof row?.verified_at === "number" ? row.verified_at : null;
}

async function approver(request: Request, env: AuthEnv, auth: any): Promise<Approver> {
  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
  const user = session?.user, sessionId = session?.session?.id;
  if (!user || typeof user.id !== "string" || typeof sessionId !== "string") return { kind: "step_up" };
  if (!await isAdminPrincipal(user, env)) return { kind: "not_admin" };
  const assurance = await adminAssurance(env, user.id, sessionId, true);
  if (!assurance.ok && assurance.reason === "enrollment_incomplete") return { kind: "enrollment" };
  const verifiedAt = assurance.ok ? await freshPasskey(env, user.id, sessionId) : null;
  if (verifiedAt === null) return { kind: "step_up" };
  return { kind: "ok", userId: user.id, email: user.email, sessionId, verifiedAt };
}

/**
 * NATH-68 review S1: the verification must have been made after this approval was requested and
 * not have decided another approval. One passkey tap decides one approval.
 */
async function evidenceFor(env: AuthEnv, who: Extract<Approver, { kind: "ok" }>, row: ApprovalRow) {
  if (who.verifiedAt < row.created_at) return false;
  const used = await env.DB.prepare("SELECT 1 AS used FROM nathan_oauth_client_approval_evidence_uses WHERE session_id=? AND verified_at=?")
    .bind(who.sessionId, who.verifiedAt).first();
  return !used;
}

async function csrfFor(env: AuthEnv, sessionId: string, digest: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("nathan-client-approval:" + sessionId + ":" + digest))));
}

const GONE = "This approval link has expired, was already used, or was replaced by a newer request. Ask the agent to request a new one.";

function refusal(kind: "step_up" | "not_admin" | "enrollment", method: string): Response {
  if (kind === "not_admin") return approvalOutcomePage("Administrator required", "Only an allowlisted Nathan administrator can approve this. Nothing was changed.", false, 403);
  if (kind === "enrollment") return approvalOutcomePage("Finish administrator setup",
    "Enroll the authenticators your installation requires under Account security, then open this link again. Nothing was changed.", false, 403);
  // Nothing about the request is shown before a fresh passkey verification.
  return method === "GET"
    ? approvalStepUpPage()
    : approvalOutcomePage("Confirm it's you first",
      "Each approval needs its own passkey confirmation, made after the request. Open the link again and use your passkey. Nothing was changed.", false, 403);
}

/** How Better Auth decides whether this client must use PKCE (isPKCERequired in @better-auth/oauth-provider). */
function pkceRule(tokenEndpointAuthMethod: string | null, requirePKCE: unknown): string {
  if (tokenEndpointAuthMethod === "none") return "Required (public client)";
  if (requirePKCE === null || requirePKCE === undefined || Number(requirePKCE) === 1) return "Required";
  return "Not required (still required when offline_access is asked for without an OpenID nonce)";
}

/** GET shows the request, POST approves or denies it. The token is the path segment after APPROVAL_PATH. */
export async function handleClientApproval(request: Request, env: AuthEnv, auth: any): Promise<Response> {
  if (request.method !== "GET" && request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "GET, POST" } });
  const url = new URL(request.url);
  const token = url.pathname.slice(APPROVAL_PATH.length);
  // Shared Access mode serves this only on the verified administrator host.
  if (!mayUseAdminSurface(env) || !TOKEN.test(token)) return approvalOutcomePage("Not found", "There is no approval here.", false, 404);
  if (request.method === "POST" && (request.headers.get("Origin") !== browserOrigin(env) || request.headers.get("Sec-Fetch-Site") === "cross-site"))
    return approvalOutcomePage("Request refused", "Approve on this page only. Nothing was changed.", false, 403);

  const who = await approver(request, env, auth);
  if (who.kind !== "ok") return refusal(who.kind, request.method);

  const digest = await sha256(token);
  const row = await env.DB.prepare(
    "SELECT client_id, fingerprint, requested_by, created_at, expires_at, requester_client_id, reasons, previous_redirect_uris " +
    "FROM nathan_oauth_client_approvals WHERE token_digest=?"
  ).bind(digest).first<ApprovalRow>();
  if (!row || row.expires_at <= Math.floor(Date.now() / 1000)) {
    if (row) await env.DB.batch([
      env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest),
      auditStatement(env, who.userId, row.client_id, "expired")
    ]);
    return approvalOutcomePage("Approval unavailable", GONE, false, 410);
  }
  if (!await evidenceFor(env, who, row)) return refusal("step_up", request.method);
  const snapshot = await clientSnapshot(env, row.client_id);
  if (!snapshot || snapshot.fingerprint !== row.fingerprint) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest),
      auditStatement(env, who.userId, row.client_id, "voided_changed")
    ]);
    return approvalOutcomePage("The client changed", "This client was changed after the approval was requested, so the request is void. " +
      "Review the client and ask the agent to request a new approval. Nothing was enabled.", false, 409);
  }
  const csrf = await csrfFor(env, who.sessionId, digest);

  if (request.method === "GET") {
    const [requester, agent] = await env.DB.batch([
      env.DB.prepare('SELECT "email" FROM "user" WHERE "id"=?').bind(row.requested_by),
      env.DB.prepare('SELECT "name" FROM "oauthClient" WHERE "clientId"=?').bind(row.requester_client_id ?? "")
    ]);
    const c = snapshot.client;
    const reasons = row.reasons.split(" ").filter((r): r is Reason => Object.hasOwn(REASONS, r));
    const view: ClientApprovalView = {
      clientId: c.clientId, name: c.name ?? "", redirectUris: list(c.redirectUris), postLogoutRedirectUris: list(c.postLogoutRedirectUris),
      scopes: list(c.scopes), grantTypes: list(c.grantTypes), resources: snapshot.resources,
      tokenEndpointAuthMethod: c.tokenEndpointAuthMethod ?? "client_secret_basic (default)", pkce: pkceRule(c.tokenEndpointAuthMethod, c.requirePKCE),
      reasons: reasons.length ? reasons.map(r => REASONS[r]) : ["Not recorded."],
      previousRedirectUris: row.previous_redirect_uris === null ? null : list(row.previous_redirect_uris),
      requesterClientId: row.requester_client_id, requesterClientName: (agent.results[0] as { name: string | null } | undefined)?.name ?? null,
      requestedBy: (requester.results[0] as { email: string } | undefined)?.email ?? row.requested_by,
      requestedAt: row.created_at, expiresAt: row.expires_at, approverEmail: who.email
    };
    return approvalDetailsPage(view, csrf, url.pathname);
  }

  let form: URLSearchParams;
  try {
    if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded") throw Error();
    const raw = await request.text();
    if (raw.length > 2048) throw Error();
    form = new URLSearchParams(raw);
  } catch { return approvalOutcomePage("Request refused", "The form was malformed. Nothing was changed.", false, 400); }
  if (!constantTimeEqual(form.get("csrf") ?? "", csrf)) return approvalOutcomePage("Request refused", "This page expired; open the link again. Nothing was changed.", false, 403);
  const decision = form.get("decision");
  if (decision !== "approve" && decision !== "deny") return approvalOutcomePage("Request refused", "Choose Approve or Deny. Nothing was changed.", false, 400);

  // Every statement of a decision is one D1 transaction guarded by the unexpired approval with the
  // fingerprint just checked (0054/0055 triggers delete it on any change) and by this passkey
  // verification being used for this approval: the first statement records the use only for a
  // verification made after the request, in the freshness window, and not used before (S1). So a
  // concurrent decision, a change, an expiry or a reused verification changes nothing.
  // ?1 digest, ?2 client, ?3 fingerprint, ?4 session, ?5 verified_at; extras from ?6.
  const guard = "EXISTS(SELECT 1 FROM nathan_oauth_client_approvals WHERE token_digest=?1 AND client_id=?2 AND fingerprint=?3 AND expires_at>unixepoch()) " +
    "AND EXISTS(SELECT 1 FROM nathan_oauth_client_approval_evidence_uses WHERE session_id=?4 AND verified_at=?5 AND token_digest=?1)";
  const statement = (sql: string, ...extra: unknown[]) =>
    env.DB.prepare(sql).bind(digest, row.client_id, row.fingerprint, who.sessionId, who.verifiedAt, ...extra);
  const useEvidence = statement(
    "INSERT OR IGNORE INTO nathan_oauth_client_approval_evidence_uses(session_id,verified_at,token_digest) " +
    "SELECT a.session_id,a.verified_at,?1 FROM nathan_admin_assurance a JOIN nathan_oauth_client_approvals o ON o.token_digest=?1 " +
    "AND o.client_id=?2 AND o.fingerprint=?3 AND o.expires_at>unixepoch() " +
    "WHERE a.session_id=?4 AND a.verified_at=?5 AND a.user_id=?6 AND a.method='passkey' " +
    "AND a.verified_at>=o.created_at AND a.verified_at BETWEEN unixepoch()-?7 AND unixepoch()", who.userId, STEP_UP_SECONDS);
  const settle = statement("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?1 AND " + guard);
  // Nothing applied: the approval is gone (410), or this verification was used meanwhile (tap again).
  const unapplied = async () => await env.DB.prepare("SELECT 1 AS live FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest).first()
    ? refusal("step_up", "POST") : approvalOutcomePage("Approval unavailable", GONE, false, 410);

  if (decision === "deny") {
    const results = await env.DB.batch([
      useEvidence,
      // N1: audited only when this request decides the approval.
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?2,'denied' WHERE " + guard,
        crypto.randomUUID(), who.userId, AUDIT_ACTION),
      settle
    ]);
    if (!results[2].meta?.changes) return unapplied();
    return approvalOutcomePage("Request denied", "The client stays disabled. The agent can see this with nathan_client_approval_status.", true);
  }

  const results = await env.DB.batch([
    useEvidence,
    // N4: like Identity Studio's enable (Better Auth's admin update), stamp updatedAt. Better Auth
    // 1.7 keeps no client cache (only an opt-in resource cache Nathan doesn't use), so SQL is enough.
    statement('UPDATE "oauthClient" SET "disabled"=0,"updatedAt"=?6 WHERE "clientId"=?2 AND ' + guard, new Date().toISOString()),
    statement(clearStudioEnableSql + "?2 AND " + guard),
    statement("UPDATE nathan_realm_clients SET status='registered',updated_at=unixepoch() WHERE oauth_client_id=?2 AND " + guard),
    statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,'oauth_client_enable',?2,'succeeded_passkey_approval' WHERE " + guard,
      crypto.randomUUID(), who.userId),
    statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?9,'approved' WHERE " + guard,
      crypto.randomUUID(), who.userId, AUDIT_ACTION,
      row.client_id + " requested_by=" + row.requested_by + " requester=" + (row.requester_client_id ?? "-")),
    settle
  ]);
  if (!results[1].meta?.changes) return unapplied();
  return approvalOutcomePage("Client enabled", "“" + (snapshot.client.name || row.client_id) + "” (" + row.client_id +
    ") is enabled. Every sign-in through an administrator MCP client still shows the consent screen.", true);
}
