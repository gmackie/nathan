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
import { APPROVAL_PATH, AUDIT_ACTION, auditStatement, b64url, clientSnapshot, list, sha256 } from "./client-approval";
import { approvalDetailsPage, approvalOutcomePage, approvalStepUpPage, type ClientApprovalView } from "./client-approval-pages.tsx";

const STEP_UP_SECONDS = 900;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

type Approver = { kind: "ok"; userId: string; email: string; sessionId: string } | { kind: "step_up" | "not_admin" | "enrollment" };

async function freshPasskey(env: AuthEnv, userId: string, sessionId: string) {
  return Boolean(await env.DB.prepare(
    "SELECT 1 AS ok FROM nathan_admin_assurance a WHERE a.session_id=? AND a.user_id=? AND a.method='passkey' " +
    "AND a.verified_at BETWEEN unixepoch()-? AND unixepoch() AND EXISTS(SELECT 1 FROM passkey p WHERE p.userId=a.user_id)"
  ).bind(sessionId, userId, STEP_UP_SECONDS).first());
}

async function approver(request: Request, env: AuthEnv, auth: any): Promise<Approver> {
  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
  const user = session?.user, sessionId = session?.session?.id;
  if (!user || typeof user.id !== "string" || typeof sessionId !== "string") return { kind: "step_up" };
  if (!await isAdminPrincipal(user, env)) return { kind: "not_admin" };
  const assurance = await adminAssurance(env, user.id, sessionId, true);
  if (!assurance.ok && assurance.reason === "enrollment_incomplete") return { kind: "enrollment" };
  if (!assurance.ok || !await freshPasskey(env, user.id, sessionId)) return { kind: "step_up" };
  return { kind: "ok", userId: user.id, email: user.email, sessionId };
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
    : approvalOutcomePage("Confirm it's you first", "Your passkey verification expired. Open the link again. Nothing was changed.", false, 403);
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
    "SELECT client_id, fingerprint, requested_by, created_at, expires_at FROM nathan_oauth_client_approvals WHERE token_digest=?"
  ).bind(digest).first<{ client_id: string; fingerprint: string; requested_by: string; created_at: number; expires_at: number }>();
  if (!row || row.expires_at <= Math.floor(Date.now() / 1000)) {
    if (row) await env.DB.batch([
      env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest),
      auditStatement(env, who.userId, row.client_id, "expired")
    ]);
    return approvalOutcomePage("Approval unavailable", GONE, false, 410);
  }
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
    const requester = await env.DB.prepare('SELECT "email" FROM "user" WHERE "id"=?').bind(row.requested_by).first<{ email: string }>();
    const view: ClientApprovalView = {
      clientId: snapshot.client.clientId, name: snapshot.client.name ?? "", redirectUris: list(snapshot.client.redirectUris),
      scopes: list(snapshot.client.scopes), grantTypes: list(snapshot.client.grantTypes), resources: snapshot.resources,
      requestedBy: requester?.email ?? row.requested_by, requestedAt: row.created_at, expiresAt: row.expires_at, approverEmail: who.email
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

  if (decision === "deny") {
    const [deleted] = await env.DB.batch([
      env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest),
      auditStatement(env, who.userId, row.client_id, "denied")
    ]);
    if (!deleted.meta?.changes) return approvalOutcomePage("Approval unavailable", GONE, false, 410);
    return approvalOutcomePage("Request denied", "The client stays disabled. The agent can see this with nathan_client_approval_status.", true);
  }
  if (decision !== "approve") return approvalOutcomePage("Request refused", "Choose Approve or Deny. Nothing was changed.", false, 400);

  // Every statement is guarded by the unexpired approval with the fingerprint just checked; the
  // batch is one transaction, so a concurrent use, change (0054 triggers) or expiry changes nothing.
  const guard = "EXISTS(SELECT 1 FROM nathan_oauth_client_approvals WHERE token_digest=?1 AND client_id=?2 AND fingerprint=?3 AND expires_at>unixepoch())";
  const results = await env.DB.batch([
    env.DB.prepare('UPDATE "oauthClient" SET "disabled"=0 WHERE "clientId"=?2 AND ' + guard).bind(digest, row.client_id, row.fingerprint),
    env.DB.prepare("UPDATE nathan_mcp_client_registrations SET studio_enable_required=0 WHERE client_id=?2 AND " + guard).bind(digest, row.client_id, row.fingerprint),
    env.DB.prepare("UPDATE nathan_realm_clients SET status='registered',updated_at=unixepoch() WHERE oauth_client_id=?2 AND " + guard).bind(digest, row.client_id, row.fingerprint),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?4,?5,'oauth_client_enable',?2,'succeeded_passkey_approval' WHERE " + guard)
      .bind(digest, row.client_id, row.fingerprint, crypto.randomUUID(), who.userId),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?4,?5,'" + AUDIT_ACTION + "',?6,'approved' WHERE " + guard)
      .bind(digest, row.client_id, row.fingerprint, crypto.randomUUID(), who.userId, row.client_id + " requested_by=" + row.requested_by),
    env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest)
  ]);
  if (!results[0].meta?.changes) return approvalOutcomePage("Approval unavailable", GONE, false, 410);
  return approvalOutcomePage("Client enabled", "“" + (snapshot.client.name || row.client_id) + "” (" + row.client_id +
    ") is enabled. Every sign-in through an administrator MCP client still shows the consent screen.", true);
}
