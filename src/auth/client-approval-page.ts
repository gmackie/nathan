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
import { APPROVAL_PATH, AUDIT_ACTION, MCP_CLIENT_ID, MCP_ENABLE_ACTION, REASONS, SELF_REGISTERED_GRANTS, SELF_REGISTERED_PENDING, SETTING_ACTION,
  SETTING_KEY, STEP_UP_SECONDS, approvalTarget, b64url, clearStudioEnableSql, clientSnapshot, list, sha256, type Reason } from "./client-approval";
import { approvalDetailsPage, approvalOutcomePage, approvalSettingPage, approvalStepUpPage, type ClientApprovalView } from "./client-approval-pages.tsx";

const TOKEN = /^[A-Za-z0-9_-]{43}$/;

export type Approver = { kind: "ok"; userId: string; email: string; sessionId: string; verifiedAt: number } | { kind: "step_up" | "not_admin" | "enrollment" };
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

export async function approver(request: Request, env: AuthEnv, auth: any): Promise<Approver> {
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
  // A setting approval (migration 0066) is audited under its own action, naming the server.

  const isSetting = row !== null && SETTING_KEY.test(row.client_id);
  const decisionAction = isSetting ? SETTING_ACTION + "_approval" : AUDIT_ACTION;

  const audited = async (outcome: string) => row
    ? env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), who.userId, decisionAction, await approvalTarget(env, row.client_id), outcome)
    : null;

  if (!row || row.expires_at <= Math.floor(Date.now() / 1000)) {
    const expired = await audited("expired");

    if (row && expired) await env.DB.batch([env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest), expired]);

    return approvalOutcomePage("Approval unavailable", GONE, false, 410);
  }
  if (!await evidenceFor(env, who, row)) return refusal("step_up", request.method);
  const snapshot = await clientSnapshot(env, row.client_id);
  if (!snapshot || snapshot.fingerprint !== row.fingerprint) {
    const voided = await audited("voided_changed");

    await env.DB.batch([env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest), ...(voided ? [voided] : [])]);

    if (isSetting) return approvalOutcomePage("The server changed", "This MCP server was changed after the approval was requested, so the request is void. " +
      "Ask the agent to request a new approval. Nothing was changed.", false, 409);

    return approvalOutcomePage("The client changed", "This client was changed after the approval was requested, so the request is void. " +
      "Review the client and ask the agent to request a new approval. Nothing was enabled.", false, 409);
  }
  const csrf = await csrfFor(env, who.sessionId, digest);

  const setting = snapshot.setting;

  // A setting approval whose server already has the requested value decides nothing (two opposite
  // requests raced): refuse it before any passkey evidence is used.
  if (setting && setting.current === setting.next) {
    const voided = await audited("voided_changed");

    await env.DB.batch([env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest), ...(voided ? [voided] : [])]);

    return approvalOutcomePage("Nothing to change", "This MCP server already has the requested setting, so the request is void. Nothing was changed.", false, 409);
  }

  const target = await approvalTarget(env, row.client_id);

  if (request.method === "GET" && setting) {
    const requester = await env.DB.prepare('SELECT "email" FROM "user" WHERE "id"=?').bind(row.requested_by).first<{ email: string }>();

    return approvalSettingPage({ ...setting, requestedBy: requester?.email ?? row.requested_by, requestedAt: row.created_at, expiresAt: row.expires_at,
      approverEmail: who.email, requesterClientId: row.requester_client_id }, csrf, url.pathname);
  }

  if (request.method === "GET") {
    // The asking client is a Better Auth admin MCP client, also for a registered /mcp-oauth client.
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

  const useEvidenceSql = "INSERT OR IGNORE INTO nathan_oauth_client_approval_evidence_uses(session_id,verified_at,token_digest) " +
    "SELECT a.session_id,a.verified_at,?1 FROM nathan_admin_assurance a JOIN nathan_oauth_client_approvals o ON o.token_digest=?1 " +
    "AND o.client_id=?2 AND o.fingerprint=?3 AND o.expires_at>unixepoch() " +
    "WHERE a.session_id=?4 AND a.verified_at=?5 AND a.user_id=?6 AND a.method='passkey' " +
    "AND a.verified_at>=o.created_at AND a.verified_at BETWEEN unixepoch()-?7 AND unixepoch()";

  const useEvidence = statement(useEvidenceSql, who.userId, STEP_UP_SECONDS);
  const settle = statement("DELETE FROM nathan_oauth_client_approvals WHERE token_digest=?1 AND " + guard);
  // Nothing applied: the approval is gone (410), or this verification was used meanwhile (tap again).
  const unapplied = async () => await env.DB.prepare("SELECT 1 AS live FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest).first()
    ? refusal("step_up", "POST") : approvalOutcomePage("Approval unavailable", GONE, false, 410);

  if (decision === "deny") {
    const results = await env.DB.batch([
      useEvidence,
      // N1: audited only when this request decides the approval.
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?9,'denied' WHERE " + guard,
        crypto.randomUUID(), who.userId, decisionAction, target),
      settle
    ]);
    if (!results[2].meta?.changes) return unapplied();

    if (setting) return approvalOutcomePage("Request denied", "The setting stays as it was. Nothing was revoked.", true);

    return approvalOutcomePage("Request denied", "The client stays disabled. The agent can see this with nathan_client_approval_status.", true);
  }

  // Migration 0066: switch the server's registered-clients-only setting. Every statement is guarded
  // by the approval, so the audit rows (with the counts, taken before anything is deleted) and the
  // revocation happen only if the switch does; the switch comes last because the setting change's
  // trigger deletes the approval itself.
  if (setting) {
    const on = setting.next;

    // Every statement of the switch, the evidence use included, also requires that the stored
    // request still asks for this value and the server does not have it yet, so an approval that
    // cannot switch anything writes no audit row, revokes nothing and uses no passkey tap.
    const switchable = " AND EXISTS(SELECT 1 FROM nathan_mcp_setting_approvals s JOIN nathan_mcp_resources r ON r.identifier=s.identifier " +
      "WHERE s.approval_key=?2 AND s.next=" + (on ? 1 : 0) + " AND r.registered_clients_only<>" + (on ? 1 : 0) + ")";

    const switchGuard = guard + switchable;

    const revoke = on ? [
      statement("DELETE FROM nathan_mcp_artifacts WHERE hash IN (" + SELF_REGISTERED_PENDING.replaceAll("?1", "?6") + ") AND " + switchGuard, setting.identifier),
      statement("DELETE FROM nathan_mcp_grants WHERE id IN (" + SELF_REGISTERED_GRANTS.replaceAll("?1", "?6") + ") AND " + switchGuard, setting.identifier)
    ] : [];

    const counts = on
      ? "||' revoked_grants='||(SELECT count(*) FROM (" + SELF_REGISTERED_GRANTS.replaceAll("?1", "?9") + "))" +
        "||' revoked_pending='||(SELECT count(*) FROM (" + SELF_REGISTERED_PENDING.replaceAll("?1", "?9") + "))"
      : "";

    const switched = await env.DB.batch([
      env.DB.prepare(useEvidenceSql + switchable).bind(digest, row.client_id, row.fingerprint, who.sessionId, who.verifiedAt, who.userId, STEP_UP_SECONDS),
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?9||' from='||?10||' to='||?11" + counts +
        ",'succeeded_passkey_approval' WHERE " + switchGuard, crypto.randomUUID(), who.userId, SETTING_ACTION, setting.identifier,
        setting.current ? "1" : "0", on ? "1" : "0"),
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?9,'approved' WHERE " + switchGuard,
        crypto.randomUUID(), who.userId, decisionAction, target + " requested_by=" + row.requested_by + " requester=" + (row.requester_client_id ?? "-")),
      ...revoke,
      statement("UPDATE nathan_mcp_resources SET registered_clients_only=?6, updated_at=unixepoch() WHERE identifier=?7 AND registered_clients_only<>?6 AND " + switchGuard,
        on ? 1 : 0, setting.identifier)
    ]);

    if (!switched.at(-1)?.meta?.changes) {
      // The approval still stands but can no longer switch anything (the request or the setting
      // changed): say so, rather than asking for another passkey tap that would not help.
      const stillSwitchable = await env.DB.prepare("SELECT 1 AS ok FROM nathan_mcp_setting_approvals s JOIN nathan_mcp_resources r ON r.identifier=s.identifier " +
        "WHERE s.approval_key=? AND s.next=? AND r.registered_clients_only<>?").bind(row.client_id, on ? 1 : 0, on ? 1 : 0).first();

      if (!stillSwitchable) return approvalOutcomePage("Nothing to switch",
        "The server's setting or the request changed after this approval was made, so it cannot switch anything. Nothing was changed and no passkey confirmation was used. Ask for a new approval if one is still needed.", false, 409);

      return unapplied();
    }

    return approvalOutcomePage(on ? "Registered clients only" : "Self-registration allowed", on
      ? setting.identifier + " now accepts only clients an administrator registered for it. " + setting.selfRegisteredGrants +
        " self-registered connection(s) were revoked for good; turning the setting off does not bring them back."
      : setting.identifier + " accepts self-registered clients again. Connections revoked when it was switched on stay revoked.", true);
  }

  // Migration 0066: an administrator-registered /mcp-oauth client, enabled for its one bound server.
  if (MCP_CLIENT_ID.test(row.client_id)) {
    const bound = snapshot.resources[0] ?? "";

    const enabled = await env.DB.batch([
      useEvidence,
      statement("UPDATE nathan_mcp_clients SET disabled=0 WHERE client_id=?2 AND registered=1 AND registered_resource=?6 AND " + guard, bound),
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?9,'succeeded_passkey_approval' WHERE " + guard,
        crypto.randomUUID(), who.userId, MCP_ENABLE_ACTION, row.client_id + " resource=" + bound),
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?6,?7,?8,?9,'approved' WHERE " + guard,
        crypto.randomUUID(), who.userId, AUDIT_ACTION,
        row.client_id + " resource=" + bound + " requested_by=" + row.requested_by + " requester=" + (row.requester_client_id ?? "-")),
      settle
    ]);

    if (!enabled[1].meta?.changes) return unapplied();

    return approvalOutcomePage("Client enabled", "“" + (snapshot.client.name || row.client_id) + "” (" + row.client_id +
      ") is enabled for " + bound + " only. Each person who connects it still sees the consent screen.", true);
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
