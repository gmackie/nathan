/**
 * NATH-68 (owner decision 2026-12-07): an agent may ask to enable a client that only a person may
 * enable, but a person approves it with a passkey. A stolen admin MCP token is not enough.
 *
 * Studio-only clients (clientNeedsPerson): the built-in nathan-mcp, purpose admin-mcp registrations,
 * clients linked to <origin>/mcp, and clients marked studio_enable_required (a live client whose
 * redirects or secret were changed, or that was disabled, over MCP). Why a registration is marked is
 * kept with the mark (markStudioEnableReason), with the redirect URIs it had before an MCP change.
 *
 * nathan_client_set_disabled {disabled:false} on one of them creates a pending approval
 * (requestClientApproval) and returns its link instead of enabling it:
 * - a random 256-bit token, returned once; only its SHA-256 is stored;
 * - one per client, expiring after APPROVAL_TTL_SECONDS;
 * - recording the requesting MCP OAuth client, why the client needs a person and, after a redirect
 *   change, the previous redirect URIs, for the page to show;
 * - bound to the client id and a fingerprint of every "oauthClient" column except "disabled",
 *   "createdAt" and "updatedAt", and of its resource links (NATH-68 review S2). Migration 0055's
 *   triggers (and 0054's for deletes and resource links) drop the approval whenever those change,
 *   in the same transaction, and the page recomputes the fingerprint.
 *
 * /approve/oauth-client/<token> (handleClientApproval, ./client-approval-page.ts) needs a signed-in,
 * allowlisted administrator passing the admin assurance policy with a passkey verification on this
 * session made after the approval was requested, in the last 15 minutes, and not yet used for another
 * decision (review S1): each approval or denial takes its own passkey tap, recorded in
 * nathan_oauth_client_approval_evidence_uses in the decision's transaction. Without one, the page only
 * offers the passkey step-up (a passkey sign-in, which records the evidence) and shows nothing about
 * the request. POSTs are same-origin forms with a session-bound CSRF token. Approve re-checks the
 * fingerprint and enables the client, clears studio_enable_required, deletes the approval and audits
 * in one D1 transaction guarded by the approval row and the evidence use, so a reused, expired or
 * voided approval or a reused passkey verification changes nothing. The page never redirects.
 */
import type { AuthEnv } from "./env.ts";
import { nathanMcpResources } from "./mcp-endpoints.ts";

export const APPROVAL_TTL_SECONDS = 600;
/** How long a passkey verification stays fresh for an approval decision (as for Open Approval). */
export const STEP_UP_SECONDS = 900;
export const APPROVAL_PATH = "/approve/oauth-client/";
export const AUDIT_ACTION = "oauth_client_enable_approval";
/** The only "oauthClient" columns a change to which leaves a pending approval valid (migration 0055). */
export const FINGERPRINT_EXCLUDED_COLUMNS = Object.freeze(["disabled", "createdAt", "updatedAt"]);

/** Why a client needs a person to enable it, as recorded (space-separated) on the mark and the approval. */
export const REASONS = Object.freeze({
  fleet_setup: "The operator requested passkey approval before this client goes live.",
  admin_mcp: "It can get administrator MCP access: it is Nathan's own MCP client, was registered for admin MCP, or is linked to this server's /mcp.",
  redirects_changed: "Its redirect URIs were changed over MCP after it had been live.",
  secret_rotated: "Its client secret was rotated over MCP after it had been live.",
  disabled_live: "It was disabled over MCP while it was live.",
  changed_or_disabled_live: "Its redirect URIs or secret were changed, or it was disabled, over MCP while it was live (marked before Nathan recorded which)."
});
export type Reason = keyof typeof REASONS;

const hex = (bytes: ArrayBuffer) => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
export const sha256 = async (text: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
export const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
/** Where an administrator's browser reaches Nathan's privileged pages (the Access host in shared Access mode). */
const approvalOrigin = (env: AuthEnv) => new URL(env.NATHAN_ADMIN_ORIGIN ?? env.NATHAN_ISSUER).origin;

export const auditStatement = (env: AuthEnv, actor: string, target: string, outcome: string) =>
  env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
    .bind(crypto.randomUUID(), actor, AUDIT_ACTION, target, outcome);

/**
 * Records why a registration marked studio_enable_required needs a person (with, for a redirect
 * change, the redirect URIs before the first such change). Run after the mark, in its batch; only a
 * marked registration is touched. `liveOnly` also requires the client to be enabled at that point.
 */
export function markStudioEnableReason(env: AuthEnv, clientId: string, reason: Reason, previousRedirects: string | null = null, liveOnly = false) {
  return env.DB.prepare(
    "UPDATE nathan_mcp_client_registrations SET studio_enable_reasons=CASE " +
    "WHEN instr(' '||COALESCE(studio_enable_reasons,'')||' ',' '||?2||' ')>0 THEN studio_enable_reasons " +
    "ELSE trim(COALESCE(studio_enable_reasons,'')||' '||?2) END, " +
    "studio_enable_previous_redirects=COALESCE(studio_enable_previous_redirects,?3) WHERE client_id=?1 AND studio_enable_required=1" +
    (liveOnly ? ' AND EXISTS(SELECT 1 FROM "oauthClient" WHERE "clientId"=?1 AND COALESCE("disabled",0)=0)' : "")
  ).bind(clientId, reason, previousRedirects);
}

/** A person enabled the client (Studio or an approval): it no longer waits for one. */
export const clearStudioEnableSql =
  "UPDATE nathan_mcp_client_registrations SET studio_enable_required=0,studio_enable_reasons=NULL,studio_enable_previous_redirects=NULL WHERE client_id=";

/** Why only a person may enable `clientId`; empty when MCP may enable it directly. */
export async function personReasons(env: AuthEnv, clientId: string): Promise<{ reasons: Reason[]; previousRedirects: string | null }> {
  const row = await env.DB.prepare(
    "SELECT (?1='nathan-mcp' " +
    "OR EXISTS(SELECT 1 FROM nathan_mcp_client_registrations WHERE client_id=?1 AND purpose='admin-mcp') " +
    "OR EXISTS(SELECT 1 FROM \"oauthClientResource\" WHERE \"clientId\"=?1 AND \"resourceId\" IN (?2,?3))) AS admin_mcp, " +
    "r.studio_enable_required AS required, r.studio_enable_reasons AS recorded, r.studio_enable_previous_redirects AS previous " +
    "FROM (SELECT 1) LEFT JOIN nathan_mcp_client_registrations r ON r.client_id=?1"
  ).bind(clientId, ...nathanMcpResources(env)).first<{ admin_mcp: number; required: number | null; recorded: string | null; previous: string | null }>();
  const reasons: Reason[] = [];
  if (row?.admin_mcp) reasons.push("admin_mcp");
  if (row?.required === 1) {
    const recorded = (row.recorded ?? "").split(" ").filter((r): r is Reason => Object.hasOwn(REASONS, r));
    for (const r of recorded) if (!reasons.includes(r)) reasons.push(r);
    if (!reasons.length) reasons.push("changed_or_disabled_live");
  }
  return { reasons, previousRedirects: row?.required === 1 && reasons.includes("redirects_changed") ? row.previous : null };
}

/** Whether only a person may enable `clientId` (see the module comment). */
export async function clientNeedsPerson(env: AuthEnv, clientId: string): Promise<boolean> {
  return (await personReasons(env, clientId)).reasons.length > 0;
}

/** A stored list column (JSON array or space-separated) as strings. */
export function list(value: unknown): string[] {
  if (value === null || value === undefined || value === "") return [];
  const text = String(value);
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed.map(String);
  } catch { /* space-separated */ }
  return text.split(/\s+/).filter(Boolean);
}

type ClientRow = Record<string, unknown> & { clientId: string; name: string | null; disabled: number | null; redirectUris: string;
  postLogoutRedirectUris: string | null; scopes: string | null; grantTypes: string | null; tokenEndpointAuthMethod: string | null; requirePKCE: number | null };

/**
 * The client's row, its fingerprint and what the page shows; null for an unknown client. The
 * fingerprint covers every column but FINGERPRINT_EXCLUDED_COLUMNS, whatever columns the table has,
 * and every resource link.
 */
export async function clientSnapshot(env: AuthEnv, clientId: string) {
  const [clients, links] = await env.DB.batch([
    env.DB.prepare('SELECT * FROM "oauthClient" WHERE "clientId"=?').bind(clientId),
    env.DB.prepare('SELECT "resourceId","metadata" FROM "oauthClientResource" WHERE "clientId"=? ORDER BY "resourceId","id"').bind(clientId)
  ]);
  const client = clients.results[0] as ClientRow | undefined;
  if (!client) return null;
  const linkRows = links.results as { resourceId: string; metadata: unknown }[];
  const columns = Object.keys(client).filter(c => !FINGERPRINT_EXCLUDED_COLUMNS.includes(c)).sort();
  const fingerprint = await sha256(JSON.stringify(["nathan-client-approval-v2", columns.map(c => [c, client[c] ?? null]),
    linkRows.map(r => [r.resourceId, r.metadata ?? null])]));
  return { client, resources: linkRows.map(r => r.resourceId), fingerprint };
}

/**
 * The MCP answer to enabling a Studio-only client: a new pending approval (replacing any earlier one
 * for the client). Audited as requested. The token appears only in the returned link.
 */
export async function requestClientApproval(env: AuthEnv, clientId: string, actor: string, requesterClientId: string | null = null) {
  const snapshot = await clientSnapshot(env, clientId);
  if (!snapshot) throw Error("Unknown OAuth client");
  if (snapshot.client.disabled !== 1)
    return { clientId, disabled: false, approvalRequired: false, note: "The client is already enabled." };
  const { reasons, previousRedirects } = await personReasons(env, clientId);
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await sha256(token);
  // created_at is the database's clock, the same clock that stamps passkey verifications (S1).
  await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE expires_at<=unixepoch() OR client_id=?").bind(clientId),
    env.DB.prepare("DELETE FROM nathan_oauth_client_approval_evidence_uses WHERE verified_at<unixepoch()-?").bind(STEP_UP_SECONDS),
    env.DB.prepare("INSERT INTO nathan_oauth_client_approvals(token_digest,client_id,fingerprint,requested_by,created_at,expires_at," +
      "requester_client_id,reasons,previous_redirect_uris) VALUES (?1,?2,?3,?4,unixepoch(),unixepoch()+?5,?6,?7,?8)")
      .bind(digest, clientId, snapshot.fingerprint, actor, APPROVAL_TTL_SECONDS, requesterClientId, reasons.join(" "), previousRedirects),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT ?1,?2,?3,?4||' expires='||expires_at||' requester='||COALESCE(requester_client_id,'-')||' reasons='||reasons,'requested' " +
      "FROM nathan_oauth_client_approvals WHERE token_digest=?5").bind(crypto.randomUUID(), actor, AUDIT_ACTION, clientId, digest)
  ]);
  const row = await env.DB.prepare("SELECT expires_at FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest).first<{ expires_at: number }>();
  if (!row) throw Error("The approval was voided by a concurrent change to the client; ask again");
  return {
    clientId, disabled: true, approvalRequired: true, approvalUrl: approvalOrigin(env) + APPROVAL_PATH + token, expiresAt: row.expires_at, reasons,
    note: "Only a person may enable this client. Ask an administrator to open approvalUrl and approve it with their passkey within " +
      APPROVAL_TTL_SECONDS / 60 + " minutes. Any change to the client (other than enabling or disabling it) or to its resources voids the approval. " +
      "Check progress with nathan_client_approval_status."
  };
}

/** nathan_client_approval_status: whether the client is enabled and whether an approval is pending. Never returns the token. */
export async function clientApprovalStatus(env: AuthEnv, clientId: unknown) {
  if (typeof clientId !== "string" || !/^[A-Za-z0-9._-]{1,200}$/.test(clientId)) throw Error("Invalid client id");
  const snapshot = await clientSnapshot(env, clientId);
  if (!snapshot) throw Error("Unknown OAuth client");
  const pending = await env.DB.prepare(
    "SELECT fingerprint, requested_by, created_at, expires_at FROM nathan_oauth_client_approvals WHERE client_id=? AND expires_at>unixepoch()"
  ).bind(clientId).first<{ fingerprint: string; requested_by: string; created_at: number; expires_at: number }>();
  const last = await env.DB.prepare(
    "SELECT outcome, created_at FROM nathan_security_audit WHERE action=?1 AND (target=?2 OR substr(target,1,length(?2)+1)=?2||' ') " +
    "ORDER BY created_at DESC, rowid DESC LIMIT 1"
  ).bind(AUDIT_ACTION, clientId).first<{ outcome: string; created_at: unknown }>();
  const enabled = snapshot.client.disabled !== 1;
  const valid = Boolean(pending && pending.fingerprint === snapshot.fingerprint);
  return {
    redirectUris: list(snapshot.client.redirectUris), tokenEndpointAuthMethod: snapshot.client.tokenEndpointAuthMethod,
    clientId, enabled, needsPerson: await clientNeedsPerson(env, clientId),
    approval: pending ? { state: valid ? "pending" : "void", requestedBy: pending.requested_by, createdAt: pending.created_at, expiresAt: pending.expires_at } : null,
    lastDecision: last ? { outcome: last.outcome, at: last.created_at } : null,
    state: enabled ? "enabled" : valid ? "pending" : "none"
  };
}
