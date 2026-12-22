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
  changed_or_disabled_live: "Its redirect URIs or secret were changed, or it was disabled, over MCP while it was live (marked before Nathan recorded which).",
  registered_mcp: "An administrator registered it over MCP for one remote MCP server. It can be used only for that server, and only once a person enables it."
});

/** Migration 0066: administrator-registered /mcp-oauth clients share this approval flow. */
export const MCP_CLIENT_ID = /^nmcp_[A-Za-z0-9_-]{20,80}$/;
export const MCP_ENABLE_ACTION = "mcp_registered_client_enable";

/**
 * Migration 0066: switching a server's registered-clients-only setting, in either direction, is a
 * person's passkey approval too. Its approval row uses this key (one per server, in
 * nathan_mcp_setting_approvals) where other approvals hold a client id.
 */
export const SETTING_KEY = /^mcpset_[A-Za-z0-9_-]{43}$/;
export const SETTING_ACTION = "mcp_resource_registered_only";

/**
 * What turning the setting on removes for good: every connection of a self-registered client to
 * this server (grants, with their refresh tokens and reuse markers by cascade), its unredeemed codes
 * and its open consent screens. ?1 is the server.
 */
export const SELF_REGISTERED_GRANTS = "SELECT id FROM nathan_mcp_grants WHERE resource=?1 AND client_id IN " +
  "(SELECT client_id FROM nathan_mcp_clients WHERE registered=0)";

export const SELF_REGISTERED_PENDING = "SELECT hash FROM nathan_mcp_artifacts WHERE kind IN ('code','consent') AND grant_id IS NULL " +
  "AND json_valid(data) AND json_extract(data,'$.resource')=?1 AND json_extract(data,'$.clientId') IN " +
  "(SELECT client_id FROM nathan_mcp_clients WHERE registered=0)";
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
    "r.studio_enable_required AS required, r.studio_enable_reasons AS recorded, r.studio_enable_previous_redirects AS previous, " +
    "EXISTS(SELECT 1 FROM nathan_mcp_clients WHERE client_id=?1 AND registered=1) AS registered_mcp " +
    "FROM (SELECT 1) LEFT JOIN nathan_mcp_client_registrations r ON r.client_id=?1"
  ).bind(clientId, ...nathanMcpResources(env)).first<{ admin_mcp: number; required: number | null; recorded: string | null; previous: string | null;
    registered_mcp: number }>();
  const reasons: Reason[] = [];

  if (row?.registered_mcp) reasons.push("registered_mcp");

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
  if (MCP_CLIENT_ID.test(clientId)) return mcpClientSnapshot(env, clientId);

  if (SETTING_KEY.test(clientId)) return settingSnapshot(env, clientId);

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

  return { client, resources: linkRows.map(r => r.resourceId), fingerprint, setting: noSetting };
}

/**
 * Migration 0066: an administrator-registered /mcp-oauth client, in the shape the approval page
 * shows. The fingerprint covers every client column but `disabled`, and the bound server's
 * identifier, application, enabled flag and registered-clients-only setting, so an approval is
 * for exactly this client and this server. Null for an unknown or self-registered client.
 */
type McpClientColumn = string | number | null;

type McpClientRecord = { client_id: string; client_name: string; redirect_uris: string; scope: string | null; disabled: number;
  registered_resource: string; [column: string]: McpClientColumn };

type BoundResource = { identifier: string; app_id: string; enabled: number; registered_clients_only: number };

async function mcpClientSnapshot(env: AuthEnv, clientId: string) {
  const row = await env.DB.prepare("SELECT * FROM nathan_mcp_clients WHERE client_id=? AND registered=1").bind(clientId).first<McpClientRecord>();

  if (!row) return null;

  const resource = await env.DB.prepare("SELECT identifier, app_id, enabled, registered_clients_only FROM nathan_mcp_resources WHERE identifier=?")

    .bind(row.registered_resource).first<BoundResource>();

  if (!resource) return null;

  // Every column, whatever columns the table has, except disabled (which the approval changes).
  const columns = Object.entries(row).filter(([column]) => column !== "disabled").sort(([a], [b]) => a < b ? -1 : 1);
  const bound = [resource.identifier, resource.app_id, resource.enabled, resource.registered_clients_only];
  const fingerprint = await sha256(JSON.stringify(["nathan-mcp-client-approval-v1", columns, bound]));

  const client: ClientRow = {
    clientId, name: String(row.client_name), disabled: Number(row.disabled), redirectUris: String(row.redirect_uris),
    postLogoutRedirectUris: null, scopes: row.scope === null ? null : String(row.scope), grantTypes: "authorization_code refresh_token",
    tokenEndpointAuthMethod: "none", requirePKCE: 1
  };

  return { client, resources: [String(resource.identifier)], fingerprint, setting: noSetting };
}

/** Client approvals carry no setting change. */
const noSetting: SettingChange | null = null;

/** The setting change a pending approval is for, and the server it concerns. */
export type SettingChange = { key: string; identifier: string; appId: string; current: boolean; next: boolean;
  /** Live counts when the snapshot was taken, for the page: what turning it on removes. */
  selfRegisteredGrants: number; selfRegisteredPending: number; registeredClients: number };

/**
 * A setting approval in the shape the approval page uses. The fingerprint covers the server's
 * identifier, application, enabled flag, current setting and the requested one, so any change to
 * the server, or the setting reaching the requested value some other way, voids it (the triggers
 * in migration 0066 delete it in the same transaction).
 */
async function settingSnapshot(env: AuthEnv, key: string) {
  const row = await env.DB.prepare("SELECT s.identifier, s.next, r.app_id, r.enabled, r.registered_clients_only FROM nathan_mcp_setting_approvals s " +
    "JOIN nathan_mcp_resources r ON r.identifier=s.identifier WHERE s.approval_key=?")
    .bind(key).first<{ identifier: string; next: number; app_id: string; enabled: number; registered_clients_only: number }>();

  if (!row) return null;

  const [grants, pending, registered] = await env.DB.batch([
    env.DB.prepare("SELECT count(*) AS n FROM (" + SELF_REGISTERED_GRANTS + ")").bind(row.identifier),
    env.DB.prepare("SELECT count(*) AS n FROM (" + SELF_REGISTERED_PENDING + ")").bind(row.identifier),
    env.DB.prepare("SELECT count(*) AS n FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=?").bind(row.identifier)
  ]);

  // SAFETY: each of the three statements above is a single-row `SELECT count(*) AS n`.
  const count = (result: D1Result) => Number((result.results?.[0] as { n?: number } | undefined)?.n ?? 0);

  const fingerprint = await sha256(JSON.stringify(["nathan-mcp-setting-approval-v1", row.identifier, row.app_id, row.enabled,
    row.registered_clients_only, row.next]));

  const setting: SettingChange = { key, identifier: row.identifier, appId: row.app_id, current: row.registered_clients_only === 1,
    next: row.next === 1, selfRegisteredGrants: count(grants), selfRegisteredPending: count(pending), registeredClients: count(registered) };

  const client: ClientRow = {
    clientId: key, name: "Registered clients only " + (setting.next ? "ON" : "OFF") + " for " + row.identifier,
    disabled: setting.current === setting.next ? 0 : 1, redirectUris: "[]", postLogoutRedirectUris: null, scopes: null, grantTypes: null,
    tokenEndpointAuthMethod: null, requirePKCE: null
  };

  return { client, resources: [row.identifier], fingerprint, setting };
}

/** The audit target of an approval row: the server and requested value for a setting approval. */
export async function approvalTarget(env: AuthEnv, clientId: string): Promise<string> {
  if (!SETTING_KEY.test(clientId)) return clientId;

  const row = await env.DB.prepare("SELECT identifier, next FROM nathan_mcp_setting_approvals WHERE approval_key=?").bind(clientId)
    .first<{ identifier: string; next: number }>();

  return row ? row.identifier + " registered_only=" + (row.next === 1 ? "on" : "off") : clientId;
}

/**
 * nathan_mcp_resource_set_registered_only: a pending approval to switch the server's setting to
 * `next` (replacing any earlier request for that server, either direction). Never changes the
 * setting itself. Audited as requested; the token appears only in the returned link.
 */
export async function requestSettingApproval(env: AuthEnv, identifier: string, next: boolean, actor: string, requesterClientId: string | null) {
  const minted = "mcpset_" + b64url(crypto.getRandomValues(new Uint8Array(32)));
  const noChange = { identifier, registeredClientsOnly: next, changed: false, approvalRequired: false, note: "The setting already has this value." };

  // A request for the value the server already has is answered without touching the stored request,
  // so it never replaces (and so voids) a pending approval for the other direction.
  const current = await env.DB.prepare("SELECT registered_clients_only AS value FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
    .bind(identifier).first<{ value: number }>();

  if (!current) throw Error("Unknown MCP server");

  if ((current.value === 1) === next) return noChange;

  const keyRow = await env.DB.prepare("INSERT INTO nathan_mcp_setting_approvals(approval_key,identifier,next) " +
    "SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM nathan_mcp_resources WHERE identifier=?2 AND registered_clients_only<>?3) " +
    "ON CONFLICT(identifier) DO UPDATE SET next=excluded.next RETURNING approval_key").bind(minted, identifier, next ? 1 : 0).first<{ approval_key: string }>();

  // The setting reached the requested value meanwhile: nothing to approve.
  if (!keyRow) return noChange;

  const key = keyRow.approval_key;
  const snapshot = await settingSnapshot(env, key);

  if (!snapshot) throw Error("Unknown MCP server");

  // A concurrent request for the other direction replaced ours: never mint an approval for it.
  if (snapshot.setting.next !== next) throw Error("A concurrent request changed this server's setting request; ask again");

  if (snapshot.setting.current === next) return noChange;

  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await sha256(token);
  const target = identifier + " registered_only=" + (next ? "on" : "off");

  await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE expires_at<=unixepoch() OR client_id=?").bind(key),
    env.DB.prepare("DELETE FROM nathan_oauth_client_approval_evidence_uses WHERE verified_at<unixepoch()-?").bind(STEP_UP_SECONDS),
    // Only while the stored request still asks for `next` and the setting differs from it.
    env.DB.prepare("INSERT INTO nathan_oauth_client_approvals(token_digest,client_id,fingerprint,requested_by,created_at,expires_at,requester_client_id,reasons) " +
      "SELECT ?1,?2,?3,?4,unixepoch(),unixepoch()+?5,?6,'' WHERE EXISTS (SELECT 1 FROM nathan_mcp_setting_approvals s " +
      "JOIN nathan_mcp_resources r ON r.identifier=s.identifier WHERE s.approval_key=?2 AND s.next=?7 AND r.registered_clients_only<>?7)")
      .bind(digest, key, snapshot.fingerprint, actor, APPROVAL_TTL_SECONDS, requesterClientId, next ? 1 : 0),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?1,?2,?3,?4||' expires='||expires_at||' requester='||" +
      "COALESCE(requester_client_id,'-'),'requested' FROM nathan_oauth_client_approvals WHERE token_digest=?5")
      .bind(crypto.randomUUID(), actor, SETTING_ACTION + "_approval", target, digest)
  ]);

  const row = await env.DB.prepare("SELECT expires_at FROM nathan_oauth_client_approvals WHERE token_digest=?").bind(digest).first<{ expires_at: number }>();

  if (!row) throw Error("The approval was voided by a concurrent change to the server; ask again");

  return {
    identifier, registeredClientsOnly: snapshot.setting.current, requested: next, changed: false, approvalRequired: true,
    approvalUrl: approvalOrigin(env) + APPROVAL_PATH + token, expiresAt: row.expires_at,
    selfRegisteredConnections: snapshot.setting.selfRegisteredGrants,
    note: (next
      ? "Only a person may switch this on. Approving permanently revokes " + snapshot.setting.selfRegisteredGrants +
        " self-registered connection(s) to this server; turning the setting off later does not bring them back. "
      : "Only a person may switch this off. Approving lets self-registered clients connect to this server again. ") +
      "Ask an administrator to open approvalUrl and approve it with their passkey within " + APPROVAL_TTL_SECONDS / 60 + " minutes. " +
      "Any change to the server voids the approval."
  };
}

/**
 * The MCP answer to enabling a Studio-only client: a new pending approval (replacing any earlier one
 * for the client). Audited as requested. The token appears only in the returned link.
 */
export async function requestClientApproval(env: AuthEnv, clientId: string, actor: string, requesterClientId: string | null = null) {
  // A setting approval is asked for only with nathan_mcp_resource_set_registered_only.
  if (SETTING_KEY.test(clientId)) throw Error("Unknown OAuth client");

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

  const needsPlan = !enabled && Boolean(await env.DB.prepare(
    "SELECT 1 FROM nathan_mcp_service_clients WHERE client_id=?"
  ).bind(clientId).first());


  return {
    redirectUris: list(snapshot.client.redirectUris), tokenEndpointAuthMethod: snapshot.client.tokenEndpointAuthMethod,
    clientId, enabled, needsPlan, needsPerson: await clientNeedsPerson(env, clientId),
    approval: pending ? { state: valid ? "pending" : "void", requestedBy: pending.requested_by, createdAt: pending.created_at, expiresAt: pending.expires_at } : null,
    lastDecision: last ? { outcome: last.outcome, at: last.created_at } : null,
    state: enabled ? "enabled" : valid ? "pending" : "none"
  };
}
