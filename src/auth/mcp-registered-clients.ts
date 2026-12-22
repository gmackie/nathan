/**
 * Remote MCP servers that accept only administrator-registered clients (migration 0066).
 *
 * Nathan's /mcp-oauth authorization server keeps RFC 7591 dynamic registration for every server, as
 * before. A server with registered_clients_only refuses the clients that registered themselves:
 * clientMayUse in ./mcp-oauth.ts applies at authorize, consent, token (code and refresh) and every
 * grant check. Switching it on also deletes every self-registered connection to the server.
 *
 * Its clients come from an administrator over admin MCP (these tools, behind the usual gates: writes
 * enabled, nathan:admin, a live administrator session with step-up, the exact confirmation):
 * - a public client (no secret, S256 PKCE as for every /mcp-oauth client) with exact redirect URIs,
 *   bound to exactly one server and refused for every other;
 * - created disabled, and enabled only by a person: enabling returns the NATH-68 passkey approval
 *   link (./client-approval.ts), whose fingerprint covers the client and its bound server;
 * - never expiring and never pruned as an unused registration.
 * Turning the setting on or off is a person's passkey approval, like enabling a client; turning it
 * on revokes the server's self-registered connections for good. Disabling a client is direct.
 */
import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { loadResource } from "./mcp-oauth";
import { parseRegistration } from "../shared/mcp-scopes.mjs";
import { isText } from "../shared/security.mjs";
import { b64url, requestClientApproval, requestSettingApproval, MCP_CLIENT_ID } from "./client-approval";

/** No expiry: 9999-12-31T23:59:59Z, so every `expires_at>unixepoch()` check holds. */
const NEVER = 253402300799;
const MAX_CLIENTS_PER_RESOURCE = 20;

/** The admin MCP arguments these tools read (the protocol layer checked their JSON schema). */
type ToolArgs = { identifier?: string; enabled?: boolean; resource?: string; name?: string; redirectUris?: string[]; clientId?: string; disabled?: boolean };

const clean = (value: string) => value.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200);

async function refuse(env: AuthEnv, actor: string, action: string, target: string, message: string): Promise<never> {
  await audit(env, actor, action, clean(target), "rejected").catch(() => {});

  throw Error(message);
}

/**
 * nathan_mcp_resource_set_registered_only: ask a person to switch a server to administrator-
 * registered clients only, or back. Either direction returns a passkey approval link and never
 * changes the setting here. Approving "on" also revokes every self-registered connection to the
 * server in the same transaction (./client-approval-page.ts), so turning it off later revives none.
 */
export async function setRegisteredClientsOnly(env: AuthEnv, args: ToolArgs, actor: string, requesterClientId: string | null) {
  const action = "mcp_resource_registered_only";
  const resource = await loadResource(env, isText(args.identifier) ? args.identifier : null);

  if (!resource) return refuse(env, actor, action, String(args.identifier), "Unknown MCP server");

  if (args.enabled !== true && args.enabled !== false) return refuse(env, actor, action, String(args.identifier), "Invalid enabled flag");

  return requestSettingApproval(env, resource.identifier, args.enabled, actor, requesterClientId);
}

/** nathan_mcp_registered_client_create: a disabled public client for exactly one server. */
export async function createRegisteredClient(env: AuthEnv, args: ToolArgs, actor: string) {
  const action = "mcp_registered_client_register";
  const resource = await loadResource(env, isText(args.resource) ? args.resource : null);

  if (!resource) return refuse(env, actor, action, String(args.resource), "Unknown MCP server");

  let parsed: { client_name: string; redirect_uris: string[] };

  try {
    parsed = parseRegistration({ client_name: args.name, redirect_uris: args.redirectUris, token_endpoint_auth_method: "none" }, new Set());
  } catch (error) {
    return refuse(env, actor, action, resource.identifier, error instanceof Error ? error.message : "Invalid client metadata");
  }

  if (!isText(args.name) || parsed.client_name !== args.name.trim() || parsed.client_name === "MCP client")
    return refuse(env, actor, action, resource.identifier, "Give the client a distinct, plain name (for example Claude Code)");

  const counts = await env.DB.prepare("SELECT count(*) AS n, sum(client_name=?) AS same FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=?")
    .bind(parsed.client_name, resource.identifier).first<{ n: number; same: number | null }>();

  if (Number(counts?.same ?? 0) > 0) return refuse(env, actor, action, resource.identifier, "A client with this name is already registered for this server");

  if (Number(counts?.n ?? 0) >= MAX_CLIENTS_PER_RESOURCE)
    return refuse(env, actor, action, resource.identifier, "At most " + MAX_CLIENTS_PER_RESOURCE + " registered clients per server");

  const clientId = "nmcp_" + b64url(crypto.getRandomValues(new Uint8Array(32)));

  // The reads above give a friendly refusal; these statements are the guarantee. The cap is checked
  // inside the INSERT and the name by a unique index, so concurrent creates cannot exceed either.
  let results: D1Result[];

  try {
    results = await env.DB.batch([
      env.DB.prepare("INSERT INTO nathan_mcp_clients(client_id,client_name,redirect_uris,scope,created_at,expires_at,registered,registered_resource,disabled,registered_by) " +
        "SELECT ?1,?2,?3,NULL,unixepoch(),?4,1,?5,1,?6 WHERE (SELECT count(*) FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=?5) < ?7")
        .bind(clientId, parsed.client_name, JSON.stringify(parsed.redirect_uris), NEVER, resource.identifier, actor, MAX_CLIENTS_PER_RESOURCE),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,? WHERE EXISTS (SELECT 1 FROM nathan_mcp_clients WHERE client_id=?)")
        .bind(crypto.randomUUID(), actor, action, clientId + " resource=" + resource.identifier + " name=" + clean(parsed.client_name).slice(0, 60), "succeeded_disabled", clientId)
    ]);
  } catch (error) {
    if (String(error).includes("UNIQUE")) return refuse(env, actor, action, resource.identifier, "A client with this name is already registered for this server");

    throw error;
  }

  if (results[0].meta.changes !== 1)
    return refuse(env, actor, action, resource.identifier, "At most " + MAX_CLIENTS_PER_RESOURCE + " registered clients per server");

  return {
    clientId, name: parsed.client_name, resource: resource.identifier, redirectUris: parsed.redirect_uris, disabled: true,
    tokenEndpointAuthMethod: "none", pkce: "S256", registeredClientsOnly: resource.registered_clients_only === 1,
    note: "Created disabled. Enable it with nathan_mcp_registered_client_set_disabled {disabled:false}, which returns a passkey approval link for a person."
  };
}

/** nathan_mcp_registered_client_set_disabled: disable directly; enabling needs a person's passkey approval. */
export async function setRegisteredClientDisabled(env: AuthEnv, args: ToolArgs, actor: string, requesterClientId: string | null) {
  const action = "mcp_registered_client_disable";
  const clientId = isText(args.clientId) && MCP_CLIENT_ID.test(args.clientId) ? args.clientId : null;

  const row = clientId
    ? await env.DB.prepare("SELECT client_id, disabled, registered_resource FROM nathan_mcp_clients WHERE client_id=? AND registered=1")
      .bind(clientId).first<{ client_id: string; disabled: number; registered_resource: string }>()
    : null;

  if (!row) return refuse(env, actor, action, String(args.clientId), "Unknown registered MCP client");

  if (args.disabled === false) return requestClientApproval(env, row.client_id, actor, requesterClientId);

  if (args.disabled !== true) return refuse(env, actor, action, row.client_id, "Invalid disabled flag");

  await env.DB.batch([
    env.DB.prepare("UPDATE nathan_mcp_clients SET disabled=1 WHERE client_id=?").bind(row.client_id),
    env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE client_id=?").bind(row.client_id),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), actor, action, row.client_id + " resource=" + row.registered_resource, "succeeded")
  ]);

  return { clientId: row.client_id, resource: row.registered_resource, disabled: true };
}
