/**
 * NATH-24 Studio API v1: OAuth/OIDC clients and protected applications.
 * setOAuthClientStatus and setApplicationStatus were inline in worker.ts; the legacy routes and
 * this API now share them (same validation, same audit rows).
 *
 * IAM suite, Phase 3: the client lifecycle (src/auth/client-lifecycle.ts). Each write below is its
 * own route and action, so a refused attempt is audited under the operation it tried, and each
 * destructive one takes a confirm string naming the client. The service decides what a client's
 * origin allows; this module only maps its refusals to the API's error codes.
 */
import { isText } from "../../shared/security.mjs";
import type { AuthEnv } from "../env";
import { listClients, listApplications, upsertApplication, setApplicationEnabled, createOAuthClient } from "../admin-service";
import { updateRealmClientStatus } from "../domain-realm";
import { clearStudioEnableSql } from "../client-approval";
import type { StudioRoute } from "./router";
import { studioError } from "./http";
import { noInput, clientStatusInput, applicationUpsertInput, applicationStatusInput } from "./schemas";
import {
  clientListQuery, clientQuery, clientCreateInputV2, clientRenameInput, clientRedirectsInput, clientLogoutInput, clientRotateInput,
  clientDeleteInput, clientAppearanceInput, adminMcpClientInput, CLIENT_LIST_PARAMETERS
} from "./schemas-applications";
import {
  ClientRefusal, UnknownClient, searchClients, clientDetail, clientImpact, listAdminMcpClients, renameClient, replaceRedirects, setLogout,
  rotateClientSecret, removeClient, setClientAppearance, registerAdminMcpClient
} from "../client-lifecycle";

/** Input refused before anything was written; the message is safe to show. */
export class StudioInputError extends Error {}

export const CLIENT_CREATE_REFUSAL = "Client creation rejected; verify exact redirect URI, permitted scopes and provider configuration";
export const CLIENT_STATUS_REFUSAL = "Client update failed or not authorized";
export const APPLICATION_REFUSAL = "Operation denied or rejected by identity provider";

/**
 * Enables or disables an OAuth client (and its domain-realm record). Audited as
 * oauth_client_disable / oauth_client_enable: "attempted", then "succeeded" or "failed".
 * Invalid input throws StudioInputError before anything is written.
 */
export async function setOAuthClientStatus(auth: any, env: AuthEnv, headers: Headers, body: any, actor: string) {
  if (typeof body?.clientId !== "string" || !/^[A-Za-z0-9._-]{1,200}$/.test(body.clientId) || typeof body.disabled !== "boolean")
    throw new StudioInputError("Invalid client status update");
  const auditId = crypto.randomUUID();
  const action = body.disabled ? "oauth_client_disable" : "oauth_client_enable";
  await env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
    .bind(auditId, actor, action, body.clientId, "attempted").run();
  try {
    await auth.api.adminUpdateOAuthClient({ headers, body: { client_id: body.clientId, update: { disabled: body.disabled } } });
    await updateRealmClientStatus(env, body.clientId, body.disabled);
    // NATH-57: an administrator enabling it here is the review an MCP-locked client waits for.
    // NATH-68: enabling or disabling it here settles any pending passkey approval for the client
    // (review N2: an administrator who disables it has decided against enabling it).
    await env.DB.batch([
      ...(body.disabled ? [] : [env.DB.prepare(clearStudioEnableSql + "?").bind(body.clientId)]),
      env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE client_id=?").bind(body.clientId)
    ]);
    await env.DB.prepare("UPDATE nathan_security_audit SET outcome=? WHERE id=?").bind("succeeded", auditId).run();
    return { updated: true, clientId: body.clientId as string, disabled: body.disabled as boolean };
  } catch {
    await env.DB.prepare("UPDATE nathan_security_audit SET outcome=? WHERE id=?").bind("failed", auditId).run();
    throw Error(CLIENT_STATUS_REFUSAL);
  }
}

/** Enables or disables a protected application after the exact typed confirmation. */
export async function setApplicationStatus(env: AuthEnv, body: any, actor: string) {
  if (typeof body.enabled !== "boolean" || body.confirm !== ("CONFIRM " + (body.enabled ? "ENABLE " : "DISABLE ") + body.id))
    throw new StudioInputError("Explicit confirmation required");
  return setApplicationEnabled(env, body.id, body.enabled, actor);
}

/** StudioInputError keeps its message (validation, no values); anything else uses `fallback`. */
const inputOr = (fallback: string) => (error: unknown) =>
  error instanceof StudioInputError ? studioError(400, "validation_failed", error.message) : studioError(409, "operation_rejected", fallback);

export const CLIENT_CHANGE_REFUSAL = "Client change rejected";

/**
 * A lifecycle refusal keeps its own message (a rule or an input check; it never holds a secret).
 * Anything else, a storage error included, gets the generic message, so no internal text and no
 * secret can reach an error body.
 */
const lifecycleRefusal: NonNullable<StudioRoute["refusal"]> = error =>
  error instanceof UnknownClient ? studioError(404, "not_found", "Unknown client")
    : error instanceof ClientRefusal ? studioError(409, "operation_rejected", withoutInput(error.message))
      : studioError(409, "operation_rejected", CLIENT_CHANGE_REFUSAL);

/**
 * Two validators shared with the MCP tools end their message with the URI they refused. Studio
 * messages never echo submitted values (docs/studio-api.md), so that part is dropped here.
 */
const withoutInput = (message: string) =>
  message.replace(/^(Redirect URI must be an absolute URL in normal form|Admin MCP redirect URIs need an exact callback path and no query): [\s\S]*$/, "$1");

const number = (value?: string) => isText(value) ? Number(value) : undefined;

export const routes: StudioRoute[] = [
  // Without list parameters: the original response. With any: a page of richer rows and `page`.
  { method: "GET", path: "/clients", action: "clients.read", input: clientListQuery, refusal: lifecycleRefusal,
    run: async ({ env }, q) => CLIENT_LIST_PARAMETERS.some(name => q[name] !== undefined)
      ? searchClients(env, { q: q.q, link: q.link, app: q.app, offset: number(q.offset), limit: number(q.limit) })
      : { clients: await listClients(env) } },
  { method: "POST", path: "/clients", action: "clients.create", input: clientCreateInputV2, maxBytes: 16384, fallback: CLIENT_CREATE_REFUSAL,
    run: ({ env, auth, request, actor }, body) => createOAuthClient(auth, env, request.headers, body, actor) },
  { method: "POST", path: "/clients/status", action: "clients.status", input: clientStatusInput, maxBytes: 4096,
    refusal: inputOr(CLIENT_STATUS_REFUSAL), run: ({ env, auth, request, actor }, body) => setOAuthClientStatus(auth, env, request.headers, body, actor) },
  { method: "GET", path: "/clients/detail", action: "clients.detail.read", input: clientQuery, refusal: lifecycleRefusal,
    run: ({ env }, q) => clientDetail(env, q.id) },
  { method: "GET", path: "/clients/impact", action: "clients.impact.read", input: clientQuery, refusal: lifecycleRefusal,
    run: ({ env }, q) => clientImpact(env, q.id) },
  { method: "POST", path: "/clients/rename", action: "clients.rename", input: clientRenameInput, maxBytes: 4096, refusal: lifecycleRefusal,
    run: ({ env, actor }, body) => renameClient(env, body, actor) },
  { method: "POST", path: "/clients/redirects", action: "clients.redirects", input: clientRedirectsInput, maxBytes: 16384, refusal: lifecycleRefusal,
    run: ({ env, actor }, body) => replaceRedirects(env, body, actor) },
  { method: "POST", path: "/clients/logout", action: "clients.logout", input: clientLogoutInput, maxBytes: 16384, refusal: lifecycleRefusal,
    run: ({ env, actor }, body) => setLogout(env, body, actor) },
  { method: "POST", path: "/clients/rotate", action: "clients.rotate", input: clientRotateInput, maxBytes: 4096, refusal: lifecycleRefusal,
    run: ({ env, actor }, body) => rotateClientSecret(env, body, actor) },
  { method: "POST", path: "/clients/delete", action: "clients.delete", input: clientDeleteInput, maxBytes: 4096, refusal: lifecycleRefusal,
    run: ({ env, actor }, body) => removeClient(env, body, actor) },
  { method: "POST", path: "/clients/appearance", action: "clients.appearance", input: clientAppearanceInput, maxBytes: 8192, refusal: lifecycleRefusal,
    run: ({ env, actor }, body) => setClientAppearance(env, body, actor) },
  // Clients of Nathan's own admin MCP server (<issuer>/mcp).
  { method: "GET", path: "/clients/admin-mcp", action: "clients.adminMcp.read", input: noInput, refusal: lifecycleRefusal,
    run: ({ env }) => listAdminMcpClients(env) },
  { method: "POST", path: "/clients/admin-mcp", action: "clients.adminMcp.register", input: adminMcpClientInput, maxBytes: 16384, refusal: lifecycleRefusal,
    run: ({ env, auth, request, actor }, body) => registerAdminMcpClient(auth, env, request.headers, body, actor) },
  { method: "GET", path: "/apps", action: "apps.read", input: noInput, run: async ({ env }) => ({ applications: await listApplications(env) }) },
  { method: "POST", path: "/apps", action: "apps.upsert", input: applicationUpsertInput, maxBytes: 16384, fallback: APPLICATION_REFUSAL,
    run: ({ env, actor }, body) => upsertApplication(env, body, actor) },
  { method: "POST", path: "/apps/status", action: "apps.status", input: applicationStatusInput, maxBytes: 16384,
    refusal: inputOr(APPLICATION_REFUSAL), run: ({ env, actor }, body) => setApplicationStatus(env, body, actor) }
];
