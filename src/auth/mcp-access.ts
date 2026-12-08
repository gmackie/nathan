/**
 * Admin MCP tools for putting an app's access on Nathan without Identity Studio: register the
 * application record, sync its permissions and roles as code, grant and revoke roles, and register
 * a remote MCP server (resource) for it.
 *
 * Every tool goes through the exact service Studio calls (admin-service, rbac, mcp-oauth), after the
 * same request schema Studio's v1 API applies, so the rules, limits and audit rows are Studio's.
 * The MCP layer adds its own gates first (src/auth/mcp.ts): enabled writes, nathan:admin, a live
 * administrator session and the tool's exact confirmation string.
 *
 * Deliberately narrower than Studio:
 * - nathan_app_register only creates; it never repoints an existing application's hostname
 *   (a gateway-protected app's hostname is part of its security boundary).
 * - Remote MCP resources can be registered and enabled or disabled, but not removed, and an
 *   existing resource is never moved to another application from here.
 */
import { upsertApplication } from "./admin-service";
import { applyRbacOperation, rbacOverview } from "./rbac";
import { applyMcpOperation, mcpOverview } from "./mcp-oauth";
import { rbacInput, mcpInput } from "./studio-api/schemas";
import { rbacRefusalMessage } from "./studio-api/rbac";
import { mcpRefusalMessage } from "./studio-api/mcp";
import type { AuthEnv } from "./env";

const APP_ID = /^[a-z][a-z0-9-]{0,62}$/;

/** Studio's request schema, then Studio's service; refusals carry only Studio's safe messages. */
async function rbac(env: AuthEnv, body: Record<string, unknown>, actor: string) {
  const checked = rbacInput.safeParse(body);
  if (!checked.success) throw Error("Invalid RBAC request");
  try { return await applyRbacOperation(env, checked.data, actor); }
  catch (error) { throw Error(rbacRefusalMessage(error)); }
}
async function mcp(env: AuthEnv, body: Record<string, unknown>, actor: string) {
  const checked = mcpInput.safeParse(body);
  if (!checked.success) throw Error("Invalid MCP resource request");
  try { return await applyMcpOperation(env, checked.data, actor); }
  catch (error) { throw Error(mcpRefusalMessage(error)); }
}

export async function readAppAccess(env: AuthEnv, args: Record<string, any>) {
  if (!APP_ID.test(String(args.app ?? ""))) throw Error("Invalid application id");
  try { return await rbacOverview(env, args.app); }
  catch { throw Error("Unknown application"); }
}

export async function listMcpResources(env: AuthEnv) {
  const overview = await mcpOverview(env);
  return { issuer: overview.issuer, resources: overview.resources, grants: overview.grants };
}

export async function registerApp(env: AuthEnv, args: Record<string, any>, actor: string) {
  if (!APP_ID.test(String(args.id ?? ""))) throw Error("Invalid application id");
  const existing = await env.DB.prepare("SELECT id, hostname, enabled FROM nathan_applications WHERE id=? LIMIT 1")
    .bind(args.id).first<{ id: string; hostname: string; enabled: number }>();
  if (existing) {
    if (existing.hostname !== args.hostname)
      throw Error("Application " + existing.id + " exists with another hostname; change it in Identity Studio");
    return { id: existing.id, hostname: existing.hostname, enabled: existing.enabled === 1, created: false, note: "Already registered" };
  }
  return { ...await upsertApplication(env, { id: args.id, hostname: args.hostname }, actor), created: true };
}

export async function syncAppRbac(env: AuthEnv, args: Record<string, any>, actor: string) {
  return rbac(env, { op: "sync", app: args.app, manifest: args.manifest, prune: args.prune === true, dryRun: args.dryRun === true,
    ...(args.confirmPrune !== undefined ? { confirmPrune: args.confirmPrune } : {}),
    // The service's own any-signed-in confirmation, distinct from the tool's confirm.
    ...(args.confirmAnySignedIn !== undefined ? { confirm: args.confirmAnySignedIn } : {}) }, actor);
}

export async function grantRole(env: AuthEnv, args: Record<string, any>, actor: string) {
  if (args.principalType === "user" && (typeof args.email !== "string" || args.group !== undefined)) throw Error("Give email for a user grant");
  if (args.principalType === "group" && (typeof args.group !== "string" || args.email !== undefined)) throw Error("Give group for a group grant");
  return rbac(env, { op: "grant.create", app: args.app, role: args.role, principalType: args.principalType,
    ...(args.principalType === "user" ? { email: args.email } : { group: args.group }) }, actor);
}

export async function revokeRole(env: AuthEnv, args: Record<string, any>, actor: string) {
  return rbac(env, { op: "grant.revoke", app: args.app, id: args.grantId }, actor);
}

export async function registerMcpResource(env: AuthEnv, args: Record<string, any>, actor: string) {
  const existing = await env.DB.prepare("SELECT app_id FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
    .bind(String(args.identifier ?? "")).first<{ app_id: string }>();
  // Moving a resource ends every connection to it; that stays a Studio decision.
  if (existing && existing.app_id !== args.app) throw Error("Invalid resource: it belongs to another application; move it in Identity Studio");
  return mcp(env, { op: "resource.register", identifier: args.identifier, app: args.app,
    ...(args.name !== undefined ? { name: args.name } : {}), ...(args.full !== undefined ? { full: args.full } : {}),
    ...(args.aliases !== undefined ? { aliases: args.aliases } : {}), ...(args.scopes !== undefined ? { scopes: args.scopes } : {}) }, actor);
}

export async function setMcpResourceEnabled(env: AuthEnv, args: Record<string, any>, actor: string) {
  return mcp(env, { op: "resource.status", identifier: args.identifier, enabled: args.enabled,
    confirm: "CONFIRM " + (args.enabled ? "ENABLE" : "DISABLE") + " MCP " + String(args.identifier) }, actor);
}
