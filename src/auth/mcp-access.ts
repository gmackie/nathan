import { planBatch } from "./agents/commit.ts";
/**
 * Admin MCP tools for putting an app's access on Nathan without Identity Studio: register the
 * application record, sync its permissions and roles as code, grant and revoke roles, register a
 * remote MCP server (resource) or a token audience for it, and create a machine client.
 *
 * Every tool goes through the exact service Studio calls (admin-service, rbac, mcp-oauth, tokens),
 * after the same request schema Studio's v1 API applies, so the rules, limits and audit rows are
 * Studio's. The MCP layer adds its own gates first (src/auth/mcp.ts): enabled writes, nathan:admin,
 * a live administrator session and the tool's exact confirmation string.
 *
 * Deliberately narrower than Studio, because the caller is an agent rather than a person:
 * - nathan_app_register only creates; it never repoints an existing application's hostname
 *   (a gateway-protected app's hostname is part of its security boundary).
 * - RBAC sync refuses the any_signed_in access mode, which admits every signed-in user.
 * - Remote MCP servers and token audiences are never moved to another application, and an
 *   identifier is refused when its trailing-slash twin is already registered.
 * - Changing an existing remote MCP server's catalog needs a second, update-specific confirmation
 *   and returns the previous catalog.
 */
import { z } from "zod";
import type { JsonObject } from "../shared/json";
import { validateApplication, audit } from "./admin-service";
import { applyRbacOperation, rbacOverview } from "./rbac";
import { applyMcpOperation, mcpOverview } from "./mcp-oauth";
import { registerTokenAudience } from "./mcp-clients";
import type { McpPrincipal } from "./mcp-clients";
import { appId, rbacInput, mcpInput, tokenInput } from "./studio-api/schemas";
import { rbacRefusalMessage } from "./studio-api/rbac";
import { reviewMcpCatalog, type McpRequestContext } from "./mcp-management";
import { mcpToolManifest } from "./studio-api/schemas-mcp";
import { mcpRefusalMessage } from "./studio-api/mcp";
import type { AuthEnv } from "./env";

const APP_ID = /^[a-z][a-z0-9-]{0,62}$/;

/** Studio's request schema, then Studio's service; refusals carry only Studio's safe messages. */
async function rbac(env: AuthEnv, body: Record<string, unknown>, actor: string) {
  const checked = rbacInput.safeParse(body);
  if (!checked.success) throw Error("Invalid RBAC request: " + checked.error.issues.map(i => i.path.join(".") || "input").join(", ").slice(0, 200));
  try { return await applyRbacOperation(env, checked.data, actor); }
  catch (error) { throw Error(rbacRefusalMessage(error)); }
}
async function mcp(env: AuthEnv, body: Record<string, unknown>, actor: string) {
  const checked = mcpInput.safeParse(body);
  if (!checked.success) throw Error("Invalid MCP resource request: " + checked.error.issues.map(i => i.path.join(".") || "input").join(", ").slice(0, 200));
  try { return await applyMcpOperation(env, checked.data, actor); }
  catch (error) { throw Error(mcpRefusalMessage(error)); }
}
/** Refusals raised here (before a service runs) are audited with their target, as Studio's are. */
async function refuse(env: AuthEnv, actor: string, action: string, target: string, message: string): Promise<never> {
  await audit(env, actor, action, target.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200), "rejected").catch(() => {});
  throw Error(message);
}
/** `https://x/` and `https://x` are distinct audiences to Nathan; never let one shadow the other. */
async function refuseSlashTwin(env: AuthEnv, actor: string, action: string, identifier: unknown) {
  if (typeof identifier !== "string" || !identifier) return;
  const twin = identifier.endsWith("/") ? identifier.slice(0, -1) : identifier + "/";
  const taken = await env.DB.prepare('SELECT 1 FROM nathan_token_audiences WHERE identifier=? UNION SELECT 1 FROM "oauthResource" WHERE "identifier"=? LIMIT 1')
    .bind(twin, twin).first();
  if (taken) await refuse(env, actor, action, identifier, "Invalid resource: " + twin + " is already registered; use that exact identifier");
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

const catalogInput = z.object({
  app: appId, identifier: z.string().min(1).max(512), tools: mcpToolManifest, review: z.string().max(64).optional()
});

export async function syncCatalogTools(env: AuthEnv, principal: McpRequestContext, args: JsonObject, publish: boolean) {
  const checked = catalogInput.safeParse(args);

  if (!checked.success || (publish && !checked.data.review) ||
      Object.values(checked.data.tools).some(tool => (tool.effect !== "read" && tool.effect !== "write" && tool.effect !== "destructive") || !tool.scopes?.length ||
        tool.enabled !== undefined || tool.provider !== undefined)) throw Error("Invalid tool catalog");

  try {
    return await reviewMcpCatalog(env, principal, checked.data, publish ? checked.data.review : undefined);
  } catch (error) { throw Error(mcpRefusalMessage(error)); }
}

export async function registerApp(env: AuthEnv, args: Record<string, any>, actor: string) {
  const app = validateApplication({ id: args.id, hostname: args.hostname });
  // Create-only in one statement: an application registered meanwhile is never repointed.

  const [created] = await planBatch(env, [
    env.DB.prepare("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES (?,?,'[]',0) ON CONFLICT(id) DO NOTHING")
      .bind(app.id, app.hostname),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'application_upsert',?,'succeeded' WHERE changes()=1")
      .bind(crypto.randomUUID(), actor, app.id)
  ]);

  if (created.meta.changes) {
    return { id: app.id, hostname: app.hostname, enabled: false, created: true,
      note: "New applications are disabled and admit nobody until a role is granted" };
  }
  const existing = await env.DB.prepare("SELECT id, hostname, enabled FROM nathan_applications WHERE id=? LIMIT 1")
    .bind(app.id).first<{ id: string; hostname: string; enabled: number }>();
  if (!existing || existing.hostname !== app.hostname)
    return refuse(env, actor, "application_upsert", app.id + ":" + app.hostname, "Application " + app.id + " exists with another hostname; change it in Identity Studio");
  return { id: existing.id, hostname: existing.hostname, enabled: existing.enabled === 1, created: false, note: "Already registered" };
}

export async function syncAppRbac(env: AuthEnv, args: Record<string, any>, actor: string) {
  if (args.manifest && typeof args.manifest === "object" && args.manifest.accessMode === "any_signed_in")
    return refuse(env, actor, "rbac_manifest_sync", String(args.app), "Admitting every signed-in user is decided in Identity Studio, not through MCP");
  return rbac(env, { op: "sync", app: args.app, manifest: args.manifest, prune: args.prune === true, dryRun: args.dryRun === true,
    ...(args.confirmPrune !== undefined ? { confirmPrune: args.confirmPrune } : {}) }, actor);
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

/** The resource.register operation the admin MCP sends to the service (schema-checked by the protocol layer). */
type RegisterOperation = { op: "resource.register" | "resource.registerDisabled"; identifier: string; app: string; keepOwner: true; expectNew: boolean;
  name?: string; full?: string | null; aliases?: Record<string, string[]>; scopes?: object; excludedScopes?: string[] };

export async function registerMcpResource(env: AuthEnv, args: Record<string, any>, actor: string) {
  await refuseSlashTwin(env, actor, "mcp_resource_register", args.identifier);
  const before = (await mcpOverview(env)).resources.find(r => r.identifier === args.identifier);

  if (before && before.app !== args.app)
    return refuse(env, actor, "mcp_resource_register", String(args.identifier), "Invalid resource: it belongs to another application; move it in Identity Studio");

  if (args.enabled !== undefined && (args.enabled !== false || before))
    return refuse(env, actor, "mcp_resource_register", String(args.identifier), "Invalid resource: enabled must be false and is only for a new resource");

  if (before && args.confirmUpdate !== "CONFIRM UPDATE MCP " + String(args.identifier))
    return refuse(env, actor, "mcp_resource_register", String(args.identifier),
      "This MCP server exists; replacing its catalog also needs confirmUpdate \"CONFIRM UPDATE MCP " + String(args.identifier) + "\"");

  // keepOwner: the service refuses a change of application itself, closing the gap after this check.
  // enabled:false creates a new server with token issuance disabled (a distinct operation, so older Studio servers refuse it).
  const body: RegisterOperation = { op: args.enabled === false ? "resource.registerDisabled" : "resource.register", identifier: args.identifier, app: args.app, keepOwner: true, expectNew: !before };

  // Only the fields the caller gave: an omitted one keeps its stored value.
  if (args.name !== undefined) body.name = args.name;

  if (args.full !== undefined) body.full = args.full;

  if (args.aliases !== undefined) body.aliases = args.aliases;

  if (args.scopes !== undefined) body.scopes = args.scopes;

  if (args.excludedScopes !== undefined) body.excludedScopes = args.excludedScopes;

  const result = await mcp(env, body, actor);

  return before ? { ...result, updated: true, previous: { name: before.name, full: before.full, aliases: before.aliases, scopes: before.scopes, excludedScopes: before.excludedScopes } } : { ...result, created: true };
}

export async function setMcpResourceEnabled(env: AuthEnv, args: Record<string, any>, actor: string) {
  return mcp(env, { op: "resource.status", identifier: args.identifier, enabled: args.enabled,
    confirm: "CONFIRM " + (args.enabled ? "ENABLE" : "DISABLE") + " MCP " + String(args.identifier) }, actor);
}

/** A plain token audience (for machine clients and API tokens), owned by one application. */
export async function registerAudience(env: AuthEnv, auth: any, principal: McpPrincipal, args: Record<string, any>) {
  const checked = tokenInput.safeParse({ op: "audience.register", identifier: args.identifier, app: args.app });
  if (!checked.success) throw Error("Invalid audience request");
  await refuseSlashTwin(env, principal.actor, "token_audience_register", args.identifier);
  const existing = await env.DB.prepare("SELECT app_id FROM nathan_token_audiences WHERE identifier=? LIMIT 1")
    .bind(String(args.identifier)).first<{ app_id: string | null }>();
  if (existing && existing.app_id !== args.app)
    return refuse(env, principal.actor, "token_audience_register", String(args.identifier), "Invalid audience: it belongs to another application; move it in Identity Studio");
  return registerTokenAudience(env, auth, principal, args);
}
