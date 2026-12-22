/**
 * MCP server management for Identity Studio: a page per remote MCP server.
 *
 * Nathan sits in front of applications. Each application has its MCP server at `<application
 * root>/mcp`; Nathan is that endpoint's authorization server, and the Nathan SDK inside the
 * application is the gate in front of its tools (src/sdk/mcp.mjs). Nathan is not in the request
 * path. What an administrator edits here is authoritative and reaches the gate with the next grant
 * check, within the SDK's cache window: a server's scopes, its tools, and which scopes each tool
 * requires.
 *
 * Reads: a paged server list, a per-server detail, a paged client list and a searchable, paged
 * connection list. Writes: scopes one at a time (a scope is an application permission, so creating
 * or deleting one goes through the RBAC service's own statements, change feed and audit rows in
 * the same D1 batch), aliases and the Full access marker, the tool catalog and its enforcement
 * switch, a manifest import, and removing a dynamically registered client or its connections.
 *
 * Studio verifies the administrator and same-origin JSON. The admin MCP endpoint verifies its own
 * OAuth audience and administrator session before a catalog review. Both use the same audited
 * transaction to apply tool additions.
 */
import { b64url } from "./client-approval";
import type { McpContext } from "./mcp-context";
import { requiredConfirm } from "../mcp/protocol.mjs";
import { isText, isBoolean, isRecord, constantTimeEqual } from "../shared/security.mjs";
import type { JsonObject } from "../shared/json";
import { queryBatch } from "./query-batch.ts";
import { appPermissionChangeStatements } from "../shared/mcp-permission-change.mjs";
import { managementEmail, type AuthEnv } from "./env";
import { audit } from "./admin-service";
import { isSiteMcpResource, mcpSensitiveScopes, validateMcpAudience } from "./mcp-endpoints";
import { isPermissionKey } from "../shared/policy.mjs";
import { NOT_EXCLUDED_FROM_MCP } from "../shared/mcp-client-use.mjs";
import { permissionUpsert, permissionDelete, isDescription, MAX_APP_PERMISSIONS } from "../shared/rbac-manifest.mjs";
import { changeStatement, auditStatement } from "../shared/rbac-store.mjs";
import { buildCatalog, validateResourceConfig, isReservedScope, parseRequestedScopes, parseRegistration, mcpServerAddress } from "../shared/mcp-scopes.mjs";
import {
  MAX_TOOLS, MAX_TOOL_SCOPES, MAX_TOOL_TITLE, MAX_TOOL_DESCRIPTION, MAX_OBSERVED_TOOLS, TOOL_EFFECTS, TOOL_PROVIDERS, TOOL_SOURCES,
  toolFromRow, toolState, validateTool, enforcementState, parseObservedTools, storedScopes,
  validateToolManifest, planToolSync, toolSyncStatements, requireToolChange, syncRelaxes, syncPrunes, toolPruneConfirmation, toolRelaxConfirmation
} from "../shared/mcp-tools.mjs";
import { buildConsentView, defaultConsentSelection, userPermissions, mcpIssuer, originOf, grantTokenDropStatements, pendingAuthorizationPurgeStatements,
  fullMarkerRewriteStatements, loadResource } from "./mcp-oauth";

type Statement = { sql: string; params: unknown[] };

type StoredTool = ReturnType<typeof toolFromRow>;

type ScopeMetadata = { label: string; description: string; group: string; requires: string[]; sensitive: boolean; adminOnly: boolean };

type ServerRow = {
  identifier: string; app_id: string; name: string; full_scope: string | null; aliases: string; enabled: number;
  tool_enforcement: number; gate_seen_at: number | null; observed_tools: string; observed_at: number | null;
  created_by: string; created_at: number; updated_at: number;
  /** Migration 0066: JSON array of the app's permissions this server's catalog never contains. */
  excluded_scopes: string;
};

const SERVER_COLUMNS = "identifier, app_id, name, full_scope, aliases, enabled, tool_enforcement, gate_seen_at, observed_tools, observed_at, created_by, created_at, updated_at, excluded_scopes";
const TOOL_COLUMNS = "name, title, description, effect, provider, scopes, enabled, source, created_at, updated_at";
const nowSeconds = () => Math.floor(Date.now() / 1000);
const prepare = (env: AuthEnv, s: Statement) => env.DB.prepare(s.sql).bind(...s.params);
const isScope = (value: unknown): value is string => isPermissionKey(value) && !isReservedScope(value);

// ---- confirmations --------------------------------------------------------------------------------

/** The exact strings an administrator types for the destructive operations here. */
export const mcpConfirmations = {
  scopeDelete: (identifier: string, scope: string) => "CONFIRM DELETE MCP SCOPE " + identifier + " " + scope,
  /** Un-marking a scope as sensitive or administrators-only lets Full access, aliases and more people reach it. */
  scopeRelax: (identifier: string, scope: string) => "CONFIRM RELAX MCP SCOPE " + identifier + " " + scope,
  aliasRemove: (identifier: string, alias: string) => "CONFIRM REMOVE MCP ALIAS " + identifier + " " + alias,
  /** Changing or removing a Full access marker ends what existing connections hold through it. */
  fullChange: (identifier: string) => "CONFIRM CHANGE MCP FULL ACCESS " + identifier,
  toolDelete: (identifier: string, name: string) => "CONFIRM DELETE MCP TOOL " + identifier + " " + name,
  enforce: (identifier: string, enabled: boolean) => "CONFIRM " + (enabled ? "ENFORCE" : "STOP ENFORCING") + " MCP TOOLS " + identifier,
  toolPrune: toolPruneConfirmation,
  toolRelax: toolRelaxConfirmation,
  clientRemove: (clientId: string) => "CONFIRM REMOVE MCP CLIENT " + clientId,
  clientRevoke: (identifier: string, clientId: string) => "CONFIRM REVOKE MCP CLIENT " + clientId + " ON " + identifier
};

// ---- shared reads ---------------------------------------------------------------------------------

function paging(query: any, fallback: number, max: number) {
  const number = (value: string | number | null | undefined, initial: number) => value === undefined || value === null || value === "" ? initial : Number(value);
  const offset = number(query?.offset, 0), limit = number(query?.limit, fallback);

  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 100000) throw Error("Invalid offset");

  if (!Number.isSafeInteger(limit) || limit < 1 || limit > max) throw Error("Invalid limit");

  return { offset, limit };
}

/** A search term as a LIKE pattern with its wildcards taken literally ('' when there is none). */
function searchPattern(value?: string) {
  if (value === undefined || value === null || value === "") return "";

  if (!isText(value) || value.length > 100 || /[\x00-\x1f\x7f]/.test(value)) throw Error("Invalid search");
  const term = value.trim().toLowerCase();

  return term ? "%" + term.replace(/[\\%_]/g, "\\$&") + "%" : "";
}

function parseAliases(stored: string): Record<string, string[]> {
  try {
    const parsed = JSON.parse(stored || "{}");

    if (!isRecord(parsed)) return {};

    return Object.fromEntries(Object.entries(parsed).flatMap(([alias, members]) => Array.isArray(members) ? [[alias, members.filter(isText)]] : []));
  } catch { return {}; }
}

function metadataOf(row: any): ScopeMetadata {
  let requires: string[] = [];

  try {
    const parsed = JSON.parse(row.requires || "[]");

    if (Array.isArray(parsed)) requires = parsed.filter(r => isText(r));
  } catch {
    requires = [];
  }

  return { label: row.label ?? "", description: row.description ?? "", group: row.group ?? "general", requires, sensitive: row.sensitive === 1, adminOnly: row.adminOnly === 1 };
}

type ServerState = Awaited<ReturnType<typeof loadServer>>;

/** Everything stored about one server. Throws "Unknown MCP resource" (the identifier is validated first). */
/** The permissions a server's catalog never contains (migration 0066). */
function excludedFrom(server: Pick<ServerRow, "excluded_scopes">): string[] {
  try {
    const parsed: unknown = JSON.parse(server.excluded_scopes ?? "[]");

    return Array.isArray(parsed) ? parsed.filter(isText) : [];
  } catch { return []; }
}

async function loadServer(env: AuthEnv, identifierInput: string) {
  const identifier = validateMcpAudience(env, identifierInput);
  const server = await env.DB.prepare("SELECT " + SERVER_COLUMNS + " FROM nathan_mcp_resources WHERE identifier=? LIMIT 1").bind(identifier).first<ServerRow>();

  if (!server) throw Error("Unknown MCP resource");

  const [{ results: apps }, { results: permissions }, { results: metadataRows }, { results: toolRows }] = await queryBatch<[
    { id: string; hostname: string; enabled: number; accessMode: string },
    { key: string; description: string; source: string },
    { scope: string; label: string; description: string; group: string; requires: string; sensitive: number; adminOnly: number },
    { name: string; title: string; description: string; effect: string; provider: string; scopes: string; enabled: number;
      source: string; created_at: number; updated_at: number }
  ]>(env.DB, [
    env.DB.prepare("SELECT id, hostname, enabled, access_mode AS accessMode FROM nathan_applications WHERE id=? LIMIT 1").bind(server.app_id),
    // Migration 0066: permissions excluded from this server's catalog are not scopes here either.
    env.DB.prepare("SELECT key, description, source FROM nathan_rbac_permissions WHERE app_id=?" + NOT_EXCLUDED_FROM_MCP + " ORDER BY key LIMIT 500")
      .bind(server.app_id, identifier),
    env.DB.prepare("SELECT scope, label, description, group_key AS \"group\", requires, sensitive, admin_only AS adminOnly FROM nathan_mcp_scopes WHERE resource=? ORDER BY scope").bind(identifier),
    env.DB.prepare("SELECT " + TOOL_COLUMNS + " FROM nathan_mcp_tools WHERE resource=? ORDER BY name LIMIT ?").bind(identifier, MAX_TOOLS)
  ]);

  const sensitiveScopes = mcpSensitiveScopes(env, identifier);

  const metadata = new Map<string, ScopeMetadata>(metadataRows.map(m => {
    const value = metadataOf(m);

    if (sensitiveScopes.includes(m.scope)) value.sensitive = true;

    return [m.scope, value];
  }));

  const aliases = parseAliases(server.aliases);

  const catalog = buildCatalog({
    full: server.full_scope, aliases, permissions, sensitiveScopes,
    metadata: [...metadata].map(([scope, m]) => ({ scope, ...m }))
  });

  const scopeNames = catalog.entries.map(e => e.scope);

  return {
    identifier, server, app: apps.at(0) ?? null,
    permissions,
    metadata, metadataRows, aliases, catalog, scopeNames, sensitiveScopes, scopeSet: new Set(scopeNames),
    tools: toolRows.map(toolFromRow), toolRows, observed: parseObservedTools(server.observed_tools)
  };
}

/**
 * The stored catalog as validateResourceConfig takes it, without references that no longer mean
 * anything: metadata, `requires` and alias members naming a permission the application no longer
 * has. (The live catalog ignores those too.) Nothing is added or relaxed here.
 */
function storedConfig(state: ServerState) {
  const live = state.scopeSet;
  const canImply = (scope: string) => live.has(scope) && !state.catalog.byScope.get(scope)?.sensitive;
  const scopes: Record<string, Partial<ScopeMetadata>> = {};

  for (const [scope, m] of state.metadata)
    if (live.has(scope)) scopes[scope] = { ...m, requires: m.requires.filter(r => canImply(r) && r !== scope) };
  const aliases: Record<string, string[]> = {};

  for (const [alias, members] of Object.entries(state.aliases)) {
    if (state.sensitiveScopes.includes(alias)) continue;
    const kept = [...new Set(members.filter(canImply))];

    if (kept.length) aliases[alias] = kept;
  }

  return { name: state.server.name, full: state.catalog.full, aliases, scopes };
}

function toolSummary(tools: StoredTool[], scopeSet: Set<string>, observed: string[]) {
  const states = tools.map(t => toolState(t, scopeSet).state);
  const count = (state: string) => states.filter(s => s === state).length;
  const names = new Set(tools.map(t => t.name));
  const blocked = count("unmapped") + count("missing_scope") + count("unavailable");

  return {
    /** empty: no tool yet. attention: a tool that is on can never be called until it is mapped to existing scopes. */
    state: !tools.length ? "empty" : blocked ? "attention" : "ready",
    tools: tools.length, callable: count("ok"), off: count("off"), unmapped: count("unmapped"), missingScope: count("missing_scope"),
    unavailable: count("unavailable"), servedNotInCatalog: observed.filter(n => !names.has(n)).length
  };
}

const serverAddress = (env: AuthEnv, state: { identifier: string; app: { hostname: string } | null }) => {
  const address = mcpServerAddress(state.identifier, originOf(env));

  return { ...address, applicationHostname: state.app?.hostname ?? null, hostMatchesApplication: state.app ? new URL(address.origin).host === state.app.hostname : false };
};

// ---- reads ----------------------------------------------------------------------------------------

/** GET /mcp/servers: every MCP server with what a list row needs. Paged and searchable. */
export async function mcpServerList(env: AuthEnv, query: any) {
  const { offset, limit } = paging(query, 25, 50);
  const pattern = searchPattern(query?.q);
  const where = " WHERE (?1='' OR lower(identifier) LIKE ?1 ESCAPE '\\' OR lower(name) LIKE ?1 ESCAPE '\\' OR lower(app_id) LIKE ?1 ESCAPE '\\')";

  const [{ results: rows }, { results: totals }] = await queryBatch<[ServerRow, { n: number }]>(env.DB, [
    env.DB.prepare("SELECT " + SERVER_COLUMNS + " FROM nathan_mcp_resources" + where + " ORDER BY lower(name), identifier LIMIT ?2 OFFSET ?3").bind(pattern, limit, offset),
    env.DB.prepare("SELECT count(*) AS n FROM nathan_mcp_resources" + where).bind(pattern)
  ]);

  const now = nowSeconds();
  const servers = [];

  // One round trip for the page: four small reads per server (at most 50 servers).
  type ServerDetails = [
    { key: string }, { name: string; provider: string; scopes: string; enabled: number },
    { connections: number; clients: number }, { hostname: string }
  ];

  const details = rows.length ? await env.DB.batch<ServerDetails[number]>(rows.flatMap(server => [
    env.DB.prepare("SELECT key FROM nathan_rbac_permissions WHERE app_id=? LIMIT 500").bind(server.app_id),
    env.DB.prepare("SELECT name, provider, scopes, enabled FROM nathan_mcp_tools WHERE resource=? LIMIT ?").bind(server.identifier, MAX_TOOLS),
    env.DB.prepare("SELECT count(*) AS connections, count(DISTINCT g.client_id) AS clients FROM nathan_mcp_grants g " +
      "JOIN nathan_mcp_clients c ON c.client_id=g.client_id AND c.expires_at>unixepoch() WHERE g.resource=? AND g.expires_at>unixepoch()").bind(server.identifier),
    env.DB.prepare("SELECT hostname FROM nathan_applications WHERE id=? LIMIT 1").bind(server.app_id)
  ])) : [];

  for (const [index, server] of rows.entries()) {
    // SAFETY: Each server contributes exactly the four SELECTs above, in ServerDetails order.
    // D1 preserves statement order even for SELECTs with no rows.
    const [{ results: permissions }, { results: toolRows }, { results: grants }, { results: apps }] =
      details.slice(index * 4, index * 4 + 4) as [D1Result<ServerDetails[0]>, D1Result<ServerDetails[1]>, D1Result<ServerDetails[2]>, D1Result<ServerDetails[3]>];

    const scopeSet = new Set<string>(permissions.map(p => p.key).filter(isScope));
    const tools = toolRows.map(toolFromRow);
    const address = serverAddress(env, { identifier: server.identifier, app: apps[0] ?? null });
    servers.push({
      identifier: server.identifier, app: server.app_id, name: server.name, enabled: server.enabled === 1,
      endpoint: address.endpoint, applicationRoot: address.applicationRoot,
      counts: { scopes: scopeSet.size, tools: tools.length, clients: Number(grants[0]?.clients ?? 0), connections: Number(grants[0]?.connections ?? 0) },
      catalog: toolSummary(tools, scopeSet, parseObservedTools(server.observed_tools)),
      enforcement: enforcementState({ enforcement: server.tool_enforcement === 1, gateSeenAt: server.gate_seen_at, now }),
      updatedAt: server.updated_at
    });
  }

  return { issuer: mcpIssuer(env), servers, total: Number(totals[0]?.n ?? 0), offset, limit };
}

/** GET /mcp/servers/detail?identifier=: one server's address, scopes, tools and enforcement. */
export async function mcpServerDetail(env: AuthEnv, query: any) {
  const state = await loadServer(env, query?.identifier);
  const { server, catalog, tools, scopeSet, observed } = state;

  const counts = await env.DB.prepare("SELECT count(*) AS connections, count(DISTINCT g.client_id) AS clients FROM nathan_mcp_grants g " +
    "JOIN nathan_mcp_clients c ON c.client_id=g.client_id AND c.expires_at>unixepoch() WHERE g.resource=? AND g.expires_at>unixepoch()")
    .bind(state.identifier).first<{ connections: number; clients: number }>();

  const names = new Set(tools.map(t => t.name));
  const sources = new Map(state.permissions.map(p => [p.key, p.source]));

  return {
    server: { identifier: state.identifier, app: server.app_id, name: server.name, enabled: server.enabled === 1,
      createdBy: server.created_by, createdAt: server.created_at, updatedAt: server.updated_at },
    application: state.app ? { id: state.app.id, hostname: state.app.hostname, enabled: state.app.enabled === 1, accessMode: state.app.accessMode } : null,
    address: serverAddress(env, state),
    scopes: catalog.entries.map(e => ({
      ...e, hasMetadata: state.metadata.has(e.scope), permissionSource: sources.get(e.scope) ?? null,
      /** Tools that require this scope: deleting it blocks them. */
      tools: tools.filter(t => t.scopes.includes(e.scope)).map(t => t.name)
    })),
    full: catalog.full, aliases: Object.fromEntries(catalog.aliases),
    /** Migration 0066: application permissions this server never offers or issues. */
    excludedScopes: excludedFrom(state.server),
    tools: tools.map(t => ({ ...t, ...toolState(t, scopeSet) })),
    catalog: toolSummary(tools, scopeSet, observed),
    /** Names an SDK gate reported the application serving. Reported by the SDK and by anyone holding a token for this server: display data only. */
    served: { notInCatalog: observed.filter(n => !names.has(n)), names: observed, updatedAt: server.observed_at, trusted: false, limit: MAX_OBSERVED_TOOLS },
    enforcement: enforcementState({ enforcement: server.tool_enforcement === 1, gateSeenAt: server.gate_seen_at, now: nowSeconds() }),
    counts: { scopes: catalog.entries.length, tools: tools.length, clients: Number(counts?.clients ?? 0), connections: Number(counts?.connections ?? 0) },
    limits: { tools: MAX_TOOLS, toolScopes: MAX_TOOL_SCOPES, toolTitle: MAX_TOOL_TITLE, toolDescription: MAX_TOOL_DESCRIPTION,
      effects: [...TOOL_EFFECTS], providers: isSiteMcpResource(env, state.identifier)
        ? [...TOOL_PROVIDERS, "nathan"] : [...TOOL_PROVIDERS], permissions: MAX_APP_PERMISSIONS, sensitiveScopes: state.sensitiveScopes }
  };
}

const redirects = (stored: string) => {
  try {
    const parsed = JSON.parse(String(stored));

    return Array.isArray(parsed) ? parsed.filter(u => isText(u)).slice(0, 5) : [];
  }
  catch { return []; }
};

/**
 * GET /mcp/servers/clients[?identifier=]: dynamically registered MCP clients, paged. With an
 * identifier, the clients that hold a live connection to that server; without, every registration.
 * A client names itself at registration: `clientName` is not verified.
 */
export async function mcpServerClients(env: AuthEnv, query: any) {
  const { offset, limit } = paging(query, 25, 100);
  const pattern = searchPattern(query?.q);
  const scoped = query?.identifier !== undefined && query?.identifier !== null && query?.identifier !== "";
  const identifier = scoped ? validateMcpAudience(env, query.identifier) : null;

  if (identifier && !await env.DB.prepare("SELECT 1 FROM nathan_mcp_resources WHERE identifier=? LIMIT 1").bind(identifier).first()) throw Error("Unknown MCP resource");

  const columns = "c.client_id AS clientId, c.client_name AS clientName, c.redirect_uris AS redirectUris, c.created_at AS registeredAt, " +
    "c.first_grant_at AS firstUsedAt, c.expires_at AS expiresAt, count(g.id) AS connections, max(g.created_at) AS lastConnectedAt";

  const match = "c.expires_at>unixepoch() AND (?1='' OR lower(c.client_name) LIKE ?1 ESCAPE '\\' OR lower(c.client_id) LIKE ?1 ESCAPE '\\')";

  const [{ results: rows }, { results: totals }] = await queryBatch<[
    { clientId: string; clientName: string; redirectUris: string; registeredAt: number; firstUsedAt: number | null;
      expiresAt: number; connections: number; lastConnectedAt: number | null }, { n: number }
  ]>(env.DB, identifier ? [
    env.DB.prepare("SELECT " + columns + " FROM nathan_mcp_clients c JOIN nathan_mcp_grants g ON g.client_id=c.client_id AND g.resource=?4 AND g.expires_at>unixepoch() " +
      "WHERE " + match + " GROUP BY c.client_id ORDER BY connections DESC, c.client_id LIMIT ?2 OFFSET ?3").bind(pattern, limit, offset, identifier),
    env.DB.prepare("SELECT count(DISTINCT c.client_id) AS n FROM nathan_mcp_clients c JOIN nathan_mcp_grants g ON g.client_id=c.client_id AND g.resource=?2 AND g.expires_at>unixepoch() " +
      "WHERE " + match).bind(pattern, identifier)
  ] : [
    env.DB.prepare("SELECT " + columns + " FROM nathan_mcp_clients c LEFT JOIN nathan_mcp_grants g ON g.client_id=c.client_id AND g.expires_at>unixepoch() " +
      "WHERE " + match + " GROUP BY c.client_id ORDER BY c.created_at DESC, c.client_id LIMIT ?2 OFFSET ?3").bind(pattern, limit, offset),
    env.DB.prepare("SELECT count(*) AS n FROM nathan_mcp_clients c WHERE " + match).bind(pattern)
  ]);

  return {
    identifier,
    clients: rows.map(c => ({ ...c, redirectUris: redirects(c.redirectUris), connections: Number(c.connections ?? 0), nameVerified: false })),
    total: Number(totals[0]?.n ?? 0), offset, limit
  };
}

/** GET /mcp/servers/connections?identifier=: the live grants of one server, searchable by person or client, paged. */
export async function mcpServerConnections(env: AuthEnv, query: any) {
  const { offset, limit } = paging(query, 25, 100);
  const pattern = searchPattern(query?.q);
  const identifier = validateMcpAudience(env, query?.identifier);

  if (!await env.DB.prepare("SELECT 1 FROM nathan_mcp_resources WHERE identifier=? LIMIT 1").bind(identifier).first()) throw Error("Unknown MCP resource");
  const clientId = query?.client === undefined || query?.client === null || query?.client === "" ? "" : mcpClientId(query.client);

  const from = " FROM nathan_mcp_grants g JOIN nathan_mcp_clients c ON c.client_id=g.client_id AND c.expires_at>unixepoch() " +
    'LEFT JOIN "user" u ON u."id"=g.user_id WHERE g.resource=?1 AND g.expires_at>unixepoch() AND (?2=\'\' OR g.client_id=?2) AND (?3=\'\' ' +
    'OR lower(u."email") LIKE ?3 ESCAPE \'\\\' OR lower(u."name") LIKE ?3 ESCAPE \'\\\' OR lower(c.client_name) LIKE ?3 ESCAPE \'\\\' OR lower(g.client_id) LIKE ?3 ESCAPE \'\\\')';

  const [{ results: rows }, { results: totals }] = await queryBatch<[
    { id: string; scope: string; createdAt: number; updatedAt: number; expiresAt: number; clientId: string;
      clientName: string; userId: string; email: string | null; name: string | null }, { n: number }
  ]>(env.DB, [
    env.DB.prepare("SELECT g.id, g.scope, g.created_at AS createdAt, g.updated_at AS updatedAt, g.expires_at AS expiresAt, g.client_id AS clientId, " +
      'c.client_name AS clientName, g.user_id AS userId, u."email" AS email, u."name" AS name' + from + " ORDER BY g.created_at DESC, g.id LIMIT ?4 OFFSET ?5")
      .bind(identifier, clientId, pattern, limit, offset),
    env.DB.prepare("SELECT count(*) AS n" + from).bind(identifier, clientId, pattern)
  ]);

  return { identifier, connections: rows, total: Number(totals[0]?.n ?? 0), offset, limit };
}

// ---- writes: shared -------------------------------------------------------------------------------

/** Errors already audited as "failed" by a commit; anything else thrown is a rejection before commit. */
const auditedFailures = new WeakSet<object>();

async function commit(env: AuthEnv, actor: string, action: string, target: string, statements: Statement[]) {
  try {
    await env.DB.batch([...statements, auditStatement(actor, action, target, "succeeded")].map(s => prepare(env, s)));
  } catch (failure) {
    const message = failure instanceof Error ? failure.message : "";

    const error = message.includes("nathan_security_audit.outcome")
      ? Error("Invalid catalog change: reload the current catalog and try again.")
      : message.includes("nathan_mcp_tool_limit") ? Error("Too many tools: a server holds at most " + MAX_TOOLS) : failure;

    await audit(env, actor, action, target, "failed").catch(() => {});

    if (isRecord(error) || Array.isArray(error)) auditedFailures.add(error);
    throw error;
  }
}

const bounded = (text: string) => text.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 400) || "-";

/** The audit action of each operation: the one its success is recorded under, so a refusal sits next to it in the log. */
const AUDIT_ACTIONS = new Map(Object.entries({
  "scope.create": "mcp_scope_create", "scope.update": "mcp_scope_update", "scope.delete": "mcp_scope_delete",
  "alias.set": "mcp_alias_set", "alias.remove": "mcp_alias_remove", "full.set": "mcp_full_set",
  "tool.create": "mcp_tool_create", "tool.update": "mcp_tool_update", "tool.delete": "mcp_tool_delete",
  "enforcement.set": "mcp_tool_enforcement", "served.clear": "mcp_tools_served_clear", "sync": "mcp_tools_sync",
  "client.remove": "mcp_client_remove", "client.revoke": "mcp_client_revoke"
}));

/** Runs an operation and audits a refusal before commit as "rejected", like the RBAC service. */
async function audited<T>(env: AuthEnv, actor: string, body: any, operations: readonly string[], run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (!((isRecord(error) || Array.isArray(error)) && auditedFailures.has(error))) {
      const known = operations.includes(body?.op);
      const parts = known ? [body.identifier, body.scope ?? body.alias ?? body.name ?? body.clientId] : [body?.op];
      await audit(env, actor, known ? AUDIT_ACTIONS.get(body.op) ?? "mcp_unknown_operation" : "mcp_unknown_operation",
        bounded(parts.filter(p => isText(p) && p).join(" ")), "rejected").catch(() => {});
    }

    throw error;
  }
}

function mcpClientId(value: string) {
  if (!isText(value) || !/^nmcp_[A-Za-z0-9_-]{20,80}$/.test(value)) throw Error("Invalid MCP client id");

  return value;
}

// ---- writes: scopes, aliases and the Full access marker --------------------------------------------

const METADATA_FIELDS = ["label", "description", "group", "requires", "sensitive", "adminOnly"] as const;

function metadataInput(body: any, base: Partial<ScopeMetadata> = {}) {
  const updates = METADATA_FIELDS.flatMap(field => body?.[field] === undefined ? [] : [[field, body[field]]]);

  return { ...base, ...Object.fromEntries(updates) };
}

const scopeMetadataUpsert = (identifier: string, s: { scope: string } & ScopeMetadata): Statement => ({
  sql: "INSERT INTO nathan_mcp_scopes(resource,scope,label,description,group_key,requires,sensitive,admin_only) VALUES (?,?,?,?,?,?,?,?) " +
    "ON CONFLICT(resource,scope) DO UPDATE SET label=excluded.label, description=excluded.description, group_key=excluded.group_key, " +
    "requires=excluded.requires, sensitive=excluded.sensitive, admin_only=excluded.admin_only",
  params: [identifier, s.scope, s.label, s.description, s.group, JSON.stringify(s.requires), s.sensitive ? 1 : 0, s.adminOnly ? 1 : 0]
});

/**
 * scopeMetadataUpsert for a newly created scope: it never lowers protection a row already holds
 * (inherited from an earlier permission of the same name, or written earlier in the same batch).
 */
const scopeMetadataCreate = (identifier: string, s: { scope: string } & ScopeMetadata): Statement => ({
  sql: "INSERT INTO nathan_mcp_scopes(resource,scope,label,description,group_key,requires,sensitive,admin_only) VALUES (?,?,?,?,?,?,?,?) " +
    "ON CONFLICT(resource,scope) DO UPDATE SET label=excluded.label, description=excluded.description, group_key=excluded.group_key, " +
    "requires=excluded.requires, sensitive=max(sensitive, excluded.sensitive), admin_only=max(admin_only, excluded.admin_only)",
  params: [identifier, s.scope, s.label, s.description, s.group, JSON.stringify(s.requires), s.sensitive ? 1 : 0, s.adminOnly ? 1 : 0]
});

/**
 * A scope created as sensitive (or administrator-only) on one server is marked so on every other MCP
 * server of the application in the same batch: only tightening (an existing row keeps its texts and
 * never loses protection), so a sibling's Full access marker never covers the new permission.
 */
function siblingProtection(app: string, identifier: string, scope: string, s: ScopeMetadata): Statement[] {
  if (!s.sensitive && !s.adminOnly) return [];

  return [{
    sql: "INSERT INTO nathan_mcp_scopes(resource,scope,sensitive,admin_only) SELECT identifier,?3,1,?4 FROM nathan_mcp_resources " +
      "WHERE app_id=?1 AND identifier<>?2 ON CONFLICT(resource,scope) DO UPDATE SET sensitive=1, admin_only=max(admin_only, excluded.admin_only)",
    params: [app, identifier, scope, s.adminOnly ? 1 : 0]
  }];
}

const touchServer = (identifier: string): Statement => ({ sql: "UPDATE nathan_mcp_resources SET updated_at=unixepoch() WHERE identifier=?", params: [identifier] });
const flags = (s: ScopeMetadata) => (s.adminOnly ? " admin-only" : s.sensitive ? " sensitive" : "") + (s.requires.length ? " requires=" + s.requires.join(",") : "");

/** Abort before writing if any part of the catalog used for validation has changed. */
function requireScopeCatalog(state: ServerState): Statement {
  const metadata = state.metadataRows.map(row => [row.scope, row.label, row.description, row.group, row.requires, row.sensitive, row.adminOnly]);

  return {
    sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT lower(hex(randomblob(16))),'system','mcp_scope_conflict',?1,NULL WHERE " +
      "NOT EXISTS (SELECT 1 FROM nathan_mcp_resources WHERE identifier=?1 AND app_id=?2 AND full_scope IS ?3 AND aliases=?4) " +
      "OR (SELECT json_group_array(key) FROM (SELECT key FROM nathan_rbac_permissions WHERE app_id=?2 " +
      "AND key NOT IN (SELECT value FROM json_each(COALESCE((SELECT excluded_scopes FROM nathan_mcp_resources WHERE identifier=?1),'[]'))) " +
      "ORDER BY key LIMIT 500))<>?5 " +
      "OR NOT EXISTS (SELECT 1 FROM nathan_mcp_resources WHERE identifier=?1 AND excluded_scopes IS ?7) " +
      "OR (SELECT count(*) FROM nathan_mcp_scopes WHERE resource=?1)<>json_array_length(?6) " +
      "OR EXISTS (SELECT scope,label,description,group_key,requires,sensitive,admin_only FROM nathan_mcp_scopes WHERE resource=?1 " +
      "EXCEPT SELECT value->>0,value->>1,value->>2,value->>3,value->>4,value->>5,value->>6 FROM json_each(?6))",
    params: [state.identifier, state.server.app_id, state.server.full_scope, state.server.aliases,
      JSON.stringify(state.permissions.map(permission => permission.key)), JSON.stringify(metadata), state.server.excluded_scopes]
  };
}

export const MCP_SCOPE_OPERATIONS = ["scope.create", "scope.update", "scope.delete", "alias.set", "alias.remove", "full.set"] as const;

/**
 * POST /mcp/servers/scopes. One scope at a time; the whole catalog is validated by
 * validateResourceConfig before anything is written, so its rules hold after every change:
 * a sensitive scope is never implied by an alias, the Full access marker or `requires`.
 */
export function applyMcpScopeOperation(env: AuthEnv, body: any, actor: string) {
  return audited(env, actor, body, MCP_SCOPE_OPERATIONS, () => scopeOperation(env, body, actor));
}

async function scopeOperation(env: AuthEnv, body: any, actor: string) {
  const op = body?.op;

  if (!MCP_SCOPE_OPERATIONS.includes(op)) throw Error("Unknown MCP scope operation");
  const state = await loadServer(env, body.identifier);
  const { identifier } = state, app = state.server.app_id;
  const config = storedConfig(state);
  const keys = state.permissions.map(p => p.key);
  const excluded = excludedFrom(state.server);
  // Excluded permissions are not scopes here, but the Full access marker and aliases may never take their names.
  const constraints = { sensitiveScopes: state.sensitiveScopes, reservedNames: excluded };

  const save = (action: string, target: string, statements: Statement[]) =>
    commit(env, actor, action, target, [requireScopeCatalog(state), ...statements]);

  if (op === "scope.create") {
    const scope = body.scope;

    if (!isPermissionKey(scope)) throw Error("Invalid scope: scopes look like resource:action");

    if (isReservedScope(scope)) throw Error("Invalid scope " + scope + ": reserved by Nathan");

    if (excluded.includes(scope))
      throw Error("Invalid scope " + scope + ": the application has this permission and it is excluded from this server's catalog; lift the exclusion first");

    if (keys.includes(scope)) throw Error("Invalid scope " + scope + ": the application already has this permission, so it is already a scope; edit it instead");

    // Every MCP server of the application gets the new scope, so it may not take a name that a
    // sibling server uses for its Full access marker or an alias.
    const { results: siblings } = await env.DB.prepare("SELECT identifier, full_scope, aliases FROM nathan_mcp_resources WHERE app_id=? AND identifier<>?")
      .bind(app, identifier).all<{ identifier: string; full_scope: string | null; aliases: string | null }>();

    for (const sibling of siblings) {
      let aliasNames: string[] = [];

      try { aliasNames = Object.keys(JSON.parse(sibling.aliases || "{}")); } catch { aliasNames = []; }

      if (sibling.full_scope === scope || aliasNames.includes(scope))
        throw Error("Invalid scope " + scope + ": the MCP server " + sibling.identifier + " of this application uses it as its Full access marker or an alias name");
    }

    if (keys.length >= MAX_APP_PERMISSIONS) throw Error("Too many permissions");

    // A name that any MCP server of the application still holds as protected (kept from an earlier
    // permission of that name) is created at least as protected: it only ever tightens, as RBAC and
    // the CLI do, and the response says so rather than refusing the request.
    const held = await env.DB.prepare("SELECT coalesce(max(sensitive),0) AS sensitive, coalesce(max(admin_only),0) AS adminOnly FROM nathan_mcp_scopes " +
      "WHERE scope=? AND resource IN (SELECT identifier FROM nathan_mcp_resources WHERE app_id=?)").bind(scope, app)
      .first<{ sensitive: number; adminOnly: number }>();

    const requested = metadataInput(body);
    const inheritAdmin = held?.adminOnly === 1 && !requested.adminOnly;
    const inheritSensitive = (held?.sensitive === 1 || inheritAdmin) && !requested.sensitive;

    config.scopes[scope] = { ...requested, sensitive: requested.sensitive || inheritSensitive, adminOnly: requested.adminOnly || inheritAdmin };
    const entry = validateResourceConfig(config, [...keys, scope], constraints).scopes.find(s => s.scope === scope)!;
    // The permission's own description (Roles and access) defaults to the consent description when it fits.
    const described = body.permissionDescription ?? (isDescription(entry.description) ? entry.description : entry.label);

    if (!isDescription(described)) throw Error("Invalid permission description: text up to 200 characters");
    // A scope is an application permission. It is created exactly as the RBAC service creates one
    // (the same statement, change-feed row and audit row), in the batch that stores its consent metadata.
    await save("mcp_scope_create", identifier + " scope=" + scope + flags(entry), [
      // Before the name exists, whatever an earlier permission of that name left on any server of the
      // application (grants, prerequisites, aliases, consent texts, pending consents and codes) is
      // cleared, so nothing shown or granted before is answered under the new meaning.
      ...appPermissionChangeStatements(app, scope, "created", actor, "scope_created"),
      ...permissionUpsert(app, scope, described, "studio"),
      changeStatement({ kind: "permission.upserted", appId: app, detail: { key: scope }, actor }),
      auditStatement(actor, "rbac_permission_upsert", app + ":" + scope, "succeeded"),
      scopeMetadataCreate(identifier, entry), touchServer(identifier),
      // The permission is a scope of every MCP server of the application. Created as protected here,
      // it is protected there too, so no sibling's Full access marker covers it unseen.
      ...siblingProtection(app, identifier, scope, entry),
      ...(inheritSensitive || inheritAdmin
        ? [auditStatement(actor, "mcp_scope_protection_inherited", identifier + " scope=" + scope + flags(entry), "succeeded")] : [])
    ]);

    return { identifier, app, scope: entry, created: true, protectionInherited: inheritSensitive || inheritAdmin };
  }

  if (op === "scope.update") {
    const scope = body.scope;

    if (!isText(scope) || !state.scopeSet.has(scope)) throw Error("Unknown scope");
    const before = state.metadata.get(scope);
    // What the scope implied before, as the live catalog reads it (stale references dropped), so
    // only a real change of meaning counts, not a label edit that tidies a stale reference.
    const impliedBefore = config.scopes[scope];
    config.scopes[scope] = metadataInput(body, config.scopes[scope] ?? {});
    const entry = validateResourceConfig(config, keys, constraints).scopes.find(s => s.scope === scope)!;

    if (((before?.sensitive || before?.adminOnly) && !entry.sensitive) || (before?.adminOnly && !entry.adminOnly)) {
      if (body.confirm !== mcpConfirmations.scopeRelax(identifier, scope)) throw Error("Explicit confirmation required to make a scope less protected");
    }

    const locked = state.sensitiveScopes.includes(scope);
    const protectedBefore = locked || Boolean(before?.sensitive || before?.adminOnly);
    const protectedAfter = locked || entry.sensitive || entry.adminOnly;

    const meaningChanged = Boolean(impliedBefore?.sensitive) !== entry.sensitive || Boolean(impliedBefore?.adminOnly) !== entry.adminOnly ||
      JSON.stringify(impliedBefore?.requires ?? []) !== JSON.stringify(entry.requires);

    const statements: Statement[] = [];
    const marker = state.server.full_scope;

    // A scope that stops being sensitive joins what Full access covers, as a lifted exclusion does:
    // grants holding the marker are rewritten to what it covered before, and any grant that took the
    // marker meanwhile loses it (narrowing only).
    if (protectedBefore && !protectedAfter && marker) {
      const resource = await loadResource(env, identifier);

      if (!resource) throw Error("Unknown MCP resource");
      statements.push(...await fullMarkerRewriteStatements(env, resource, identifier, marker, actor, "scope_relaxed"),
        ...grantTokenDropStatements(identifier, [marker], actor));
    }

    statements.push(scopeMetadataUpsert(identifier, entry), touchServer(identifier));

    // A change to what the scope implies (sensitive, administrator-only, requires) ends pending consent
    // pages and codes, so nothing is granted under a meaning the person did not see.
    if (meaningChanged) statements.push(...pendingAuthorizationPurgeStatements(identifier, actor, "scope_metadata_changed"));
    await save("mcp_scope_update", identifier + " scope=" + scope + flags(entry), statements);

    return { identifier, app, scope: entry, updated: true };
  }

  if (op === "scope.delete") {
    const scope = body.scope;

    if (!isText(scope) || !state.scopeSet.has(scope)) throw Error("Unknown scope");

    if (body.confirm !== mcpConfirmations.scopeDelete(identifier, scope)) throw Error("Explicit confirmation required");

    const [{ results: roles }, { results: blocked }] = await queryBatch<[{ role: string }, { server: string; tool: string }]>(env.DB, [
      env.DB.prepare("SELECT role_key AS role FROM nathan_rbac_role_permissions WHERE app_id=? AND permission_key=? ORDER BY role_key LIMIT 100").bind(app, scope),
      // The catalog is the application's permissions, so every MCP server of the application loses the scope.
      env.DB.prepare("SELECT t.resource AS server, t.name AS tool FROM nathan_mcp_tools t JOIN nathan_mcp_resources r ON r.identifier=t.resource " +
        "WHERE r.app_id=? AND EXISTS (SELECT 1 FROM json_each(t.scopes) WHERE value=?) ORDER BY t.resource, t.name LIMIT 500").bind(app, scope)
    ]);

    const statements: Statement[] = [
      permissionDelete(app, scope),
      changeStatement({ kind: "permission.deleted", appId: app, detail: { key: scope }, actor }),
      auditStatement(actor, "rbac_permission_delete", app + ":" + scope, "succeeded")
      // The scope's consent texts and prerequisites are reset below on every server; its protection is
      // kept (and made uniform), so a permission restored under the name is protected everywhere.
    ];

    // Tools keep requiring the scope on purpose: a tool whose scope no longer exists is never
    // allowed, so nothing becomes callable without it.
    const aliases: Record<string, string[]> = {};

    for (const [alias, members] of Object.entries(state.aliases)) {
      const kept = members.filter(m => m !== scope);

      if (kept.length) aliases[alias] = kept;
    }

    statements.push({ sql: "UPDATE nathan_mcp_resources SET aliases=?, updated_at=unixepoch() WHERE identifier=?", params: [JSON.stringify(aliases), identifier] });
    // The application permission goes for every MCP server of the application: grants there stop
    // holding the name, every scope's requires stops naming it, and pending consent pages and codes
    // end, so a permission created later under the name is never granted unseen.
    statements.push(...appPermissionChangeStatements(app, scope, "deleted", actor, "scope_deleted"));
    await save("mcp_scope_delete", identifier + " scope=" + scope + " tools_blocked=" + blocked.length + " roles=" + roles.length, statements);

    return { identifier, app, deleted: scope, roles: roles.map(r => r.role), toolsBlocked: blocked,
      note: "The application permission was deleted with the scope. Tools that require it stay in the catalog and cannot be called until they are mapped to existing scopes." };
  }

  if (op === "alias.set" || op === "alias.remove") {
    const alias = body.alias;

    if (!isText(alias) || !alias || alias.length > 128) throw Error("Invalid alias");

    if (op === "alias.remove") {
      if (!Object.hasOwn(state.aliases, alias)) throw Error("Unknown alias");

      if (body.confirm !== mcpConfirmations.aliasRemove(identifier, alias)) throw Error("Explicit confirmation required");
      delete config.aliases[alias];
    } else config.aliases[alias] = body.scopes;
    const validated = validateResourceConfig(config, keys, constraints);
    const members = validated.aliases[alias] ?? [];
    await save(op === "alias.set" ? "mcp_alias_set" : "mcp_alias_remove", identifier + " alias=" + alias + (members.length ? " scopes=" + members.join(",") : ""),
      [{ sql: "UPDATE nathan_mcp_resources SET aliases=?, updated_at=unixepoch() WHERE identifier=?", params: [JSON.stringify(validated.aliases), identifier] },
        // A consent page or code made under the old alias no longer matches what it named.
        ...pendingAuthorizationPurgeStatements(identifier, actor, "alias_changed")]);

    return { identifier, aliases: validated.aliases };
  }

  // full.set
  const full = body.full === undefined || body.full === "" ? null : body.full;
  const current = state.server.full_scope || null;

  if (full === current) return { identifier, full: current, changed: false };

  if (current !== null && body.confirm !== mcpConfirmations.fullChange(identifier)) throw Error("Explicit confirmation required to change the Full access marker");
  config.full = full;
  const validated = validateResourceConfig(config, keys, constraints);
  // Grants drop the old marker, and the new one if they still held it as a dead token, in the same
  // batch, so neither can come to mean something nobody consented to.
  const markers = [current, validated.full].filter((m): m is string => isText(m) && m.length > 0);

  await save("mcp_full_set", identifier + " full=" + (validated.full ?? "none"),
    [{ sql: "UPDATE nathan_mcp_resources SET full_scope=?, updated_at=unixepoch() WHERE identifier=?", params: [validated.full, identifier] },
      ...grantTokenDropStatements(identifier, markers, actor),
      ...pendingAuthorizationPurgeStatements(identifier, actor, "full_changed")]);

  return { identifier, full: validated.full, changed: true,
    ...(current !== null && { note: "Connections that held " + current + " no longer hold anything through it" }) };
}

// ---- writes: the tool catalog ---------------------------------------------------------------------

const TOOL_INPUT = ["title", "description", "effect", "provider", "scopes", "enabled"] as const;

const describeTool = (tool: { scopes: string[]; enabled: boolean; effect: string }) =>
  " scopes=" + (tool.scopes.join(",") || "none") + " effect=" + tool.effect + " " + (tool.enabled ? "on" : "off");

export const MCP_TOOL_OPERATIONS = ["tool.create", "tool.update", "tool.delete", "enforcement.set", "served.clear", "sync"] as const;

/** POST /mcp/servers/tools: the tool catalog, its enforcement switch and the manifest import. */
export function applyMcpToolOperation(env: AuthEnv, body: any, actor: string) {
  return audited(env, actor, body, MCP_TOOL_OPERATIONS, () => toolOperation(env, body, actor));
}

async function toolOperation(env: AuthEnv, body: any, actor: string) {
  const op = body?.op;

  if (!MCP_TOOL_OPERATIONS.includes(op)) throw Error("Unknown MCP tool operation");
  const state = await loadServer(env, body.identifier);
  const { identifier, tools, scopeSet } = state;
  const site = isSiteMcpResource(env, identifier);
  const view = (tool: StoredTool) => ({ ...tool, ...toolState(tool, scopeSet) });

  const pick = (base: Pick<StoredTool, "name"> & Partial<StoredTool>) => {
    const updates = TOOL_INPUT.flatMap(field => body[field] === undefined ? [] : [[field, body[field]]]);

    return { ...base, ...Object.fromEntries(updates) };
  };

  if (op === "tool.create") {
    const tool = validateTool(pick({ name: body.name }), scopeSet, { site });

    if (tools.some(t => t.name === tool.name)) throw Error("Invalid tool name: " + tool.name + " is already in the catalog");

    if (tools.length >= MAX_TOOLS) throw Error("Too many tools: a server holds at most " + MAX_TOOLS);
    await commit(env, actor, "mcp_tool_create", identifier + " tool=" + tool.name + describeTool(tool), [{
      sql: "INSERT INTO nathan_mcp_tools(resource,name,title,description,effect,provider,scopes,enabled,source,created_by) VALUES (?,?,?,?,?,?,?,?,'studio',?)",
      params: [identifier, tool.name, tool.title, tool.description, tool.effect, tool.provider, storedScopes(tool.scopes), tool.enabled ? 1 : 0, actor]
    }, touchServer(identifier)]);

    return { identifier, tool: view({ ...tool, source: "studio" }), created: true };
  }

  if (op === "tool.update" || op === "tool.delete") {
    const stored = tools.find(t => t.name === body.name);

    if (!stored) throw Error("Unknown tool");

    if (op === "tool.delete") {
      if (body.confirm !== mcpConfirmations.toolDelete(identifier, stored.name)) throw Error("Explicit confirmation required");
      await commit(env, actor, "mcp_tool_delete", identifier + " tool=" + stored.name,
        [{ sql: "DELETE FROM nathan_mcp_tools WHERE resource=? AND name=?", params: [identifier, stored.name] }, touchServer(identifier)]);

      return { identifier, deleted: stored.name,
        note: state.server.tool_enforcement === 1 ? "While tool rules are enforced, a tool that is not in the catalog is denied" : "Tool rules are not enforced for this server" };
    }

    // An unreadable stored provider never survives an edit.
    const tool = validateTool(pick({ name: stored.name, title: stored.title, description: stored.description, effect: stored.effect,
      provider: stored.provider === "app" || (site && stored.provider === "nathan") ? stored.provider : undefined,
      scopes: stored.scopes, enabled: stored.enabled }), scopeSet, { keep: stored.scopes, site });

    if (body.source !== undefined && !TOOL_SOURCES.includes(body.source)) throw Error("Invalid source: use studio or manifest");

    // Studio's word stands. An edit that a later import would undo (a new title, description or
    // effect, a removed scope) makes the tool Studio's, so imports leave it alone from then on.
    // Adding a scope or using the switch does not need that: an import never undoes either.
    const takesOver = tool.title !== stored.title || tool.description !== stored.description || tool.effect !== stored.effect ||
      stored.scopes.some(s => !tool.scopes.includes(s));

    const source = body.source ?? (takesOver ? "studio" : stored.source);

    const same = !takesOver && tool.enabled === stored.enabled && tool.provider === stored.provider &&
      storedScopes(tool.scopes) === storedScopes(stored.scopes) && source === stored.source;

    if (same) return { identifier, tool: view(stored), changed: false };
    const original = state.toolRows.find(row => row.name === stored.name)!;
    await commit(env, actor, "mcp_tool_update", identifier + " tool=" + tool.name + describeTool(tool) + " source=" + source, [{
      sql: "UPDATE nathan_mcp_tools SET title=?,description=?,effect=?,provider=?,scopes=?,enabled=?,source=?,updated_at=unixepoch() " +
        "WHERE resource=? AND name=? AND json_array(title,description,effect,provider,scopes,enabled,source)=?",
      params: [tool.title, tool.description, tool.effect, tool.provider, storedScopes(tool.scopes), tool.enabled ? 1 : 0, source, identifier, tool.name,
        JSON.stringify([original.title, original.description, original.effect, original.provider, original.scopes, original.enabled, original.source])]
    }, requireToolChange(), touchServer(identifier)]);

    return { identifier, tool: view({ ...stored, ...tool, source }), changed: true };
  }

  if (op === "enforcement.set") {
    if (!isBoolean(body.enabled) || body.confirm !== mcpConfirmations.enforce(identifier, body.enabled)) throw Error("Explicit confirmation required");
    const summary = toolSummary(tools, scopeSet, state.observed);
    const names = new Set(tools.map(t => t.name));
    await commit(env, actor, "mcp_tool_enforcement", identifier + " enforced=" + body.enabled + " tools=" + summary.tools + " callable=" + summary.callable,
      [{ sql: "UPDATE nathan_mcp_resources SET tool_enforcement=?, updated_at=unixepoch() WHERE identifier=?", params: [body.enabled ? 1 : 0, identifier] }]);

    return {
      identifier, enforcement: enforcementState({ enforcement: body.enabled, gateSeenAt: state.server.gate_seen_at, now: nowSeconds() }), catalog: summary,
      ...(body.enabled ? { denied: state.observed.filter(n => !names.has(n)),
        note: "Tools outside the catalog, switched off, unmapped or mapped to a missing scope are denied once the application's SDK next checks (within a minute)" }
        : { note: "The gate no longer interferes; token scopes still apply" })
    };
  }

  if (op === "served.clear") {
    await commit(env, actor, "mcp_tools_served_clear", identifier + " names=" + state.observed.length,
      [{ sql: "UPDATE nathan_mcp_resources SET observed_tools='[]', observed_at=NULL WHERE identifier=?", params: [identifier] }]);

    return { identifier, cleared: state.observed.length };
  }

  // sync: the same plan and statements as `nathan mcp sync`, applied atomically through the D1 binding.
  const manifest = validateToolManifest(body.tools);
  const plan = planToolSync(tools, manifest, scopeSet, { prune: body.prune === true, removeScopes: body.removeScopes === true, enable: body.enable === true });

  if (body.dryRun === true) return { identifier, dryRun: true, ...plan };

  if (syncPrunes(plan.ops) && body.confirmPrune !== toolPruneConfirmation(identifier)) throw Error("Explicit confirmation required to prune tools");

  if (syncRelaxes(plan.ops) && body.confirmRelax !== toolRelaxConfirmation(identifier)) throw Error("Explicit confirmation required to remove a required scope or switch a tool on");

  if (!plan.ops.length) return { identifier, applied: 0, ...plan };
  await commitToolSync(env, actor, state, plan.ops);

  return { identifier, applied: plan.ops.length, ...plan };
}

async function commitToolSync(env: AuthEnv, actor: string, state: ServerState, ops: ReturnType<typeof planToolSync>["ops"], guards: Statement[] = []) {
  const { identifier, tools } = state;
  // Audited "attempted" before the first change, like the RBAC manifest sync.
  await audit(env, actor, "mcp_tools_sync", identifier, "attempted");

  try { await env.DB.batch([...guards, ...toolSyncStatements(identifier, ops, tools, actor), touchServer(identifier)].map(s => prepare(env, s))); }
  catch (error) {
    await audit(env, actor, "mcp_tools_sync", identifier, "failed").catch(() => {});

    if (isRecord(error) || Array.isArray(error)) auditedFailures.add(error);
    throw error;
  }
}

// The review covers the complete catalog, including tools omitted from the proposed additions.
function requireReviewedTools(state: ServerState, expiresAt: number): Statement {
  const rows = state.toolRows.map(t => [t.name, t.title, t.description, t.effect, t.provider, t.scopes, t.enabled, t.source, t.created_at, t.updated_at]);

  return {
    sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT lower(hex(randomblob(16))),'system','mcp_tool_conflict',?1,NULL WHERE unixepoch()>=?2 " +
      "OR NOT EXISTS (SELECT 1 FROM nathan_mcp_resources r JOIN nathan_applications a ON r.app_id=a.id " +
      "WHERE r.identifier=?1 AND r.enabled=1 AND r.tool_enforcement=1 AND r.updated_at=?3 AND a.enabled=1 AND a.hostname=?4 AND a.access_mode=?5) " +
      "OR (SELECT count(*) FROM nathan_mcp_tools WHERE resource=?1)<>json_array_length(?6) " +
      "OR EXISTS (SELECT " + TOOL_COLUMNS + " FROM nathan_mcp_tools WHERE resource=?1 " +
      "EXCEPT SELECT value->>0,value->>1,value->>2,value->>3,value->>4,value->>5,value->>6,value->>7,value->>8,value->>9 FROM json_each(?6))",
    params: [state.identifier, expiresAt, state.server.updated_at, state.app?.hostname, state.app?.accessMode, JSON.stringify(rows)]
  };
}

export type McpRequestContext = McpContext & { resource: string };

// Gatekeeper names each tool <source>__<tool>, with a source ID of up to 64 of [A-Za-z0-9._-] and
// no "__", and authorizes every call against that source's reviewed binding and policy. So Nathan
// keeps no per-tool list of the writes it may publish.
const GATEWAY_TOOL = /^(?:[A-Za-z0-9.-]|_(?!_)){1,64}__[A-Za-z0-9][\w.-]*$/;
const WRITE_EFFECTS = new Set(["write", "destructive"]);

/** Admin MCP reviews scoped reads and Gatekeeper Portal writes separately. Studio retains control of existing tools. */
export async function reviewMcpCatalog(env: AuthEnv, principal: McpRequestContext, input: {
  app: string; identifier: string; tools: unknown;
}, approval?: string) {
  const state = await loadServer(env, input.identifier);
  const { identifier, app, server, tools } = state;

  if (!app || app.id !== input.app || app.enabled !== 1 || server.enabled !== 1 ||
      server.tool_enforcement !== 1 || isSiteMcpResource(env, identifier))
    throw Error("Invalid target: choose an enabled remote server with enforced tool rules on the specified application");

  const manifest = validateToolManifest(input.tools);

  if (!manifest.length) throw Error("Invalid catalog: provide at least one reviewed tool");

  const writes = manifest.some(tool => tool.effect !== "read");

  if (writes && (app.id !== "gatekeeper" || app.hostname !== "gatekeeper.gmac.io" ||
      identifier !== "https://gatekeeper.gmac.io/mcp" || input.identifier !== identifier))
    throw Error("Invalid target: writes require the registered Gatekeeper Portal");

  for (const tool of manifest) {
    if ((writes ? !WRITE_EFFECTS.has(tool.effect) : tool.effect !== "read") || !tool.scopes.length || tool.enabled !== undefined)
      throw Error("Invalid catalog: review scoped reads separately from writes");

    if (writes && (!GATEWAY_TOOL.test(tool.name) || tool.scopes.length !== 1 || tool.scopes[0] !== "mcp:call"))
      throw Error("Invalid catalog: writes must be Gatekeeper gateway tools with only mcp:call");

    if (tool.scopes.some(scope => !state.scopeSet.has(scope))) throw Error("Unknown scope in tool catalog");
    const existing = tools.find(t => t.name === tool.name);

    if (existing && (!existing.enabled || existing.provider !== "app" || existing.effect !== tool.effect ||
        storedScopes(existing.scopes) !== storedScopes(tool.scopes)))
      throw Error("Invalid catalog: an existing tool is disabled or has different permissions");
  }

  const additions = manifest.filter(tool => !tools.some(existing => existing.name === tool.name));
  const plan = planToolSync(tools, additions, state.scopeSet);

  if (plan.ops.some(op => op.op !== "tool.create")) throw Error("Invalid catalog: only additions are allowed");

  const expiresAt = approval === undefined ? Math.min(nowSeconds() + 300, principal.expiresAt) : Number(approval.split(".")[0]);

  if (!Number.isSafeInteger(expiresAt) || expiresAt <= nowSeconds()) throw Error("Invalid or expired review. Preview the catalog again.");

  if (!env.BETTER_AUTH_SECRET) throw Error("Missing catalog review signing key");
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

  const purpose = writes ? "nathan:catalog:writes:v2" : "nathan:catalog:reads:v1";

  const snapshot = JSON.stringify([purpose, env.NATHAN_ISSUER, principal.resource, principal.actor,
    principal.clientId, principal.sessionId, expiresAt, identifier, app, server.updated_at, server.aliases, server.full_scope,
    state.permissions, state.metadataRows, state.toolRows, manifest]);

  const review = expiresAt + "." + b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(snapshot))));

  if (approval === undefined) return { identifier, app: app.id, additions, unchanged: manifest.length - additions.length,
    expiresAt, review, confirm: requiredConfirm("nathan_mcp_catalog_publish", { identifier, review, tools: input.tools }) };

  if (!constantTimeEqual(review, approval)) throw Error("Invalid review. Preview the current catalog again.");

  // Name every published write and its effect, in the same batch as the catalog change.
  const published: Statement[] = writes && additions.length ? [{
    sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (lower(hex(randomblob(16))),?1,'mcp_catalog_writes',?2,'published')",
    params: [principal.actor, identifier + " " + additions.map(tool => tool.name + ":" + tool.effect).join(" ")]
  }] : [];

  if (plan.ops.length) await commitToolSync(env, principal.actor, state, plan.ops, [requireScopeCatalog(state), requireReviewedTools(state, expiresAt), ...published]);

  return { identifier, app: app.id, applied: plan.ops.length };
}

// ---- writes: dynamically registered clients --------------------------------------------------------

export const MCP_CLIENT_OPERATIONS = ["client.remove", "client.revoke"] as const;

/**
 * POST /mcp/servers/clients. `client.remove` deletes a dynamic registration and, with it, every
 * connection and token of that client on every server. `client.revoke` ends all of one client's
 * connections on one server and keeps the registration. Either way the client's tokens fail the
 * grant check at once, and reach the application within the SDK's cache window.
 */
export function applyMcpClientOperation(env: AuthEnv, body: any, actor: string) {
  return audited(env, actor, body, MCP_CLIENT_OPERATIONS, () => clientOperation(env, body, actor));
}

async function clientOperation(env: AuthEnv, body: any, actor: string) {
  const op = body?.op;

  if (!MCP_CLIENT_OPERATIONS.includes(op)) throw Error("Unknown MCP client operation");
  const clientId = mcpClientId(body.clientId);

  if (op === "client.remove") {
    if (body.confirm !== mcpConfirmations.clientRemove(clientId)) throw Error("Explicit confirmation required");

    const client = await env.DB.prepare("SELECT client_id, (SELECT count(*) FROM nathan_mcp_grants g WHERE g.client_id=c.client_id) AS connections " +
      "FROM nathan_mcp_clients c WHERE c.client_id=? LIMIT 1").bind(clientId).first<{ client_id: string; connections: number }>();

    if (!client) throw Error("Unknown MCP client");
    // The connections are deleted by name, not left to the foreign key; their refresh tokens and
    // reuse markers reference the grant (ON DELETE CASCADE) and go with them.
    await commit(env, actor, "mcp_client_remove", clientId + " connections=" + client.connections, [
      { sql: "DELETE FROM nathan_mcp_grants WHERE client_id=?", params: [clientId] },
      { sql: "DELETE FROM nathan_mcp_clients WHERE client_id=?", params: [clientId] }
    ]);

    return { clientId, removed: true, connectionsEnded: Number(client.connections) };
  }

  const identifier = validateMcpAudience(env, body.identifier);

  if (body.confirm !== mcpConfirmations.clientRevoke(identifier, clientId)) throw Error("Explicit confirmation required");

  const found = await env.DB.prepare("SELECT (SELECT count(*) FROM nathan_mcp_resources WHERE identifier=?1) AS server, " +
    "(SELECT count(*) FROM nathan_mcp_clients WHERE client_id=?2) AS client, " +
    "(SELECT count(*) FROM nathan_mcp_grants WHERE client_id=?2 AND resource=?1) AS connections")
    .bind(identifier, clientId).first<{ server: number; client: number; connections: number }>();

  if (!found?.server) throw Error("Unknown MCP resource");

  if (!found.client) throw Error("Unknown MCP client");
  await commit(env, actor, "mcp_client_revoke", clientId + " resource=" + identifier + " connections=" + found.connections,
    [{ sql: "DELETE FROM nathan_mcp_grants WHERE client_id=? AND resource=?", params: [clientId, identifier] }]);

  return { clientId, identifier, revoked: true, connectionsEnded: Number(found.connections) };
}

// ---- consent preview ------------------------------------------------------------------------------

/**
 * POST /mcp/servers/consent-preview: the consent page's view model for a draft catalog, built by
 * the function the real page uses (buildConsentView). It issues no ticket and stores nothing.
 *
 * The draft replaces what is stored field by field: `name`, `full`, `aliases`, `scopes` (keyed by
 * scope, as resource.register takes it) and `permissions` (key -> description: scopes the draft
 * would add). It is validated by validateResourceConfig like a real change. The viewer is a named
 * person with their current access (`email`), or a stand-in who holds every permission
 * (`viewer`: "member", the default, or "administrator" for administrators-only scopes).
 */
export async function mcpConsentPreview(env: AuthEnv, body: any) {
  const state = await loadServer(env, body?.identifier);
  const stored = storedConfig(state);
  const draft: JsonObject = body.draft ?? {};

  if (!isRecord(draft)) throw Error("Invalid draft");
  const added = draft.permissions ?? {};

  if (!isRecord(added)) throw Error("Invalid draft permissions");
  const permissions = [...state.permissions.map(p => ({ key: p.key, description: p.description }))];

  for (const [key, description] of Object.entries(added)) {
    if (!isPermissionKey(key)) throw Error("Invalid scope: scopes look like resource:action");

    if (isReservedScope(key)) throw Error("Invalid scope " + key + ": reserved by Nathan");

    if (excludedFrom(state.server).includes(key)) throw Error("Invalid scope " + key + ": excluded from this MCP server");

    const text = description ?? "";

    if (!isText(text) || !isDescription(text)) throw Error("Invalid permission description: text up to 200 characters");

    if (!permissions.some(p => p.key === key)) permissions.push({ key, description: text });
  }

  if (permissions.length > MAX_APP_PERMISSIONS) throw Error("Too many permissions");

  const config = validateResourceConfig({
    name: draft.name ?? stored.name, full: draft.full !== undefined ? draft.full : stored.full,
    aliases: draft.aliases ?? stored.aliases, scopes: draft.scopes ?? stored.scopes
  }, permissions.map(p => p.key), { sensitiveScopes: state.sensitiveScopes });

  const catalog = buildCatalog({ full: config.full, aliases: config.aliases, permissions, metadata: config.scopes,
    sensitiveScopes: state.sensitiveScopes });

  // The client is described by the rules of a real registration (name characters, exact redirect URI).
  let client: ReturnType<typeof parseRegistration>;

  try { client = parseRegistration({ redirect_uris: [body.redirectUri ?? "http://127.0.0.1/callback"], client_name: body.clientName ?? "Example MCP client" }, new Set()); }
  catch (error) { throw Error("Invalid example client: " + (error instanceof Error ? error.message : "refused")); }

  const requested = parseRequestedScopes(catalog, body.scope === undefined || body.scope === null ? catalog.entries.map(e => e.scope).join(" ") : body.scope);

  if (!requested) throw Error("Invalid scope: a requested scope is not offered by this MCP server");

  let viewer: { kind: "person"; email: string } | { kind: "member" | "administrator"; email: null };
  let held: Set<string>, admin: boolean;

  if (body.email !== undefined && body.email !== null && body.email !== "") {
    const email = String(body.email).trim().toLowerCase();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) throw Error("Invalid email");
    const users = (await env.DB.prepare('SELECT "id" AS id, "email" AS email FROM "user" WHERE lower("email")=? LIMIT 2').bind(email).all<{ id: string; email: string }>()).results ?? [];

    if (users.length !== 1) throw Error("Unknown person");
    const access = await userPermissions({ ...env, [managementEmail]: undefined }, catalog, state.server.app_id, users[0].id);
    held = access.permissions; admin = access.admin;
    viewer = { kind: "person", email: users[0].email };
  } else {
    if (body.viewer !== undefined && body.viewer !== "member" && body.viewer !== "administrator") throw Error("Invalid viewer");
    admin = body.viewer === "administrator";
    held = new Set(catalog.entries.map(e => e.scope));
    viewer = { kind: admin ? "administrator" : "member", email: null };
  }

  const { view, offered } = buildConsentView({
    ticket: "", clientName: client.client_name, clientId: "nmcp_preview", redirectUri: client.redirect_uris[0],
    resource: { identifier: state.identifier, name: config.name }, email: viewer.email ?? "", catalog, permissions: held, admin,
    requested, checked: defaultConsentSelection(env, state.identifier, requested), issuerHost: new URL(env.NATHAN_ISSUER).host
  });

  const { ticket, byScope, ...rest } = view;

  return {
    preview: true, ticket: null, viewer,
    /** False when the real page would not be shown: the person holds nothing this server offers, and the client gets access_denied. */
    wouldShow: offered.size > 0,
    view: { ...rest, offered: [...view.offered].sort(), checked: [...view.checked].sort() },
    catalog: { name: config.name, full: config.full, aliases: config.aliases }
  };
}
