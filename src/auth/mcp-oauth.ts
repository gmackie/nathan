import { planBatch } from "./agents/commit.ts";
/**
 * NATH-14: Nathan's authorization server for remote MCP servers (MCP authorization 2025-11-25),
 * modeled on ForgeGraph FORGE-396/FORGE-401.
 *
 * Why Nathan-owned and not Better Auth's oauth-provider (1.7.14): its scope list is static
 * configuration validated at authorize and registration; /oauth2/consent accepts only a subset of
 * the originally requested scopes (a user cannot add one); a refresh `scope` outside the grant is an
 * error instead of an intersection, and `resource` is optional on refresh; there is no hook to cap
 * the issued `scope` by the user's current app permissions; and Client ID Metadata Documents need
 * the separate @better-auth/cimd plugin. Its DB-backed resources can hold per-app audiences, but
 * not per-app scope catalogs with consent semantics. So this layer owns clients, consent, grants,
 * codes and refresh tokens, and issues access tokens with Better Auth's JWT plugin keys as Nathan's
 * token issuer (`<origin>/api/auth`), so they are the same NATH-15 RFC 9068 tokens Gatekeeper and
 * every Nathan SDK already verify (principal_kind `agent`).
 *
 * Endpoints (issuer `<origin>/mcp-oauth`):
 *   GET  /.well-known/oauth-authorization-server/mcp-oauth  RFC 8414 metadata
 *   POST /mcp-oauth/register     RFC 7591 public-client registration (rate-limited, expiring)
 *   GET  /mcp-oauth/authorize    validation, sign-in, consent page with a single-use ticket
 *   POST /mcp-oauth/authorize    consent answer (same-origin, ticket bound to the browser session)
 *   POST /mcp-oauth/token        authorization_code (S256 PKCE) and rotating refresh_token; resource required
 *   POST /mcp-oauth/revoke       RFC 7009; revokes the whole grant
 *   POST /mcp-oauth/grant        token-authenticated grant check for Workers without a service binding
 *                                (answers the scopes and the tools the token may use now)
 *   GET/POST /connections        the user's MCP connections: edit scopes, disconnect
 */
import { isText } from "../shared/security.mjs";
import { createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import { withoutReviewSession } from "./review-login";
import { signJWT } from "better-auth/plugins/jwt";
import { symmetricDecrypt, symmetricEncrypt } from "better-auth/crypto";
import type { AuthEnv } from "./env";
import { audit, isAdminPrincipal } from "./admin-service";
import { allowRequests } from "./request-limit";
import { readBoundedText } from "./bounded-body.mjs";
import { resolveAccess } from "./rbac";
import { rolesClaim } from "../shared/token-claims.mjs";
import { isSiteMcpResource, legacyMcpResource, mcpSensitiveScopes, siteMcpEnabled, validateMcpAudience } from "./mcp-endpoints";
import { recentPasskeyOnLiveSession } from "./member-mcp-tools";
import { MEMBER_GROUP_WRITE_SCOPE } from "../mcp/member-tools.mjs";
import { makeCookie, parseCookie, safeReturnPath, constantTimeEqual, redirectWithCookies } from "../shared/security.mjs";
import {
  buildCatalog, parseRequestedScopes, concreteScopes, parseGrant, formatGrant, offeredScopes, selectScopes, effectiveScopes,
  scopeString, narrowScopes, parseRegistration, validateResourceConfig, ScopeError,
  MCP_ACCESS_TOKEN_SECONDS, MCP_GRANT_SECONDS, MCP_GRANT_MAX_SECONDS, MCP_REFRESH_GRACE_SECONDS, MCP_REFRESH_GRACE_LIMIT,
  slidingGrantExpiry, MCP_CODE_SECONDS, MCP_TICKET_SECONDS, MCP_CLIENT_SECONDS,
  MCP_UNUSED_CLIENT_SECONDS, MCP_UNUSED_CLIENT_LIMIT, MCP_DAILY_REGISTRATIONS_PER_ADDRESS
} from "../shared/mcp-scopes.mjs";
import { toolFromRow, toolAccess, sanitizeObservedTools, parseObservedTools, mergeObservedTools,
  MAX_TOOLS, MCP_GATE_CHECKIN_SECONDS } from "../shared/mcp-tools.mjs";
import { consentPage, connectionsPage, mcpErrorPage } from "./mcp-pages.tsx";
import { CLIENT_MAY_USE_SQL, CLIENT_MAY_USE_NOW, NOT_EXCLUDED_FROM_MCP, MAX_EXCLUDED_SCOPES } from "../shared/mcp-client-use.mjs";

export const MCP_AS_PATH = "/mcp-oauth";
const METADATA_PATH = "/.well-known/oauth-authorization-server" + MCP_AS_PATH;
export const MCP_RETURN_COOKIE = "__Host-nathan-mcp-return";
const JSON_HEADERS = { "Cache-Control": "no-store", Pragma: "no-cache", "X-Content-Type-Options": "nosniff" };

export type Catalog = ReturnType<typeof buildCatalog>;

export type ResourceRow = { identifier: string; app_id: string; name: string; full_scope: string | null; aliases: string; enabled: number;
  /** 1 while the server's tool catalog is enforced by the gate (migration 0058). */
  tool_enforcement: number;
  /** When an SDK with the gate last checked in for this server, or null. */
  gate_seen_at: number | null;
  /** 1 when only administrator-registered clients may use the server (migration 0066). */
  registered_clients_only: number;
  /** JSON list of permissions the server never offers (migration 0066). */
  excluded_scopes?: string | null;
  /** The server's scope metadata that decides what Full access and prerequisites cover (scopeMetadataSql). */
  scope_metadata?: string | null;
  /** The application's permissions the server offers, as permissionSetSql renders them. */
  permission_set?: string | null;
  /** The server row's instance generation (its rowid, assigned monotonically at creation): a server
   * removed and created again under the same identifier has a new one. */
  generation?: number | null };

/**
 * The parts of a server's configuration that decide what a stored scope name means: its exclusions,
 * Full access marker and aliases, exactly as stored, and its scope metadata (which scopes are
 * sensitive or administrator-only, and what each requires), as scopeMetadataSql renders it. A consent page, an authorization code and the
 * connections form carry the configuration they were made under, and are refused (or compared and
 * set) when it has changed since, so nothing granted means more than what the person saw.
 */
export type CatalogConfig = { excluded: string | null; full: string | null; aliases: string | null; metadata: string; permissions: string;
  /** The server instance it was made for (ResourceRow.generation), so nothing made for a removed server is honoured by its successor. */
  generation: number | null };

/**
 * SQL rendering `<key>:<created_at>:<hex(description)>` for every application permission the server
 * whose identifier is the SQL expression `identifier` offers (not excluded), in key order, joined by
 * "|" ('' for none). A permission deleted and created again under the same name, or given another
 * description, renders differently, so a consent page, code or connections form made before it is
 * refused rather than answered under the new meaning.
 */
export const permissionSetSql = (identifier: string) =>
  "(SELECT coalesce(group_concat(p, '|'), '') FROM (SELECT key||':'||created_at||':'||hex(description) AS p FROM nathan_rbac_permissions " +
  // The inner server reads are aliased so that `identifier` (often nathan_mcp_resources.identifier
  // of the outer query) always names the outer row, never the inner table.
  "WHERE app_id=(SELECT ps_r.app_id FROM nathan_mcp_resources ps_r WHERE ps_r.identifier=" + identifier + ") " +
  "AND key NOT IN (SELECT value FROM json_each(coalesce((SELECT ps_x.excluded_scopes FROM nathan_mcp_resources ps_x WHERE ps_x.identifier=" + identifier + "),'[]'))) " +
  "ORDER BY key))";

/**
 * SQL rendering `<scope>:<sensitive>:<admin only>:<requires>` for every stored scope of the server
 * whose identifier is the SQL expression `identifier` that differs from the defaults (not sensitive,
 * not administrator-only, requires nothing), in scope order, joined by "|" ('' for none). A row
 * holding only defaults means what no row means, so labels, descriptions and groups, and a row
 * created for them, never change it. The same expression is read with the server (loadResource) and
 * compared in CATALOG_UNCHANGED, so a meaning change between consent and use is seen however it was made.
 */
export const scopeMetadataSql = (identifier: string) =>
  "(SELECT coalesce(group_concat(m, '|'), '') FROM (SELECT scope||':'||coalesce(sensitive,0)||':'||coalesce(admin_only,0)||':'||coalesce(requires,'[]') AS m " +
  "FROM nathan_mcp_scopes WHERE resource=" + identifier + " AND (coalesce(sensitive,0)<>0 OR coalesce(admin_only,0)<>0 OR coalesce(requires,'[]') NOT IN ('[]','')) " +
  "ORDER BY scope))";

/** scopeMetadataSql as JavaScript, for metadata about to be stored. */
export function scopeMetadataOf(scopes: { scope: string; requires: string[]; sensitive: boolean; adminOnly: boolean }[]): string {
  return [...scopes].filter(s => s.sensitive || s.adminOnly || s.requires.length > 0)
    .sort((a, b) => a.scope < b.scope ? -1 : a.scope > b.scope ? 1 : 0)
    .map(s => s.scope + ":" + (s.sensitive ? 1 : 0) + ":" + (s.adminOnly ? 1 : 0) + ":" + JSON.stringify(s.requires)).join("|");
}

export function catalogConfigOf(resource: { excluded_scopes?: string | null; full_scope: string | null; aliases: string | null; scope_metadata?: string | null;
  permission_set?: string | null; generation?: number | null }): CatalogConfig {
  return { excluded: resource.excluded_scopes ?? null, full: resource.full_scope ?? null, aliases: resource.aliases ?? null, metadata: resource.scope_metadata ?? "",
    permissions: resource.permission_set ?? "", generation: resource.generation ?? null };
}

/**
 * A binding made before scope metadata, the permission set or the instance generation was bound
 * lacks them and never matches (it is refused), and so does one made for another instance of the server.
 */
export function sameCatalogConfig(a: CatalogConfig | null | undefined, b: CatalogConfig): boolean {
  return Boolean(a) && a?.excluded === b.excluded && a?.full === b.full && a?.aliases === b.aliases && a?.metadata === b.metadata
    && a?.permissions === b.permissions && b.generation !== null && a?.generation === b.generation;
}

/**
 * SQL: the same instance of the server (generation) still has exactly this configuration
 * (identifier, exclusions, marker, aliases, scope metadata, permission set). Bind with catalogConfigParams.
 */
const CATALOG_UNCHANGED = "EXISTS(SELECT 1 FROM nathan_mcp_resources cfg WHERE cfg.identifier=? AND cfg.excluded_scopes IS ? AND cfg.full_scope IS ? " +
  "AND cfg.aliases IS ? AND " + scopeMetadataSql("cfg.identifier") + " IS ? AND " + permissionSetSql("cfg.identifier") + " IS ? AND cfg.rowid IS ?)";

const catalogConfigParams = (identifier: string, config: CatalogConfig) =>
  [identifier, config.excluded, config.full, config.aliases, config.metadata, config.permissions, config.generation];

/** A short digest of a configuration, for a form field. */
async function catalogConfigDigest(config: CatalogConfig) {
  return sha256(JSON.stringify([config.excluded, config.full, config.aliases, config.metadata, config.permissions, config.generation]));
}

/**
 * The columns of a server row as loadResource reads it, scope metadata included. `generation` is the
 * table's implicit rowid: any future migration that rebuilds nathan_mcp_resources must copy it
 * (INSERT ... SELECT rowid, ...). If it were renumbered, outstanding consent pages, codes and
 * connections forms would be refused once (their binding names the old instance): that fails closed.
 */
const RESOURCE_COLUMNS = "identifier, app_id, name, full_scope, aliases, enabled, tool_enforcement, gate_seen_at, registered_clients_only, excluded_scopes, " +
  scopeMetadataSql("nathan_mcp_resources.identifier") + " AS scope_metadata, " + permissionSetSql("nathan_mcp_resources.identifier") + " AS permission_set, " +
  "nathan_mcp_resources.rowid AS generation";

type CatalogSource = Pick<ResourceRow, "identifier" | "app_id" | "full_scope" | "aliases">;

type ClientRow = { client_id: string; client_name: string; redirect_uris: string; expires_at: number;
  /** Migration 0066: 1 for an administrator-registered client, bound to registered_resource. */
  registered: number; registered_resource: string | null; disabled: number };

/**
 * Whether `client` may use `resource` (migration 0066). A disabled client never may. An
 * administrator-registered client may use only the server it was registered for. A server with
 * registered_clients_only accepts only clients registered for it, so self-registered clients are
 * refused there. Keep in step with CLIENT_MAY_USE_SQL.
 */
export function clientMayUse(client: Pick<ClientRow, "registered" | "registered_resource" | "disabled">,
  resource: Pick<ResourceRow, "identifier" | "registered_clients_only">): boolean {
  if (client.disabled === 1) return false;

  const boundHere = client.registered === 1 && client.registered_resource === resource.identifier;

  if (client.registered === 1) return boundHere;

  return resource.registered_clients_only !== 1;
}

/** clientMayUse in SQL, for client alias c and resource alias r (src/shared/mcp-client-use.mjs). */
export { CLIENT_MAY_USE_SQL };

type GrantRow = { id: string; user_id: string; client_id: string; resource: string; scope: string; created_at: number;
  expires_at: number; member_session_id: string | null };

export const originOf = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin;
export const mcpIssuer = (env: AuthEnv) => originOf(env) + MCP_AS_PATH;
const tokenIssuer = (env: AuthEnv) => originOf(env) + "/api/auth";
const nowSeconds = () => Math.floor(Date.now() / 1000);

class OAuthFail extends Error {
  constructor(readonly error: string, message: string, readonly status = 400, readonly headers: Record<string, string> = {}) { super(message); }
}
function oauthJson(body: unknown, status = 200, extra: Record<string, string> = {}) {
  return Response.json(body, { status, headers: { ...JSON_HEADERS, ...extra } });
}
function oauthErrorResponse(e: unknown) {
  if (e instanceof OAuthFail) return oauthJson({ error: e.error, error_description: e.message }, e.status, e.headers);
  if (e instanceof ScopeError) return oauthJson({ error: (e as any).code ?? "invalid_scope", error_description: e.message }, 400);
  return oauthJson({ error: "server_error", error_description: "Request failed" }, 500);
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
async function sha256(value: string) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
const pkceChallenge = sha256;

const allow = (env: AuthEnv, name: string, subject: string, limit: number, windowSeconds = 60) =>
  allowRequests(env, "mcp-oauth:" + name, subject, limit, windowSeconds);
const clientIp = (request: Request) => request.headers.get("cf-connecting-ip") ?? "unknown";
function tooMany() { return oauthJson({ error: "slow_down", error_description: "Too many requests" }, 429, { "Retry-After": "60" }); }

/** Form body with every parameter exactly once (duplicates never let parser order decide). */
async function formParams(request: Request, max = 16384) {
  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded")
    throw new OAuthFail("invalid_request", "Use application/x-www-form-urlencoded");
  const raw = await readBoundedText(request, max);

  if (raw === null) throw new OAuthFail("invalid_request", "Request too large");
  return new URLSearchParams(raw);
}
function single(params: URLSearchParams, allowRepeated: string[] = []) {
  for (const key of new Set(params.keys()))
    if (!allowRepeated.includes(key) && params.getAll(key).length !== 1) throw new OAuthFail("invalid_request", "Duplicate parameter " + key.slice(0, 40));
}
function required(params: URLSearchParams, name: string, max = 2048) {
  const value = params.get(name);
  if (!value || value.length > max) throw new OAuthFail("invalid_request", "Missing or invalid " + name);
  return value;
}

// ---- storage -------------------------------------------------------------------------------------

export async function loadResource(env: AuthEnv, identifier: string | null): Promise<ResourceRow | null> {
  if (!isText(identifier) || identifier.length > 512) return null;

  if (identifier === legacyMcpResource(env) && !siteMcpEnabled(env)) return null;

  return env.DB.prepare("SELECT " + RESOURCE_COLUMNS + " FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
    .bind(identifier).first<ResourceRow>();
}

type CatalogRow = { key: string; description: string } | { scope: string; label: string; description: string; group: string; requires: string; sensitive: number; adminOnly: number };

const catalogStatements = (env: AuthEnv, resource: CatalogSource) => [
  env.DB.prepare("SELECT key, description FROM nathan_rbac_permissions WHERE app_id=?" + NOT_EXCLUDED_FROM_MCP + " ORDER BY key LIMIT 500")
    .bind(resource.app_id, resource.identifier),
  env.DB.prepare("SELECT scope, label, description, group_key AS \"group\", requires, sensitive, admin_only AS adminOnly FROM nathan_mcp_scopes WHERE resource=?").bind(resource.identifier)
];

export async function loadCatalog(env: AuthEnv, resource: CatalogSource): Promise<Catalog> {
  const [permissions, metadata] = (await env.DB.batch<CatalogRow>(catalogStatements(env, resource))).map(r => r.results ?? []);

  return catalogFromRows(env, resource, permissions, metadata);
}

/** The catalog and the tool catalog in one round trip (the grant check). */
async function loadCatalogAndTools(env: AuthEnv, resource: CatalogSource) {
  const [permissions, metadata, tools] = (await env.DB.batch([
    ...catalogStatements(env, resource),
    env.DB.prepare("SELECT name, provider, scopes, enabled FROM nathan_mcp_tools WHERE resource=? ORDER BY name LIMIT ?").bind(resource.identifier, MAX_TOOLS)
  ])).map(r => (r.results ?? []) as any[]);

  return { catalog: catalogFromRows(env, resource, permissions, metadata), tools: tools.map(toolFromRow) };
}

function catalogFromRows(env: AuthEnv, resource: CatalogSource, permissions: any[], metadata: any[]): Catalog {
  let aliases: Record<string, string[]> = {};
  try { aliases = JSON.parse(resource.aliases || "{}"); } catch { aliases = {}; }
  return buildCatalog({
    full: resource.full_scope, aliases, permissions, sensitiveScopes: mcpSensitiveScopes(env, resource.identifier),
    metadata: metadata.map(m => {
      let requires: string[] = [];
      try { requires = JSON.parse(m.requires || "[]"); } catch { requires = []; }
      return { scope: m.scope, label: m.label, description: m.description, group: m.group, requires, sensitive: m.sensitive === 1, adminOnly: m.adminOnly === 1 };
    })
  });
}
async function loadClient(env: AuthEnv, clientId: unknown): Promise<(ClientRow & { redirects: string[] }) | null> {
  if (typeof clientId !== "string" || !/^nmcp_[A-Za-z0-9_-]{20,80}$/.test(clientId)) return null;

  const row = await env.DB.prepare("SELECT client_id, client_name, redirect_uris, expires_at, registered, registered_resource, disabled FROM nathan_mcp_clients WHERE client_id=? AND expires_at>unixepoch() LIMIT 1")
    .bind(clientId).first<ClientRow>();
  if (!row) return null;
  let redirects: string[] = [];

  try { redirects = JSON.parse(row.redirect_uris); } catch { return null; }

  return { ...row, redirects };
}

/** The user's permissions on the resource's app now (NATH-13 evaluator), and administrator status when it matters. */
export async function userPermissions(env: AuthEnv, catalog: Catalog, appId: string, userId: string) {
  const access = await resolveAccess(env, appId, userId);
  let admin = false;
  if (access.allowed && catalog.entries.some(e => e.adminOnly)) {
    const u = await env.DB.prepare('SELECT "id","email","emailVerified","role","banned" FROM "user" WHERE "id"=? LIMIT 1')
      .bind(userId).first<{ id: string; email: string; emailVerified: number; role: string; banned: number }>();
    admin = Boolean(u && u.banned !== 1 && await isAdminPrincipal({ id: u.id, email: u.email, emailVerified: u.emailVerified === 1, role: u.role }, env));
  }
  return { access, permissions: new Set(access.allowed ? access.permissions : []), admin };
}
async function putArtifact(env: AuthEnv, secret: string, kind: string, data: unknown, seconds: number, grantId: string | null = null) {
  await env.DB.prepare("INSERT INTO nathan_mcp_artifacts(hash,kind,grant_id,data,expires_at) VALUES (?,?,?,?,?)")
    .bind(await sha256(secret), kind, grantId, JSON.stringify(data), nowSeconds() + seconds).run();
}
async function peekArtifact<T>(env: AuthEnv, secret: string, kind: string): Promise<(T & { grantId: string | null }) | null> {
  const row = await env.DB.prepare("SELECT grant_id, data FROM nathan_mcp_artifacts WHERE hash=? AND kind=? AND expires_at>unixepoch() LIMIT 1")
    .bind(await sha256(secret), kind).first<{ grant_id: string | null; data: string }>();
  return row ? { ...JSON.parse(row.data), grantId: row.grant_id } : null;
}
/** Atomic single use across isolates. */
async function takeArtifact(env: AuthEnv, secret: string, kind: string) {
  const row = await env.DB.prepare("DELETE FROM nathan_mcp_artifacts WHERE hash=? AND kind=? AND expires_at>unixepoch() RETURNING grant_id")
    .bind(await sha256(secret), kind).first<{ grant_id: string | null }>();

  return row !== null;
}

export async function dropGrant(env: AuthEnv, grantId: string, actor: string, reason: string) {
  const row = await env.DB.prepare("DELETE FROM nathan_mcp_grants WHERE id=? RETURNING client_id, resource").bind(grantId).first<{ client_id: string; resource: string }>();
  if (row) await audit(env, actor, "mcp_grant_revoke", grantId + " client=" + row.client_id + " resource=" + row.resource + " reason=" + reason, "succeeded");
  return row !== null;
}

// ---- tokens --------------------------------------------------------------------------------------

async function signAccessToken(env: AuthEnv, auth: any, claims: { sub: string; clientId: string; resource: string; grantId: string; scope: string; roles?: string[] }) {
  const context = await auth.$context;
  const jwtPlugin = context.options.plugins?.find((p: any) => p.id === "jwt");
  if (!jwtPlugin) throw Error("JWT plugin unavailable");
  const iat = nowSeconds();
  return signJWT({ context } as any, {
    options: jwtPlugin.options,
    header: { typ: "at+jwt" },
    payload: {
      iss: tokenIssuer(env), sub: claims.sub, aud: claims.resource, client_id: claims.clientId, azp: claims.clientId,
      scope: claims.scope, iat, exp: iat + MCP_ACCESS_TOKEN_SECONDS, jti: randomToken(),
      principal_kind: "agent", nathan_grant: claims.grantId, ...(claims.roles ? { roles: claims.roles } : {})
    }
  } as any);
}
async function verifyAccessToken(env: AuthEnv, auth: any, token: unknown, resource: string, clockTolerance = 5) {
  if (typeof token !== "string" || token.length < 32 || token.length > 16000 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return null;
  const keys = await auth.api.getJwks();
  if (!keys || !Array.isArray(keys.keys)) return null;
  try {
    const { payload } = await jwtVerify(token, createLocalJWKSet(keys), {
      issuer: tokenIssuer(env), audience: resource, typ: "at+jwt", algorithms: ["EdDSA", "ES256", "RS256"],
      requiredClaims: ["sub", "exp", "iat", "jti", "client_id"], clockTolerance
    });
    if (payload.cnf !== undefined || payload.principal_kind !== "agent" || typeof payload.nathan_grant !== "string" ||
        typeof payload.client_id !== "string" || typeof payload.sub !== "string" || typeof payload.scope !== "string") return null;
    return payload as typeof payload & { sub: string; client_id: string; nathan_grant: string; scope: string };
  } catch { return null; }
}

type Access = Awaited<ReturnType<typeof userPermissions>>["access"];
/**
 * Signs an access token and mints the next refresh token for a grant, with scopes already capped by
 * current permissions. Nothing is stored here: the caller stores the refresh token in the same D1
 * batch that consumes the code or the previous refresh token, so a request either wins completely
 * or not at all.
 */
async function prepareTokens(env: AuthEnv, auth: any, grant: GrantRow, catalog: Catalog, scopes: Set<string>, access: Access) {
  if (!scopes.size) throw new OAuthFail("invalid_scope", "None of this connection's permissions is available to the user now");
  const scope = scopeString(catalog, scopes);
  const accessToken = await signAccessToken(env, auth, { sub: grant.user_id, clientId: grant.client_id, resource: grant.resource, grantId: grant.id, scope, roles: rolesClaim(access) });
  const refresh = "nmcp_rt_" + randomToken();
  return {
    refreshHash: await sha256(refresh),
    refreshData: JSON.stringify({ clientId: grant.client_id }),
    refreshExpires: nowSeconds() + Math.max(1, grant.expires_at - nowSeconds()),
    body: { access_token: accessToken, token_type: "Bearer", expires_in: MCP_ACCESS_TOKEN_SECONDS, refresh_token: refresh, scope }
  };
}
/** No usable scope now: never consume the code or refresh token for that. A ban is temporary, so retry later. */
function nothingUsable(access: Access): never {
  if (access.reason === "user_blocked")
    throw new OAuthFail("temporarily_unavailable", "The user cannot use this connection right now; try again later", 503, { "Retry-After": "300" });
  throw new OAuthFail("invalid_scope", "None of this connection's permissions is available to the user now");
}

async function liveGrant(env: AuthEnv, grantId: string | null) {
  if (!grantId) return null;

  // Migration 0066: a grant of a client that may no longer use its server is not live, so tokens
  // issued before the server switched to registered clients only stop working at the next check.
  return env.DB.prepare("SELECT g.id, g.user_id, g.client_id, g.resource, g.scope, g.created_at, g.expires_at, g.member_session_id FROM nathan_mcp_grants g " +
    "JOIN nathan_mcp_clients c ON c.client_id=g.client_id AND c.expires_at>unixepoch() JOIN nathan_mcp_resources r ON r.identifier=g.resource " +
    "WHERE g.id=? AND g.expires_at>unixepoch() AND " + CLIENT_MAY_USE_SQL + " LIMIT 1").bind(grantId).first<GrantRow>();
}

async function limitMountedGroupWrites(env: AuthEnv, grant: Pick<GrantRow, "resource" | "user_id" | "member_session_id">, scopes: Set<string>) {
  if (isSiteMcpResource(env, grant.resource) && scopes.has(MEMBER_GROUP_WRITE_SCOPE) &&
      (env.NATHAN_MCP_WRITE_ENABLED !== "true" || !grant.member_session_id ||
        !(await recentPasskeyOnLiveSession(env, grant.user_id, grant.member_session_id)).verified))
    scopes.delete(MEMBER_GROUP_WRITE_SCOPE);

  return scopes;
}

async function grantAccessNow(env: AuthEnv, grant: GrantRow, resource: ResourceRow, catalog: Catalog) {
  const { access, permissions, admin } = await userPermissions(env, catalog, resource.app_id, grant.user_id);
  const scopes = await limitMountedGroupWrites(env, grant, effectiveScopes(catalog, parseGrant(catalog, grant.scope), permissions, { admin }));

  return { access, scopes };
}
async function grantScopesNow(env: AuthEnv, grant: GrantRow, resource: ResourceRow, catalog: Catalog) {
  return (await grantAccessNow(env, grant, resource, catalog)).scopes;
}
/** A code or refresh token presented again (or by a request that lost the race for it) revokes the grant it produced. */
async function revokeOnReuse(env: AuthEnv, secret: string, kind: "used_code" | "used_refresh", clientId: string, reason: string) {
  const used = await peekArtifact<{ clientId: string }>(env, secret, kind);
  if (used?.grantId && used.clientId === clientId) await dropGrant(env, used.grantId, "mcp:" + clientId, reason);
}

/** SQL conditions for the refresh batches: the used marker holds this request's data (hash, data), and the grant (id) still exists. */
const USED_REFRESH_IS = "EXISTS (SELECT 1 FROM nathan_mcp_artifacts WHERE hash=? AND kind='used_refresh' AND data=?)";
const GRANT_EXISTS = "EXISTS (SELECT 1 FROM nathan_mcp_grants g JOIN nathan_mcp_clients c ON c.client_id=g.client_id " +
  "JOIN nathan_mcp_resources r ON r.identifier=g.resource " +
  "WHERE g.id=? AND g.expires_at>unixepoch() AND c.expires_at>unixepoch() AND " + CLIENT_MAY_USE_SQL + ")";

/**
 * Whether the client was refused because it may no longer use the resource (the server switched to
 * registered clients only, or the client was disabled, while this request ran). That is not a
 * replay: the caller answers unauthorized_client and revokes nothing, so the grant comes back if the
 * switch is undone.
 */
async function clientBlockedNow(env: AuthEnv, clientId: string, resource: string) {
  const row = await env.DB.prepare("SELECT " + CLIENT_MAY_USE_NOW + " AS ok").bind(clientId, resource).first<{ ok: number }>();

  return row?.ok !== 1;
}

const blockedClient = () => new OAuthFail("unauthorized_client", "This client may not use this MCP server", 401);

/** The scopes a refresh issues: the grant's now (the user may have edited them, or lost permissions), optionally narrowed. Throws, using nothing up. */
async function refreshScopes(env: AuthEnv, grant: GrantRow, resource: ResourceRow, catalog: Catalog, params: URLSearchParams) {
  const now = await grantAccessNow(env, grant, resource, catalog);
  if (!now.scopes.size) nothingUsable(now.access);
  let scopes = now.scopes;
  if (params.has("scope")) {
    const narrowed = narrowScopes(catalog, params.get("scope") ?? "", scopes);
    if (!narrowed) throw new OAuthFail("invalid_scope", "Unknown scope requested");
    if (!narrowed.size) throw new OAuthFail("invalid_scope", "The grant no longer holds any requested scope");
    scopes = narrowed;
  }
  return { scopes, access: now.access };
}

/** NATH-56: used markers keep their sealed next refresh token only for the reuse grace (bind the grace seconds). */
const UNSEAL_PAST_GRACE = "UPDATE nathan_mcp_artifacts SET data=json_remove(data,'$.sealed') WHERE kind='used_refresh' AND json_valid(data) " +
  "AND json_extract(data,'$.sealed') IS NOT NULL AND COALESCE(json_extract(data,'$.rotatedAt'),0) < unixepoch()-?";

/** The grant's live refresh token has this hash (bind hash, grant id). */
const NEXT_IS_LIVE = "EXISTS (SELECT 1 FROM nathan_mcp_artifacts WHERE hash=? AND kind='refresh' AND grant_id=? AND expires_at>unixepoch())";

/** A used refresh token's marker: its client, its successor's hash, the rotation time, the grace replays so far and the sealed successor. */
type UsedRefresh = { clientId?: unknown; next?: unknown; rotatedAt?: unknown; graces?: unknown; sealed?: unknown };

/** The key that seals a rotation's next refresh token for the reuse grace: the auth secret, separated by purpose. */
async function graceKey(auth: any) {
  const context = await auth.$context;
  if (typeof context.secret !== "string" || context.secret.length < 32) throw Error("Auth secret unavailable");
  return "nathan-mcp-refresh-grace:v1:" + context.secret;
}

/**
 * NATH-56 reuse grace. A rotated refresh token that its own client presents again within
 * MCP_REFRESH_GRACE_SECONDS of the rotation (a lost response, a timeout retry, concurrent requests)
 * gets the rotation's own next refresh token back, never a new one, so the grant keeps a single
 * refresh chain and a stolen token cannot fork an undetected one. The access token is signed afresh
 * after the same checks as a refresh: live grant, resource binding, current permissions and narrowing.
 * The next refresh token is kept for this only sealed (encrypted with the auth secret) in the used
 * marker, and scheduled maintenance removes it after the window. At most MCP_REFRESH_GRACE_LIMIT
 * replays per token, each audited; one more within the window is refused without revoking. Markers
 * without a rotation time or a sealed token (written before NATH-56) never qualify.
 *
 * Each replay counts itself with a compare-and-swap on the marker's whole data, and its audit row
 * exists only if that swap is this request's; a request that loses the swap reads the marker again.
 * Returns null when the grace does not apply; the caller then treats the token as reused.
 */
async function refreshGrace(env: AuthEnv, auth: any, token: string, clientId: string, resource: ResourceRow, catalog: Catalog, params: URLSearchParams) {
  const tokenHash = await sha256(token);
  for (let attempt = 0; attempt <= MCP_REFRESH_GRACE_LIMIT; attempt++) {
    const row = await env.DB.prepare("SELECT grant_id, data FROM nathan_mcp_artifacts WHERE hash=? AND kind='used_refresh' AND expires_at>unixepoch() LIMIT 1")
      .bind(tokenHash).first<{ grant_id: string | null; data: string }>();
    if (!row?.grant_id) return null;
    let used: UsedRefresh;
    try { used = JSON.parse(row.data); } catch { return null; }
    const now = nowSeconds();
    const rotatedAt = used.rotatedAt, graces = used.graces ?? 0;
    if (used.clientId !== clientId || typeof used.sealed !== "string" || typeof used.next !== "string" ||
        typeof rotatedAt !== "number" || !Number.isSafeInteger(rotatedAt) || rotatedAt > now + 5 /* isolate clock skew */ ||
        now - rotatedAt > MCP_REFRESH_GRACE_SECONDS || typeof graces !== "number" || !Number.isSafeInteger(graces) || graces < 0) return null;
    // Within the window a replay forks nothing, so too many of them are refused, not treated as theft.
    if (graces >= MCP_REFRESH_GRACE_LIMIT) throw new OAuthFail("invalid_grant", "Invalid refresh token");
    const grant = await liveGrant(env, row.grant_id);
    if (!grant || grant.client_id !== clientId) return null;
    if (grant.resource !== resource.identifier) throw new OAuthFail("invalid_target", "The refresh token belongs to another resource");
    const { scopes, access } = await refreshScopes(env, grant, resource, catalog, params);
    // An unreadable seal (the auth secret changed) is not theft: refuse without revoking. A seal that
    // does not match its marker's hash was tampered with: treat it as reuse.
    let next: string;
    try { next = await symmetricDecrypt({ key: await graceKey(auth), data: used.sealed }); }
    catch { throw new OAuthFail("invalid_grant", "Invalid refresh token"); }
    if (await sha256(next) !== used.next) return null;
    // Only while that next token is still the grant's live one: once it has rotated in turn, a late
    // duplicate gets nothing (and revokes nothing), so a client never saves a dead token over a live one.
    if (!(await env.DB.prepare("SELECT " + NEXT_IS_LIVE + " AS live").bind(used.next, grant.id).first<{ live: number }>())?.live)
      throw new OAuthFail("invalid_grant", "Invalid refresh token");
    const scope = scopeString(catalog, scopes);
    const accessToken = await signAccessToken(env, auth, { sub: grant.user_id, clientId, resource: grant.resource, grantId: grant.id, scope, roles: rolesClaim(access) });
    const marker = JSON.stringify({ ...used, graces: graces + 1 });
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE nathan_mcp_artifacts SET data=? WHERE hash=? AND kind='used_refresh' AND data=? AND expires_at>unixepoch()")
        .bind(marker, tokenHash, row.data),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,? WHERE " + USED_REFRESH_IS + " AND " + GRANT_EXISTS +
        " AND " + NEXT_IS_LIVE)
        .bind(crypto.randomUUID(), "mcp:" + clientId, "mcp_refresh_grace", grant.id + " client=" + clientId + " resource=" + grant.resource +
          " grace=" + (graces + 1) + " after=" + (now - rotatedAt) + "s", "succeeded", tokenHash, marker, grant.id, used.next, grant.id)
    ]);
    if (results[1].meta.changes === 1)
      return oauthJson({ access_token: accessToken, token_type: "Bearer", expires_in: MCP_ACCESS_TOKEN_SECONDS, refresh_token: next, scope });
    // The swap was ours but the grant ended or its next token rotated meanwhile: refuse, revoking nothing.
    if (results[0].meta.changes === 1) throw new OAuthFail("invalid_grant", "Invalid refresh token");
    // Another replay of this token swapped the marker first: read it again.
  }
  return null;
}

async function tokenEndpoint(request: Request, env: AuthEnv, auth: any) {
  if (!await allow(env, "token", clientIp(request), 120)) return tooMany();
  const params = await formParams(request, 8192);
  single(params);
  if (params.has("client_secret") || request.headers.has("Authorization"))
    throw new OAuthFail("invalid_client", "Only public clients without a secret are supported", 401);
  const client = await loadClient(env, params.get("client_id"));
  if (!client) throw new OAuthFail("invalid_client", "Unknown or expired MCP client", 401);
  // RFC 8707: mandatory on every token request, including refresh.
  const resource = await loadResource(env, params.get("resource"));
  if (!resource || resource.enabled !== 1) throw new OAuthFail("invalid_target", "Name a registered MCP resource");

  // Code and refresh alike (migration 0066).
  if (!clientMayUse(client, resource)) throw new OAuthFail("unauthorized_client", "This client may not use this MCP server", 401);

  const catalog = await loadCatalog(env, resource);
  const grantType = params.get("grant_type");

  if (grantType === "authorization_code") {
    const code = required(params, "code", 200);

    const pending = await peekArtifact<{ clientId: string; redirectUri: string; challenge: string; resource: string;
      userId: string; scope: string; memberSessionId?: string | null; catalog?: CatalogConfig }>(env, code, "code");
    if (!pending) {
      // RFC 6749 §4.1.2: a replayed code revokes what it produced.
      await revokeOnReuse(env, code, "used_code", client.client_id, "code_replay");
      throw new OAuthFail("invalid_grant", "Invalid or used authorization code");
    }
    const verifier = params.get("code_verifier") ?? "";
    if (pending.clientId !== client.client_id || pending.redirectUri !== params.get("redirect_uri") || pending.resource !== resource.identifier ||
        !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || await pkceChallenge(verifier) !== pending.challenge)
      throw new OAuthFail("invalid_grant", "Invalid authorization code, redirect_uri, resource or PKCE verifier");

    // A code carries the server configuration it was consented under; a changed one means a stored
    // name (the Full access marker above all) could now mean more than the person saw.
    if (!sameCatalogConfig(pending.catalog, catalogConfigOf(resource)))
      throw new OAuthFail("invalid_grant", "The MCP server's permissions changed after consent; start the connection again");

    const grant: GrantRow = { id: "nmcp_g_" + randomToken(), user_id: pending.userId, client_id: client.client_id, resource: resource.identifier,
      scope: pending.scope, created_at: nowSeconds(), expires_at: nowSeconds() + MCP_GRANT_SECONDS,
      member_session_id: pending.memberSessionId ?? null };
    // Permissions may have shrunk since consent; a grant that could do nothing is never created (and the code is not used up).
    const { scopes, access } = await grantAccessNow(env, grant, resource, catalog);
    if (!scopes.size) nothingUsable(access);
    const issued = await prepareTokens(env, auth, grant, catalog, scopes, access);
    // One atomic batch: the code turns into its used marker naming this request's grant, and the grant,
    // the refresh token and the audit row exist only if this request is the one that turned it.
    const codeHash = await sha256(code);
    const marker = JSON.stringify({ clientId: client.client_id, grantId: grant.id });
    const mine = "EXISTS (SELECT 1 FROM nathan_mcp_artifacts WHERE hash=? AND kind='used_code' AND data=?)";
    const created = "EXISTS (SELECT 1 FROM nathan_mcp_grants WHERE id=?)";
    // Every statement below hangs off the used marker, which is written only while the client may use
    // the server: a switch to registered clients only during this request creates no grant.
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE nathan_mcp_artifacts SET kind='used_code', data=?3, expires_at=?4 WHERE hash=?5 AND kind='code' AND expires_at>unixepoch() AND " +
        CLIENT_MAY_USE_NOW).bind(client.client_id, resource.identifier, marker, nowSeconds() + 86400, codeHash),
      env.DB.prepare("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,created_at,updated_at,expires_at,member_session_id) " +
        'SELECT ?,?,?,?,?,?,?,?,(SELECT "id" FROM "session" WHERE "id"=? AND "userId"=?) WHERE ' + mine + " AND " + CATALOG_UNCHANGED)
        .bind(grant.id, grant.user_id, grant.client_id, grant.resource, grant.scope, grant.created_at, grant.created_at,
          grant.expires_at, grant.member_session_id, grant.user_id, codeHash, marker, ...catalogConfigParams(resource.identifier, catalogConfigOf(resource))),
      env.DB.prepare("UPDATE nathan_mcp_artifacts SET grant_id=? WHERE hash=? AND kind='used_code' AND data=? AND " + created)
        .bind(grant.id, codeHash, marker, grant.id),
      // From its first grant on, the client is no longer an unused registration (capped and pruned after a day).
      env.DB.prepare("UPDATE nathan_mcp_clients SET first_grant_at=unixepoch() WHERE client_id=? AND first_grant_at IS NULL AND " + created)
        .bind(client.client_id, grant.id),
      env.DB.prepare("INSERT INTO nathan_mcp_artifacts(hash,kind,grant_id,data,expires_at) SELECT ?,'refresh',?,?,? WHERE " + created)
        .bind(issued.refreshHash, grant.id, issued.refreshData, issued.refreshExpires, grant.id),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,? WHERE " + created)
        .bind(crypto.randomUUID(), grant.user_id, "mcp_grant_create", grant.id + " client=" + client.client_id + " resource=" + resource.identifier + " scope=" + grant.scope, "succeeded", grant.id)
    ]);
    if (results[1].meta.changes !== 1) {
      if (await clientBlockedNow(env, client.client_id, resource.identifier)) throw blockedClient();

      // Another request redeemed this code first (concurrently or before): that is a replay too.
      await revokeOnReuse(env, code, "used_code", client.client_id, "code_replay");
      throw new OAuthFail("invalid_grant", "Invalid or used authorization code");
    }
    return oauthJson(issued.body);
  }

  if (grantType === "refresh_token") {
    const token = required(params, "refresh_token", 200);
    const current = await peekArtifact<{ clientId: string }>(env, token, "refresh");
    if (!current) {
      // NATH-56: the same client presenting it again within 60 s of its rotation gets that rotation's refresh token back.
      const again = await refreshGrace(env, auth, token, client.client_id, resource, catalog, params);
      if (again) return again;

      if (await clientBlockedNow(env, client.client_id, resource.identifier)) throw blockedClient();

      // Rotation reuse detection: a consumed refresh token coming back later revokes the grant.
      await revokeOnReuse(env, token, "used_refresh", client.client_id, "refresh_reuse");
      throw new OAuthFail("invalid_grant", "Invalid refresh token");
    }
    const grant = await liveGrant(env, current.grantId);
    if (!grant || current.clientId !== client.client_id || grant.client_id !== client.client_id) throw new OAuthFail("invalid_grant", "Invalid refresh token");
    if (grant.resource !== resource.identifier) throw new OAuthFail("invalid_target", "The refresh token belongs to another resource");
    // Every refusal here comes before the refresh token is used up.
    const { scopes, access } = await refreshScopes(env, grant, resource, catalog, params);
    // NATH-56: a successful refresh slides the grant (30 days from now, at most 90 from consent), and
    // the next refresh token gets the same expiry.
    const now = nowSeconds();
    const expiresAt = slidingGrantExpiry(grant.created_at, grant.expires_at, now);
    const issued = await prepareTokens(env, auth, { ...grant, expires_at: expiresAt }, catalog, scopes, access);
    // One atomic batch: the token turns into its used marker (unique to this request, with the rotation
    // time and the sealed next refresh token for the reuse grace); the next refresh token and the
    // grant's new expiry exist only if this request is the one that turned it. The marker outlives any
    // slide of the grant, so reuse stays detectable for the grant's whole life. The grant's older
    // markers drop their sealed tokens once past the grace.
    const tokenHash = await sha256(token);
    const sealed = await symmetricEncrypt({ key: await graceKey(auth), data: issued.body.refresh_token });
    const marker = JSON.stringify({ clientId: client.client_id, next: issued.refreshHash, rotatedAt: now, graces: 0, sealed });
    const results = await env.DB.batch([
      // The token is used up only while the client may use the server, so a switch to registered
      // clients only during this request leaves the refresh token and the grant as they were.
      env.DB.prepare("UPDATE nathan_mcp_artifacts SET kind='used_refresh', data=?3, expires_at=?4 WHERE hash=?5 AND kind='refresh' AND expires_at>unixepoch() AND " +
        CLIENT_MAY_USE_NOW).bind(client.client_id, resource.identifier, marker, grant.created_at + MCP_GRANT_MAX_SECONDS, tokenHash),
      env.DB.prepare("INSERT INTO nathan_mcp_artifacts(hash,kind,grant_id,data,expires_at) SELECT ?,'refresh',?,?,? WHERE " + USED_REFRESH_IS + " AND " + GRANT_EXISTS)
        .bind(issued.refreshHash, grant.id, issued.refreshData, issued.refreshExpires, tokenHash, marker, grant.id),
      env.DB.prepare("UPDATE nathan_mcp_grants SET expires_at=MAX(expires_at, ?) WHERE id=? AND expires_at>unixepoch() AND " + USED_REFRESH_IS)
        .bind(expiresAt, grant.id, tokenHash, marker),
      env.DB.prepare(UNSEAL_PAST_GRACE + " AND grant_id=?").bind(MCP_REFRESH_GRACE_SECONDS, grant.id)
    ]);
    if (results[1].meta.changes !== 1) {
      if (await clientBlockedNow(env, client.client_id, resource.identifier)) throw blockedClient();

      // Another request used this refresh token first. Within the grace window that is this client's
      // concurrent or retried request, which gets the winner's refresh token; otherwise reuse revokes the grant.
      const again = await refreshGrace(env, auth, token, client.client_id, resource, catalog, params);
      if (again) return again;
      await revokeOnReuse(env, token, "used_refresh", client.client_id, "refresh_reuse");
      throw new OAuthFail("invalid_grant", "Invalid refresh token");
    }
    return oauthJson(issued.body);
  }
  throw new OAuthFail("unsupported_grant_type", "Use authorization_code or refresh_token");
}

/** What an SDK with the gate sends along with a grant check: its version and tool names it saw the application serve. */
export type McpGateReport = { version: number; seen: string[] };

/**
 * The gate's check-in as it arrives (service binding: a number and an array; HTTPS: form strings).
 * Null when the caller has no gate. The names are untrusted: only valid tool names, bounded.
 */
export function mcpGateReport(gate: number | string | null | undefined, seen: string | string[] | null | undefined): McpGateReport | null {
  const version = isText(gate) && /^\d{1,3}$/.test(gate) ? Number(gate) : gate;

  if (version == null || isText(version) || !Number.isSafeInteger(version) || version < 1 || version > 999) return null;

  return { version, seen: sanitizeObservedTools(seen) };
}

/**
 * Bookkeeping for Identity Studio, never authorization: when a gate last checked in for the server,
 * and the tool names it saw served. No write per request: the check-in is stored at most once per
 * MCP_GATE_CHECKIN_SECONDS, and names only when one is new (the stored list is read only then).
 */
async function recordGate(env: AuthEnv, resource: ResourceRow, gate: McpGateReport) {
  const now = nowSeconds();
  const checkIn = resource.gate_seen_at === null || now - resource.gate_seen_at >= MCP_GATE_CHECKIN_SECONDS;
  let observed: string | null = null;

  if (gate.seen.length) {
    const row = await env.DB.prepare("SELECT observed_tools FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
      .bind(resource.identifier).first<{ observed_tools: string }>();

    const merged = mergeObservedTools(parseObservedTools(row?.observed_tools), gate.seen);

    if (merged.changed) observed = JSON.stringify(merged.names);
  }

  if (!checkIn && observed === null) return;
  await env.DB.prepare("UPDATE nathan_mcp_resources SET gate_seen_at=?, observed_tools=COALESCE(?,observed_tools), " +
    "observed_at=CASE WHEN ? IS NULL THEN observed_at ELSE ? END WHERE identifier=?")
    .bind(now, observed, observed, now, resource.identifier).run();
}

/**
 * The authoritative check behind a Worker's `user.can(scope)` and the SDK's gate: the token
 * verifies, its grant is live, and the scopes are the token's ∩ the grant's now ∩ the user's
 * current permissions. `tools` says whether the server's tool catalog is enforced and which tools
 * those scopes allow now (src/shared/mcp-tools.mjs); `needScopes` names the scopes of tools that
 * are on and mapped but out of this token's reach, for the gate's insufficient_scope challenge.
 */
export async function mcpGrantStatus(env: AuthEnv, auth: any, token: string | null, resourceId: string | null, pinnedApp?: string,
  checkIn?: { gate?: number | string | null; seen?: string | string[] | null } | null) {
  const inactive = { active: false as const };
  const gate = checkIn ? mcpGateReport(checkIn.gate, checkIn.seen) : null;
  const resource = await loadResource(env, resourceId);
  if (!resource || resource.enabled !== 1 || (pinnedApp !== undefined && resource.app_id !== pinnedApp)) return inactive;
  const payload = await verifyAccessToken(env, auth, token, resource.identifier);
  if (!payload) return inactive;
  const grant = await liveGrant(env, payload.nathan_grant);
  if (!grant || grant.user_id !== payload.sub || grant.client_id !== payload.client_id || grant.resource !== resource.identifier) return inactive;
  const { catalog, tools } = await loadCatalogAndTools(env, resource);
  const now = await grantScopesNow(env, grant, resource, catalog);
  const tokenScopes = new Set(payload.scope.split(" ").filter(Boolean));
  const scopes = new Set([...now].filter(s => tokenScopes.has(s)));

  if (!scopes.size) return inactive;
  const access = toolAccess(tools, catalog.entries.map(e => e.scope), scopes);

  // Only a live token's check-in is recorded, and bookkeeping never fails the check.
  if (gate) await recordGate(env, resource, gate).catch(() => {});
  return { active: true as const, sub: grant.user_id, clientId: grant.client_id, grantId: grant.id, resource: resource.identifier,
    scope: scopeString(catalog, scopes), scopes: scopeString(catalog, scopes).split(" "), exp: payload.exp, principalKind: "agent",
    tools: { enforced: resource.tool_enforcement === 1, allowed: access.allowed, needScopes: access.needScopes } };
}

// ---- browser flow --------------------------------------------------------------------------------

function errorRedirect(env: AuthEnv, redirectUri: string, state: string | null, error: string, description: string) {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error);
  target.searchParams.set("error_description", description);
  if (state !== null) target.searchParams.set("state", state);
  target.searchParams.set("iss", mcpIssuer(env));
  return redirectWithCookies(target.href, 302);
}
function encodeReturn(path: string) { return btoa(path).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, ""); }
function signInRedirect(env: AuthEnv, returnPath: string) {
  return redirectWithCookies(originOf(env) + "/sign-in", 302, [makeCookie(MCP_RETURN_COOKIE, encodeReturn(returnPath), { maxAge: 600 })]);
}
/** After sign-in Nathan lands on `/`: continue a pending MCP authorization or the connections page. */
export async function mcpReturnRedirect(request: Request, env: AuthEnv, auth: any): Promise<Response | null> {
  const value = parseCookie(request.headers.get("Cookie"), MCP_RETURN_COOKIE);
  if (!value || !/^[A-Za-z0-9_-]{1,3000}$/.test(value)) return null;
  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
  if (!session?.user?.id) return null;
  let path = "/";
  try { path = safeReturnPath(atob(value.replaceAll("-", "+").replaceAll("_", "/"))); } catch { path = "/"; }
  const clear = makeCookie(MCP_RETURN_COOKIE, "", { deleteCookie: true });
  if (!path.startsWith(MCP_AS_PATH + "/authorize?") && path !== "/connections") return redirectWithCookies(originOf(env) + "/sign-in", 302, [clear]);
  return redirectWithCookies(originOf(env) + path, 302, [clear]);
}

type Ticket = { clientId: string; clientName: string; redirectUri: string; challenge: string; state: string | null; resource: string;
  requested: string[]; userId: string; sessionId: string;
  /** The server configuration the page was shown under (see CatalogConfig). Absent on older tickets, which are refused. */
  catalog?: CatalogConfig };

async function memberSessionForConsent(env: AuthEnv, resource: string, chosen: string[], userId: string, sessionId: string) {
  if (!isSiteMcpResource(env, resource) || !chosen.includes(MEMBER_GROUP_WRITE_SCOPE)) return null;

  if (env.NATHAN_MCP_WRITE_ENABLED !== "true")
    throw new ScopeError("Group changes are disabled on this site. Clear the group management permission to connect without it.");

  if (!(await recentPasskeyOnLiveSession(env, userId, sessionId)).verified)
    throw new ScopeError("Sign in with your passkey here to allow group changes, or clear that permission.");

  return sessionId;
}

/**
 * The consent page's view model. One function builds it for the real page (a ticket of a signed-in
 * user, the stored catalog) and for Identity Studio's preview of a draft catalog (no ticket).
 */
export function buildConsentView(input: {
  ticket: string; clientName: string; clientId: string; redirectUri: string; resource: { identifier: string; name: string };
  email: string; catalog: Catalog; permissions: Set<string>; admin: boolean; requested: Iterable<string>; checked: Set<string>;
  error?: string; issuerHost: string; stepUpScope?: string;
}) {
  const { catalog } = input;
  const offered = offeredScopes(catalog, input.permissions, { admin: input.admin });
  const requested = new Set(input.requested);

  return {
    view: {
      ticket: input.ticket, clientName: input.clientName, clientId: input.clientId, redirectOrigin: new URL(input.redirectUri).origin,
      resourceName: input.resource.name, resource: input.resource.identifier, email: input.email, entries: catalog.entries, byScope: catalog.byScope,
      full: catalog.full, offered, checked: new Set([...input.checked].filter(s => offered.has(s) || s === catalog.full)),
      unavailable: [...requested].filter(s => !offered.has(s) && s !== catalog.full), error: input.error,
      issuer: input.issuerHost, stepUpScope: input.stepUpScope && offered.has(input.stepUpScope) ? input.stepUpScope : undefined
    }, catalog, offered
  };
}

async function consentView(env: AuthEnv, ticket: string, data: Ticket, email: string, checked: Set<string>, error?: string) {
  const resource = await loadResource(env, data.resource);

  if (!resource || resource.enabled !== 1) return null;
  const catalog = await loadCatalog(env, resource);
  const { permissions, admin } = await userPermissions(env, catalog, resource.app_id, data.userId);

  const needsPasskey = isSiteMcpResource(env, data.resource) && env.NATHAN_MCP_WRITE_ENABLED === "true" &&
    permissions.has(MEMBER_GROUP_WRITE_SCOPE) && !(await recentPasskeyOnLiveSession(env, data.userId, data.sessionId)).verified;

  return buildConsentView({ ticket, clientName: data.clientName, clientId: data.clientId, redirectUri: data.redirectUri, resource, email,
    catalog, permissions, admin, requested: data.requested, checked, error, issuerHost: new URL(env.NATHAN_ISSUER).host,
    stepUpScope: needsPasskey ? MEMBER_GROUP_WRITE_SCOPE : undefined });
}

export function defaultConsentSelection(env: AuthEnv, resource: string, requested: ReadonlySet<string>) {
  const checked = new Set(requested);

  for (const scope of mcpSensitiveScopes(env, resource)) checked.delete(scope);

  return checked;
}

async function authorizeGet(request: Request, env: AuthEnv, auth: any, url: URL) {
  const params = url.searchParams;
  try { single(params); } catch { return mcpErrorPage("Invalid request", "Every authorization parameter must appear once."); }
  const client = await loadClient(env, params.get("client_id"));
  if (!client) return mcpErrorPage("Unknown client", "This MCP client is not registered or its registration expired.");
  const redirectUri = params.get("redirect_uri") ?? "";
  if (!client.redirects.includes(redirectUri)) return mcpErrorPage("Invalid redirect", "The redirect URI is not registered for this client.");
  // From here errors go back to the exact registered redirect URI (RFC 6749 §4.1.2.1).
  const state = params.get("state");
  if (state !== null && state.length > 2048) return errorRedirect(env, redirectUri, null, "invalid_request", "state too long");
  if (params.get("response_type") !== "code") return errorRedirect(env, redirectUri, state, "unsupported_response_type", "Only code is supported");
  const challenge = params.get("code_challenge") ?? "";
  if (params.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(challenge))
    return errorRedirect(env, redirectUri, state, "invalid_request", "S256 PKCE is required");
  const resource = await loadResource(env, params.get("resource"));
  if (!resource || resource.enabled !== 1) return errorRedirect(env, redirectUri, state, "invalid_target", "Name a registered MCP resource");

  if (!clientMayUse(client, resource))
    return errorRedirect(env, redirectUri, state, "unauthorized_client", "This client may not use this MCP server");

  const catalog = await loadCatalog(env, resource);
  const requested = parseRequestedScopes(catalog, params.get("scope"));
  if (!requested) return errorRedirect(env, redirectUri, state, "invalid_scope", "A requested scope is not offered by this MCP server");

  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
  if (!session?.user?.id || !session.session?.id) return signInRedirect(env, url.pathname + url.search);
  if (!await allow(env, "consent", session.user.id, 30)) return mcpErrorPage("Too many requests", "Wait a minute and try again.", 429);
  const { access, permissions, admin } = await userPermissions(env, catalog, resource.app_id, session.user.id);
  const offered = offeredScopes(catalog, permissions, { admin });
  if (!access.allowed || !offered.size) return errorRedirect(env, redirectUri, state, "access_denied", "The user has no permissions on this MCP server");

  const ticket = "nmcp_ct_" + randomToken();
  const data: Ticket = { clientId: client.client_id, clientName: client.client_name, redirectUri, challenge, state, resource: resource.identifier,
    requested: [...requested], userId: session.user.id, sessionId: session.session.id, catalog: catalogConfigOf(resource) };
  await putArtifact(env, ticket, "consent", data, MCP_TICKET_SECONDS);
  const built = await consentView(env, ticket, data, session.user.email, defaultConsentSelection(env, resource.identifier, requested));
  if (!built) return mcpErrorPage("Unavailable", "This MCP server is not available.");
  return consentPage(built.view);
}

// A passkey sign-in rotates the browser session. Only the original ticket holder
// may start the ceremony. Exchange the ticket in place, retaining its expiry and
// authorization parameters. Never treat verification as an Allow decision.
async function verifyConsentPasskey(request: Request, env: AuthEnv, auth: any, ticket: string, data: Ticket, form: URLSearchParams) {
  const refuse = () => oauthJson({ error: "verification_failed" }, 403);

  if (!isSiteMcpResource(env, data.resource) || env.NATHAN_MCP_WRITE_ENABLED !== "true") return refuse();
  let response;

  try { response = JSON.parse(form.get("assertion") ?? ""); } catch { return refuse(); }

  if (!isText(response?.id) || !await env.DB.prepare("SELECT 1 FROM passkey WHERE userId=? AND credentialID=?")
    .bind(data.userId, response.id).first()) return refuse();
  const headers = new Headers({ "Content-Type": "application/json", Origin: originOf(env), Cookie: request.headers.get("Cookie") ?? "" });
  const ip = request.headers.get("cf-connecting-ip");

  if (ip) headers.set("cf-connecting-ip", ip);

  const verified = await auth.handler(new Request(originOf(env) + "/api/auth/passkey/verify-authentication", {
    method: "POST", headers, body: JSON.stringify({ response })
  }));

  if (!verified.ok) return refuse();
  const { session } = await verified.json();

  if (!session?.id || session.userId !== data.userId ||
      !(await recentPasskeyOnLiveSession(env, data.userId, session.id)).verified) return refuse();
  const next = "nmcp_ct_" + randomToken();

  const rotated = await env.DB.prepare("UPDATE nathan_mcp_artifacts SET hash=?,data=json_set(data,'$.sessionId',?) " +
    "WHERE hash=? AND kind='consent' AND expires_at>unixepoch() AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=?)")
    .bind(await sha256(next), session.id, await sha256(ticket), data.sessionId, data.userId).run();

  if (rotated.meta.changes !== 1) return refuse();
  const result = oauthJson({ ticket: next });

  for (const cookie of verified.headers.getSetCookie()) result.headers.append("Set-Cookie", cookie);

  return result;
}

async function authorizePost(request: Request, env: AuthEnv, auth: any) {
  if (request.headers.get("Origin") !== originOf(env) || request.headers.get("Sec-Fetch-Site") === "cross-site")
    return mcpErrorPage("Request refused", "Consent must be answered on this sign-in page.", 403);
  let form: URLSearchParams;
  try { form = await formParams(request); single(form, ["scope"]); } catch { return mcpErrorPage("Invalid request", "The consent form was malformed."); }
  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
  if (!session?.user?.id || !session.session?.id) return mcpErrorPage("Signed out", "Sign in again and restart the connection from your client.", 401);
  if (!await allow(env, "consent", session.user.id, 30)) return mcpErrorPage("Too many requests", "Wait a minute and try again.", 429);
  const ticket = form.get("ticket") ?? "";
  const data = /^nmcp_ct_[A-Za-z0-9_-]{43}$/.test(ticket) ? await peekArtifact<Ticket>(env, ticket, "consent") : null;
  // The ticket is single-use and bound to the user and browser session that saw the page.
  if (!data || data.userId !== session.user.id || data.sessionId !== session.session.id)
    return mcpErrorPage("Consent expired", "This consent page expired, was already answered, or belongs to another sign-in session.");

  // The client or server may have changed since the page was shown (migration 0066).
  const [ticketClient, ticketResource] = await Promise.all([loadClient(env, data.clientId), loadResource(env, data.resource)]);

  if (!ticketClient || !ticketResource || !clientMayUse(ticketClient, ticketResource)) {
    await takeArtifact(env, ticket, "consent");

    return mcpErrorPage("Unavailable", "This MCP client may not use this MCP server.", 403);
  }

  // The page showed the server's permissions as they were then; if they changed, nothing on it may
  // be granted. Deny still answers the client below; anything else starts again.
  if (!sameCatalogConfig(data.catalog, catalogConfigOf(ticketResource)) && form.get("decision") !== "deny") {
    await takeArtifact(env, ticket, "consent");

    return mcpErrorPage("Permissions changed", "The server's permissions changed after this page was shown. Nothing was granted; reload by starting the connection again from your client.", 409);
  }

  const decision = form.get("decision");

  if (decision === "verify") return verifyConsentPasskey(request, env, auth, ticket, data, form);
  if (decision !== "allow" && decision !== "deny") return mcpErrorPage("Invalid request", "Choose Allow or Deny.");
  if (decision === "deny") {
    if (!await takeArtifact(env, ticket, "consent")) return mcpErrorPage("Consent expired", "This consent page was already answered.");
    return errorRedirect(env, data.redirectUri, data.state, "access_denied", "The user denied access");
  }

  const chosen = form.getAll("scope");
  const built = await consentView(env, ticket, data, session.user.email, new Set(chosen));

  if (!built) return mcpErrorPage("Unavailable", "This MCP server is not available.");
  let stored: string, memberSessionId: string | null;

  try {
    stored = selectScopes(built.catalog, chosen, built.offered).stored;
    memberSessionId = await memberSessionForConsent(env, data.resource, chosen, data.userId, data.sessionId);
  }
  catch (e) {
    // An empty or invalid selection re-renders the page and keeps the ticket usable.
    return consentPage({ ...built.view, error: e instanceof Error ? e.message : "Invalid scope selection" }, 400);
  }
  const code = "nmcp_ac_" + randomToken();
  const approval = { clientId: data.clientId, redirectUri: data.redirectUri, challenge: data.challenge,
    resource: data.resource, userId: data.userId, scope: stored, catalog: data.catalog, ...(memberSessionId && { memberSessionId }) };
  // A promotion or sign-out during the consent form cannot leave a new code for the retired session.
  // The code is minted only while the server still has the configuration the page showed.
  const issued = await env.DB.prepare("UPDATE nathan_mcp_artifacts SET hash=?,kind='code',data=?,expires_at=? " +
    "WHERE hash=? AND kind='consent' AND expires_at>unixepoch() AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=?) AND " + CATALOG_UNCHANGED)
    .bind(await sha256(code), JSON.stringify(approval), nowSeconds() + MCP_CODE_SECONDS, await sha256(ticket), data.sessionId, data.userId,
      ...catalogConfigParams(data.resource, catalogConfigOf(ticketResource))).run();
  if (!issued.meta.changes) return mcpErrorPage("Consent expired", "This consent page expired or was already answered.");
  await audit(env, data.userId, "mcp_consent", "client=" + data.clientId + " resource=" + data.resource + " scope=" + stored, "succeeded");
  const target = new URL(data.redirectUri);
  target.searchParams.set("code", code);
  if (data.state !== null) target.searchParams.set("state", data.state);
  target.searchParams.set("iss", mcpIssuer(env));
  return redirectWithCookies(target.href, 303);
}

// ---- registration, revocation, metadata ----------------------------------------------------------

async function knownScopes(env: AuthEnv) {
  const [perms, resources] = (await env.DB.batch([
    env.DB.prepare("SELECT p.key FROM nathan_rbac_permissions p JOIN nathan_mcp_resources r ON r.app_id=p.app_id LIMIT 5000"),
    env.DB.prepare("SELECT full_scope, aliases FROM nathan_mcp_resources LIMIT 500")
  ])).map(r => (r.results ?? []) as any[]);
  const out = new Set<string>(perms.map(p => p.key));
  for (const r of resources) {
    if (r.full_scope) out.add(r.full_scope);
    try { for (const a of Object.keys(JSON.parse(r.aliases || "{}"))) out.add(a); } catch {}
  }
  return out;
}
/** Deletes registrations that never obtained a grant within a day (at most `limit` per call). */
function pruneUnusedClients(env: AuthEnv, limit: number) {
  // Administrator-registered clients (migration 0066) are never pruned.
  return env.DB.prepare("DELETE FROM nathan_mcp_clients WHERE client_id IN (SELECT client_id FROM nathan_mcp_clients " +
    "WHERE first_grant_at IS NULL AND registered=0 AND created_at<? LIMIT ?)").bind(nowSeconds() - MCP_UNUSED_CLIENT_SECONDS, limit);
}
async function register(request: Request, env: AuthEnv) {
  // Every attempt counts against its address (20 a minute), valid or not.
  if (!await allow(env, "register", clientIp(request), 20)) return tooMany();

  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json")
    throw new OAuthFail("invalid_client_metadata", "Send JSON client metadata");
  const raw = await readBoundedText(request, 8192);

  if (raw === null) throw new OAuthFail("invalid_client_metadata", "Client metadata too large");
  let body: unknown;
  try { body = JSON.parse(raw); } catch { throw new OAuthFail("invalid_client_metadata", "Invalid JSON"); }
  const parsed = parseRegistration(body, await knownScopes(env));
  // Rotating addresses cannot fill D1: registrations without a grant are pruned after a day (here
  // opportunistically, and by the scheduled handler) and capped in number while they exist.
  const [, unused] = await env.DB.batch([
    pruneUnusedClients(env, 100),
    env.DB.prepare("SELECT count(*) AS n FROM nathan_mcp_clients WHERE first_grant_at IS NULL AND registered=0")
  ]);
  const waiting = Number((unused.results?.[0] as { n?: number } | undefined)?.n ?? 0);
  if (waiting >= MCP_UNUSED_CLIENT_LIMIT) {
    if (await allow(env, "register-full-audit", "all", 1, 3600))
      await audit(env, "mcp:registration", "mcp_client_register", "registry_full unused=" + waiting + " limit=" + MCP_UNUSED_CLIENT_LIMIT, "refused");
    return oauthJson({ error: "temporarily_unavailable", error_description: "Too many registered MCP clients are waiting for a first connection; try again later" },
      503, { "Retry-After": "3600" });
  }
  // The global ceiling and the per-address daily cap count only registrations about to be stored.
  // With unused clients pruned after a day, one address can hold at most 50 of the 1,000 slots.
  if (!await allow(env, "register-day", clientIp(request), MCP_DAILY_REGISTRATIONS_PER_ADDRESS, 86400)) return tooMany();
  if (!await allow(env, "register-all", "all", 300)) return tooMany();
  const clientId = "nmcp_" + randomToken();
  const issuedAt = nowSeconds();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO nathan_mcp_clients(client_id,client_name,redirect_uris,scope,created_at,expires_at) VALUES (?,?,?,?,?,?)")
      .bind(clientId, parsed.client_name, JSON.stringify(parsed.redirect_uris), parsed.scope ?? null, issuedAt, issuedAt + MCP_CLIENT_SECONDS),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), "mcp:registration", "mcp_client_register", clientId + " name=" + parsed.client_name.slice(0, 60), "succeeded")
  ]);
  return oauthJson({ client_id: clientId, client_id_issued_at: issuedAt, client_name: parsed.client_name, redirect_uris: parsed.redirect_uris,
    token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    ...(parsed.scope ? { scope: parsed.scope } : {}) }, 201);
}
async function revoke(request: Request, env: AuthEnv, auth: any) {
  if (!await allow(env, "token", clientIp(request), 120)) return tooMany();
  const params = await formParams(request, 20000);
  single(params);
  const client = await loadClient(env, params.get("client_id"));
  if (!client) throw new OAuthFail("invalid_client", "Unknown or expired MCP client", 401);
  const token = required(params, "token", 16000);
  let grantId: string | null = null;
  if (token.startsWith("nmcp_rt_")) {
    // A rotated token revokes too (NATH-56): a client whose refresh response was lost holds only that one.
    const refresh = await peekArtifact<{ clientId: string }>(env, token, "refresh") ?? await peekArtifact<{ clientId: string }>(env, token, "used_refresh");
    if (refresh?.clientId === client.client_id) grantId = refresh.grantId;
  } else {
    let audience: unknown = null;
    try { audience = decodeJwt(token).aud; } catch { audience = null; }
    const resource = typeof audience === "string" ? await loadResource(env, audience) : null;
    // Expired access tokens can still be revoked; the signature, issuer and audience must verify.
    const payload = resource ? await verifyAccessToken(env, auth, token, resource.identifier, MCP_GRANT_MAX_SECONDS) : null;
    if (payload?.client_id === client.client_id) grantId = payload.nathan_grant;
  }
  if (grantId) await dropGrant(env, grantId, "mcp:" + client.client_id, "client_revocation");
  // RFC 7009: unknown tokens succeed without revealing anything.
  return new Response(null, { status: 200, headers: JSON_HEADERS });
}
export function mcpAuthorizationServerMetadata(env: AuthEnv) {
  const issuer = mcpIssuer(env);
  return {
    issuer,
    authorization_endpoint: issuer + "/authorize",
    token_endpoint: issuer + "/token",
    registration_endpoint: issuer + "/register",
    revocation_endpoint: issuer + "/revoke",
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    revocation_endpoint_auth_methods_supported: ["none"],
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: false,
    // Access tokens are RFC 9068 JWTs signed by Nathan's token issuer, verifiable with these keys.
    jwks_uri: tokenIssuer(env) + "/jwks"
  };
}

// ---- connections page ----------------------------------------------------------------------------

async function connectionsCsrf(env: AuthEnv, sessionId: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("nathan-mcp-connections:" + sessionId)));
  return btoa(String.fromCharCode(...mac)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
async function connectionViews(env: AuthEnv, userId: string) {
  const grants = (await env.DB.prepare("SELECT g.id, g.user_id, g.client_id, g.resource, g.scope, g.created_at, g.expires_at, g.member_session_id, c.client_name, r.name AS resource_name " +
    "FROM nathan_mcp_grants g JOIN nathan_mcp_clients c ON c.client_id=g.client_id JOIN nathan_mcp_resources r ON r.identifier=g.resource " +
    "WHERE g.user_id=? AND g.expires_at>unixepoch() AND c.expires_at>unixepoch() ORDER BY g.created_at DESC LIMIT 100").bind(userId).all<any>()).results ?? [];
  const views = [];

  for (const listed of grants) {
    // The server's configuration is read before the grant, so the page never shows an older grant
    // against a newer catalog; the form carries both, and the save compares and sets both.
    const resource = await loadResource(env, listed.resource);

    if (!resource) continue;

    // The order is resource, catalog, then grant. A change committed in between can make the page
    // show a newer grant against an older catalog (a rewrite only ever narrows a grant). That is
    // display only: the save compares and sets on the configuration digest and on the grant as
    // shown, so it refuses (409) rather than write anything over the change.
    const catalog = await loadCatalog(env, resource);

    const current = await env.DB.prepare("SELECT scope, member_session_id FROM nathan_mcp_grants WHERE id=? AND user_id=? AND expires_at>unixepoch() LIMIT 1")
      .bind(listed.id, userId).first<{ scope: string; member_session_id: string | null }>();

    if (!current) continue;

    const g = { ...listed, scope: current.scope, member_session_id: current.member_session_id };
    const { permissions, admin } = await userPermissions(env, catalog, resource.app_id, userId);
    const offered = offeredScopes(catalog, permissions, { admin });
    const stored = new Set<string>(String(g.scope).split(" ").filter(Boolean));
    const effective = await limitMountedGroupWrites(env, g, effectiveScopes(catalog, parseGrant(catalog, g.scope), permissions, { admin }));
    views.push({ grantId: g.id, catalogDigest: await catalogConfigDigest(catalogConfigOf(resource)), grantDigest: await sha256(String(g.scope)),
      clientName: g.client_name, clientId: g.client_id, resourceName: g.resource_name, resource: g.resource,
      createdAt: g.created_at, expiresAt: g.expires_at, entries: catalog.entries, byScope: catalog.byScope, full: catalog.full, offered,
      checked: new Set([...concreteScopes(catalog, stored), ...(catalog.full && stored.has(catalog.full) ? [catalog.full] : [])]),
      effective: scopeString(catalog, effective).split(" ").filter(Boolean), catalog });
  }
  return views;
}
async function connections(request: Request, env: AuthEnv, auth: any) {
  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
  if (!session?.user?.id || !session.session?.id) {
    if (request.method === "GET") return signInRedirect(env, "/connections");
    return mcpErrorPage("Signed out", "Sign in again.", 401);
  }
  const csrf = await connectionsCsrf(env, session.session.id);
  const render = async (notice?: { ok: boolean; message: string }, status = 200) =>
    connectionsPage(session.user.email, csrf, await connectionViews(env, session.user.id), notice, status);
  if (request.method === "GET") {
    const done = new URL(request.url).searchParams.get("done");
    return render(done === "saved" ? { ok: true, message: "Permissions saved." } : done === "disconnected" ? { ok: true, message: "Disconnected." } : undefined);
  }
  if (request.headers.get("Origin") !== originOf(env) || request.headers.get("Sec-Fetch-Site") === "cross-site")
    return mcpErrorPage("Request refused", "Change connections on this page only.", 403);
  let form: URLSearchParams;
  try { form = await formParams(request); single(form, ["scope"]); } catch { return render({ ok: false, message: "The form was malformed." }, 400); }
  if (!constantTimeEqual(form.get("csrf") ?? "", csrf)) return mcpErrorPage("Request refused", "This page expired; reload it.", 403);
  if (!await allow(env, "connections", session.user.id, 30)) return render({ ok: false, message: "Too many changes; wait a minute." }, 429);
  const grantId = form.get("grant") ?? "";
  const grant = await env.DB.prepare("SELECT id, user_id, resource, scope FROM nathan_mcp_grants WHERE id=? AND user_id=? LIMIT 1")
    .bind(grantId, session.user.id).first<{ id: string; user_id: string; resource: string; scope: string }>();
  // Another user's grant looks exactly like a missing one.
  if (!grant) return render({ ok: false, message: "Connection not found." }, 404);
  const action = form.get("action");
  if (action === "disconnect") {
    await dropGrant(env, grant.id, session.user.id, "user_disconnect");
    return redirectWithCookies(originOf(env) + "/connections?done=disconnected", 303);
  }
  if (action !== "save") return render({ ok: false, message: "Choose Save or Disconnect." }, 400);
  const resource = await loadResource(env, grant.resource);

  if (!resource) return render({ ok: false, message: "Connection not found." }, 404);

  // The form showed the server's permissions as they were then (see CatalogConfig).
  const config = catalogConfigOf(resource);
  const changed = () => render({ ok: false, message: "The server's permissions changed after this page was loaded. Nothing was saved; reload and choose again." }, 409);

  if (!constantTimeEqual(form.get("catalog") ?? "", await catalogConfigDigest(config))) return await changed();

  // The grant as the page showed it: a change since (another save, a normalisation) saves nothing.
  if (!constantTimeEqual(form.get("granted") ?? "", await sha256(grant.scope))) return await changed();

  const catalog = await loadCatalog(env, resource);
  const { permissions, admin } = await userPermissions(env, catalog, resource.app_id, session.user.id);
  const chosen = form.getAll("scope");
  let stored: string, memberSessionId: string | null;

  try {
    stored = selectScopes(catalog, chosen, offeredScopes(catalog, permissions, { admin })).stored;
    memberSessionId = await memberSessionForConsent(env, resource.identifier, chosen, session.user.id, session.session.id);
  }
  catch (e) { return render({ ok: false, message: e instanceof Error ? e.message : "Invalid scope selection" }, 400); }

  // Compared and set: a change to the server's configuration since it was read saves nothing.
  const saved = await env.DB.batch([
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,? WHERE " + CATALOG_UNCHANGED +
      " AND EXISTS(SELECT 1 FROM nathan_mcp_grants WHERE id=? AND user_id=? AND scope=?)")
      .bind(crypto.randomUUID(), session.user.id, "mcp_grant_update", grant.id + " scope=" + stored, "succeeded",
        ...catalogConfigParams(resource.identifier, config), grant.id, session.user.id, grant.scope),
    env.DB.prepare('UPDATE nathan_mcp_grants SET scope=?, member_session_id=(SELECT "id" FROM "session" WHERE "id"=? AND "userId"=?), ' +
      "updated_at=unixepoch() WHERE id=? AND user_id=? AND scope=? AND " + CATALOG_UNCHANGED)
      .bind(stored, memberSessionId, session.user.id, grant.id, session.user.id, grant.scope, ...catalogConfigParams(resource.identifier, config))
  ]);

  if (!saved[1].meta.changes) {
    // Disconnected meanwhile is "not found", like a grant that was never there.
    const exists = await env.DB.prepare("SELECT 1 AS one FROM nathan_mcp_grants WHERE id=? AND user_id=? LIMIT 1").bind(grant.id, session.user.id).first();

    return exists ? await changed() : await render({ ok: false, message: "Connection not found." }, 404);
  }

  return redirectWithCookies(originOf(env) + "/connections?done=saved", 303);
}

// ---- routing -------------------------------------------------------------------------------------

export function isMcpOAuthPath(pathname: string) {
  return pathname === METADATA_PATH || pathname.startsWith(MCP_AS_PATH + "/") || pathname === "/connections";
}
export async function handleMcpOAuth(request: Request, env: AuthEnv, auth: any): Promise<Response> {
  const url = new URL(request.url);
  try {
    if (url.pathname === METADATA_PATH && (request.method === "GET" || request.method === "HEAD"))
      return oauthJson(mcpAuthorizationServerMetadata(env), 200, { "Cache-Control": "public, max-age=300" });
    if (url.pathname === "/connections" && (request.method === "GET" || request.method === "POST")) return await connections(request, env, auth);
    if (url.pathname === MCP_AS_PATH + "/authorize" && request.method === "GET") return await authorizeGet(request, env, auth, url);
    if (url.pathname === MCP_AS_PATH + "/authorize" && request.method === "POST") return await authorizePost(request, env, auth);
    // Server-to-server endpoints. Browsers' cross-origin fetches get no CORS grant.
    if (request.method === "POST" && url.pathname === MCP_AS_PATH + "/register") return await register(request, env);
    if (request.method === "POST" && url.pathname === MCP_AS_PATH + "/token") return await tokenEndpoint(request, env, auth);
    if (request.method === "POST" && url.pathname === MCP_AS_PATH + "/revoke") return await revoke(request, env, auth);
    if (request.method === "POST" && url.pathname === MCP_AS_PATH + "/grant") {
      if (!await allow(env, "grant", clientIp(request), 600)) return tooMany();
      const header = request.headers.get("Authorization") ?? "";
      // `gate` and `seen` are the SDK gate's check-in (mcpGateReport); a caller without a gate sends neither.
      const params = await formParams(request, 16384);
      single(params);

      return oauthJson(await mcpGrantStatus(env, auth, header.startsWith("Bearer ") ? header.slice(7) : null, params.get("resource"),
        undefined, { gate: params.get("gate"), seen: params.get("seen") }));
    }
    return oauthJson({ error: "not_found" }, 404);
  } catch (e) {
    return oauthErrorResponse(e);
  }
}

/** Scheduled cleanup; expiry is enforced on every read regardless. */
export async function pruneMcp(env: AuthEnv) {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_mcp_artifacts WHERE expires_at < unixepoch()"),
    env.DB.prepare(UNSEAL_PAST_GRACE).bind(MCP_REFRESH_GRACE_SECONDS),
    env.DB.prepare("DELETE FROM nathan_mcp_grants WHERE expires_at < unixepoch()"),
    env.DB.prepare("DELETE FROM nathan_mcp_clients WHERE expires_at < unixepoch() AND registered=0"),
    pruneUnusedClients(env, 100000)
  ]);
}

/** A SQL statement and its parameters, prepared by the caller. */
export type GrantStatement = { sql: string; params: unknown[] };

/**
 * Statements that remove each of `tokens` from the stored scope of every grant of `identifier`,
 * and delete a grant left with nothing (its refresh tokens and artifacts go with it, ON DELETE
 * CASCADE). The normalise audit row is written only when a grant held one of the tokens and names
 * those grants; each grant deleted for being empty gets its own revoke row. Dropping only ever
 * narrows a grant, so it is as safe as revoking and keeps what the person chose.
 */
export function grantTokenDropStatements(identifier: string, tokens: string[], actor: string): GrantStatement[] {
  if (!tokens.length) return [];

  const held = "EXISTS (SELECT 1 FROM json_each(?3) t WHERE instr(' '||scope||' ', ' '||t.value||' ')>0)";

  // Only the tokens some grant of this server actually held, in the order given.
  const dropped = "(SELECT group_concat(t.value, ',') FROM json_each(?3) t WHERE EXISTS (SELECT 1 FROM nathan_mcp_grants h " +
    "WHERE h.resource=?1 AND instr(' '||h.scope||' ', ' '||t.value||' ')>0))";

  return [
    { sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?2,'mcp_grant_normalize'," +
      "?1||' dropped='||" + dropped + "||' grants='||group_concat(id, ','),'succeeded' FROM nathan_mcp_grants WHERE resource=?1 AND " + held + " HAVING count(*)>0",
    params: [identifier, actor, JSON.stringify(tokens)] },
    ...tokens.map(token => ({ sql: "UPDATE nathan_mcp_grants SET scope=trim(replace(' '||scope||' ', ' '||?2||' ', ' ')), updated_at=unixepoch() " +
      "WHERE resource=?1 AND instr(' '||scope||' ', ' '||?2||' ')>0", params: [identifier, token] })),
    { sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?2,'mcp_grant_revoke'," +
      "id||' client='||client_id||' resource='||resource||' reason=normalized_empty','succeeded' FROM nathan_mcp_grants WHERE resource=?1 AND trim(scope)=''",
    params: [identifier, actor] },
    { sql: "DELETE FROM nathan_mcp_grants WHERE resource=? AND trim(scope)=''", params: [identifier] }
  ];
}

/** grantTokenDropStatements, prepared. */
export function dropGrantTokens(env: AuthEnv, identifier: string, tokens: string[], actor: string) {
  return grantTokenDropStatements(identifier, tokens, actor).map(s => env.DB.prepare(s.sql).bind(...s.params));
}

/**
 * The greatest instance generation an identifier had before it was removed, from the durable remove
 * audit rows (`<identifier> generation=<n>`), or 0. Used with the bound identifier as ?1.
 */
const RETIRED_GENERATION_SQL = "coalesce((SELECT max(CAST(substr(target, length(?1)+13) AS INTEGER)) FROM nathan_security_audit " +
  "WHERE action='mcp_resource_remove' AND substr(target,1,length(?1)+12)=?1||' generation='),0)";

/**
 * Statements that end every pending authorization (consent pages and unredeemed codes) of
 * `identifier`, audited with the counts when there were any. Run in the batch of any change to
 * what the server's scope names mean, so nothing consented under the old meaning is granted.
 */
export function pendingAuthorizationPurgeStatements(identifier: string, actor: string, reason: string): GrantStatement[] {
  // Live items only: expired ones are already refused and are pruned on schedule. Artifacts have no
  // resource column, so this scans pending codes and consents by their JSON (few at any moment).
  const pending = "FROM nathan_mcp_artifacts WHERE kind IN ('code','consent') AND expires_at>unixepoch() AND json_valid(data) AND json_extract(data,'$.resource')=?1";

  return [
    { sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?2,'mcp_pending_revoke'," +
      "?1||' codes='||sum(kind='code')||' consents='||sum(kind='consent')||' reason='||?3,'succeeded' " + pending + " HAVING count(*)>0",
    params: [identifier, actor, reason] },
    { sql: "DELETE " + pending, params: [identifier] }
  ];
}

/** The most distinct grant scope strings a lift rewrites in one registration (each is one statement pair). */
const MAX_FULL_REWRITE_SCOPE_STRINGS = 200;

/**
 * Statements that rewrite the grants of `identifier` holding the Full access `marker` to the
 * concrete scopes the marker covers in the catalog as it is now (before the change being made), in
 * stored grant order, audited with the grants each rewrite changed. Grants are rewritten per
 * distinct stored scope string (a marker plus at most a few explicit scopes), so the batch grows
 * with the number of scopeStrings, not of grants; each rewrite matches the exact string it was computed
 * from, so a grant edited meanwhile is left to the token drop that follows, which only narrows.
 */
export async function fullMarkerRewriteStatements(env: AuthEnv, resource: ResourceRow, identifier: string, marker: string, actor: string,
  reason: "exclusion_lifted" | "scope_relaxed"): Promise<GrantStatement[]> {
  const catalog = await loadCatalog(env, resource);

  // The most common stored strings first: past the limit, the remaining grants lose the marker in
  // the token drop that follows (narrowing only), and one audit row names them, so a lift is never
  // refused however many distinct grants exist.
  const scopeStrings = ((await env.DB.prepare("SELECT scope, count(*) AS n FROM nathan_mcp_grants WHERE resource=? AND instr(' '||scope||' ', ' '||?||' ')>0 " +
    "GROUP BY scope ORDER BY n DESC, scope LIMIT ?").bind(identifier, marker, MAX_FULL_REWRITE_SCOPE_STRINGS + 1).all<{ scope: string }>()).results ?? []);

  const truncated = scopeStrings.length > MAX_FULL_REWRITE_SCOPE_STRINGS;

  const rewrites = scopeStrings.slice(0, MAX_FULL_REWRITE_SCOPE_STRINGS).flatMap(({ scope }) => {
    const next = formatGrant(catalog, parseGrant(catalog, scope));

    return [
      { sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?1,'mcp_grant_normalize'," +
        "?2||' grants='||group_concat(id, ',')||' full='||?3||'->'||?4||' reason='||?6,'succeeded' " +
        "FROM nathan_mcp_grants WHERE resource=?2 AND scope=?5 HAVING count(*)>0", params: [actor, identifier, marker, next || "none", scope, reason] },
      { sql: "UPDATE nathan_mcp_grants SET scope=?, updated_at=unixepoch() WHERE resource=? AND scope=?", params: [next, identifier, scope] }
    ];
  });

  if (!truncated) return rewrites;

  // After the rewrites, the grants still holding the marker are the ones past the limit.
  return [...rewrites, { sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?1,'mcp_grant_normalize'," +
    "?2||' grants='||group_concat(id, ',')||' full='||?3||' dropped reason=rewrite_limit','succeeded' " +
    "FROM nathan_mcp_grants WHERE resource=?2 AND instr(' '||scope||' ', ' '||?3||' ')>0 HAVING count(*)>0", params: [actor, identifier, marker] }];
}

/** A stored exclusion list (migration 0066), or none when unreadable. */
export function storedExclusions(value: string | undefined | null): string[] {
  try {
    const parsed: unknown = JSON.parse(value ?? "[]");

    return Array.isArray(parsed) ? parsed.filter(isText) : [];
  } catch { return []; }
}

/** The permissions a resource.register call excludes: declared permissions of the app, at most 64. */
function excludedScopesOf(value: string[], appPermissions: string[]): string[] {
  if (!Array.isArray(value) || value.length > MAX_EXCLUDED_SCOPES || !value.every(isText))
    throw Error("Invalid excludedScopes: a list of at most " + MAX_EXCLUDED_SCOPES + " of the application's permissions");

  const unknown = value.filter(key => !appPermissions.includes(key));

  if (unknown.length) throw Error("Invalid excludedScopes: not a permission of the application: " + unknown.join(", "));

  return [...new Set(value)].sort();
}

// ---- Identity Studio (admin-only, checked by the caller) -----------------------------------------

export async function mcpOverview(env: AuthEnv) {
  const resources = (await env.DB.prepare("SELECT identifier, app_id, name, full_scope, aliases, enabled, excluded_scopes FROM nathan_mcp_resources ORDER BY identifier LIMIT 200")
    .all<Pick<ResourceRow, "identifier" | "app_id" | "name" | "full_scope" | "aliases" | "enabled"> & { excluded_scopes: string | null }>()).results ?? [];
  const out = [];
  for (const r of resources) {
    const catalog = await loadCatalog(env, r);
    out.push({ identifier: r.identifier, app: r.app_id, name: r.name, enabled: r.enabled === 1, full: catalog.full,
      aliases: Object.fromEntries(catalog.aliases), scopes: catalog.entries, excludedScopes: storedExclusions(r.excluded_scopes) });
  }
  const grants = (await env.DB.prepare("SELECT g.id, g.resource, g.scope, g.created_at AS createdAt, g.expires_at AS expiresAt, g.client_id AS clientId, " +
    'c.client_name AS clientName, u."email" AS email FROM nathan_mcp_grants g JOIN nathan_mcp_clients c ON c.client_id=g.client_id ' +
    'LEFT JOIN "user" u ON u."id"=g.user_id WHERE g.expires_at>unixepoch() ORDER BY g.created_at DESC LIMIT 500').all()).results ?? [];
  return { issuer: mcpIssuer(env), metadata: mcpAuthorizationServerMetadata(env), resources: out, grants };
}

export const MCP_OPERATIONS = ["resource.register", "resource.registerDisabled", "resource.status", "resource.remove", "grant.revoke"];

export async function applyMcpOperation(env: AuthEnv, body: any, actor: string) {
  const op = body?.op;

  if (!MCP_OPERATIONS.includes(op)) throw Error("Unknown MCP operation");

  if (op === "grant.revoke") {
    if (typeof body.grantId !== "string" || !/^nmcp_g_[A-Za-z0-9_-]{43}$/.test(body.grantId)) throw Error("Invalid grant id");

    if (body.confirm !== "CONFIRM REVOKE " + body.grantId) throw Error("Explicit confirmation required");

    if (!await dropGrant(env, body.grantId, actor, "admin_revocation")) throw Error("Unknown grant");

    return { grantId: body.grantId, revoked: true };
  }

  const identifier = validateMcpAudience(env, body.identifier);
  if (op === "resource.status" || op === "resource.remove") {
    const existing = await loadResource(env, identifier);
    if (!existing) throw Error("Unknown MCP resource");
    if (op === "resource.remove") {
      if (body.confirm !== "CONFIRM REMOVE MCP " + identifier) throw Error("Explicit confirmation required");
      // Cascades to the MCP resource, its metadata and every grant (and so every token of it). Pending
      // consent pages and unredeemed codes name the server only in their data, so they are ended here:
      // a server re-created under the same identifier must not honour a code minted for the old one.
      // Administrator-registered clients bound to it are disabled (registered_resource is not a foreign
      // key on purpose), so a server created again under this identifier needs a new passkey approval
      // for each of them.
      await planBatch(env, [
        ...pendingAuthorizationPurgeStatements(identifier, actor, "resource_removed").map(st => env.DB.prepare(st.sql).bind(...st.params)),
        env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?2,'mcp_registered_client_disable'," +
          "?1||' clients='||group_concat(client_id,',')||' reason=resource_removed','succeeded' FROM nathan_mcp_clients " +
          "WHERE registered=1 AND registered_resource=?1 AND disabled=0 HAVING count(*)>0").bind(identifier, actor),
        env.DB.prepare("UPDATE nathan_mcp_clients SET disabled=1 WHERE registered=1 AND registered_resource=? AND disabled=0").bind(identifier),
        // The audit row records the instance generation being retired (read before the cascade), so a
        // server created again under this identifier always gets a greater one (RETIRED_GENERATION_SQL).
        env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'mcp_resource_remove',?3||' generation='||rowid,'succeeded' " +
          "FROM nathan_mcp_resources WHERE identifier=?3").bind(crypto.randomUUID(), actor, identifier),
        env.DB.prepare("DELETE FROM nathan_token_audiences WHERE identifier=?").bind(identifier)
      ]);
      return { identifier, removed: true };
    }
    if (typeof body.enabled !== "boolean" || body.confirm !== "CONFIRM " + (body.enabled ? "ENABLE" : "DISABLE") + " MCP " + identifier)
      throw Error("Explicit confirmation required");
    await planBatch(env, [
      env.DB.prepare("UPDATE nathan_mcp_resources SET enabled=?, updated_at=unixepoch() WHERE identifier=?").bind(body.enabled ? 1 : 0, identifier),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
        .bind(crypto.randomUUID(), actor, "mcp_resource_status", identifier + " enabled=" + body.enabled, "succeeded")
    ]);
    return { identifier, enabled: body.enabled };
  }

  // A distinct operation makes older Studio servers reject disabled creation.
  const disabled = op === "resource.registerDisabled";

  if (body.enabled !== undefined) throw Error("Invalid resource: use resource.registerDisabled for creation or resource.status for status changes");
  if (typeof body.app !== "string" || !/^[a-z][a-z0-9-]{0,62}$/.test(body.app)) throw Error("Invalid application id");

  if (!await env.DB.prepare("SELECT id FROM nathan_applications WHERE id=? LIMIT 1").bind(body.app).first()) throw Error("Unknown application");
  const betterAuthResource = await env.DB.prepare('SELECT "identifier" FROM "oauthResource" WHERE "identifier"=? LIMIT 1').bind(identifier).first();

  if (betterAuthResource && !isSiteMcpResource(env, identifier))
    throw Error("Invalid resource: it is already a Better Auth token audience; use another identifier");
  const audience = await env.DB.prepare("SELECT app_id FROM nathan_token_audiences WHERE identifier=? LIMIT 1").bind(identifier).first<{ app_id: string | null }>();

  // One read of the server drives everything below, and the batch compares and sets exactly it.
  const stored = await env.DB.prepare("SELECT " + RESOURCE_COLUMNS + " FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
    .bind(identifier).first<ResourceRow>();

  const metadataBefore = ((await env.DB.prepare("SELECT scope, sensitive, admin_only AS adminOnly FROM nathan_mcp_scopes WHERE resource=?")
    .bind(identifier).all<{ scope: string; sensitive: number; adminOnly: number }>()).results ?? []);

  // The legacy site resource is not served while the site is off (as in loadResource).
  const mcp = stored && !(identifier === legacyMcpResource(env) && !siteMcpEnabled(env)) ? stored : null;

  if (disabled && audience) throw Error("Invalid resource: audience already registered");
  if (audience && !mcp) throw Error("Invalid resource: it is already a token audience; use another identifier");

  const createOnly = disabled || body.expectNew === true;
  const edit = !createOnly && body.keepOwner === true;
  const startDisabled = disabled || (createOnly && body.keepOwner === true);

  // The admin MCP never moves a resource to another application (that ends its connections).
  if (edit && !mcp) throw Error("Invalid resource: it changed while this request ran; read it again");
  if (body.keepOwner === true && mcp && mcp.app_id !== body.app) throw Error("Invalid resource: it belongs to another application; move it in Identity Studio");
  const appPermissions = ((await env.DB.prepare("SELECT key FROM nathan_rbac_permissions WHERE app_id=? LIMIT 500").bind(body.app).all<{ key: string }>()).results ?? []).map(p => p.key);

  // Migration 0066: permissions this server's catalog never contains. Kept when not given.
  const excludedScopes = body.excludedScopes === undefined ? storedExclusions(stored?.excluded_scopes) : excludedScopesOf(body.excludedScopes, appPermissions);
  const permissionKeys = appPermissions.filter(key => !excludedScopes.includes(key));

  const config = validateResourceConfig({ name: body.name, full: body.full, aliases: body.aliases, scopes: body.scopes }, permissionKeys,
    { sensitiveScopes: mcpSensitiveScopes(env, identifier), reservedNames: appPermissions });

  const excludedBefore = storedExclusions(stored?.excluded_scopes);
  // Stored grants hold the Full access marker and catalog scopes. A token whose meaning changes here
  // (a permission newly excluded or no longer excluded, or a Full access marker replaced) is dropped
  // from every grant of this server in the same batch, so nothing is gained without a new consent.

  const lifted = excludedBefore.filter(key => !excludedScopes.includes(key));
  const markerBefore = stored?.full_scope || null;
  const markerKept = markerBefore !== null && markerBefore === config.full;
  // A scope that stops being sensitive (or administrator-only) joins what Full access covers, like a
  // lifted exclusion. Sensitivity configured for the deployment (mcpSensitiveScopes) never changes here.
  const locked = new Set(mcpSensitiveScopes(env, identifier));
  const after = new Map(config.scopes.map(s => [s.scope, s]));

  // Only scopes still in the new catalog can be relaxed: an excluded scope (or one the application
  // no longer has) leaves Full access entirely, which narrows, so it is no reason to rewrite grants.
  const relaxed = metadataBefore.filter(m => !locked.has(m.scope) && (m.sensitive === 1 || m.adminOnly === 1)).map(m => m.scope)
    .filter(scope => permissionKeys.includes(scope) && !after.get(scope)?.sensitive && !after.get(scope)?.adminOnly);

  const widened = lifted.length > 0 || relaxed.length > 0;

  // A protected row for a name the application no longer has (a deleted permission) is kept, with its
  // texts and prerequisites reset, so a permission created again under that name inherits its
  // protection instead of starting unprotected. It only ever tightens.
  const noRequirements: string[] = [];

  // Moving the server to another application drops them: protection then comes only from the new
  // application's own history, never from another application's deleted permissions.
  const moving = Boolean(stored) && stored?.app_id !== body.app;

  const keptProtection = metadataBefore.filter(m => !moving && !appPermissions.includes(m.scope) && (m.sensitive === 1 || m.adminOnly === 1))
    .map(m => ({ scope: m.scope, requires: noRequirements, sensitive: true, adminOnly: m.adminOnly === 1 }));

  const metadataChanged = Boolean(stored) && (stored?.scope_metadata ?? "") !== scopeMetadataOf([...config.scopes, ...keptProtection]);

  // A lifted exclusion or a relaxed scope would widen the kept Full access marker: every grant holding
  // it is rewritten to the concrete scopes the marker covered under the catalog as it was before.
  const rewrites = mcp && markerKept && widened
    ? (await fullMarkerRewriteStatements(env, mcp, identifier, markerBefore, actor, lifted.length ? "exclusion_lifted" : "scope_relaxed"))
      .map(st => env.DB.prepare(st.sql).bind(...st.params))
    : [];

  const changedMeaning = [...new Set([
    ...excludedScopes.filter(key => !excludedBefore.includes(key)), ...lifted,
    // The outgoing marker, and the incoming one, which a grant could still hold as a dead token.
    ...(markerBefore !== config.full && markerBefore ? [markerBefore] : []),
    ...(markerBefore !== config.full && config.full ? [config.full] : []),
    // Grants that took the kept marker after the rewrites were read only narrow (see fullMarkerRewriteStatements).
    ...(markerKept && widened && markerBefore ? [markerBefore] : [])
  ])].sort();

  // Any change to what a stored scope name means also ends pending consent pages and codes.
  // Scope metadata (sensitive, administrator-only, requires) is part of that meaning too.
  const configChanged = Boolean(stored) && (changedMeaning.length > 0 || metadataChanged || (stored?.full_scope ?? null) !== (config.full ?? null) ||
    (stored?.aliases ?? "{}") !== JSON.stringify(config.aliases) || stored?.app_id !== body.app);

  // A catalog edit must still own both rows at commit. A failed NOT NULL
  // constraint rolls the batch back if either row was removed or moved.
  const guard = edit ? [env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,NULL WHERE NOT EXISTS (" +
    "SELECT 1 FROM nathan_mcp_resources r JOIN nathan_token_audiences a ON a.identifier=r.identifier AND a.app_id=r.app_id " +
    "WHERE r.identifier=? AND r.app_id=?)").bind(crypto.randomUUID(), actor, "mcp_resource_register_guard", identifier, identifier, body.app)] : [];
  // Compare-and-set: abort when the server was created, moved, or had its exclusions, Full access
  // marker or aliases changed since they were read above (a NOT NULL outcome fails the batch).

  const unchanged = env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?1,?2,'mcp_resource_register_conflict',?3,NULL WHERE " +
    "(?4=0 AND EXISTS(SELECT 1 FROM nathan_mcp_resources WHERE identifier=?3)) OR EXISTS(SELECT 1 FROM nathan_mcp_resources WHERE identifier=?3 AND " +
    "NOT (app_id IS ?5 AND excluded_scopes IS ?6 AND full_scope IS ?7 AND aliases IS ?8 AND " + scopeMetadataSql("?3") + " IS ?9))")
    .bind(crypto.randomUUID(), actor, identifier, stored ? 1 : 0, stored?.app_id ?? null, stored?.excluded_scopes ?? null, stored?.full_scope ?? null,
      stored?.aliases ?? null, stored?.scope_metadata ?? "");

  // Migration 0065 (disabled MCP audiences): a disabled creation uses plain INSERTs, so a concurrent claim
  // of either row aborts the whole batch, and the server never issues a token before it is enabled.
  // A new server row gets a rowid greater than every existing one and than any earlier creation's
  // millisecond clock, so a server removed and created again is a new instance (ResourceRow.generation):
  // plain rowid allocation would reuse a removed maximum, and created_at has one-second resolution.
  // An update keeps its row, and so its generation.
  // It is also greater than every generation this identifier ever had (recorded when it was removed),
  // so a creation in the same millisecond as a removal, or after the clock stepped back, is still new.
  const serverWrite = edit
    ? env.DB.prepare("UPDATE nathan_mcp_resources SET name=?, full_scope=?, aliases=?, excluded_scopes=?, updated_at=unixepoch() " +
      "WHERE identifier=? AND app_id=? RETURNING enabled")
      .bind(config.name, config.full, JSON.stringify(config.aliases), JSON.stringify(excludedScopes), identifier, body.app)
    : env.DB.prepare("INSERT INTO nathan_mcp_resources(rowid,identifier,app_id,name,full_scope,aliases,created_by,excluded_scopes,enabled) " +
    "VALUES (max(coalesce((SELECT max(rowid) FROM nathan_mcp_resources),0)+1, CAST(unixepoch('subsec')*1000 AS INTEGER), " +
    RETIRED_GENERATION_SQL + "+1),?1,?2,?3,?4,?5,?6,?7,?8) " +
    (createOnly ? "" : "ON CONFLICT(identifier) DO UPDATE SET app_id=excluded.app_id, name=excluded.name, full_scope=excluded.full_scope, aliases=excluded.aliases, " +
      "excluded_scopes=excluded.excluded_scopes, updated_at=unixepoch() ") + "RETURNING enabled")
    .bind(identifier, body.app, config.name, config.full, JSON.stringify(config.aliases), actor, JSON.stringify(excludedScopes), startDisabled ? 0 : 1);

  const statements = [
    ...guard,
    unchanged,
    ...rewrites,
    edit ? env.DB.prepare("UPDATE nathan_token_audiences SET updated_at=unixepoch() WHERE identifier=? AND app_id=?").bind(identifier, body.app)
      : env.DB.prepare("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,?,?) " +
      (createOnly ? "" : "ON CONFLICT(identifier) DO UPDATE SET app_id=excluded.app_id, updated_at=unixepoch()")).bind(identifier, body.app, actor),
    serverWrite,
    // Moving a resource to another application ends its connections: they were consented for the old one.
    env.DB.prepare("DELETE FROM nathan_mcp_grants WHERE resource=? AND ? IS NOT NULL AND ?<>?").bind(identifier, stored?.app_id ?? null, stored?.app_id ?? null, body.app),
    // A move drops the old application's kept protection rows, audited.
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),?2,'mcp_scope_protection_dropped'," +
      "?1||' scopes='||group_concat(scope,',')||' reason=app_moved','succeeded' FROM nathan_mcp_scopes WHERE resource=?1 AND ?3=1 " +
      "AND scope NOT IN (SELECT value FROM json_each(?4)) AND (coalesce(sensitive,0)=1 OR coalesce(admin_only,0)=1) HAVING count(*)>0")
      .bind(identifier, actor, moving ? 1 : 0, JSON.stringify(appPermissions)),
    // The permission set as read above, not as it is now: a permission created concurrently keeps its
    // kept protection row (the row is never lost to a race), and the next registration sees it as live.
    env.DB.prepare("DELETE FROM nathan_mcp_scopes WHERE resource=?1 AND (?3=1 OR scope IN (SELECT value FROM json_each(?2)) " +
      "OR (coalesce(sensitive,0)=0 AND coalesce(admin_only,0)=0))").bind(identifier, JSON.stringify(appPermissions), moving ? 1 : 0),
    // What remains are the kept protection rows of deleted names: only their protection is kept.
    env.DB.prepare("UPDATE nathan_mcp_scopes SET label='', description='', group_key='general', requires='[]' WHERE resource=? " +
      "AND NOT (label='' AND description='' AND group_key='general' AND requires='[]')").bind(identifier),
    ...dropGrantTokens(env, identifier, changedMeaning, actor),
    ...(configChanged ? pendingAuthorizationPurgeStatements(identifier, actor, "catalog_changed").map(st => env.DB.prepare(st.sql).bind(...st.params)) : []),
    ...config.scopes.map(s => env.DB.prepare("INSERT INTO nathan_mcp_scopes(resource,scope,label,description,group_key,requires,sensitive,admin_only) VALUES (?,?,?,?,?,?,?,?)")
      .bind(identifier, s.scope, s.label, s.description, s.group, JSON.stringify(s.requires), s.sensitive ? 1 : 0, s.adminOnly ? 1 : 0)),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), actor, "mcp_resource_register", identifier + " app=" + body.app +
        (excludedScopes.join(",") !== excludedBefore.join(",")
          ? " excluded=" + (excludedBefore.join(",") || "none") + "->" + (excludedScopes.join(",") || "none")
          : excludedScopes.length ? " excluded=" + excludedScopes.join(",") : ""), startDisabled ? "succeeded_disabled" : "succeeded")
  ];

  let enabled: boolean;

  try {
    const results = await planBatch<{ enabled: number }>(env, statements);

    enabled = results[statements.indexOf(serverWrite)].results[0]?.enabled === 1;
  } catch (error) {
    const now = await env.DB.prepare("SELECT app_id, excluded_scopes, full_scope, aliases, " + scopeMetadataSql("nathan_mcp_resources.identifier") +
      " AS scope_metadata FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
      .bind(identifier).first<{ app_id: string; excluded_scopes: string; full_scope: string | null; aliases: string; scope_metadata: string }>();

    // Every input the compare-and-set covers, scope metadata included, so any concurrent change gets the retryable answer.
    const before = stored ? { app_id: stored.app_id, excluded_scopes: stored.excluded_scopes ?? null, full_scope: stored.full_scope, aliases: stored.aliases,
      scope_metadata: stored.scope_metadata ?? "" } : null;

    const moved = JSON.stringify(now ? { app_id: now.app_id, excluded_scopes: now.excluded_scopes ?? null, full_scope: now.full_scope, aliases: now.aliases,
      scope_metadata: now.scope_metadata ?? "" } : null) !== JSON.stringify(before);

    if (moved || (!disabled && (edit || body.expectNew === true))) throw Error("Invalid resource: it changed while this request ran; read it again and retry");
    throw error;
  }

  return { identifier, app: body.app, enabled, name: config.name, full: config.full, aliases: config.aliases, scopes: config.scopes, excludedScopes,
    protectedResourceMetadata: { resource: identifier, authorization_servers: [mcpIssuer(env)] } };
}
