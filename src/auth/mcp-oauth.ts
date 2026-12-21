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
  buildCatalog, parseRequestedScopes, concreteScopes, parseGrant, offeredScopes, selectScopes, effectiveScopes,
  scopeString, narrowScopes, parseRegistration, validateResourceConfig, ScopeError,
  MCP_ACCESS_TOKEN_SECONDS, MCP_GRANT_SECONDS, MCP_GRANT_MAX_SECONDS, MCP_REFRESH_GRACE_SECONDS, MCP_REFRESH_GRACE_LIMIT,
  slidingGrantExpiry, MCP_CODE_SECONDS, MCP_TICKET_SECONDS, MCP_CLIENT_SECONDS,
  MCP_UNUSED_CLIENT_SECONDS, MCP_UNUSED_CLIENT_LIMIT, MCP_DAILY_REGISTRATIONS_PER_ADDRESS
} from "../shared/mcp-scopes.mjs";
import { toolFromRow, toolAccess, sanitizeObservedTools, parseObservedTools, mergeObservedTools,
  MAX_TOOLS, MCP_GATE_CHECKIN_SECONDS } from "../shared/mcp-tools.mjs";
import { consentPage, connectionsPage, mcpErrorPage } from "./mcp-pages.tsx";

export const MCP_AS_PATH = "/mcp-oauth";
const METADATA_PATH = "/.well-known/oauth-authorization-server" + MCP_AS_PATH;
export const MCP_RETURN_COOKIE = "__Host-nathan-mcp-return";
const JSON_HEADERS = { "Cache-Control": "no-store", Pragma: "no-cache", "X-Content-Type-Options": "nosniff" };

export type Catalog = ReturnType<typeof buildCatalog>;
export type ResourceRow = { identifier: string; app_id: string; name: string; full_scope: string | null; aliases: string; enabled: number;
  /** 1 while the server's tool catalog is enforced by the gate (migration 0058). */
  tool_enforcement: number;
  /** When an SDK with the gate last checked in for this server, or null. */
  gate_seen_at: number | null };
type CatalogSource = Pick<ResourceRow, "identifier" | "app_id" | "full_scope" | "aliases">;
type ClientRow = { client_id: string; client_name: string; redirect_uris: string; expires_at: number };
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

export async function loadResource(env: AuthEnv, identifier: unknown): Promise<ResourceRow | null> {
  if (typeof identifier !== "string" || identifier.length > 512) return null;
  if (identifier === legacyMcpResource(env) && !siteMcpEnabled(env)) return null;
  return env.DB.prepare("SELECT identifier, app_id, name, full_scope, aliases, enabled, tool_enforcement, gate_seen_at FROM nathan_mcp_resources WHERE identifier=? LIMIT 1")
    .bind(identifier).first<ResourceRow>();
}
const catalogStatements = (env: AuthEnv, resource: CatalogSource) => [
  env.DB.prepare("SELECT key, description FROM nathan_rbac_permissions WHERE app_id=? ORDER BY key LIMIT 500").bind(resource.app_id),
  env.DB.prepare("SELECT scope, label, description, group_key AS \"group\", requires, sensitive, admin_only AS adminOnly FROM nathan_mcp_scopes WHERE resource=?").bind(resource.identifier)
];
export async function loadCatalog(env: AuthEnv, resource: CatalogSource): Promise<Catalog> {
  const [permissions, metadata] = (await env.DB.batch(catalogStatements(env, resource))).map(r => (r.results ?? []) as any[]);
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
  const row = await env.DB.prepare("SELECT client_id, client_name, redirect_uris, expires_at FROM nathan_mcp_clients WHERE client_id=? AND expires_at>unixepoch() LIMIT 1")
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
  return env.DB.prepare("SELECT g.id, g.user_id, g.client_id, g.resource, g.scope, g.created_at, g.expires_at, g.member_session_id FROM nathan_mcp_grants g " +
    "JOIN nathan_mcp_clients c ON c.client_id=g.client_id AND c.expires_at>unixepoch() WHERE g.id=? AND g.expires_at>unixepoch() LIMIT 1").bind(grantId).first<GrantRow>();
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
  "WHERE g.id=? AND g.expires_at>unixepoch() AND c.expires_at>unixepoch())";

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
  const catalog = await loadCatalog(env, resource);
  const grantType = params.get("grant_type");

  if (grantType === "authorization_code") {
    const code = required(params, "code", 200);
    const pending = await peekArtifact<{ clientId: string; redirectUri: string; challenge: string; resource: string;
      userId: string; scope: string; memberSessionId?: string | null }>(env, code, "code");
    if (!pending) {
      // RFC 6749 §4.1.2: a replayed code revokes what it produced.
      await revokeOnReuse(env, code, "used_code", client.client_id, "code_replay");
      throw new OAuthFail("invalid_grant", "Invalid or used authorization code");
    }
    const verifier = params.get("code_verifier") ?? "";
    if (pending.clientId !== client.client_id || pending.redirectUri !== params.get("redirect_uri") || pending.resource !== resource.identifier ||
        !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || await pkceChallenge(verifier) !== pending.challenge)
      throw new OAuthFail("invalid_grant", "Invalid authorization code, redirect_uri, resource or PKCE verifier");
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
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE nathan_mcp_artifacts SET kind='used_code', data=?, expires_at=? WHERE hash=? AND kind='code' AND expires_at>unixepoch()")
        .bind(marker, nowSeconds() + 86400, codeHash),
      env.DB.prepare("INSERT INTO nathan_mcp_grants(id,user_id,client_id,resource,scope,created_at,updated_at,expires_at,member_session_id) " +
        'SELECT ?,?,?,?,?,?,?,?,(SELECT "id" FROM "session" WHERE "id"=? AND "userId"=?) WHERE ' + mine)
        .bind(grant.id, grant.user_id, grant.client_id, grant.resource, grant.scope, grant.created_at, grant.created_at,
          grant.expires_at, grant.member_session_id, grant.user_id, codeHash, marker),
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
      env.DB.prepare("UPDATE nathan_mcp_artifacts SET kind='used_refresh', data=?, expires_at=? WHERE hash=? AND kind='refresh' AND expires_at>unixepoch()")
        .bind(marker, grant.created_at + MCP_GRANT_MAX_SECONDS, tokenHash),
      env.DB.prepare("INSERT INTO nathan_mcp_artifacts(hash,kind,grant_id,data,expires_at) SELECT ?,'refresh',?,?,? WHERE " + USED_REFRESH_IS + " AND " + GRANT_EXISTS)
        .bind(issued.refreshHash, grant.id, issued.refreshData, issued.refreshExpires, tokenHash, marker, grant.id),
      env.DB.prepare("UPDATE nathan_mcp_grants SET expires_at=MAX(expires_at, ?) WHERE id=? AND expires_at>unixepoch() AND " + USED_REFRESH_IS)
        .bind(expiresAt, grant.id, tokenHash, marker),
      env.DB.prepare(UNSEAL_PAST_GRACE + " AND grant_id=?").bind(MCP_REFRESH_GRACE_SECONDS, grant.id)
    ]);
    if (results[1].meta.changes !== 1) {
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
export function mcpGateReport(gate: unknown, seen: unknown): McpGateReport | null {
  const version = typeof gate === "number" ? gate : typeof gate === "string" && /^\d{1,3}$/.test(gate) ? Number(gate) : 0;
  if (!Number.isSafeInteger(version) || version < 1 || version > 999) return null;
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
export async function mcpGrantStatus(env: AuthEnv, auth: any, token: unknown, resourceId: unknown, pinnedApp?: string,
  checkIn?: { gate?: unknown; seen?: unknown } | null) {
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
  requested: string[]; userId: string; sessionId: string };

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
    requested: [...requested], userId: session.user.id, sessionId: session.session.id };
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
  if (typeof response?.id !== "string" || !await env.DB.prepare("SELECT 1 FROM passkey WHERE userId=? AND credentialID=?")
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
    resource: data.resource, userId: data.userId, scope: stored, ...(memberSessionId ? { memberSessionId } : {}) };
  // A promotion or sign-out during the consent form cannot leave a new code for the retired session.
  const issued = await env.DB.prepare("UPDATE nathan_mcp_artifacts SET hash=?,kind='code',data=?,expires_at=? " +
    "WHERE hash=? AND kind='consent' AND expires_at>unixepoch() AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=?)")
    .bind(await sha256(code), JSON.stringify(approval), nowSeconds() + MCP_CODE_SECONDS, await sha256(ticket), data.sessionId, data.userId).run();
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
  return env.DB.prepare("DELETE FROM nathan_mcp_clients WHERE client_id IN (SELECT client_id FROM nathan_mcp_clients " +
    "WHERE first_grant_at IS NULL AND created_at<? LIMIT ?)").bind(nowSeconds() - MCP_UNUSED_CLIENT_SECONDS, limit);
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
    env.DB.prepare("SELECT count(*) AS n FROM nathan_mcp_clients WHERE first_grant_at IS NULL")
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
  for (const g of grants) {
    const resource = await loadResource(env, g.resource);
    if (!resource) continue;
    const catalog = await loadCatalog(env, resource);
    const { permissions, admin } = await userPermissions(env, catalog, resource.app_id, userId);
    const offered = offeredScopes(catalog, permissions, { admin });
    const stored = new Set<string>(String(g.scope).split(" ").filter(Boolean));
    const effective = await limitMountedGroupWrites(env, g, effectiveScopes(catalog, parseGrant(catalog, g.scope), permissions, { admin }));
    views.push({ grantId: g.id, clientName: g.client_name, clientId: g.client_id, resourceName: g.resource_name, resource: g.resource,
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
  const catalog = await loadCatalog(env, resource);
  const { permissions, admin } = await userPermissions(env, catalog, resource.app_id, session.user.id);
  const chosen = form.getAll("scope");
  let stored: string, memberSessionId: string | null;
  try {
    stored = selectScopes(catalog, chosen, offeredScopes(catalog, permissions, { admin })).stored;
    memberSessionId = await memberSessionForConsent(env, resource.identifier, chosen, session.user.id, session.session.id);
  }
  catch (e) { return render({ ok: false, message: e instanceof Error ? e.message : "Invalid scope selection" }, 400); }
  await env.DB.batch([
    env.DB.prepare('UPDATE nathan_mcp_grants SET scope=?, member_session_id=(SELECT "id" FROM "session" WHERE "id"=? AND "userId"=?), ' +
      "updated_at=unixepoch() WHERE id=? AND user_id=?").bind(stored, memberSessionId, session.user.id, grant.id, session.user.id),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), session.user.id, "mcp_grant_update", grant.id + " scope=" + stored, "succeeded")
  ]);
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
    env.DB.prepare("DELETE FROM nathan_mcp_clients WHERE expires_at < unixepoch()"),
    pruneUnusedClients(env, 100000)
  ]);
}

// ---- Identity Studio (admin-only, checked by the caller) -----------------------------------------

export async function mcpOverview(env: AuthEnv) {
  const resources = (await env.DB.prepare("SELECT identifier, app_id, name, full_scope, aliases, enabled FROM nathan_mcp_resources ORDER BY identifier LIMIT 200")
    .all<Pick<ResourceRow, "identifier" | "app_id" | "name" | "full_scope" | "aliases" | "enabled">>()).results ?? [];
  const out = [];
  for (const r of resources) {
    const catalog = await loadCatalog(env, r);
    out.push({ identifier: r.identifier, app: r.app_id, name: r.name, enabled: r.enabled === 1, full: catalog.full,
      aliases: Object.fromEntries(catalog.aliases), scopes: catalog.entries });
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
      // Cascades to the MCP resource, its metadata and every grant (and so every token of it).
      await env.DB.batch([
        env.DB.prepare("DELETE FROM nathan_token_audiences WHERE identifier=?").bind(identifier),
        env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
          .bind(crypto.randomUUID(), actor, "mcp_resource_remove", identifier, "succeeded")
      ]);
      return { identifier, removed: true };
    }
    if (typeof body.enabled !== "boolean" || body.confirm !== "CONFIRM " + (body.enabled ? "ENABLE" : "DISABLE") + " MCP " + identifier)
      throw Error("Explicit confirmation required");
    await env.DB.batch([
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

  if (betterAuthResource && (disabled || identifier !== legacyMcpResource(env)))
    throw Error("Invalid resource: it is already a Better Auth token audience; use another identifier");
  const audience = await env.DB.prepare("SELECT app_id FROM nathan_token_audiences WHERE identifier=? LIMIT 1").bind(identifier).first<{ app_id: string | null }>();
  const mcp = await loadResource(env, identifier);

  if (disabled && audience) throw Error("Invalid resource: audience already registered");
  if (audience && !mcp) throw Error("Invalid resource: it is already a token audience; use another identifier");

  // The admin MCP never moves a resource to another application (that ends its connections).
  if (body.keepOwner === true && mcp && mcp.app_id !== body.app) throw Error("Invalid resource: it belongs to another application; move it in Identity Studio");
  const permissionKeys = ((await env.DB.prepare("SELECT key FROM nathan_rbac_permissions WHERE app_id=? LIMIT 500").bind(body.app).all<{ key: string }>()).results ?? []).map(p => p.key);

  const config = validateResourceConfig({ name: body.name, full: body.full, aliases: body.aliases, scopes: body.scopes }, permissionKeys,
    { sensitiveScopes: mcpSensitiveScopes(env, identifier) });

  // Admin MCP callers (keepOwner, expectNew) checked what they read; a statement that fails a NOT NULL
  // constraint rolls the whole batch back if a concurrent change has moved or created the resource since.
  // Disabled creation uses plain INSERTs. A concurrent claim of either row aborts the entire batch.
  const guarded = !disabled && (body.keepOwner === true || body.expectNew === true);
  const guard = guarded ? [env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,NULL WHERE " +
    "(?=1 AND EXISTS(SELECT 1 FROM nathan_mcp_resources WHERE identifier=? AND app_id<>?)) OR (?=1 AND EXISTS(SELECT 1 FROM nathan_mcp_resources WHERE identifier=?))")
    .bind(crypto.randomUUID(), actor, "mcp_resource_register_guard", identifier, body.keepOwner === true ? 1 : 0, identifier, body.app, body.expectNew === true ? 1 : 0, identifier)] : [];

  let enabled: boolean;

  try {
    const results = await env.DB.batch<{ enabled: number }>([
      ...guard,
      env.DB.prepare("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,?,?) " +
        (disabled ? "" : "ON CONFLICT(identifier) DO UPDATE SET app_id=excluded.app_id, updated_at=unixepoch()")).bind(identifier, body.app, actor),
      env.DB.prepare("INSERT INTO nathan_mcp_resources(identifier,app_id,name,full_scope,aliases,created_by,enabled) VALUES (?,?,?,?,?,?,?) " +
        (disabled ? "" : "ON CONFLICT(identifier) DO UPDATE SET app_id=excluded.app_id, name=excluded.name, full_scope=excluded.full_scope, aliases=excluded.aliases, updated_at=unixepoch() ") +
        "RETURNING enabled")
        .bind(identifier, body.app, config.name, config.full, JSON.stringify(config.aliases), actor, disabled ? 0 : 1),
      // Moving a resource to another application ends its connections: they were consented for the old one.
      env.DB.prepare("DELETE FROM nathan_mcp_grants WHERE resource=? AND ? IS NOT NULL AND ?<>?").bind(identifier, mcp?.app_id ?? null, mcp?.app_id ?? null, body.app),
      env.DB.prepare("DELETE FROM nathan_mcp_scopes WHERE resource=?").bind(identifier),
      ...config.scopes.map(s => env.DB.prepare("INSERT INTO nathan_mcp_scopes(resource,scope,label,description,group_key,requires,sensitive,admin_only) VALUES (?,?,?,?,?,?,?,?)")
        .bind(identifier, s.scope, s.label, s.description, s.group, JSON.stringify(s.requires), s.sensitive ? 1 : 0, s.adminOnly ? 1 : 0)),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
        .bind(crypto.randomUUID(), actor, "mcp_resource_register", identifier + " app=" + body.app, disabled ? "succeeded_disabled" : "succeeded")
    ]);

    enabled = results[guard.length + 1].results[0].enabled === 1;
  } catch (error) {
    if (guarded) throw Error("Invalid resource: it changed while this request ran; read it again");
    throw error;
  }

  return { identifier, app: body.app, enabled, name: config.name, full: config.full, aliases: config.aliases, scopes: config.scopes,
    protectedResourceMetadata: { resource: identifier, authorization_servers: [mcpIssuer(env)] } };
}
