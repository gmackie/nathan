import { serveUiAsset } from "../ui/assets.ts";
import { renderGatewayError } from "../ui/pages/gateway/GatewayErrorPage.tsx";
import { parseCookie, makeCookie, safeReturnPath, constantTimeEqual, validateIssuer, isAllowedUnsafeRequest, redirectWithCookies, isText } from "../shared/security.mjs";
import { randomId, seal, unseal, sha256 } from "./crypto";
import { discover, authorizeUrl, exchangeCode, verifyIdToken } from "./oidc";
import type { GatewayEnv } from "./env";
import { handleBackchannelLogout } from "./backchannel";
import { signPrincipal, principalKey, agentSubject, PRINCIPAL_HEADER } from "../shared/principal.mjs";
import { isSubjectId } from "../shared/policy.mjs";
import type { AccessDecision, GrantedRole, McpGrantStatus } from "./env";

const SESSION_COOKIE = "__Host-nathan-session";
const FLOW_COOKIE = "__Host-nathan-flow";
const FLOW_SECONDS = 300;
type Flow = { state: string; nonce: string; verifier: string; returnTo: string; expiresAt: number; logoutSequence: number };
type StoredSession = { subject: string; email: string | null; sessionIdHash: string; expiresAt: number; acr: string | null; authTime: number | null; issuer: string; sid?: string | null };

function origin(env: GatewayEnv) {
  const u = new URL(env.PUBLIC_ORIGIN);
  if (u.protocol !== "https:" || u.pathname !== "/" || u.search || u.hash) throw Error("PUBLIC_ORIGIN must be a bare HTTPS origin");
  validateIssuer(env.NATHAN_ISSUER);
  if (!env.OIDC_CLIENT_ID || !env.OIDC_CLIENT_SECRET || !env.SESSION_ENCRYPTION_KEY) throw Error("Missing gateway secret or OAuth client credentials");
  return u.origin;
}
/** A top-level browser navigation, which gets the Kumo error page rather than plain text. */
function wantsHtml(request?: Request): boolean {
  return !!request && (request.method === "GET" || request.method === "HEAD") && (request.headers.get("Accept") || "").includes("text/html");
}
/** Same-origin "Try again" target that restarts login and comes back to `returnTo`. */
function loginRetry(returnTo = "/"): string {
  return "/__nathan/login?returnTo=" + encodeURIComponent(safeReturnPath(returnTo));
}
/**
 * NATH-40: browser navigations get a Kumo page (src/ui/pages/gateway/), built only from the
 * gateway's own /__nathan/ui/ assets; every other client gets exactly the plain-text body as before.
 * If the page cannot be rendered, the plain-text response is still returned (fail closed, same status).
 */
function errorResponse(status: number, message: string, request?: Request, retry?: string): Response {
  if (wantsHtml(request)) {
    try { return renderGatewayError({ status, message, retry }); } catch { /* plain text below */ }
  }
  return new Response(message, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
  });
}
function secureResponse(response: Response) {
  response.headers.set("Cache-Control", "no-store");
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("Referrer-Policy", "same-origin");
  return response;
}
function cleared(response: Response): Response {
  response.headers.append("Set-Cookie", makeCookie(FLOW_COOKIE, "", { deleteCookie: true }));
  return secureResponse(response);
}
async function beginLogin(url: URL, env: GatewayEnv) {
  const meta = await discover(env);
  // A sequence orders same-second logins against a subject logout from an issuer without toe.
  const logoutSequence = await env.SESSIONS.prepare(
    "SELECT coalesce(max(sequence),0) AS sequence FROM nathan_gateway_logout_receipts"
  ).first<number>("sequence");
  if (logoutSequence === null) throw Error("Gateway logout sequence unavailable");
  const flow: Flow = {
    state: randomId(), nonce: randomId(), verifier: randomId(),
    returnTo: safeReturnPath(url.searchParams.get("returnTo") || "/"),
    expiresAt: Date.now() + FLOW_SECONDS * 1000, logoutSequence
  };
  const loginUrl = await authorizeUrl(env, meta, flow.state, flow.nonce, flow.verifier);
  const response = redirectWithCookies(loginUrl, 302,
    [makeCookie(FLOW_COOKIE, await seal(flow, env.SESSION_ENCRYPTION_KEY), { maxAge: FLOW_SECONDS })]);
  return secureResponse(response);
}
async function completeLogin(url: URL, request: Request, env: GatewayEnv): Promise<Response> {
  const encrypted = parseCookie(request.headers.get("Cookie"), FLOW_COOKIE);
  const flow = encrypted && await unseal<Flow>(encrypted, env.SESSION_ENCRYPTION_KEY);
  // A pre-upgrade flow could have crossed a logout recorded with a JTI alone.
  if (!flow || !Number.isSafeInteger(flow.expiresAt) || flow.expiresAt < Date.now()
      || !Number.isSafeInteger(flow.logoutSequence) || flow.logoutSequence < 0
      || !constantTimeEqual(url.searchParams.get("state") || "", flow.state))
    return cleared(errorResponse(400, "Login state invalid or expired. Please try again.", request, loginRetry()));
  if (url.searchParams.has("error")) return cleared(errorResponse(401, "Identity provider rejected login", request, loginRetry(flow.returnTo)));
  const code = url.searchParams.get("code");
  if (!code || code.length > 4096) return cleared(errorResponse(400, "Missing authorization code", request, loginRetry(flow.returnTo)));
  try {
    const meta = await discover(env);
    const token = await exchangeCode(env, meta, code, flow.verifier);
    const id = await verifyIdToken(env, meta, token.id_token, flow.nonce);
    const handle = randomId();
    const hash = await sha256(handle);
    const requestedTtl = Number(env.SESSION_TTL_SECONDS || "28800");
    if (!Number.isSafeInteger(requestedTtl) || requestedTtl < 300 || requestedTtl > 28800)
      throw new Error("Invalid gateway session lifetime");
    const ttl = requestedTtl;
    const expiresAt = Math.floor(Date.now() / 1000) + ttl;
    const issuedAt = id.iat ?? (flow.expiresAt / 1000 - FLOW_SECONDS);
    if (!Number.isFinite(issuedAt) || issuedAt < 0) throw Error("Invalid ID token issue time");
    // If logout committed first, the guarded write cannot restore access. If this write
    // committed first, the logout transaction sees this row and deletes it.
    const inserted = await env.SESSIONS.prepare(`
      INSERT INTO nathan_gateway_sessions(id_hash,subject,email,issuer,client_id,acr,auth_time,sid,expires_at,issued_at)
      SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 WHERE ?11>unixepoch('subsec')*1000
      AND NOT EXISTS (
        SELECT 1 FROM nathan_gateway_logout_receipts WHERE issuer=?4 AND client_id=?5 AND sid=?8 AND exp>unixepoch()
      )
      AND NOT EXISTS (
        SELECT 1 FROM nathan_gateway_logout_receipts WHERE issuer=?4 AND client_id=?5 AND sid IS NULL
        AND subject=?2 AND exp>unixepoch() AND (event_time>=?10 OR (event_time IS NULL AND sequence>?12))
      )
    `).bind(hash, id.sub, id.email_verified === true && typeof id.email === "string" ? id.email : null, meta.issuer, env.OIDC_CLIENT_ID,
      typeof id.acr === "string" ? id.acr : null, typeof id.auth_time === "number" ? id.auth_time : null, typeof id.sid === "string" ? id.sid : null,
      expiresAt, Math.floor(issuedAt), flow.expiresAt, flow.logoutSequence).run();
    if (inserted.meta.changes !== 1)
      return cleared(errorResponse(401, "This sign-in has ended. Please try again.", request, loginRetry(flow.returnTo)));
    const response = redirectWithCookies(origin(env) + flow.returnTo, 303, [makeCookie(SESSION_COOKIE, handle, { maxAge: ttl })]);
    return cleared(response);
  } catch {
    return cleared(errorResponse(401, "Login validation failed. Please retry or contact your administrator.", request, loginRetry(flow.returnTo)));
  }
}
async function currentSession(request: Request, env: GatewayEnv): Promise<StoredSession | null> {
  const handle = parseCookie(request.headers.get("Cookie"), SESSION_COOKIE);
  if (!handle || !/^[A-Za-z0-9_-]{32,128}$/.test(handle)) return null;
  const hash = await sha256(handle);
  const row = await env.SESSIONS.prepare(
    "SELECT subject, email, id_hash as sessionIdHash, expires_at as expiresAt, acr, auth_time as authTime, issuer FROM nathan_gateway_sessions WHERE id_hash=? AND client_id=? AND issuer=? AND expires_at > unixepoch()"
  ).bind(hash, env.OIDC_CLIENT_ID, env.NATHAN_ISSUER).first<StoredSession>();
  return row ?? null;
}
async function logout(request: Request, env: GatewayEnv): Promise<Response> {
  if (request.headers.get("Origin") !== origin(env)) return errorResponse(403, "Cross-origin logout denied");
  const handle = parseCookie(request.headers.get("Cookie"), SESSION_COOKIE);
  if (handle) await env.SESSIONS.prepare("DELETE FROM nathan_gateway_sessions WHERE id_hash=?").bind(await sha256(handle)).run();
  const response = new Response(null, { status: 204 });
  response.headers.append("Set-Cookie", makeCookie(SESSION_COOKIE, "", { deleteCookie: true }));
  return secureResponse(response);
}
function needsRedirect(req: Request): boolean {
  return req.method === "GET" && (req.headers.get("Accept") || "").includes("text/html");
}
/**
 * NATH-13: effective access for a session, resolved by the identity Worker's evaluator over the
 * NATHAN service binding and reused for at most ACCESS_CACHE_TTL_SECONDS (<= 60) in this isolate,
 * so a revoked grant, blocked user or disabled app takes effect within that window.
 */
const accessCache = new Map<string, { expiresAt: number; decision: AccessDecision }>();
const ACCESS_CACHE_LIMIT = 5000;
function accessTtl(env: GatewayEnv): number {
  const ttl = Number(env.ACCESS_CACHE_TTL_SECONDS ?? "30");
  if (!Number.isSafeInteger(ttl) || ttl < 0 || ttl > 60) throw Error("ACCESS_CACHE_TTL_SECONDS must be 0..60");
  return ttl;
}

async function resolveAccess(env: GatewayEnv, session: Pick<StoredSession, "subject" | "sessionIdHash">): Promise<AccessDecision> {
  if (!env.NATHAN) throw Error("NATHAN service binding missing");
  const ttl = accessTtl(env);
  const key = env.APPLICATION_ID + "|" + session.sessionIdHash;
  const now = Date.now();
  const cached = accessCache.get(key);
  if (cached && cached.expiresAt > now) return cached.decision;
  accessCache.delete(key);
  const result = await env.NATHAN.resolveAccess({ applicationId: env.APPLICATION_ID, subject: session.subject });
  // The binding must be pinned to this gateway's application (props.applicationId); otherwise every
  // answer is a deny. Surface that misconfiguration as 503 rather than a silent 403 for everyone.
  if (result?.reason === "binding_not_pinned" || result?.reason === "application_mismatch")
    throw Error("NATHAN binding is not pinned to APPLICATION_ID");
  const decision: AccessDecision = {
    allowed: result?.allowed === true,
    roles: Array.isArray(result?.roles) ? [...result.roles] : [],
    permissions: Array.isArray(result?.permissions) ? [...result.permissions] : [],
    groups: Array.isArray(result?.groups) ? [...result.groups] : [],
    roleDefinitions: grantedRolesOf(result?.roleDefinitions)
  };
  if (ttl > 0) {
    if (accessCache.size >= ACCESS_CACHE_LIMIT) accessCache.delete(accessCache.keys().next().value as string);
    accessCache.set(key, { expiresAt: now + ttl * 1000, decision });
  }
  return decision;
}

/** A copy of the RPC's role definitions, keeping only well-formed entries; a role listed twice is malformed and dropped. */
function grantedRolesOf(value: GrantedRole[] | undefined): GrantedRole[] {
  if (!Array.isArray(value)) return [];

  const wellFormed = value.flatMap(d => isText(d?.role) && Array.isArray(d.permissions) && d.permissions.every(isText)
    ? [{ role: d.role, permissions: [...d.permissions] }] : []);

  const seen = new Map<string, number>();

  for (const d of value) if (isText(d?.role)) seen.set(d.role, (seen.get(d.role) ?? 0) + 1);

  return wellFormed.filter(d => seen.get(d.role) === 1);
}

type Agent = { clientId: string; scopes: string[] };

/**
 * What an agent may do for the person: only the permissions its consented scopes cover (a token's
 * effective scopes are permission keys of the app), and only the roles whose every permission is
 * among them, so a read-only token never carries a role that implies more.
 */
function agentAccess(access: AccessDecision, agent: Agent) {
  const scoped = new Set(agent.scopes);
  const permissions = access.permissions.filter(p => scoped.has(p));
  const kept = new Set(permissions);

  // A role survives only if its definition is known, non-empty and entirely within the scopes.
  const covered = new Set((access.roleDefinitions ?? [])
    .flatMap(d => d.permissions.length > 0 && d.permissions.every(p => kept.has(p)) ? [d.role] : []));

  const roles = access.roles.filter(role => covered.has(role));

  return { permissions, roles };
}

async function upstream(request: Request, env: GatewayEnv, session: Pick<StoredSession, "subject" | "email" | "sessionIdHash">, agent?: Agent): Promise<Response> {
  // Configuration is checked before any decision, so a misconfigured gateway is a 503 for everyone.
  if (!env.NATHAN_PRINCIPAL_KEY) throw Error("NATHAN_PRINCIPAL_KEY missing");
  principalKey(env.NATHAN_PRINCIPAL_KEY);
  const access = await resolveAccess(env, session);
  if (!access.allowed) return errorResponse(403, "Access denied. Ask an administrator for a role in this application.", request);

  const claims: Parameters<typeof signPrincipal>[0] = {
    sub: session.subject, email: session.email, app: env.APPLICATION_ID, roles: access.roles,
    permissions: access.permissions, groups: access.groups ?? []
  };

  if (agent) {
    const scoped = agentAccess(access, agent);

    claims.roles = scoped.roles;
    claims.permissions = scoped.permissions;
    claims.act = { sub: agentSubject(agent.clientId) };
    claims.client_id = agent.clientId;
    claims.scope = agent.scopes.join(" ");
  }

  const principal = await signPrincipal(claims, { key: env.NATHAN_PRINCIPAL_KEY, issuer: origin(env) });

  return forward(request, env, headers => {
    // Legacy identity headers name the person; an agent request gets only the signed principal,
    // which older verifiers refuse (its own typ), so nothing treats the agent as the person.
    if (!agent) {
      headers.set("X-Nathan-Subject", session.subject);

      if (session.email) headers.set("X-Nathan-Email", session.email);
    }

    headers.set("X-Nathan-Application", env.APPLICATION_ID);
    // The only header upstreams should trust: verify it with the SDK's nathan(request, env).
    headers.set(PRINCIPAL_HEADER, principal);
  });
}

/** Proxies to the private upstream without any caller-supplied Nathan, Access, cookie or bearer header. */
async function forward(request: Request, env: GatewayEnv, add: (headers: Headers) => void = () => {}): Promise<Response> {
  const headers = new Headers(request.headers);
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith("x-nathan-") || key.toLowerCase().startsWith("cf-access-")) headers.delete(key);
  }
  headers.delete("Cookie");
  headers.delete("Authorization");
  add(headers);
  const proxied = new Request(request, { headers });
  // The upstream Worker must have no public routes, workers.dev hostname or preview URL.
  const upstreamResponse=await env.UPSTREAM.fetch(proxied);
  const response=new Response(upstreamResponse.body,upstreamResponse);
  response.headers.set("Cache-Control","private, no-store");
  response.headers.set("Referrer-Policy","same-origin");
  response.headers.set("X-Content-Type-Options","nosniff");
  return response;
}

/**
 * The gateway's MCP resource. When MCP_RESOURCE is set it must be exactly
 * `<PUBLIC_ORIGIN>/mcp`; then `/mcp` takes only a Nathan bearer access token for that audience
 * (verified by the identity Worker over the pinned NATHAN binding: signature, audience, live grant
 * and scopes), never the browser session cookie. The upstream gets the person's principal plus
 * `act`/`client_id`/`scope` naming the agent. The gateway answers the two RFC 9728 metadata
 * documents itself (GET/HEAD) and refuses other spellings of its paths (reservedPath).
 */
const MCP_PATH = "/mcp";
const METADATA_PREFIX = "/.well-known/oauth-protected-resource";
const MCP_METADATA = new Set(["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource" + MCP_PATH]);
const BEARER = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;
const OAUTH_CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SCOPE_TOKEN = /^[a-z][a-z0-9_.:-]{0,127}$/;

function mcpResource(env: GatewayEnv, expected: string): string | null {
  if (!env.MCP_RESOURCE) return null;

  if (env.MCP_RESOURCE !== expected + MCP_PATH) throw Error("MCP_RESOURCE must be exactly PUBLIC_ORIGIN/mcp");

  // A grant carries no authentication assurance, so bearer access could never pass: refuse the setup.
  if (env.REQUIRE_AAL2 === "true") throw Error("MCP_RESOURCE cannot be combined with REQUIRE_AAL2");

  // The scopes are also the ceiling on what an agent may carry, so the resource needs them.
  if (mcpScopes(env).length === 0) throw Error("MCP_RESOURCE needs MCP_SCOPES");

  return env.MCP_RESOURCE;
}

/** Longer paths are refused before any normalising: no route needs one, and it bounds the work below. */
const MAX_PATH_LENGTH = 4096;

/** Drops trailing characters in `chars` with a loop (an anchored greedy regex would backtrack). */
function trimTrailing(text: string, chars: string): string {
  let end = text.length;

  while (end > 0 && chars.includes(text[end - 1])) end--;

  return text.slice(0, end);
}

/** How many decoding rounds a path gets; a path still changing after them is refused when ambiguous. */
const DECODE_ROUNDS = 4;

/** One decoding round: the decoded text, and the route a router would resolve it to. */
type DecodeRound = { text: string; route: string; invalid: boolean };

const UTF8 = new TextEncoder();

/**
 * One decoding round of what a lenient router could take `pathname` for: each %XX decoded on its
 * own as a UTF-8 byte and each IIS-style %uXXXX as a code point, NFKC-normalised and lowercased,
 * with Unicode whitespace, control and format characters and default-ignorable code points
 * removed (`text`, and `invalid` when the bytes are not valid UTF-8); then `\` read as `/`, `;` parameters
 * dropped, slashes collapsed, dot segments resolved and trailing dots and slashes dropped
 * (`route`). A decoded `?` or `#` is escaped again before resolving, so it cannot cut the route
 * short. Every step is linear in the path length.
 */
function decodeRound(pathname: string): DecodeRound {
  const bytes: number[] = [];
  let surrogate = false;

  for (let i = 0; i < pathname.length; i++) {
    const hex = pathname[i] === "%" ? pathname.slice(i + 1, i + 3) : "";
    const wide = pathname[i] === "%" ? pathname.slice(i + 1, i + 6) : "";

    if (/^u[0-9a-f]{4}$/i.test(wide)) {
      const unit = parseInt(wide.slice(1), 16);

      // A UTF-16 surrogate (paired or not) is refused like invalid UTF-8: decoders that pair them
      // (IIS, unescape) could produce astral look-alikes such as U+1D426, which NFKC maps to "m".
      if (unit >= 0xd800 && unit <= 0xdfff) surrogate = true;

      bytes.push(...UTF8.encode(String.fromCharCode(unit)));
      i += 5;
    } else if (/^[0-9a-f]{2}$/i.test(hex)) {
      bytes.push(parseInt(hex, 16));
      i += 2;
    } else bytes.push(pathname.charCodeAt(i) & 0xff);
  }

  const raw = Uint8Array.from(bytes);
  let decoded = "";
  let invalid = surrogate;

  // Invalid UTF-8 (overlong forms included) is flagged: no browser sends it, and a legacy decoder
  // could turn it into ASCII letters.
  try { decoded = new TextDecoder("utf-8", { fatal: true }).decode(raw); } catch {
    decoded = new TextDecoder("utf-8").decode(raw);
    invalid = true;
  }

  const text = decoded.normalize("NFKC").toLowerCase()
    .replace(/[\p{White_Space}\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, "");

  // Slashes collapse before resolving, so "//mcp" is never read as a host.
  const flat = text.replaceAll("\\", "/").replace(/;[^/]*/g, "").replace(/\/+/g, "/")
    .replaceAll("?", "%3F").replaceAll("#", "%23");

  const resolved = new URL(flat.startsWith("/") ? flat : "/" + flat, "https://gateway.invalid").pathname;

  return { text, route: trimTrailing(resolved.replace(/\/+/g, "/"), "./"), invalid };
}

/**
 * An escape that is malformed (IIS-style %uXXXX included), or encodes %, /, \, ., ?, #, a control
 * character (%00-%1F, %7F) or a non-ASCII byte: a way to spell a route past a normaliser.
 */
function ambiguousEscape(pathname: string): boolean {
  return /%(?![0-9a-f]{2})/i.test(pathname) || /%([01][0-9a-f]|7f|2f|5c|2e|25|23|3f|[89a-f][0-9a-f])/i.test(pathname);
}

/**
 * Whether the gateway refuses `pathname` (404) because it owns the MCP resource. Exact /mcp and
 * the exact metadata paths are its own routes. Refused: any path that decodes (in up to
 * DECODE_ROUNDS rounds, as a router that decodes repeatedly would) to /mcp, anything under /mcp/
 * or the metadata prefix; and any path with an ambiguous escape whose decoded text mentions
 * "mcp" or "well-known" anywhere (traversal and truncation however they are built), or that
 * is still changing after the last round; and any path whose escapes decode to invalid UTF-8. Ambiguous escapes in
 * other paths are left to the session.
 */
function reservedPath(pathname: string): boolean {
  if (pathname === MCP_PATH || MCP_METADATA.has(pathname)) return false;

  const rounds: DecodeRound[] = [];
  let current = pathname;
  let settled = false;

  for (let i = 0; i < DECODE_ROUNDS && !settled; i++) {
    const round = decodeRound(current);

    rounds.push(round);
    settled = round.route === current;
    current = round.route;
  }

  // "/mcp.<ext>" too: suffix-pattern routers (Spring, Rails "(.:format)") map it to /mcp.
  const owned = (route: string) => route === MCP_PATH || route.startsWith(MCP_PATH + "/") || /^\/mcp\.[^/]*$/.test(route)
    || route.startsWith(METADATA_PREFIX);

  if (rounds.some(r => owned(r.route) || r.invalid)) return true;

  if (!ambiguousEscape(pathname)) return false;

  return !settled || rounds.some(r => r.text.includes("mcp") || r.text.includes("well-known"));
}

type ResourceMetadata = { resource: string; authorization_servers: string[]; bearer_methods_supported: string[]; scopes_supported?: string[] };

/**
 * The RFC 9728 protected-resource metadata, built by the gateway from its own configuration, so
 * no unauthenticated request ever reaches the upstream. The authorization server is the
 * configured issuer's MCP OAuth server; `scopes_supported` comes from MCP_SCOPES when set.
 */
function resourceMetadata(env: GatewayEnv, resource: string, request: Request): Response {
  const scopes = mcpScopes(env);

  const document: ResourceMetadata = {
    resource, authorization_servers: [new URL(env.NATHAN_ISSUER).origin + "/mcp-oauth"], bearer_methods_supported: ["header"]
  };

  if (scopes.length > 0) document.scopes_supported = scopes;

  return new Response(request.method === "HEAD" ? null : JSON.stringify(document), {
    status: 200,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
  });
}

/** MCP_SCOPES: space-separated scope names advertised in the metadata; a malformed value is a configuration error. */
function mcpScopes(env: GatewayEnv): string[] {
  const scopes = (env.MCP_SCOPES ?? "").split(" ").filter(Boolean);

  if (scopes.length > 64 || !scopes.every(s => SCOPE_TOKEN.test(s))) throw Error("MCP_SCOPES must be space-separated scope names");

  return [...new Set(scopes)];
}

/** RFC 6750 §3.1: the token is valid but carries none of the scopes this resource accepts. */
function insufficientScope(expected: string, scopes: string[]): Response {
  return new Response(JSON.stringify({ error: "insufficient_scope" }), {
    status: 403,
    headers: {
      "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      "WWW-Authenticate": 'Bearer error="insufficient_scope", scope="' + scopes.join(" ") + '", ' +
        'resource_metadata="' + expected + "/.well-known/oauth-protected-resource" + MCP_PATH + '"'
    }
  });
}

function bearerChallenge(expected: string, error?: string): Response {
  return new Response(JSON.stringify({ error: error ?? "unauthorized" }), {
    status: 401,
    headers: {
      "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      "WWW-Authenticate": "Bearer " + (error ? 'error="' + error + '", ' : "") +
        'resource_metadata="' + expected + "/.well-known/oauth-protected-resource" + MCP_PATH + '"'
    }
  });
}

async function mcpRequest(request: Request, env: GatewayEnv, expected: string, resource: string): Promise<Response> {
  // A browser page on another origin never reaches the MCP endpoint (DNS rebinding, MCP 2025-11-25).
  const requestOrigin = request.headers.get("Origin");

  if (requestOrigin !== null && requestOrigin !== expected) return errorResponse(403, "Cross-origin MCP request denied");

  const token = (request.headers.get("Authorization") || "").match(BEARER)?.[1];

  // No cookie fallback: a session cookie alone is a 401, whatever it holds.
  if (!token || token.length > 16000) return bearerChallenge(expected);

  if (!env.NATHAN?.mcpGrant) throw Error("NATHAN binding cannot check MCP grants");

  const status: McpGrantStatus = await env.NATHAN.mcpGrant({ token, resource });
  const scopes = Array.isArray(status?.scopes) ? status.scopes.filter(s => isText(s) && SCOPE_TOKEN.test(s)) : [];
  const subject = isSubjectId(status?.sub) ? String(status.sub) : null;
  const clientId = isText(status?.clientId) && OAUTH_CLIENT_ID.test(status.clientId) ? status.clientId : null;

  if (status?.active !== true || status.resource !== resource || !subject || !clientId || scopes.length === 0)
    return bearerChallenge(expected, "invalid_token");

  // The gateway does not filter tools/list or tools/call yet: unless the answer says the catalog is
  // not enforced, it fails closed.
  if (status.tools?.enforced !== false) return errorResponse(503, "Tool catalog enforcement is not available through the gateway");

  // MCP_SCOPES is also a ceiling: a scope the gateway does not advertise never reaches the upstream.
  const ceiling = new Set(mcpScopes(env));
  const allowed = scopes.filter(s => ceiling.has(s));

  if (allowed.length === 0) return insufficientScope(expected, [...ceiling]);

  // Access is cached per subject on the MCP path: the grant check above runs on every request.
  return upstream(request, env, { subject, email: null, sessionIdHash: "mcp:" + subject },
    { clientId, scopes: [...new Set(allowed)].sort() });
}

export default {
  async fetch(request: Request, env: GatewayEnv): Promise<Response> {
    try {
      const expected = origin(env);
      const url = new URL(request.url);
      if (url.origin !== expected) return errorResponse(421, "Misdirected request");
      if (url.pathname === "/__nathan/health") return Response.json({ ok: true });
      // NATH-32: the gateway's own Kumo pages load their hashed assets from here, never the upstream.
      const uiAsset = serveUiAsset(request);
      if (uiAsset) return uiAsset;
      if (url.pathname === "/__nathan/login" && request.method === "GET") return await beginLogin(url, env);
      if (url.pathname === "/__nathan/callback" && request.method === "GET") return completeLogin(url, request, env);
      if (url.pathname === "/__nathan/logout" && request.method === "POST") return logout(request, env);
      if (url.pathname === "/__nathan/backchannel" && request.method === "POST") return handleBackchannelLogout(request, env);
      if (url.pathname.startsWith("/__nathan/")) return errorResponse(404, "Not found", request);

      const resource = mcpResource(env, expected);

      if (resource && url.pathname.length > MAX_PATH_LENGTH) return errorResponse(414, "URI too long", request);

      if (resource && reservedPath(url.pathname)) return errorResponse(404, "Not found", request);

      if (resource && MCP_METADATA.has(url.pathname)) {
        if (request.method !== "GET" && request.method !== "HEAD") {
          const refused = errorResponse(405, "Method not allowed");

          refused.headers.set("Allow", "GET, HEAD");

          return refused;
        }

        return resourceMetadata(env, resource, request);
      }

      if (resource && url.pathname === MCP_PATH) return await mcpRequest(request, env, expected, resource);
      if (!isAllowedUnsafeRequest(request.method,request.headers.get("Origin"),expected,request.headers.get("Sec-Fetch-Site")))
        return errorResponse(403, "Cross-origin state-changing request denied");
      const session = await currentSession(request, env);
      if (!session) {
        if (needsRedirect(request)) return Response.redirect(expected + "/__nathan/login?returnTo=" + encodeURIComponent(url.pathname + url.search), 302);
        return errorResponse(401, "Authentication required");
      }
      if (env.REQUIRE_AAL2 === "true" && !(env.ACCEPTED_ACRS || "").split(",").includes(session.acr || "")) {
        return errorResponse(403, "Insufficient authentication assurance", request, loginRetry(url.pathname + url.search));
      }
      // Awaited so that any failure (RPC, signing, upstream) fails closed with the 503 below.
      return await upstream(request, env, session);
    } catch {
      const { pathname, search } = new URL(request.url);
      return errorResponse(503, "Access verification temporarily unavailable", request,
        pathname.startsWith("/__nathan/") ? undefined : pathname + search);
    }
  },
  async scheduled(_event: ScheduledEvent, env: GatewayEnv): Promise<void> {
    await env.SESSIONS.batch([
      env.SESSIONS.prepare("DELETE FROM nathan_gateway_sessions WHERE expires_at <= unixepoch()"),
      env.SESSIONS.prepare("DELETE FROM nathan_gateway_logout_jti WHERE exp <= unixepoch()"),
      env.SESSIONS.prepare("DELETE FROM nathan_gateway_logout_receipts WHERE exp <= unixepoch()")
    ]);
  }
};
