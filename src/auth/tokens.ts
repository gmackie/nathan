/**
 * NATH-15: Gatekeeper-ready access tokens.
 *
 * Better Auth 1.7.14 issues RFC 9068 JWT access tokens (`typ: at+jwt`, iss, sub, aud, exp, iat, jti,
 * client_id, azp, scope, sid) whenever the request names a configured RFC 8707 resource. Nathan
 * adds, through the supported oauth-provider `extensions[].claims.accessToken` hook:
 *   - `principal_kind` (user / machine / agent), on every JWT access token;
 *   - `roles`, an optional hint from NATH-13's evaluator for the app bound to the token's audience;
 *   - `nathan_amr` from verified email, App Review code or passkey sign-in. Only passkeys add `nathan_acr` and `nathan_auth_time`.
 * Better Auth strips the reserved names `acr`, `amr` and `auth_time` from every claim source, so
 * Nathan cannot and does not emit them on access tokens. See docs/gatekeeper.md.
 *
 * Identity Studio operations here (POST /studio/api/tokens) are admin-only (checked by the caller),
 * same-origin, size-limited and audited.
 */
import { isText, isBoolean } from "../shared/security.mjs";
import { mayUseAdminSurface, type AuthEnv } from "./env";
import { APIError } from "better-auth/api";
import { APPROVAL_SCOPE, approvalScopes, GMACKO_CLIENT_ID, gmackoClientReady, mobileAudience } from "./agents/mobile-client";
import type { SchemaClient } from "@better-auth/oauth-provider";
import { recordAppRefreshSession } from "./app-rp-session";
import { audit } from "./admin-service";
import { planBatch } from "./agents/commit.ts";
import type { JsonObject } from "./agents/json";
import { APP_API_SCOPES, boundApp, boundUserClaim } from "./app-claims";
import { removalStatements } from "./client-lifecycle";
import { resolveAccess } from "./rbac";
import { adminOnlyMcpResource, legacyMcpResource, roleMcpEnabled } from "./mcp-endpoints";
import { principalKind, evidenceClaims, rolesClaim, audienceApp, validateAudience, liveSession, userBanned, apiScopeAllowed,
  MAX_ACCESS_TOKEN_SECONDS, API_SCOPE, AUDIENCE_SCOPES } from "../shared/token-claims.mjs";

export { MAX_ACCESS_TOKEN_SECONDS, API_SCOPE, AUDIENCE_SCOPES };

const CLIENT_ID = /^[A-Za-z0-9._-]{1,200}$/;
const APP_ID = /^[a-z][a-z0-9-]{0,62}$/;

type ClaimInput = {
  user?: { id?: unknown } | null;
  client: Pick<SchemaClient, "clientId" | "subjectType" | "redirectUris" | "enableEndSession" | "backchannelLogoutUri">;
  sessionId?: string | null;
  scopes?: string[];
  grantType?: string;
  resources?: string[];
};

/** An OAuth token-endpoint error (RFC 6749 §5.2) that Better Auth returns as a 400 JSON body. */
const MAX_TOKEN_RESOURCES = 16;
const tokenError = (error: "invalid_grant" | "invalid_scope" | "invalid_target", description: string) =>
  new APIError("BAD_REQUEST", { error, error_description: description });

/**
 * Claims Nathan adds to every JWT access token, and the checks Better Auth does not make before it
 * issues one. Errors propagate, so a D1 failure fails the token request rather than issuing a token
 * without its principal kind. The checks run before Better Auth rotates a refresh token, so a
 * refused refresh leaves the grant as it was.
 *
 * For a grant that carries a user (authorization code, or refresh from one):
 *   - a banned user gets no token (`invalid_grant`), whatever the client;
 *   - API_SCOPE needs an administrator-marked agent client (`invalid_scope`);
 *   - a `user` token for a registered audience needs the grant's Better Auth session to be live:
 *     present, the same user's and unexpired (`invalid_grant`). Signing out, revoking the session
 *     and banning the user (which deletes the sessions) all end such grants. Nathan refuses rather
 *     than downgrading the kind. Agent clients keep offline (refresh) access without a live session;
 *     their tokens say `agent` and carry no session evidence.
 */
export async function accessTokenClaims(env: AuthEnv, input: ClaimInput): Promise<Record<string, unknown>> {
  const userId = typeof input.user?.id === "string" ? input.user.id : null;
  // Every distinct resource Better Auth will put in `aud` is checked. Better Auth neither dedupes
  // nor caps the list, so truncating it would let padding hide a registered audience from the
  // live-session check and the roles rule; too many distinct resources are refused instead.
  const resources = Array.isArray(input.resources) ? [...new Set(input.resources.filter(r => typeof r === "string"))] : [];
  if (resources.length > MAX_TOKEN_RESOURCES)
    throw tokenError("invalid_target", "At most " + MAX_TOKEN_RESOURCES + " distinct resources per token");
  const sessionId = typeof input.sessionId === "string" && input.sessionId ? input.sessionId : null;
  const statements = [env.DB.prepare("SELECT principal_kind FROM nathan_client_principals WHERE client_id=? LIMIT 1").bind(input.client.clientId)];
  if (userId) {
    statements.push(env.DB.prepare('SELECT "banned" AS banned, "banExpires" AS banExpires FROM "user" WHERE "id"=? LIMIT 1').bind(userId));
    statements.push(resources.length
      ? env.DB.prepare("SELECT identifier, app_id FROM nathan_token_audiences WHERE identifier IN (" + resources.map(() => "?").join(",") + ")").bind(...resources)
      : env.DB.prepare("SELECT identifier, app_id FROM nathan_token_audiences WHERE 0"));
    // The grant's session, and authentication evidence that counts only while that session exists.
    statements.push(env.DB.prepare('SELECT s."id" AS id, s."userId" AS userId, s."expiresAt" AS expiresAt, a.session_id, a.user_id, a.method, a.verified_at, e.session_id AS email_session_id, e.method AS email_method, e.review_client_id, ' +
      '(SELECT 1 FROM nathan_review_logins r JOIN "user" ru ON ru."id"=s."userId" AND ru.email=r.email WHERE r.client_id=e.review_client_id AND r.revoked_at IS NULL AND r.expires_at>unixepoch() AND r.code_hash=e.review_code_hash) AS review_active ' +
      'FROM "session" s LEFT JOIN nathan_admin_assurance a ON a.session_id=s."id" AND a.user_id=s."userId" LEFT JOIN nathan_email_otp_sessions e ON e.session_id=s."id" AND e.user_id=s."userId" AND e.hosted=1 WHERE s."id"=? LIMIT 1').bind(sessionId ?? ""));
  }
  const [kindRows, userRows, audiences, sessionRows] = (await env.DB.batch(statements)).map(r => (r.results ?? []) as any[]);
  const clientKind = kindRows[0]?.principal_kind;
  const kind = principalKind({ hasUser: userId !== null, clientKind });
  const claims: Record<string, unknown> = { principal_kind: kind };

  const mobile = input.client.clientId === GMACKO_CLIENT_ID || input.scopes?.includes(APPROVAL_SCOPE) ||
    resources.some(resource => resource.endsWith("/agents/mobile") && resource === mobileAudience(env));

  if (mobile && (input.client.clientId !== GMACKO_CLIENT_ID || input.grantType !== "authorization_code" ||
      !userId || !sessionId || kind !== "user" || !approvalScopes(input.scopes) ||
      resources.length !== 1 || resources[0] !== mobileAudience(env) || !await gmackoClientReady(env)))
    throw tokenError("invalid_grant", "Invalid mobile approval grant");

  if (!userId) return claims;

  if (input.scopes?.some(scope => APP_API_SCOPES.includes(scope)))
    throw tokenError("invalid_scope", "Application API scopes require client credentials");
  // Opaque-token introspection invokes this hook without the grant session. UserInfo's
  // own extension receives the verified token's sid and checks the binding there.

  if (input.grantType) await boundUserClaim(env, input.client.clientId, userId, sessionId ?? undefined);
  const now = Date.now();
  if (userBanned(userRows[0], now)) throw tokenError("invalid_grant", "The user is banned");
  if (!apiScopeAllowed({ hasUser: true, clientKind, scopes: input.scopes }))
    throw tokenError("invalid_scope", API_SCOPE + " is only for client credentials and agent clients");
  const session = liveSession(sessionRows[0], { userId, sessionId: sessionId ?? undefined, now }) ? sessionRows[0] : null;
  // A grant from an App Review code session is for its one native client, and only while that
  // review login is unrevoked, unexpired and still has the code that created the session. Authorization-code and refresh grants both stop here.
  const reviewRow = sessionRows[0];

  if (mobile && (!session || reviewRow?.email_method === "review_code"))
    throw tokenError("invalid_grant", "A live sign-in session is required for mobile approvals");

  if (reviewRow?.email_method === "review_code" && reviewRow.email_session_id === sessionId &&
      (reviewRow.review_client_id !== input.client.clientId || reviewRow.review_active !== 1))
    throw tokenError("invalid_grant", "This App Review sign-in is not valid for this application");
  if (kind === "user" && audiences.length > 0 && !session)
    throw tokenError("invalid_grant", "The sign-in session for this grant has ended");

  const appId = audienceApp(audiences, resources);
  const customerIssuer = env.NATHAN_APP_ORIGIN === env.NATHAN_ISSUER;
  if (customerIssuer && (!appId || appId !== env.NATHAN_APP_ID))
    throw tokenError("invalid_target", "The resource does not belong to the application");
  if (appId) {
    const decision = await resolveAccess(env, appId, userId);
    if (customerIssuer && !decision.allowed)
      throw tokenError("invalid_grant", "The account cannot use the application");
    const roles = rolesClaim(decision);
    if (roles) claims.roles = roles;
  }
  if (session && sessionId) Object.assign(claims, evidenceClaims(session, { userId, sessionId }));
  if (customerIssuer && input.grantType === "refresh_token" && input.scopes?.includes("openid"))
    await recordAppRefreshSession(env, userId, input.client, sessionId, kind === "agent");
  return claims;
}

/**
 * Better Auth `hooks.before` check on /oauth2/authorize: a client that is not an
 * administrator-marked agent may not ask a user to delegate API_SCOPE. An omitted `scope` counts
 * as asking for it when the client's default scopes include it (Better Auth then grants the
 * client's scopes, or every provider scope). Refused requests get a 400 `invalid_scope` and no code.
 */
export async function guardAuthorizationScopes(env: AuthEnv, ctx: any, providerScopes: readonly string[]): Promise<void> {
  if (ctx?.path !== "/oauth2/authorize") return;
  const source = ctx.method === "POST" ? ctx.body : ctx.query;
  const clientId = source?.client_id;
  if (typeof clientId !== "string" || !clientId) return; // Better Auth refuses the request itself.
  const scope = source.scope;
  const requested = typeof scope === "string" ? scope.split(" ").filter(Boolean) : null;
  if (requested && !requested.includes(API_SCOPE)) return;
  const row = await env.DB.prepare('SELECT c."scopes" AS scopes, p.principal_kind AS kind FROM "oauthClient" c ' +
    'LEFT JOIN nathan_client_principals p ON p.client_id=c."clientId" WHERE c."clientId"=? LIMIT 1').bind(clientId).first<any>();
  if (!row || row.kind === "agent") return;
  if (!requested) {
    let defaults: unknown = null;
    try { defaults = row.scopes ? JSON.parse(row.scopes) : null; } catch { defaults = null; }
    const effective = Array.isArray(defaults) ? defaults : providerScopes;
    if (!effective.includes(API_SCOPE)) return;
  }
  throw new APIError("BAD_REQUEST", { error: "invalid_scope",
    error_description: (requested ? "" : "Name the scopes you need: the default includes " + API_SCOPE + ". ") +
      API_SCOPE + " is only for client credentials and administrator-marked agent clients" });
}

/** Nathan's admin MCP scopes (resource `<issuer>/mcp`). */
export const ADMIN_MCP_SCOPES: readonly string[] = ["nathan:read", "nathan:admin"];

function scopeList(value: unknown): string[] | null {
  return typeof value === "string" ? value.split(" ").filter(Boolean) : null;
}

/**
 * Better Auth `hooks.before` check for shared-issuer Access mode (NATHAN_ADMIN_ORIGIN set). Studio is
 * refused on the public issuer, so its admin MCP must be too: without management ingress's verified
 * email marker, no authorization, consent, consent update or token request may ask for the admin MCP
 * scopes or name the admin MCP resource. An omitted `scope` on /oauth2/authorize counts as asking for
 * the client's default scopes (or every provider scope). Without NATHAN_ADMIN_ORIGIN this is a no-op.
 */
export async function guardAdminMcpAuthorization(env: AuthEnv, ctx: any, providerScopes: readonly string[]): Promise<void> {
  if (mayUseAdminSurface(env)) return;
  const path = ctx?.path;
  if (!["/oauth2/authorize", "/oauth2/consent", "/oauth2/continue", "/oauth2/update-consent", "/oauth2/token"].includes(path)) return;
  const source = (ctx.method === "POST" ? ctx.body : ctx.query) ?? {};
  const resources = [source.resource].flat().filter(isText);
  let requested = scopeList(source.scope);
  if (path === "/oauth2/update-consent") {
    const scopes = source.update?.scopes;
    requested = Array.isArray(scopes) ? scopes.filter((value: unknown) => typeof value === "string") : null;
  }
  if (!requested && typeof source.oauth_query === "string") {
    const query = new URLSearchParams(source.oauth_query);
    requested = scopeList(query.get("scope"));
    resources.push(...query.getAll("resource"));
  }
  if (!requested && path === "/oauth2/authorize") {
    const clientId = source.client_id;
    if (typeof clientId !== "string" || !clientId) return; // Better Auth refuses the request itself.
    const row = await env.DB.prepare('SELECT "scopes" AS scopes FROM "oauthClient" WHERE "clientId"=? LIMIT 1').bind(clientId).first<any>();
    if (!row) return;
    let defaults: unknown = null;
    try { defaults = row.scopes ? JSON.parse(row.scopes) : null; } catch { defaults = null; }
    requested = Array.isArray(defaults) ? defaults : [...providerScopes];
  }
  // A refresh grant with no scope or resource reissues the refresh token's stored scopes and
  // resources, so check those too. Any token request carrying a refresh token is checked, whatever
  // its grant_type says (hooks see the raw body; see guardRefreshReplay). Fails closed: an admin MCP
  // refresh token is refused even when the request narrows its scopes.
  if (path === "/oauth2/token" && source.refresh_token !== undefined) {
    const token = source.refresh_token;
    if (typeof token === "string" && token && token.length <= 4096) {
      const row = await env.DB.prepare('SELECT "scopes","resources" FROM "oauthRefreshToken" WHERE "token"=? LIMIT 1')
        .bind(await storedRefreshToken(token)).first<{ scopes: string | null; resources: string | null }>();
      if (row) {
        requested = [...(requested ?? []), ...(storedList(row.scopes) ?? [])];
        resources.push(...(storedList(row.resources) ?? []));
      }
    }
  }

  const restrictedResource = resources.includes(adminOnlyMcpResource(env)) ||
    (!roleMcpEnabled(env) && resources.includes(legacyMcpResource(env)));

  if (!(requested ?? []).some(scope => ADMIN_MCP_SCOPES.includes(scope)) && !restrictedResource) return;
  throw new APIError("BAD_REQUEST", { error: "invalid_scope",
    error_description: "Nathan's admin MCP is disabled on a shared issuer with Cloudflare Access" });
}

/** Better Auth stores string lists as JSON arrays; tolerate a space-separated value too. */
function storedList(value: unknown): string[] | undefined {
  if (typeof value !== "string" || !value) return undefined;
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed)) return parsed.filter((v): v is string => typeof v === "string");
  } catch { /* not JSON */ }
  return value.split(" ").filter(Boolean);
}
/**
 * A refresh token as Better Auth stores it (storeTokens "hashed", no prefix or formatter): the
 * unpadded base64url SHA-256 digest.
 */
async function storedRefreshToken(token: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  return btoa(String.fromCharCode(...digest)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
/** A D1 date column as epoch milliseconds (ISO string, epoch number or numeric string); NaN when unreadable. */
function storedTime(value: unknown): number {
  if (typeof value === "number") return value;
  if (typeof value !== "string") return NaN;
  return /^\d+$/.test(value) ? Number(value) : Date.parse(value);
}

/**
 * NATH-56: Better Auth `hooks.before` check on /oauth2/token for a refresh-rotation replay.
 *
 * With `refreshTokenReuseInterval`, Better Auth 1.7.14 answers a rotated refresh token presented
 * again within the interval with the rotation's cached, encrypted response: the same access token
 * and the same next refresh token (expires_in recomputed), provided the request matches the
 * original (effective scopes, resources, DPoP key). Otherwise, inside the interval, it answers
 * invalid_grant without revoking anything; after it, it revokes the client's refresh family. That
 * replay returns before createUserTokens, so accessTokenClaims never runs for it. This check runs the
 * same policy first: a replay after a ban, a sign-out (for user tokens) or lost app access is refused
 * like a refresh would be. Session revocation also clears every cached replay (session-revocation.ts).
 */
export async function guardRefreshReplay(env: AuthEnv, ctx: any): Promise<void> {
  // Hooks see the raw form body; Better Auth trims grant_type only later, in the endpoint's schema.
  // So any token request carrying a refresh token is checked, whatever its grant_type says.
  if (ctx?.path !== "/oauth2/token" || ctx.body?.refresh_token === undefined) return;
  const token = ctx.body.refresh_token;
  if (typeof token !== "string" || !token || token.length > 4096) return;
  // Matches Better Auth's lookup for storeTokens "hashed" with no refresh-token prefix or formatter;
  // configuring either would stop this guard matching (the replay-after-ban test catches that).
  const stored = await storedRefreshToken(token);
  const row = await env.DB.prepare('SELECT "clientId","userId","sessionId","resources","scopes","rotationReplayExpiresAt" FROM "oauthRefreshToken" ' +
    'WHERE "token"=? AND (("revoked" IS NOT NULL AND "rotatedAt" IS NOT NULL AND "rotationReplayExpiresAt" IS NOT NULL) ' +
    "OR EXISTS(SELECT 1 FROM nathan_client_apps b WHERE b.client_id=oauthRefreshToken.clientId AND b.kind='oidc')) LIMIT 1")
    .bind(stored).first<{ clientId: string; userId: string; sessionId: string | null; resources: string | null; scopes: string; rotationReplayExpiresAt: unknown }>();
  if (!row) return;

  if (await boundApp(env, row.clientId, "oidc")) {
    await boundUserClaim(env, row.clientId, row.userId, row.sessionId ?? undefined);
    // Cached replay would return the previous ID token's workspace roles and passkey state.

    if (row.rotationReplayExpiresAt !== null && !(storedTime(row.rotationReplayExpiresAt) < Date.now()))
      throw tokenError("invalid_grant", "Start a new sign-in for this application");
  }
  // Past the interval Better Auth revokes the family itself; an unreadable time is checked as a replay.
  if (storedTime(row.rotationReplayExpiresAt) < Date.now()) return;
  const requested = ctx.body.resource;
  const resources = typeof requested === "string" ? [requested]
    : Array.isArray(requested) && requested.length ? requested.filter((r: unknown): r is string => typeof r === "string")
    : storedList(row.resources);
  await accessTokenClaims(env, {
    user: { id: row.userId }, client: { clientId: row.clientId } as ClaimInput["client"], sessionId: row.sessionId,
    scopes: storedList(row.scopes), resources, grantType: "refresh_token_replay"
  });
}

/**
 * NATH-71 (fleet refresh policy, NATH-56): an OIDC grant ends 90 days after consent, however often it
 * refreshes. Better Auth 1.7.14 has no option for that: every rotation restarts the 30-day refresh
 * lifetime, so a client that refreshes at least monthly would keep its grant forever. Nathan's MCP
 * grants already stop at MCP_GRANT_MAX_SECONDS; this is the same cap for oauthProvider.
 */
export const OIDC_GRANT_MAX_SECONDS = 90 * 24 * 3600;

/**
 * NATH-71: Better Auth `hooks.before` check on /oauth2/token that enforces OIDC_GRANT_MAX_SECONDS.
 *
 * A grant is the chain of refresh tokens that one authorization code started. Each rotation copies
 * `authorizationCodeId` to the new row, and a rotated row is only marked revoked, never deleted, so
 * the chain's earliest row is when the code was exchanged, which is when consent took effect.
 * `authTime` is not used: it is when the browser session signed in, which can be long before consent.
 *
 * It runs before guardRefreshReplay and Better Auth's reuse grace, and it matches rotated tokens too,
 * so a replay inside the 60-second window can't carry a grant past 90 days. Past the cap it deletes
 * the chain's access and refresh tokens and answers invalid_grant, as for any other dead refresh
 * token, so the client sends the user through sign-in again. A token it can't find is left to Better
 * Auth to refuse.
 */
export async function guardRefreshGrantAge(env: AuthEnv, ctx: any): Promise<void> {
  // As in guardRefreshReplay: hooks see the raw body, so any request carrying a refresh token is checked.
  if (ctx?.path !== "/oauth2/token" || ctx.body?.refresh_token === undefined) return;
  const token = ctx.body.refresh_token;
  if (typeof token !== "string" || !token || token.length > 4096) return;
  const presented = await env.DB.prepare('SELECT "clientId","userId","authorizationCodeId","createdAt" FROM "oauthRefreshToken" WHERE "token"=? LIMIT 1')
    .bind(await storedRefreshToken(token))
    .first<{ clientId: string; userId: string; authorizationCodeId: string | null; createdAt: unknown }>();
  if (!presented) return;
  // Every grant Nathan's provider issues comes from an authorization code. A row without one is taken
  // to belong to the client's whole family for this user, as Better Auth does when it detects reuse.
  const [chain, ...params] = presented.authorizationCodeId
    ? ['"authorizationCodeId"=?', presented.authorizationCodeId]
    : ['"authorizationCodeId" IS NULL AND "clientId"=? AND "userId"=?', presented.clientId, presented.userId];
  const rows = (await env.DB.prepare('SELECT "createdAt" FROM "oauthRefreshToken" WHERE ' + chain).bind(...params).all<{ createdAt: unknown }>()).results ?? [];
  // Dates may be ISO strings or epoch numbers, so the earliest is found here rather than by ORDER BY.
  // An unreadable date counts as the start of time: past the cap, never inside it.
  const startedAt = Math.min(...[presented, ...rows].map(row => storedTime(row.createdAt)).map(t => Number.isNaN(t) ? 0 : t));
  if (Date.now() < startedAt + OIDC_GRANT_MAX_SECONDS * 1000) return;
  await env.DB.batch([
    // Access tokens reference refresh tokens, so they go first.
    env.DB.prepare('DELETE FROM "oauthAccessToken" WHERE ' + chain).bind(...params),
    env.DB.prepare('DELETE FROM "oauthRefreshToken" WHERE ' + chain).bind(...params)
  ]);
  await audit(env, presented.userId, "oauth_grant_max_age", presented.clientId, "refused");
  throw new APIError("BAD_REQUEST", { error: "invalid_grant", error_description: "grant reached its maximum lifetime" });
}

/**
 * NATH-56: scheduled cleanup of Better Auth's cached refresh-rotation replays once their interval
 * has passed. Each holds the rotation's tokens (encrypted with the auth secret), so none is kept
 * longer than the replay needs it. Better Auth stores these dates as ISO strings.
 */
export function pruneRefreshReplays(env: AuthEnv) {
  return env.DB.prepare('UPDATE "oauthRefreshToken" SET "rotationReplayResponse"=NULL, "rotationReplayExpiresAt"=NULL ' +
    'WHERE "rotationReplayResponse" IS NOT NULL AND ("rotationReplayExpiresAt" IS NULL OR unixepoch("rotationReplayExpiresAt")<unixepoch())').run();
}

/** Registered as `oauthProvider({ extensions: [...] })`; claims are strictly additive. */
export function nathanAccessTokenExtension(env: AuthEnv) {
  return { claims: { accessToken: (input: ClaimInput) => accessTokenClaims(env, input) } };
}

export async function tokenOverview(env: AuthEnv) {
  const [audiences, links, clients] = (await env.DB.batch([
    env.DB.prepare('SELECT a.identifier, a.app_id AS app, r."accessTokenTtl" AS accessTokenTtl, r."disabled" AS disabled ' +
      'FROM nathan_token_audiences a LEFT JOIN "oauthResource" r ON r."identifier"=a.identifier ORDER BY a.identifier LIMIT 200'),
    env.DB.prepare('SELECT l."resourceId" AS identifier, l."clientId" AS clientId FROM "oauthClientResource" l ' +
      'JOIN nathan_token_audiences a ON a.identifier=l."resourceId" LIMIT 2000'),
    env.DB.prepare('SELECT c."clientId" AS id, c."name" AS name, c."grantTypes" AS grantTypes, c."disabled" AS disabled, ' +
      "COALESCE(p.principal_kind,'auto') AS principalKind FROM \"oauthClient\" c LEFT JOIN nathan_client_principals p ON p.client_id=c.\"clientId\" " +
      'ORDER BY c."createdAt" DESC LIMIT 200')
  ])).map(r => (r.results ?? []) as any[]);
  return {
    audiences: audiences.map(a => ({ identifier: a.identifier, app: a.app ?? null, accessTokenTtl: a.accessTokenTtl ?? null,
      disabled: a.disabled === 1, clients: links.filter(l => l.identifier === a.identifier).map(l => l.clientId) })),
    clients: clients.map(c => {
      let grantTypes: unknown = [];
      try { grantTypes = JSON.parse(c.grantTypes || "[]"); } catch { grantTypes = []; }
      return { id: c.id, name: c.name, disabled: c.disabled === 1, grantTypes, principalKind: c.principalKind };
    }),
    maxAccessTokenSeconds: MAX_ACCESS_TOKEN_SECONDS
  };
}

export const TOKEN_OPERATIONS = ["audience.register", "audience.remove", "audience.link", "audience.unlink", "client.kind", "machine.create"];

/**
 * NATH-14: a remote MCP server's identifier is a Nathan audience row but never a Better Auth one.
 * Its audience and app binding belong to the MCP admin (`/studio/api/mcp`), so this section never
 * touches it: otherwise Better Auth could issue tokens for it and the two bindings could diverge.
 */
async function refuseMcpResource(env: AuthEnv, identifier: string) {
  const mcp = await env.DB.prepare("SELECT identifier FROM nathan_mcp_resources WHERE identifier=? LIMIT 1").bind(identifier).first();
  if (mcp) throw Error("Invalid audience: " + identifier + " is a remote MCP server; manage it under Remote MCP servers");
}
async function registeredAudience(env: AuthEnv, value: unknown) {
  const identifier = validateAudience(value, new URL(env.NATHAN_ISSUER).origin);
  await refuseMcpResource(env, identifier);
  const row = await env.DB.prepare("SELECT identifier FROM nathan_token_audiences WHERE identifier=? LIMIT 1").bind(identifier).first();
  if (!row) throw Error("Unknown audience: register it first");
  return identifier;
}
async function existingClient(env: AuthEnv, value: unknown) {
  if (typeof value !== "string" || !CLIENT_ID.test(value)) throw Error("Invalid client id");
  const row = await env.DB.prepare('SELECT "clientId" AS id FROM "oauthClient" WHERE "clientId"=? LIMIT 1').bind(value).first();
  if (!row) throw Error("Unknown OAuth client");
  return value;
}
/** Runs a Better Auth admin call between attempted and succeeded/failed audit rows. */
async function audited<T>(env: AuthEnv, actor: string, action: string, target: string, run: () => Promise<T>): Promise<T> {
  await audit(env, actor, action, target, "attempted");
  try {
    const value = await run();
    await audit(env, actor, action, target, "succeeded");
    return value;
  } catch (error) {
    await audit(env, actor, action, target, "failed");
    throw error;
  }
}

export async function applyTokenOperation(auth: any, env: AuthEnv, headers: Headers, body: any, actor: string, mcpMachine = false): Promise<JsonObject> {
  const op = body?.op;
  if (!TOKEN_OPERATIONS.includes(op)) throw Error("Unknown token operation");
  const origin = new URL(env.NATHAN_ISSUER).origin;

  if (op === "audience.register") {
    const identifier = validateAudience(body.identifier, origin);
    await refuseMcpResource(env, identifier);
    let app: string | null = null;
    if (body.app !== undefined && body.app !== null && body.app !== "") {
      if (typeof body.app !== "string" || !APP_ID.test(body.app)) throw Error("Invalid application id");
      if (!await env.DB.prepare("SELECT id FROM nathan_applications WHERE id=? LIMIT 1").bind(body.app).first())
        throw Error("Unknown application");
      app = body.app;
    }
    return audited(env, actor, "token_audience_register", identifier + (app ? " app=" + app : ""), async () => {
      // Nathan owns the issuance policy of its audiences: 900 s, fixed scopes, no resource-level custom
      // claims (which would outrank principal_kind and roles), enabled.
      const policy = { accessTokenTtl: MAX_ACCESS_TOKEN_SECONDS, allowedScopes: AUDIENCE_SCOPES, customClaims: null, disabled: false };
      const existing = await env.DB.prepare('SELECT "identifier" FROM "oauthResource" WHERE "identifier"=? LIMIT 1').bind(identifier).first();
      if (existing) await auth.api.adminUpdateOAuthResource({ headers, params: { identifier }, body: policy });
      else await auth.api.adminCreateOAuthResource({ headers, body: { identifier, name: identifier, ...policy } });
      // keepOwner (admin MCP): never move an audience that another application owns, even under a race.
      const keep = body.keepOwner === true ? 1 : 0;
      const saved = await env.DB.prepare("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,?,?) " +
        "ON CONFLICT(identifier) DO UPDATE SET app_id=excluded.app_id, updated_at=unixepoch() WHERE ?=0 OR nathan_token_audiences.app_id IS excluded.app_id RETURNING identifier")
        .bind(identifier, app, actor, keep).first();
      if (!saved) throw Error("Invalid audience: it belongs to another application; move it in Identity Studio");
      return { identifier, app, accessTokenTtl: MAX_ACCESS_TOKEN_SECONDS, allowedScopes: AUDIENCE_SCOPES };
    });
  }

  if (op === "audience.remove") {
    const identifier = await registeredAudience(env, body.identifier);
    if (body.confirm !== "CONFIRM REMOVE AUDIENCE " + identifier) throw Error("Explicit confirmation required");
    const links = (await env.DB.prepare('SELECT count(*) AS n FROM "oauthClientResource" WHERE "resourceId"=?').bind(identifier).first<any>())?.n ?? 0;
    return audited(env, actor, "token_audience_remove", identifier + " unlinked=" + links, async () => {
      // Disable rather than delete: Better Auth refuses new tokens for it; issued tokens expire within 900 s.
      await auth.api.adminUpdateOAuthResource({ headers, params: { identifier }, body: { disabled: true } });

      // Drop the links so re-registering starts with no clients. Count only
      // direct deletions because D1 metadata also includes revision triggers.

      const [, unlinked] = await env.DB.batch<{ n: number }>([
        env.DB.prepare('DELETE FROM "oauthClientResource" WHERE "resourceId"=?').bind(identifier),
        env.DB.prepare("SELECT changes() AS n"),
        env.DB.prepare("DELETE FROM nathan_token_audiences WHERE identifier=?").bind(identifier)
      ]);

      return { identifier, removed: true, unlinkedClients: unlinked.results[0].n };
    });
  }

  if (op === "audience.link" || op === "audience.unlink") {
    const identifier = await registeredAudience(env, body.identifier);
    const clientId = await existingClient(env, body.clientId);
    const action = op === "audience.link" ? "token_audience_link" : "token_audience_unlink";
    return audited(env, actor, action, identifier + " client=" + clientId, async () => {
      const call = op === "audience.link" ? auth.api.adminLinkClientResource : auth.api.adminUnlinkClientResource;
      await call({ headers, params: { identifier, client_id: clientId } });
      return { identifier, clientId, linked: op === "audience.link" };
    });
  }

  if (op === "client.kind") {
    const clientId = await existingClient(env, body.clientId);
    if (!["agent", "auto"].includes(body.kind)) throw Error("Invalid principal kind: agent or auto");
    // Marking a client agent widens it (offline refresh without a live session, API_SCOPE), so it
    // needs confirmation, and the user grants it already holds were issued as session-bound: they
    // are revoked so they cannot become offline grants.
    if (body.kind === "agent" && body.confirm !== "CONFIRM MARK AGENT " + clientId) throw Error("Explicit confirmation required");
    // Back to classify-by-grant widens the client: its user-delegated tokens then say `user`.
    if (body.kind === "auto" && body.confirm !== "CONFIRM CLASSIFY BY GRANT " + clientId) throw Error("Explicit confirmation required");
    const change = body.kind === "agent"
      ? env.DB.prepare("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES (?,'agent',?) " +
        "ON CONFLICT(client_id) DO UPDATE SET principal_kind='agent', set_by=excluded.set_by, updated_at=unixepoch()").bind(clientId, actor)
      : env.DB.prepare("DELETE FROM nathan_client_principals WHERE client_id=?").bind(clientId);
    // Classified by grant again, the client may no longer hold user-delegated API_SCOPE grants:
    // its refresh and opaque access tokens that carry it are revoked with the change.
    const revoke = body.kind === "agent" ? [
      env.DB.prepare('DELETE FROM "oauthRefreshToken" WHERE "clientId"=? AND "userId" IS NOT NULL').bind(clientId),
      env.DB.prepare('DELETE FROM "oauthAccessToken" WHERE "clientId"=? AND "userId" IS NOT NULL').bind(clientId)
    ] : body.kind === "auto" ? [
      env.DB.prepare('DELETE FROM "oauthRefreshToken" WHERE "clientId"=? AND instr("scopes",?)>0').bind(clientId, API_SCOPE),
      env.DB.prepare('DELETE FROM "oauthAccessToken" WHERE "clientId"=? AND "userId" IS NOT NULL AND instr("scopes",?)>0').bind(clientId, API_SCOPE)
    ] : [];
    // The change and its audit row commit together.
    await env.DB.batch([change, ...revoke, env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), actor, "client_principal_kind", clientId + " kind=" + body.kind, "succeeded")]);
    return { clientId, principalKind: body.kind,
      note: body.kind === "agent"
        ? "Existing user grants for this client were revoked; users must authorize it again. Issued access tokens expire within 900 s."
        : "Applies to tokens issued from now on; tokens already issued keep their kind until they expire (at most 900 s)." };
  }

  // machine.create: a confidential client-credentials client for one registered audience.
  const name = typeof body.name === "string" ? body.name.trim() : "";

  if (!name || name.length > 100 || /[\x00-\x1f\x7f]/.test(name)) throw Error("Invalid client name");

  if (body.confirm !== "CONFIRM MACHINE CLIENT " + name) throw Error("Explicit confirmation required");
  const kind = body.kind === undefined || body.kind === "machine" ? "machine" : body.kind === "agent" ? "agent" : null;

  if (!kind) throw Error("Invalid principal kind: machine or agent");

  if (body.startDisabled !== undefined && !isBoolean(body.startDisabled)) throw Error("Invalid start-disabled setting");
  const audience = await registeredAudience(env, body.audience);
  const registration = mcpMachine ? "mcp-machine:" + crypto.randomUUID() : body.startDisabled === true ? crypto.randomUUID() : undefined;
  let clientId: string | undefined;

  try {
    return await audited(env, actor, "machine_client_create", name + " " + kind + " " + audience, async () => {
      // Better Auth fills in an empty redirect list for client credentials. Migration 0056
      // recognizes that list in the reservation and disables the client in the insert itself.
      if (registration) await planBatch(env, [
        env.DB.prepare("INSERT INTO nathan_client_registrations(registration_id,requested_by,redirect_uri) VALUES (?,?,?)")
          .bind(registration, actor, "[]")
      ]);

      const client = await auth.api.adminCreateOAuthClient({
        headers,
        body: {
          client_name: name,
          grant_types: ["client_credentials"],
          token_endpoint_auth_method: "client_secret_basic",
          client_credentials_scopes: [API_SCOPE],
          resources: [audience],
          skip_consent: false,
          ...(registration && { metadata: { nathan_client_registration: registration } })
        }
      });

      if (!isText(client?.client_id)) throw Error("Client creation failed");
      clientId = client.client_id;

      if (registration) {
        const linked = await env.DB.prepare("UPDATE nathan_client_registrations SET client_id=? WHERE registration_id=? AND client_id IS NULL " +
          'AND EXISTS (SELECT 1 FROM "oauthClient" WHERE "clientId"=? AND "disabled"=1 AND "userId"=?) RETURNING client_id')
          .bind(clientId, registration, clientId, actor).first<{ client_id: string }>();

        if (linked?.client_id !== clientId || !isText(client.client_secret) || !client.client_secret)
          throw Error("Client credentials could not be safely delivered");
      }

      if (kind === "agent")
        await env.DB.batch([
          env.DB.prepare("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES (?,'agent',?)").bind(clientId, actor),
          env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
            .bind(crypto.randomUUID(), actor, "client_principal_kind", clientId + " kind=agent", "succeeded")
        ]);

      return { ...client, principalKind: kind, ...(registration && { disabled: true }),
        tokenRequest: { grant_type: "client_credentials", scope: API_SCOPE, resource: audience },
        note: "Store the client secret now; it is not shown again." + (registration ? " Enable the client in Identity Studio after configuring it." : "") };
    });
  } catch (error) {
    if (registration) {
      // If registration was interrupted after the insert, recover only the row carrying this
      // server-generated reservation and its owner. Its credentials were never delivered.
      const createdId = clientId ?? (await env.DB.prepare('SELECT "clientId" FROM "oauthClient" WHERE "userId"=? ' +
        'AND CASE WHEN json_valid("metadata") THEN json_extract("metadata",\'$.nathan_client_registration\') END=? LIMIT 1')
        .bind(actor, registration).first<{ clientId: string }>().catch(() => null))?.clientId;

      if (createdId) await env.DB.batch(removalStatements(env, createdId)).catch(() =>
        env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(createdId).run().catch(() => {}));
      await env.DB.prepare("DELETE FROM nathan_client_registrations WHERE registration_id=? AND client_id IS NULL").bind(registration).run().catch(() => {});
    }

    throw error;
  }
}
