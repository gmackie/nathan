/**
 * "Sign in with gmacko" for a Better Auth app (NATH-23). Copy this file into the app's auth
 * package (create-gmacko-app: packages/auth/src/gmacko.ts). It works unchanged on Better Auth
 * 1.5.x, 1.6.x and 1.7.2 or later. It refuses to start on 1.7 previews without nonce binding, such
 * as the pkg.pr.new e9a2a6d build (1.7.0-beta.2) some apps pin as "1.5.5": upgrade those to 1.7.14
 * or later (PREFLT-108). Guide: nathan docs/app-signin-gmacko.md.
 *
 * The app keeps its own Better Auth, sessions and sign-in methods. gmacko is one more genericOAuth
 * provider, `providerId: "nathan"`, against the app's own Nathan child
 * (https://id.<app host>/api/auth), which is linked to the gmacko parent at https://id.gmac.io.
 *
 * Rules, on every supported line (the CREA-12 linking rules):
 * - Endpoints are Nathan's fixed paths under the configured issuer. They are passed to Better Auth
 *   explicitly, so a discovery document can never redirect the browser or the client secret.
 *   Discovery must name the same issuer and exactly these endpoints, or every sign-in is refused.
 * - Authorization code with PKCE S256 and a nonce. The exact redirect URI is
 *   <auth base>/oauth2/callback/nathan on 1.5/1.6 and <auth base>/callback/nathan on 1.7.
 * - The token response must carry an ID token. It is verified against the issuer's JWKS with an
 *   asymmetric algorithm (Nathan signs EdDSA), `iss`, `aud` (and `azp`) and `nonce` pinned.
 * - A Nathan issuer puts email and profile claims only in UserInfo. They are read from Nathan's
 *   UserInfo with the same exchange's access token, and used only when its `sub` equals the
 *   verified ID token's (OIDC Core 5.3.2). These are the checks of NATH-51, Nathan's own upstream.
 * - `email_verified` must be the literal boolean `true`, or the sign-in is refused.
 * - The account is keyed `issuer#sub` (one subject per issuer per user). A returning sign-in
 *   resolves by that key, never by email. A gmacko email change never rewrites the local email.
 * - A first sign-in links to an existing local user only when Nathan verified the email, the
 *   local user's email is verified too, and the user holds no other subject from this issuer.
 *   Nathan is the trusted provider for that link. The account `create.before` hook THROWS to
 *   refuse, because on 1.5/1.6 a vetoed link still signs the caller in.
 * - Redirect flow only: ID tokens posted to /sign-in/social or /link-social are refused.
 *
 * Dependencies: better-auth, jose, and @better-auth/core pinned to the same version as
 * better-auth. Add @better-auth/core as a direct dependency; pnpm does not expose transitive ones.
 */
import { getBetterAuthVersion, getCurrentAuthContext } from "@better-auth/core/context";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { createRemoteJWKSet, jwtVerify } from "jose";
import type { JWTPayload, JWTVerifyGetKey } from "jose";

export const GMACKO_PROVIDER_ID = "nathan";
export const GMACKO_DISPLAY_NAME = "gmacko";
const NONCE_COOKIE = "gmacko_oidc_nonce";
/** Asymmetric JWS algorithms only. */
const SIGNING_ALGORITHMS = ["EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];
const TIMEOUT_MS = 5000, MAX_JSON_BYTES = 64 * 1024, CLOCK_TOLERANCE_SECONDS = 30;

/** Nathan's endpoints, fixed under its issuer. */
export function gmackoEndpoints(issuer: string) {
  return { discovery: issuer + "/.well-known/openid-configuration", authorization: issuer + "/oauth2/authorize",
    token: issuer + "/oauth2/token", userinfo: issuer + "/oauth2/userinfo", jwks: issuer + "/jwks" };
}

export interface GmackoOptions {
  /** The child's issuer exactly as it advertises it, e.g. https://id.fab.forgegraf.com/api/auth. */
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
}

/** The settings as the app reads them; any may be unset. */
export interface GmackoSettings {
  readonly issuer?: string | undefined;
  readonly clientId?: string | undefined;
  readonly clientSecret?: string | undefined;
}

/** "legacy" = Better Auth 1.5.x and 1.6.x; "modern" = 1.7.x (the generic OAuth rewrite). */
export type BetterAuthLine = "legacy" | "modern";

export type GmackoRefusal =
  | "gmacko_no_id_token" | "gmacko_id_token_invalid" | "gmacko_nonce_mismatch" | "gmacko_no_subject"
  | "gmacko_no_email" | "gmacko_email_not_verified" | "gmacko_discovery_failed" | "gmacko_userinfo_unavailable"
  | "gmacko_userinfo_subject_mismatch";

export interface GmackoDeps {
  /** Told why a sign-in was refused. The browser only sees a generic error code. */
  readonly onRefuse?: ((reason: GmackoRefusal) => void) | undefined;
  /** Defaults to detectBetterAuthLine(). */
  readonly line?: BetterAuthLine | undefined;
  /** Test seams. */
  readonly fetch?: typeof fetch | undefined;
  readonly getKey?: JWTVerifyGetKey | undefined;
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
const isSet = (value: string | undefined): value is string => typeof value === "string" && value.trim().length > 0;

/**
 * `undefined` when none of NATHAN_ISSUER / NATHAN_CLIENT_ID / NATHAN_CLIENT_SECRET is set, so the
 * provider is absent. Throws when only some are, or when the issuer is not an https URL without
 * query or fragment (plain http only on loopback, for local stubs).
 */
export function resolveGmackoConfig(settings: GmackoSettings): GmackoOptions | undefined {
  const entries = [["NATHAN_ISSUER", settings.issuer], ["NATHAN_CLIENT_ID", settings.clientId], ["NATHAN_CLIENT_SECRET", settings.clientSecret]] as const;
  const missing = entries.filter(([, value]) => !isSet(value));
  if (missing.length === entries.length) return undefined;
  if (missing.length) throw new Error("gmacko sign-in is partially configured: set all of NATHAN_ISSUER, NATHAN_CLIENT_ID and NATHAN_CLIENT_SECRET, or none. Missing: " +
    missing.map(([name]) => name).join(", ") + ".");
  const issuer = (settings.issuer ?? "").trim().replace(/\/+$/, "");
  let url: URL;
  try { url = new URL(issuer); } catch { throw new Error("NATHAN_ISSUER is not a URL."); }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK.has(url.hostname)))
    throw new Error("NATHAN_ISSUER must be an https URL (http only for localhost).");
  if (url.search || url.hash || url.username || url.password) throw new Error("NATHAN_ISSUER must not carry credentials, a query or a fragment.");
  return { issuer, clientId: (settings.clientId ?? "").trim(), clientSecret: (settings.clientSecret ?? "").trim() };
}

/** Feature detection: 1.5/1.6 genericOAuth registers its own /oauth2/callback endpoint, 1.7 does not. */
export function detectBetterAuthLine(): BetterAuthLine {
  const plugin = genericOAuth({ config: [] }) as unknown as { endpoints?: Record<string, unknown> };
  return plugin.endpoints && "oAuth2Callback" in plugin.endpoints ? "legacy" : "modern";
}

/** The path below the Better Auth base URL that the child must have as the exact redirect URI. */
export function gmackoCallbackPath(line: BetterAuthLine = detectBetterAuthLine()): string {
  return (line === "legacy" ? "/oauth2/callback/" : "/callback/") + GMACKO_PROVIDER_ID;
}

/** The stored account.accountId: issuer and subject, so another issuer's subject never matches. */
export const gmackoAccountId = (issuer: string, subject: string): string => issuer + "#" + subject;
const issuerOfAccountId = (accountId: string): string => {
  const hash = accountId.lastIndexOf("#");
  return hash === -1 ? "" : accountId.slice(0, hash);
};

/** Claims kept from a verified ID token; anything malformed reads as absent. */
const text = (value: unknown): string | undefined => (typeof value === "string" && value.trim() ? value.trim() : undefined);

export interface GmackoIdentity {
  readonly id: string;
  readonly sub: string;
  readonly email: string;
  readonly emailVerified: true;
  readonly name: string;
  readonly image?: string | undefined;
}

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,253}$/;

/**
 * The identity from a verified ID token's subject and the same subject's UserInfo claims.
 * Only a literal boolean `true` counts as a verified email.
 */
export function gmackoIdentityFromClaims(issuer: string, idClaims: JWTPayload, userinfo: Record<string, unknown>): GmackoIdentity | GmackoRefusal {
  const sub = typeof idClaims.sub === "string" && idClaims.sub.length <= 255 && !/[\u0000-\u001f\u007f]/.test(idClaims.sub) ? idClaims.sub : "";
  if (!sub) return "gmacko_no_subject";
  if (userinfo.sub !== sub) return "gmacko_userinfo_subject_mismatch";
  const email = text(userinfo.email)?.toLowerCase();
  if (!email || email.length > 254 || !EMAIL.test(email)) return "gmacko_no_email";
  if (userinfo.email_verified !== true) return "gmacko_email_not_verified";
  let image: string | undefined;
  const picture = text(userinfo.picture);
  if (picture && picture.length <= 2000 && URL.parse(picture)?.protocol === "https:") image = picture;
  return { id: gmackoAccountId(issuer, sub), sub, email, emailVerified: true,
    name: (text(userinfo.name) ?? text(userinfo.preferred_username) ?? email).slice(0, 200), image };
}

async function readJson(response: Response): Promise<Record<string, unknown> | null> {
  if (response.status !== 200 || Number(response.headers.get("content-length") || 0) > MAX_JSON_BYTES) return null;
  const body = await response.text().catch(() => "");
  if (body.length > MAX_JSON_BYTES) return null;
  try { const value = JSON.parse(body); return value && typeof value === "object" && !Array.isArray(value) ? value : null; } catch { return null; }
}

const forbidden = (message: string): never => { throw new APIError("FORBIDDEN", { code: "GMACKO_ACCOUNT_REFUSED", message }); };

interface HookContext {
  readonly context: {
    readonly internalAdapter: {
      findAccounts(userId: string): Promise<ReadonlyArray<{ providerId: string; accountId: string }>>;
      findUserById(userId: string): Promise<{ id: string; emailVerified?: unknown } | null>;
    };
  };
}

export interface GmackoSignIn {
  readonly line: BetterAuthLine;
  readonly callbackPath: string;
  /** Pass to genericOAuth({ config: [provider, ...] }). Typed loosely because its shape differs by line. */
  readonly provider: any;
  /** Merge into account.accountLinking.trustedProviders. */
  readonly trustedProviders: readonly string[];
  /** Refuses posted gmacko ID tokens. Use as hooks.before, or call isPostedGmackoIdToken in yours. */
  readonly before: ReturnType<typeof createAuthMiddleware>;
  /** databaseHooks.account.create.before */
  readonly accountCreating: (account: { providerId: string; accountId: string; userId: string }, ctx: unknown) => Promise<undefined>;
}

/** 1.7 releases before 1.7.2 (the generic OAuth rewrite's previews) cannot bind a nonce to the flow. */
export function assertSupportedBetterAuth(line: BetterAuthLine, version: string = getBetterAuthVersion()): void {
  if (line !== "modern") return;
  const match = /^1\.(\d+)\.(\d+)(-.+)?$/.exec(version);
  if (!match || (match[1] === "7" && (Number(match[2]) < 2 || (match[3] !== undefined && Number(match[2]) <= 2))))
    throw new Error("gmacko sign-in needs Better Auth 1.5.x, 1.6.x or 1.7.2+; " + version +
      " is a 1.7 preview without nonce binding. Upgrade better-auth and @better-auth/core to 1.7.14 or later.");
}

export function gmackoSignIn(options: GmackoOptions, deps: GmackoDeps = {}): GmackoSignIn {
  const line = deps.line ?? detectBetterAuthLine();
  assertSupportedBetterAuth(line);
  const fetchImpl = deps.fetch ?? fetch;
  const endpoints = gmackoEndpoints(options.issuer);
  const refuse = (reason: GmackoRefusal): null => { deps.onRefuse?.(reason); return null; };

  let keys: Promise<{ getKey: JWTVerifyGetKey; algorithms: string[] }> | undefined;
  const verifier = () => {
    if (deps.getKey) return Promise.resolve({ getKey: deps.getKey, algorithms: SIGNING_ALGORITHMS });
    keys ??= (async () => {
      const discovery = await readJson(await fetchImpl(endpoints.discovery, { headers: { accept: "application/json" }, redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS) }));
      // The endpoints Better Auth was given must be the ones the issuer publishes.
      if (!discovery || discovery.issuer !== options.issuer || discovery.authorization_endpoint !== endpoints.authorization ||
          discovery.token_endpoint !== endpoints.token || discovery.userinfo_endpoint !== endpoints.userinfo || discovery.jwks_uri !== endpoints.jwks)
        throw new Error("discovery does not match the configured issuer");
      const advertised = Array.isArray(discovery.id_token_signing_alg_values_supported) ? discovery.id_token_signing_alg_values_supported : [];
      const algorithms = SIGNING_ALGORITHMS.filter(alg => advertised.includes(alg));
      if (!algorithms.length) throw new Error("no asymmetric ID token algorithm");
      return { getKey: createRemoteJWKSet(new URL(endpoints.jwks), { timeoutDuration: TIMEOUT_MS }), algorithms };
    })().catch((error: unknown) => { keys = undefined; throw error; });
    return keys;
  };

  const getUserInfo = async (tokens: { idToken?: string | undefined; accessToken?: string | undefined }) => {
    if (!tokens.idToken) return refuse("gmacko_no_id_token");
    let key: Awaited<ReturnType<typeof verifier>>;
    try { key = await verifier(); } catch { return refuse("gmacko_discovery_failed"); }
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(tokens.idToken, key.getKey, { issuer: options.issuer, audience: options.clientId, algorithms: key.algorithms,
        requiredClaims: ["iss", "sub", "aud", "exp", "iat"], clockTolerance: CLOCK_TOLERANCE_SECONDS }));
    } catch { return refuse("gmacko_id_token_invalid"); }
    // OIDC Core 3.1.3.7: with several audiences the authorized party must be this client.
    if (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== options.clientId) return refuse("gmacko_id_token_invalid");
    if (line === "legacy") {
      // 1.5/1.6 send and check no nonce for generic providers: this file binds one to the browser.
      const ctx = await getCurrentAuthContext().catch(() => null) as any;
      const cookie = ctx?.context?.createAuthCookie?.(NONCE_COOKIE);
      const expected = cookie ? ctx.getCookie(cookie.name) : null;
      if (cookie) ctx.setCookie(cookie.name, "", { ...cookie.attributes, maxAge: 0 });
      if (typeof expected !== "string" || expected.length < 32 || payload.nonce !== expected) return refuse("gmacko_nonce_mismatch");
    } else if (typeof payload.nonce !== "string" || !payload.nonce) {
      // 1.7 verified the nonce before calling this; its absence means that check did not run.
      return refuse("gmacko_nonce_mismatch");
    }
    if (typeof tokens.accessToken !== "string" || !tokens.accessToken) return refuse("gmacko_userinfo_unavailable");
    let userinfo: Record<string, unknown> | null = null;
    try {
      userinfo = await readJson(await fetchImpl(endpoints.userinfo, { headers: { authorization: "Bearer " + tokens.accessToken, accept: "application/json" },
        redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) }));
    } catch { userinfo = null; }
    if (!userinfo) return refuse("gmacko_userinfo_unavailable");
    const identity = gmackoIdentityFromClaims(options.issuer, payload, userinfo);
    return typeof identity === "string" ? refuse(identity) : identity;
  };

  const common = {
    providerId: GMACKO_PROVIDER_ID, clientId: options.clientId, clientSecret: options.clientSecret,
    // Explicit endpoints: Better Auth never takes them from a discovery document (1.5/1.6 would let
    // discovery override them, so legacy gets no discoveryUrl at all).
    authorizationUrl: endpoints.authorization, tokenUrl: endpoints.token, userInfoUrl: endpoints.userinfo,
    scopes: ["openid", "email", "profile"], pkce: true, overrideUserInfo: false, getUserInfo
  };
  const provider = line === "legacy" ? {
    ...common,
    // Checked against an RFC 9207 `iss` response parameter when the issuer sends one.
    issuer: options.issuer,
    authorizationUrlParams: (ctx: any) => {
      const nonce = crypto.getRandomValues(new Uint8Array(32)).reduce((s, b) => s + b.toString(16).padStart(2, "0"), "");
      const cookie = ctx.context.createAuthCookie(NONCE_COOKIE, { maxAge: 600 });
      ctx.setCookie(cookie.name, nonce, { ...cookie.attributes, maxAge: 600 });
      return { nonce };
    }
  } : {
    ...common,
    name: GMACKO_DISPLAY_NAME,
    // 1.7 reads only jwks_uri and issuer from discovery here (explicit endpoints win), for its own
    // nonce-bound ID token check; getUserInfo above verifies again against the pinned JWKS.
    discoveryUrl: endpoints.discovery,
    // Skip the provider, rather than run it unverified, when discovery has no usable JWKS.
    requireIdTokenVerification: true,
    accountSubject: ({ tokens, profile }: { tokens: { idToken?: string }; profile: { id?: unknown } }) => {
      if (!tokens.idToken) throw new Error("gmacko returned no ID token");
      if (typeof profile.id !== "string" || issuerOfAccountId(profile.id) !== options.issuer) throw new Error("gmacko profile is not keyed to the issuer");
      return profile.id;
    }
  };

  return {
    line,
    callbackPath: gmackoCallbackPath(line),
    provider,
    trustedProviders: [GMACKO_PROVIDER_ID],
    before: createAuthMiddleware(async (ctx: any) => {
      if (isPostedGmackoIdToken(ctx.path, ctx.body))
        throw new APIError("BAD_REQUEST", { code: "GMACKO_ID_TOKEN_NOT_ACCEPTED", message: "gmacko sign-in uses the redirect flow; posted ID tokens are not accepted." });
    }),
    accountCreating: async (account, ctx) => {
      if (account.providerId !== GMACKO_PROVIDER_ID) return undefined;
      if (issuerOfAccountId(account.accountId) !== options.issuer) forbidden("This gmacko account is not keyed to the configured issuer.");
      const adapter = (ctx as HookContext | null)?.context?.internalAdapter;
      if (!adapter) return forbidden("gmacko account linking needs a request context.");
      const existing = await adapter.findAccounts(account.userId);
      if (existing.some(row => row.providerId === GMACKO_PROVIDER_ID && row.accountId !== account.accountId && issuerOfAccountId(row.accountId) === options.issuer))
        forbidden("This account is already linked to a different gmacko identity.");
      // The user must have a verified email of its own. A user gmacko just created always does
      // (only verified emails are accepted). For an existing local user this refuses a link to an
      // address someone registered without proving it (pre-registration takeover).
      const user = await adapter.findUserById(account.userId);
      if (!(user?.emailVerified === true || user?.emailVerified === 1))
        forbidden("Verify this account's email address before linking gmacko.");
      return undefined;
    }
  };
}

/** True for a /sign-in/social or /link-social body that names gmacko and carries an ID token. */
export function isPostedGmackoIdToken(path: unknown, body: unknown): boolean {
  if (path !== "/sign-in/social" && path !== "/link-social") return false;
  const value = body as { provider?: unknown; idToken?: unknown } | null | undefined;
  return value?.provider === GMACKO_PROVIDER_ID && value.idToken !== undefined && value.idToken !== null;
}

/**
 * Applies gmacko to the app's Better Auth options, composing with its existing hooks:
 *   betterAuth(withGmacko({ ...options, plugins: [...plugins, genericOAuth({ config: [kit.provider] })] }, kit))
 */
export function withGmacko<T extends Record<string, any>>(options: T, kit: GmackoSignIn): T {
  const appBefore = options.hooks?.before;
  const accountBefore = options.databaseHooks?.account?.create?.before;
  const linking = options.account?.accountLinking ?? {};
  return {
    ...options,
    hooks: { ...options.hooks, before: appBefore ? createAuthMiddleware(async (ctx: any) => {
      if (isPostedGmackoIdToken(ctx.path, ctx.body))
        throw new APIError("BAD_REQUEST", { code: "GMACKO_ID_TOKEN_NOT_ACCEPTED", message: "gmacko sign-in uses the redirect flow; posted ID tokens are not accepted." });
      return appBefore(ctx);
    }) : kit.before },
    account: { ...options.account, accountLinking: { ...linking,
      trustedProviders: [...new Set([...(Array.isArray(linking.trustedProviders) ? linking.trustedProviders : []), ...kit.trustedProviders])] } },
    databaseHooks: { ...options.databaseHooks,
      account: { ...options.databaseHooks?.account, create: { ...options.databaseHooks?.account?.create,
        before: async (account: any, ctx: unknown) => { await kit.accountCreating(account, ctx); return accountBefore ? accountBefore(account, ctx) : undefined; } } } }
  };
}
