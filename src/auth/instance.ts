import { betterAuth } from "better-auth";
import { passkeyRpName, instanceName } from "./passkey-config.mjs";
import {APIError, createAuthMiddleware, getOAuthState, getSessionFromCtx} from "better-auth/api";
import { admin, jwt, organization } from "better-auth/plugins";
import { passkey } from "@better-auth/passkey";
import { oauthProvider } from "@better-auth/oauth-provider";
import { sso } from "@better-auth/sso";
import { sendAuthEmail } from "./email";
import { allowsAdminTotp, managementEmail, ownerInvitation, type AuthEnv } from "./env";
import { sendOwnerVerification, verifyOwnerMailbox } from "./owner-verification";
import type { SocialCredentials } from "./provider-store";
import { recordProviderSignIn } from "./provider-store";
import { ACCOUNT_LINKING, buildSocialProviders } from "../shared/providers.mjs";
import { allowRequests } from "./request-limit";
import { adminTotpFactor, recordAdminTotp, type TotpFactor } from "./admin-totp";
import {mayAdminister, mayEnrollManagementFactor} from "./bootstrap";
import {isAdminPrincipal} from "./admin-service";
import { managementAllowsTotp } from "./security-policy";
import { mailManagementPassword, ownerPasswordSnapshot } from "./management-password";
import { managementPasskeyEndpoint } from "./management-passkey";
import { managementTotpEndpoint } from "./management-totp";
import { nathanAccessTokenExtension, guardAuthorizationScopes, MAX_ACCESS_TOKEN_SECONDS, API_SCOPE } from "./tokens";

// NATH-15: the provider's scopes, also Better Auth's default for an authorization request without `scope`.
const OAUTH_SCOPES = ["openid", "profile", "email", "offline_access", "nathan:read", "nathan:admin", "nathan:directory.read", API_SCOPE];
import {ssoPluginOptions} from "./saml-policy.mjs";
import { nathanDatabaseHooks } from "./database-hooks";
import { admissionBeforeEmailVerification, withInviteeSupersession } from "./admission";

import { hostedEmailOTP, hostedTwoFactor } from "./email-sign-in-plugin";
import { isEmailSession, type EmailFlow } from "./email-sign-in-policy";
import { linkedResources, reviewSession } from "./review-login";

// The only Better Auth endpoints a session completed with an App Review code may use: signing in and
// out, and the OIDC flow of its one native client. Everything else (credentials, accounts, session
// management, organizations, JWT minting) treats it as unauthorized.
const REVIEW_SESSION_PATHS = new Set(["/get-session", "/sign-out", "/sign-in/email-otp", "/oauth2/authorize", "/oauth2/continue",
  "/oauth2/consent", "/oauth2/token", "/oauth2/revoke", "/oauth2/introspect", "/oauth2/userinfo", "/oauth2/end-session",
  "/oauth2/public-client", "/oauth2/public-client-prelogin"]);
const REVIEW_AUTHORIZATION_PATHS = new Set(["/oauth2/authorize", "/oauth2/continue", "/oauth2/consent"]);
const ADMIN_CREDENTIAL_PATHS = new Set(["/passkey/generate-register-options", "/passkey/verify-registration", "/passkey/delete-passkey",
  "/set-password", "/change-password", "/change-email", "/link-social", "/unlink-account", "/delete-user"]);

export function createAuth(env: AuthEnv, resolvedSocialProviders?: SocialCredentials, email?: { browser: string; flow: EmailFlow; proofIdentifier?: string }) {
  const issuer = new URL(env.NATHAN_ISSUER);
  if (issuer.protocol !== "https:" && issuer.hostname !== "localhost")
    throw new Error("Nathan requires an HTTPS identity hostname");
  if (!env.BETTER_AUTH_SECRET || env.BETTER_AUTH_SECRET.length < 32)
    throw new Error("BETTER_AUTH_SECRET must have at least 32 characters");

  // Legacy Worker-secret providers, built through the shared registry so they get the same
  // verified-email mapping as managed providers (NATH-9).
  const socialProviders: SocialCredentials = buildSocialProviders({
    ...(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET
      ? { google: { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET } } : {}),
    ...(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET
      ? { github: { clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET } } : {})
  });

  const twoFactor = hostedTwoFactor(instanceName(env));
  const passkeys = passkey({ rpID: issuer.hostname, rpName: passkeyRpName(env) });
  if (managementAllowsTotp(env)) {
    twoFactor.endpoints.verifyTOTP = managementTotpEndpoint(env, twoFactor.endpoints.verifyTOTP);
    passkeys.endpoints.verifyPasskeyRegistration = managementPasskeyEndpoint(env, passkeys.endpoints.verifyPasskeyRegistration);
  }
  return betterAuth({
    // NATH-43: the name users see (TOTP issuer fallback, emails); "gmacko" at id.gmac.io.
    appName: instanceName(env),
    baseURL: issuer.origin,
    basePath: "/api/auth",
    secret: env.BETTER_AUTH_SECRET,
    database: env.DB,
    // Federated tokens are sensitive; encrypt them in D1 and keep OAuth state server-side.
    // NATH-9: implicit account linking only on a provider-verified email matching a verified
    // Nathan user; no provider is trusted by name (see docs/providers.md).
    account: { encryptOAuthTokens: true, storeStateStrategy: "database", accountLinking: { ...ACCOUNT_LINKING, trustedProviders: [...ACCOUNT_LINKING.trustedProviders] } },
    // Independent OTP records for concurrent browser requests. Every other Better Auth
    // verification identifier retains its existing storage format.
    ...(email ? { verification: { storeIdentifier: { default: "plain" as const, overrides: {
      "sign-in-otp-": { hash: async () => email.proofIdentifier ?? "nathan-email:" + email.flow.generation }
    } } } } : {}),
    disabledPaths: ["/token"],
    // SAML sign-in never creates accounts unless the connection allows
    // just-in-time provisioning for its verified domain (NATH-10); no method creates an account the
    // installation's admission policy refuses (NATH-16). Both compose in ./database-hooks.ts.
    databaseHooks: nathanDatabaseHooks(env, email?.flow),
    hooks: {
      // NATH-15: a client not marked agent may not have a user delegate nathan:api.
      before: createAuthMiddleware(async ctx => {
        const operator = env[managementEmail];
        if (operator && (ctx.body?.oauth_query !== undefined ||
          (["/sign-in/email", "/sign-up/email", "/send-verification-email"].includes(ctx.path) &&
            String(ctx.body?.email ?? "").trim().toLowerCase() !== operator)))
          throw new APIError("FORBIDDEN", { message: "Management sign-in requires the identity verified by Cloudflare Access." });
        await guardAuthorizationScopes(env, ctx, OAUTH_SCOPES);
        // A session completed with an App Review code is bound to its one native client's OIDC flow.
        // It never authorizes another client (which would make the code general SSO), never manages
        // credentials or sessions, and stops counting once its review login is revoked, expired,
        // rotated or re-added.
        // A session can also be attached without a cookie, e.g. the authorize re-dispatch after sign-in.
        if (ctx.headers?.get("cookie") || (ctx.context as { session?: unknown })?.session) {
          const review = await reviewSession(env, (await getSessionFromCtx(ctx))?.session?.id);
          if (review && !REVIEW_SESSION_PATHS.has(ctx.path))
            throw new APIError("FORBIDDEN", { message: "An App Review sign-in can only be used in the app it was issued for." });
          if (review && REVIEW_AUTHORIZATION_PATHS.has(ctx.path)) {
            // Read client_id and resource exactly where Better Auth will: /oauth2/authorize uses the
            // form body for a direct POST and the query otherwise (including its internal re-dispatch
            // from consent and continue, which runs this hook again). Consent and continue are checked
            // against their signed oauth_query or OAuth state. Sources are never merged. Each resource
            // must be linked to the client, so every grant is a JWT grant that accessTokenClaims re-checks.
            const values = (value: unknown) => (Array.isArray(value) ? value : [value]).filter(v => v !== undefined && v !== null).map(String);
            let params: { client_id?: unknown; resource?: unknown } = {};
            if (ctx.path === "/oauth2/authorize") {
              const settings = (ctx as { authorizeSettings?: { isAuthorize?: boolean } }).authorizeSettings ?? { isAuthorize: true };
              params = (ctx.method === "POST" && settings.isAuthorize === true ? ctx.body : ctx.query) ?? {};
            } else {
              const signed = typeof ctx.body?.oauth_query === "string" ? ctx.body.oauth_query : (await getOAuthState())?.query;
              const query = new URLSearchParams(typeof signed === "string" ? signed : "");
              params = { client_id: query.getAll("client_id"), resource: query.getAll("resource") };
            }
            const clients = values(params.client_id), resources = values(params.resource);
            if (!review.active || clients.length !== 1 || clients[0] !== review.client ||
                (ctx.path === "/oauth2/authorize" && !await linkedResources(env, review.client, resources)))
              throw new APIError("FORBIDDEN", { error: "access_denied",
                error_description: "This App Review sign-in only works in the app it was issued for. Sign out to use another account." });
          }
        }
        if (operator && ctx.path === "/sign-in/email") {
          const original = await ownerPasswordSnapshot(env);
          if (original) return { context: { ownerPasswordAtStart: original } };
        }
        // An email-authenticated administrator needs an existing authenticator before changing
        // credentials, including enrolling the passkey that would grant privileged step-up.
        if (ctx.path.startsWith("/two-factor/") || ADMIN_CREDENTIAL_PATHS.has(ctx.path)) {
          const current = await getSessionFromCtx(ctx);
          if (current?.user && "role" in current.user && current.user.role === "admin" &&
              (await isEmailSession(env.DB, current.session.id) ||
                ((operator || allowsAdminTotp(env)) && !await mayEnrollManagementFactor(env, current.user.id, current.session.id, ctx.path))))
            throw new APIError("FORBIDDEN", { message: "Sign in with an existing authenticator to manage administrator credentials." });
          if (ctx.path === "/two-factor/verify-totp" && !email && allowsAdminTotp(env)) {
            // A password sign-in can still be awaiting its second factor. Snapshot that challenge's
            // subject solely to bind the factor below. Better Auth verifies and consumes it.
            let subject = current?.user.id;
            if (!subject) {
              const cookie = ctx.context.createAuthCookie("two_factor");
              const challenge = await ctx.getSignedCookie(cookie.name, ctx.context.secret);
              if (challenge) subject = (await ctx.context.internalAdapter.findVerificationValue(challenge))?.value;
            }
            if (subject) {
              const factor = await adminTotpFactor(env, subject);
              if (factor && !await allowRequests(env, "admin-totp", subject, 5))
                throw new APIError("TOO_MANY_REQUESTS", { message: "Wait a minute before trying another authenticator code." });
              if (factor && current && !factor.verified &&
                  !await mayEnrollManagementFactor(env, subject, current.session.id, "/two-factor/enable"))
                throw new APIError("FORBIDDEN", { message: "Verify an enrolled authenticator before adding another." });
              if (factor) return { context: { adminTotp: factor } };
            }
          }
        }
      }),
      after: createAuthMiddleware(async (ctx) => {
        if (ctx.path === "/two-factor/verify-totp") {
          const factor = (ctx as typeof ctx & { adminTotp?: TotpFactor }).adminTotp;
          const result = ctx.context.returned as { user?: { id?: string }; token?: string } | null;
          if (!factor || !result?.token || result.user?.id !== factor.userId) return;
          // First enrollment and password sign-in issue a new session. Subsequent checks keep
          // the current one. Never credit the pre-rotation cookie or an unsuccessful response.
          const verified = ctx.context.newSession ?? ctx.context.session;
          if (!verified || verified.user.id !== factor.userId ||
              !await recordAdminTotp(env, factor, verified.session.id, ctx.body.code))
            throw new APIError("FORBIDDEN", { message: "Use the next code from your enrolled authenticator app." });
          return;
        }
        // NATH-9: remember which social provider created a session, so a Studio test
        // sign-in can prove the provider round trip.
        if(ctx.path==="/callback/:id"){
          const created=ctx.context.newSession;
          if(created?.session?.id && created.user?.id && typeof ctx.params?.id==="string")
            await recordProviderSignIn(env,{providerId:ctx.params.id,sessionId:created.session.id,userId:created.user.id});
          return;
        }
        // Passkey enrollment never grants admin assurance. Only a newly
        // verified passkey sign-in with a freshly issued session does.
        if(ctx.path!=="/passkey/verify-authentication")return;
        const session=ctx.context.newSession;
        if(!session?.session?.id || !session.user?.id)return;
        await env.DB.prepare(
          "INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) "+
          "VALUES (?,?,'passkey',unixepoch()) "+
          "ON CONFLICT(session_id) DO UPDATE SET user_id=excluded.user_id,method='passkey',verified_at=unixepoch()"
        ).bind(session.session.id,session.user.id).run();
      })
    },
    rateLimit: {
      enabled: true,
      storage: "database",
      window: 60,
      max: 100,
      customRules: {
        "/sign-in/email": { window: 60, max: 5 },
        "/oauth2/token": { window: 60, max: 30 }
      }
    },
    trustedOrigins: [issuer.origin],
    // NATH-16: a verified provider address supersedes a squatted provisional password account.
    socialProviders: withInviteeSupersession(env, resolvedSocialProviders ?? socialProviders),
    emailAndPassword: {
      enabled: env.ENABLE_PASSWORD === "true",
      requireEmailVerification: true,
      sendResetPassword: async ({ user, url, token }) => managementAllowsTotp(env)
        ? mailManagementPassword(env,user,token) : sendAuthEmail(env, user.email, "Reset your Nathan password", url)
    },
    emailVerification: {
      // A pending owner can resend verification by presenting the original management password.
      sendOnSignIn: Boolean(env[ownerInvitation]),
      sendVerificationEmail: async ({ user, url }) =>
        env[managementEmail] ? sendOwnerVerification(env, user, url) : sendAuthEmail(env, user.email, "Verify your Nathan email", url),
      // NATH-16: a provisional password sign-up claims its invitation only now, or stays unverified.
      beforeEmailVerification: (user, request) => env[managementEmail]
        ? verifyOwnerMailbox(env, user, request) : admissionBeforeEmailVerification(env, user)
    },
    advanced: {
      // The IdP's session is strictly host-only on login.<domain>.
      // Never turn on cross-subdomain cookies to implement OIDC SSO.
      cookiePrefix: "nathan",
      useSecureCookies: true,
      crossSubDomainCookies: { enabled: false },
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
      database: { joins: false }
    },
    plugins: [
      admin(),
      organization(),
      // NATH-43: authenticator apps label the TOTP entry with this issuer (Better Auth's default is "Better Auth").
      twoFactor,
      ...(email ? [hostedEmailOTP(email.browser + "." + email.flow.generation)] : []),
      passkeys,
      jwt({disableSettingJwtHeader:true,jwks:{rotationInterval:30*24*60*60,gracePeriod:30*24*60*60}}),
      oauthProvider({
        loginPage: "/sign-in",
        consentPage: "/consent",
        scopes: OAUTH_SCOPES,
        // NATH-15: hard cap for every access token (Gatekeeper's limit). Better Auth takes the minimum
        // of this, scope expirations and a resource's accessTokenTtl, so no resource can exceed it.
        accessTokenExpiresIn: MAX_ACCESS_TOKEN_SECONDS,
        m2mAccessTokenExpiresIn: MAX_ACCESS_TOKEN_SECONDS,
        // NATH-15: principal_kind, the roles hint and passkey evidence claims (docs/gatekeeper.md).
        extensions: [nathanAccessTokenExtension(env)],
        resources: [{
          identifier: issuer.origin + "/mcp",
          allowedScopes: ["nathan:read", "nathan:admin"],
          accessTokenTtl: 300
        }, {
          // NATH-13: Gatekeeper's directory reads (client-credentials machine clients only).
          identifier: issuer.origin + "/directory",
          allowedScopes: ["nathan:directory.read"],
          accessTokenTtl: 300
        }],
        scopeExpirations: {"nathan:read":"15m","nathan:admin":"5m"},
        allowDynamicClientRegistration: false,
        allowUnauthenticatedClientRegistration: false,
        // Public dynamic registration is disabled; only verified and allowlisted
        // Nathan admins may use Better Auth's authenticated client CRUD API.
        clientPrivileges: async ({ user, session }) => {
          return Boolean(user && await isAdminPrincipal(user,env) && await mayAdminister(env,user.id,session?.id));
        },
        // NATH-15: resource (audience) admin calls are server-only; also require the same administrator.
        resourcePrivileges: async ({ user, session }) => {
          return Boolean(user && await isAdminPrincipal(user,env) && await mayAdminister(env,user.id,session?.id));
        },
        ...(env.NATHAN_PAIRWISE_SECRET ? { pairwiseSecret: env.NATHAN_PAIRWISE_SECRET } : {})
      }),
      {
        id: "nathan-social-authorization-redirect",
        hooks: { after: [{
          matcher: ctx => ctx.path === "/callback/:id",
          handler: createAuthMiddleware(async ctx => {
            // oauthProvider resumes the signed authorization and returns its navigation decision.
            // Better Auth 1.7.14 otherwise sends the social callback's earlier Location header.
            const next = ctx.context.returned;
            if (!ctx.context.newSession || !next || typeof next !== "object" ||
                !("redirect" in next) || next.redirect !== true ||
                !("url" in next) || typeof next.url !== "string") return;
            if (typeof (await getOAuthState())?.serverContext?.query === "string")
              throw ctx.redirect(next.url);
          })
        }] }
      },
      // Hardened SAML/OIDC enterprise SSO options: see src/auth/saml-policy.mjs.
      ...(env.ENTERPRISE_SSO === "true" ? [sso(ssoPluginOptions())] : [])
    ]
  });
}
