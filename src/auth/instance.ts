import { APPROVAL_SCOPE, guardMobileAuthorization, mobileResource } from "./agents/mobile-client";
import { consentCheck, consentScopes, consentSubject } from "./consent-assurance";
import { betterAuth } from "better-auth";
import { passkeyRpName, instanceName } from "./passkey-config.mjs";
import {APIError, createAuthMiddleware, getOAuthState, getSessionFromCtx} from "better-auth/api";
import { admin, jwt, organization } from "better-auth/plugins";
import { passkey } from "@better-auth/passkey";
import { oauthProvider, verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { sso } from "@better-auth/sso";
import { sendAuthEmail } from "./email";
import { allowsAdminTotp, browserOrigin, managementEmail, mayUseAdminSurface, ownerInvitation, type AuthEnv } from "./env";
import { sendOwnerVerification, verifyOwnerMailbox } from "./owner-verification";
import type { SocialCredentials } from "./provider-store";
import { recordProviderSignIn } from "./provider-store";
import { ACCOUNT_LINKING, buildSocialProviders } from "../shared/providers.mjs";
import { allowRequests } from "./request-limit";
import { adminTotpFactor, recordAdminTotp, type TotpFactor } from "./admin-totp";
import {mayAdminister, mayEnrollManagementFactor, MANAGEMENT_FACTOR_PATHS, upstreamCredentialRefused, firstFactorGate, factorRemovalRefused, FIRST_FACTOR_PATHS, type FirstFactorGate} from "./bootstrap";
import {isAdminPrincipal, audit} from "./admin-service";
import { isRecord, isText } from "../shared/security.mjs";
import { managementAllowsTotp } from "./security-policy";
import { mailManagementPassword, ownerPasswordSnapshot } from "./management-password";
import { managementPasskeyEndpoint } from "./management-passkey";
import { managementTotpEndpoint } from "./management-totp";
import { nathanUpstreamPlugin } from "./nathan-upstream.mjs";
import { supersedeUnprovenAccount } from "./admission-policy.mjs";
import { nathanAccessTokenExtension, guardAuthorizationScopes, guardAdminMcpAuthorization, guardRefreshReplay, guardRefreshGrantAge, MAX_ACCESS_TOKEN_SECONDS, API_SCOPE } from "./tokens";

// NATH-15: the provider's scopes, also Better Auth's default for an authorization request without `scope`.
import { allowsUpstreamAppEmail, APP_API_SCOPES, appApiResource, appClaimExtension, boundApp } from "./app-claims";
import { APP_CLAIM_NAME } from "../shared/app-claim.mjs";

const OAUTH_SCOPES = ["openid", "profile", "email", "offline_access", "nathan:read", "nathan:admin", "nathan:directory.read", "nathan:people.read", API_SCOPE, ...APP_API_SCOPES];

import { SAML_ACS_ENDPOINT, ssoPluginOptions } from "./saml-policy.mjs";
import { resumeSamlAuthorization } from "./saml-authorization";
import { nathanDatabaseHooks } from "./database-hooks";
import { enrollmentCodeRefusal, enrollmentGuardedD1 } from "./enrollment-code-guard";
import { admissionBeforeEmailVerification, withInviteeSupersession } from "./admission";

import { hostedEmailOTP, hostedTwoFactor } from "./email-sign-in-plugin";
import { isEmailSession, type EmailFlow } from "./email-sign-in-policy";
import { linkedResources, reviewSession } from "./review-login";
import { adminOnlyMcpResource, GROUP_OWNER_MCP_SCOPE, legacyMcpResource, MEMBER_MCP_SCOPE, roleMcpEnabled,
  siteMcpEnabled } from "./mcp-endpoints";

// The only Better Auth endpoints a session completed with an App Review code may use: signing in and
// out, and the OIDC flow of its one native client. Everything else (credentials, accounts, session
// management, organizations, JWT minting) treats it as unauthorized.
const REVIEW_SESSION_PATHS = new Set(["/get-session", "/sign-out", "/sign-in/email-otp", "/oauth2/authorize", "/oauth2/continue",
  "/oauth2/consent", "/oauth2/token", "/oauth2/revoke", "/oauth2/introspect", "/oauth2/userinfo", "/oauth2/end-session",
  "/oauth2/public-client", "/oauth2/public-client-prelogin"]);
const REVIEW_AUTHORIZATION_PATHS = new Set(["/oauth2/authorize", "/oauth2/continue", "/oauth2/consent"]);
const ADMIN_CREDENTIAL_PATHS = new Set(["/passkey/generate-register-options", "/passkey/verify-registration", "/passkey/delete-passkey",
  "/set-password", "/change-password", "/change-email", "/link-social", "/unlink-account", "/delete-user"]);
// NATH-51: what an administrator's parent session may not do without local step-up. Review N2: ending
// the administrator's other sessions (the owner's own) is included.
const UPSTREAM_GUARDED_PATHS: ReadonlySet<string> = new Set([...ADMIN_CREDENTIAL_PATHS, ...MANAGEMENT_FACTOR_PATHS,
  "/revoke-session", "/revoke-sessions", "/revoke-other-sessions"]);

export function createAuth(env: AuthEnv, resolvedSocialProviders?: SocialCredentials, email?: { browser: string; flow: EmailFlow; proofIdentifier?: string }) {
  const issuer = new URL(env.NATHAN_ISSUER);
  if (issuer.protocol !== "https:" && issuer.hostname !== "localhost")
    throw new Error("Nathan requires an HTTPS identity hostname");
  if (!env.BETTER_AUTH_SECRET || env.BETTER_AUTH_SECRET.length < 32)
    throw new Error("BETTER_AUTH_SECRET must have at least 32 characters");

  const mobile = mobileResource(env);

  const oauthScopes = [...OAUTH_SCOPES, ...(roleMcpEnabled(env) ? [MEMBER_MCP_SCOPE, GROUP_OWNER_MCP_SCOPE] : []),
    ...(mobile ? [APPROVAL_SCOPE] : [])];

  // Legacy Worker-secret providers, built through the shared registry so they get the same
  // verified-email mapping as managed providers (NATH-9).
  const socialProviders: SocialCredentials = buildSocialProviders({
    ...(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET
      ? { google: { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET } } : {}),
    ...(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET
      ? { github: { clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET } } : {})
  });

  const twoFactor = hostedTwoFactor(instanceName(env));
  const passkeys = passkey({ rpID: issuer.hostname, rpName: passkeyRpName(env),
    ...(env[managementEmail] && env.NATHAN_ADMIN_ORIGIN ? { origin: env.NATHAN_ADMIN_ORIGIN } : {}) });
  if (managementAllowsTotp(env)) {
    twoFactor.endpoints.verifyTOTP = managementTotpEndpoint(env, twoFactor.endpoints.verifyTOTP);
  }

  if (managementAllowsTotp(env) || (env.NATHAN_FLEET_OWNER_SETUP === "true" && !env[managementEmail])) {
    passkeys.endpoints.verifyPasskeyRegistration = managementPasskeyEndpoint(env, passkeys.endpoints.verifyPasskeyRegistration);
  }
  // OAuth provider management also has authenticated plugin entrypoints outside Studio.
  // On a shared Access deployment, only the verified administrator host can authorize these.
  const mayManageOAuth = async ({ user, session }: { user?: { id: string } | null; session?: { id: string } | null }) =>
    mayUseAdminSurface(env) &&
    Boolean(user && await isAdminPrincipal(user, env) && await mayAdminister(env, user.id, session?.id));
  // NATH-51: the Nathan upstream ("Sign in with Nathan") is registered through genericOAuth, not as
  // a Better Auth social provider. Only a trusted, discovered parent ever reaches this point.
  const { nathan: upstream, ...social } = withInviteeSupersession(env, resolvedSocialProviders ?? socialProviders) as SocialCredentials;
  const upstreamPlugins = upstream?.upstream === true ? [nathanUpstreamPlugin(upstream, {
    onRefused: reason => audit(env, "system:nathan-upstream", "nathan_upstream_signin", "nathan", "refused_" + reason).catch(() => {}),
    // NATH-16: like a verified social address, a verified parent address replaces a squatted provisional account.
    allowsEmail: address => allowsUpstreamAppEmail(env, address),
    onVerified: async address => { await supersedeUnprovenAccount(env.DB, address, "nathan"); }
  })] : [];

  return betterAuth({
    // NATH-43: the name users see (TOTP issuer fallback, emails); "gmacko" at id.gmac.io.
    appName: instanceName(env),
    baseURL: browserOrigin(env),
    basePath: "/api/auth",
    secret: env.BETTER_AUTH_SECRET,
    // Re-review SF-1: a migration 0041 abort is a 403 ENROLLMENT_CODE_REQUIRED, not a 500.
    database: enrollmentGuardedD1(env.DB),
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
        // NATH-9/NATH-51: sign-in and linking use the redirect flow only. A client-submitted ID token
        // carries no state, PKCE or nonce bound to this browser, so it is refused for every provider.
        if ((ctx.path === "/sign-in/social" || ctx.path === "/link-social") && ctx.body?.idToken)
          throw new APIError("BAD_REQUEST", { code: "ID_TOKEN_SIGN_IN_DISABLED", message: "Sign in with the provider's redirect flow" });
        const operator = env[managementEmail];
        if (operator && (ctx.body?.oauth_query !== undefined ||
          (["/sign-in/email", "/sign-up/email", "/send-verification-email"].includes(ctx.path) &&
            String(ctx.body?.email ?? "").trim().toLowerCase() !== operator)))
          throw new APIError("FORBIDDEN", { message: "Management sign-in requires the identity verified by Cloudflare Access." });

        if (ctx.path === "/oauth2/authorize") {
          // Better Auth reads a direct POST from the body and its internal re-dispatch from the query.
          const settings = "authorizeSettings" in ctx ? ctx.authorizeSettings : undefined;
          const direct = settings == null || (isRecord(settings) && "isAuthorize" in settings && settings.isAuthorize === true);
          const input = (ctx.method === "POST" && direct ? ctx.body : ctx.query) ?? {};

          await guardMobileAuthorization(env, input, direct);

          if (isText(input?.client_id) && await boundApp(env, input.client_id, "oidc") &&
              isText(input.scope) && !input.scope.split(/\s+/).includes("openid"))
            throw new APIError("BAD_REQUEST", { error: "invalid_scope", error_description: "This application requires the openid scope" });
        }

        await guardAuthorizationScopes(env, ctx, oauthScopes);
        // Shared Access mode: the admin MCP stays off the public issuer, like Studio.
        await guardAdminMcpAuthorization(env, ctx, oauthScopes);

        // Consent may have sat open past the verification window. Denial needs no step-up.
        if (ctx.path === "/oauth2/consent" && ctx.body?.accept === true) {
          const query = isText(ctx.body.oauth_query) ? ctx.body.oauth_query : (await getOAuthState())?.query;
          const params = new URLSearchParams(query);
          const scopes = consentScopes(params.get("scope") ?? "", params.getAll("resource"));

          if (scopes.admin || scopes.group || scopes.mobile) {
            const current = await getSessionFromCtx(ctx);

            if (!current || !query || !await verifyOAuthQueryParams(query, ctx.context.secret) ||
                !await consentSubject(env, params, current.user.id) || await consentCheck(env, current, scopes))
              throw new APIError("FORBIDDEN", { code: "CONSENT_VERIFICATION_REQUIRED", message: "Verify your account before allowing access." });
          }
        }
        // NATH-71: a grant ends 90 days after consent, checked before any replay can be answered.
        await guardRefreshGrantAge(env, ctx);
        // NATH-56: a cached refresh-rotation replay skips the claim policy; check it first.
        await guardRefreshReplay(env, ctx);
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
        // Returns early for the operator's password sign-in, after the request-wide guards above; the
        // credential guards below never apply to /sign-in/email.
        if (operator && ctx.path === "/sign-in/email") {
          const original = await ownerPasswordSnapshot(env);
          if (original) return { context: { ownerPasswordAtStart: original } };
        }
        // An email-authenticated administrator needs an existing authenticator before changing
        // credentials, including enrolling the passkey that would grant privileged step-up.
        if (UPSTREAM_GUARDED_PATHS.has(ctx.path) && !ctx.path.startsWith("/two-factor/") && !ADMIN_CREDENTIAL_PATHS.has(ctx.path)) {
          const current = await getSessionFromCtx(ctx);
          if (current?.user && await upstreamCredentialRefused(env, current.user.id, current.session.id))
            throw new APIError("FORBIDDEN", { code: "UPSTREAM_SESSION_CREDENTIALS",
              message: "Verify an enrolled passkey or authenticator app on this instance to end administrator sessions." });
        }
        if (ctx.path.startsWith("/two-factor/") || ADMIN_CREDENTIAL_PATHS.has(ctx.path)) {
          const current = await getSessionFromCtx(ctx);
          // NATH-51 review B1: an administrator the parent can reach enrolls the first factor only from
          // the session that redeemed the operator's enrollment code on /security, whatever its origin.
          let gate: FirstFactorGate = "none";
          if (current?.user && FIRST_FACTOR_PATHS.has(ctx.path)) {
            // Operator-started children cannot adopt a factor prepared before the owner
            // claim, including an in-flight registration from another parent session.
            if (env.NATHAN_FLEET_OWNER_SETUP === "true" && await env.DB.prepare(
              "SELECT 1 FROM nathan_bootstrap_status b JOIN user u ON lower(u.email)=b.admin_email " +
              "WHERE b.id='primary' AND b.state='pending' AND u.id=?").bind(current.user.id).first()) throw enrollmentCodeRefusal();
            gate = await firstFactorGate(env, current.user.id, current.session.id);

            if (gate === "granted" && ctx.path.startsWith("/two-factor/") && env.NATHAN_FLEET_OWNER_SETUP === "true" &&
                await env.DB.prepare("SELECT 1 FROM nathan_enrollment_codes WHERE user_id=? AND issued_by='fleet-owner'")
                  .bind(current.user.id).first()) throw enrollmentCodeRefusal();
            if (gate === "code_required") throw enrollmentCodeRefusal();
          }
          // NATH-51: an administrator's session from the parent ("Sign in with Nathan") never changes
          // credentials, whatever the security profile. Verifying a code (step-up) is not a change.
          if (current?.user && gate !== "granted" && UPSTREAM_GUARDED_PATHS.has(ctx.path) &&
              await upstreamCredentialRefused(env, current.user.id, current.session.id))
            throw new APIError("FORBIDDEN", { code: "UPSTREAM_SESSION_CREDENTIALS",
              message: "Verify an enrolled passkey or authenticator app on this instance to manage administrator credentials." });
          // Review N3: the last passkey, or the authenticator app, goes only with a fresh passkey verification.
          if (current?.user && await factorRemovalRefused(env, current.user.id, current.session.id, ctx.path))
            throw new APIError("FORBIDDEN", { code: "LAST_FACTOR_REMOVAL",
              message: "Verify with a passkey in this session before removing your last passkey or your authenticator app." });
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
        if (ctx.path === SAML_ACS_ENDPOINT && ctx.context.newSession) {
          const next = await resumeSamlAuthorization(ctx.context.responseHeaders?.get("location"),
            browserOrigin(env), ctx.context.secret, ctx.context.newSession.session.createdAt);

          if (next) throw ctx.redirect(next);

          return;
        }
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
    trustedOrigins: [browserOrigin(env)],
    // NATH-16: a verified provider address supersedes a squatted provisional password account.
    socialProviders: social,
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
        scopes: oauthScopes,
        // NATH-15: hard cap for every access token (Gatekeeper's limit). Better Auth takes the minimum
        // of this, scope expirations and a resource's accessTokenTtl, so no resource can exceed it.
        accessTokenExpiresIn: MAX_ACCESS_TOKEN_SECONDS,
        m2mAccessTokenExpiresIn: MAX_ACCESS_TOKEN_SECONDS,
        // NATH-56 (fleet refresh policy): each rotation slides the refresh token to 30 days from now, and
        // a rotated refresh token presented again within 60 s gets the rotation's cached response (the
        // same access and refresh token) instead of invalid_grant and family revocation. The replay
        // skips the claim extension, so guardRefreshReplay applies Nathan's token policy before it.
        // NATH-71: rotations slide, but guardRefreshGrantAge ends the grant 90 days after consent.
        refreshTokenExpiresIn: 30 * 24 * 60 * 60,
        refreshTokenReuseInterval: 60,
        // NATH-15: principal_kind, the roles hint and passkey evidence claims (docs/gatekeeper.md).
        extensions: [nathanAccessTokenExtension(env), appClaimExtension(env)],
        advertisedMetadata: { claims_supported: [
          "sub", "iss", "aud", "exp", "iat", "sid", "scope", "azp",
          "name", "picture", "given_name", "family_name", "email", "email_verified", APP_CLAIM_NAME
        ] },
        resources: [...(mobile ? [mobile] : []), {
          identifier: adminOnlyMcpResource(env),
          allowedScopes: ["nathan:read", "nathan:admin", "offline_access"],
          accessTokenTtl: 300
        }, ...(siteMcpEnabled(env) ? [] : [{
          identifier: legacyMcpResource(env),
          // NATH-68: offline_access survives the resource's scope intersection, so a refresh token for
          // /mcp keeps it and rotates (migration 0050 updates deployments seeded before this).
          allowedScopes: ["nathan:read", "nathan:admin", "offline_access", MEMBER_MCP_SCOPE, GROUP_OWNER_MCP_SCOPE],
          accessTokenTtl: 300
        }]), {
          // NATH-13: Gatekeeper's directory reads (client-credentials machine clients only).
          identifier: issuer.origin + "/directory",
          allowedScopes: ["nathan:directory.read"],
          accessTokenTtl: 300
        }, {
          identifier: appApiResource(env),
          allowedScopes: APP_API_SCOPES,
          accessTokenTtl: 300
        }, {
          identifier: issuer.origin + "/people",
          allowedScopes: ["nathan:people.read"],
          accessTokenTtl: 300
        }],
        scopeExpirations: {"nathan:read":"15m","nathan:admin":"5m"},
        allowDynamicClientRegistration: false,
        allowUnauthenticatedClientRegistration: false,
        // Public dynamic registration is disabled; only verified and allowlisted
        // Nathan admins may use Better Auth's authenticated client CRUD API.
        clientPrivileges: mayManageOAuth,
        resourcePrivileges: mayManageOAuth,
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
      ...(env.ENTERPRISE_SSO === "true" ? [sso(ssoPluginOptions())] : []),
      ...upstreamPlugins
    ]
  });
}
