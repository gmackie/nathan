# Sign in with gmacko in a Better Auth app (NATH-23)

Each gmacko app keeps its own Better Auth, its sessions and every sign-in method it has. It adds **Sign in with gmacko** as one more provider against its own Nathan child at `https://id.<app host>/api/auth`, which is linked to the gmacko parent at `https://id.gmac.io`. Provision the child and register the app's client first ([child-provisioning.md](child-provisioning.md)).

The provider is one file: [`kit/better-auth-gmacko/gmacko.ts`](../kit/better-auth-gmacko/gmacko.ts). Copy it into the app's auth package. In create-gmacko-app that is `packages/auth/src/gmacko.ts`, and CREA-12's `nathan.ts` can adopt it. The same file runs unchanged on every supported Better Auth line:

| Better Auth | Line | Callback (register exactly this redirect URI) | How the nonce is bound |
| --- | --- | --- | --- |
| 1.5.x | legacy | `https://<app host>/api/auth/oauth2/callback/nathan` | The kit sets a short-lived nonce cookie and checks it in the callback |
| 1.6.x | legacy | `https://<app host>/api/auth/oauth2/callback/nathan` | Same |
| 1.7.2 and later | modern | `https://<app host>/api/auth/callback/nathan` | Better Auth's own state. The kit also requires the claim |
| `pkg.pr.new/better-auth/better-auth@e9a2a6d` (pinned as "1.5.5" by Packasino, Calzone, Crucible and others; really 1.7.0-beta.2) | unsupported | — | None in that build. The kit refuses to start: upgrade `better-auth` and `@better-auth/core` to 1.7.14 or later, with better-call 1.4.4, as Preflight did (PREFLT-108) |

The kit detects the line at startup: on 1.5/1.6, `genericOAuth` registers its own `/oauth2/callback` endpoint. `kit.callbackPath` reports the result. If the app's base path is not `/api/auth`, prefix that instead.

## What it enforces

These are the CREA-12 linking rules plus the checks of NATH-51 (Nathan's own upstream provider):

- **Fixed endpoints.** Better Auth gets Nathan's endpoints explicitly: `<issuer>/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo` and `/jwks`. A discovery document can never redirect the browser or the client secret. Discovery must still name the same issuer, exactly those endpoints and an asymmetric signing algorithm (Nathan signs EdDSA), or every sign-in is refused.
- **Code flow.** Authorization code with PKCE S256, `state`, a nonce and the RFC 9207 `iss` check.
- **Verified ID token.** It is required. Its signature is checked against the issuer's JWKS, along with `iss`, `aud` (and `azp` when there are several audiences), `exp`, `iat` and the nonce, with 30 seconds of clock tolerance.
- **Email from UserInfo.** A Nathan issuer puts email and profile claims only in UserInfo. The kit reads them with the same exchange's access token and uses them only when UserInfo's `sub` equals the ID token's.
- **Verified email only.** `email_verified` must be the literal `true`. Anything else, including the string `"true"`, refuses the sign-in.
- **One subject per issuer.** The account is keyed `issuer#sub`. A returning sign-in resolves by that key, never by email. A gmacko email change never rewrites the local email (`overrideUserInfo: false`).
- **Linking.** A first gmacko sign-in links to an existing local user only when Nathan verified the email, the local user's email is verified too, and the user holds no other subject from that issuer. The second condition refuses a link to an address someone registered without proving it. The guard is an `account.create.before` hook that throws: on 1.5/1.6 a vetoed link would otherwise still sign the caller in. Nathan is listed in `trustedProviders`.
- **Redirect only.** An ID token posted to `/sign-in/social` or `/link-social` for `nathan` gets 400 `GMACKO_ID_TOKEN_NOT_ACCEPTED`.

## Install

```sh
pnpm add jose @better-auth/core@<exactly your better-auth version>
```

The kit imports `@better-auth/core/context`. pnpm does not expose transitive packages, so the app needs `@better-auth/core` as a direct dependency, pinned to the same version as `better-auth`.

## Server

```ts
import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { gmackoSignIn, resolveGmackoConfig, withGmacko } from "./gmacko";

const gmackoConfig = resolveGmackoConfig({
  issuer: env.NATHAN_ISSUER,            // https://id.<app host>/api/auth
  clientId: env.NATHAN_CLIENT_ID,
  clientSecret: env.NATHAN_CLIENT_SECRET,
}); // undefined when none is set: the provider is simply absent
const gmacko = gmackoConfig && gmackoSignIn(gmackoConfig, {
  onRefuse: reason => logger.warn("gmacko sign-in refused", { reason }), // never includes tokens or claims
});

const options = {
  // ...the app's existing options (database, emailAndPassword, socialProviders, plugins, hooks)
  plugins: [
    ...existingPlugins,
    // One genericOAuth plugin. If the app already has one, add gmacko.provider to its config array.
    ...(gmacko ? [genericOAuth({ config: [gmacko.provider] })] : []),
  ],
};
export const auth = betterAuth(gmacko ? withGmacko(options, gmacko) : options);
```

`withGmacko` composes with the app's own `hooks.before`, `databaseHooks.account.create.before` and `account.accountLinking.trustedProviders` instead of replacing them. To wire it by hand, use these pieces:

- `gmacko.before` as `hooks.before`. If the app already has one, call `isPostedGmackoIdToken(ctx.path, ctx.body)` in it and throw.
- `gmacko.accountCreating` in `databaseHooks.account.create.before`.
- `gmacko.trustedProviders` in `account.accountLinking.trustedProviders`.

Leave the app's `accountLinking.enabled` on. Don't set `allowDifferentEmails` for gmacko.

## Client

```ts
// 1.7.x
await authClient.signIn.social({ provider: "nathan", callbackURL: "/" });
// 1.5.x / 1.6.x (genericOAuthClient plugin)
await authClient.signIn.oauth2({ providerId: "nathan", callbackURL: "/" });
```

The button says **Sign in with gmacko** (`GMACKO_DISPLAY_NAME`). Expo apps that pair from a web session need no native flow. A native app uses the app's existing `expo()` plugin flow against the same provider.

## Configuration per stage

| Secret | Value |
| --- | --- |
| `NATHAN_ISSUER` | `https://id.<stage host>/api/auth` |
| `NATHAN_CLIENT_ID` | from the child's Studio |
| `NATHAN_CLIENT_SECRET` | from the child's Studio (shown once) |

Deliver them with `node scripts/nathan.mjs child deliver --stage <stage> --issuer <child issuer> --cwd <app repo> --apply`. It reads the values from masked prompts and pipes them to `forge secret set --stdin`. Llavero can deliver them instead. All three set or none: a partial configuration fails at startup.

Order: register the client (it starts disabled) → deliver the secrets → deploy the app → enable the client in the child's Studio → test a new user, an existing verified user, and an existing user whose email is unverified (refused).

## Refusals

`onRefuse` receives one of these codes. The browser only sees Better Auth's generic error redirect.

| Code | Meaning |
| --- | --- |
| `gmacko_discovery_failed` | Discovery is unreachable, names another issuer or other endpoints, or offers no asymmetric algorithm |
| `gmacko_no_id_token`, `gmacko_id_token_invalid` | Missing ID token, or a bad signature, issuer, audience, `azp` or expiry |
| `gmacko_nonce_mismatch` | The ID token's nonce is not the one this browser's sign-in requested |
| `gmacko_userinfo_unavailable`, `gmacko_userinfo_subject_mismatch` | UserInfo failed, or is about another subject |
| `gmacko_no_subject`, `gmacko_no_email`, `gmacko_email_not_verified` | Unusable claims |

An account refusal (an unverified local email, or a second subject) is an `APIError` `GMACKO_ACCOUNT_REFUSED` from the account hook. Better Auth turns it into an `unable_to_link_account` (or similar) redirect with no session.

## Tests

`npm run test:gmacko-kit` runs `kit/better-auth-gmacko/test/gmacko.test.mjs` against Better Auth 1.5.5, 1.6.27, 1.7.14 and 1.7.26. Each version is installed in a temporary directory and runs against a stub Nathan child: EdDSA, no email in the ID token, a bearer UserInfo endpoint and a PKCE-checking token endpoint. The suite covers new users, linking, both refusal paths for linking, nonce, issuer, audience, UserInfo-subject and discovery tampering, secret confinement, posted ID tokens and hook composition. The `GMACKO_KIT_EXTRA` value in `test/run-matrix.mjs` adds the e9a2a6d preview and checks that the kit refuses it at startup.

## Notes for the app threads

- **Creator (CREA2-9, PR #26, 1.6.27):** its `nathan.ts` reads `email` and `email_verified` from the ID token. A real Nathan issuer sends them only in UserInfo, so every sign-in against `id.creator.gmac.io` would be refused (`nathan_no_email`). It also sends no nonce, and it lets Better Auth take endpoints from discovery. Replace it with this kit.
- **Preflight (PREFLT-108, PR #134, 1.7.14):** the CREA-12 1.7 block gets endpoints and the userinfo fallback from discovery. Its issuer pin covers the ID token, but not where the client secret is sent. The kit pins the endpoints.
- **FabForge (FAB-21, 1.7.26):** use the kit as is.
