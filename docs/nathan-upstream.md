# Sign in with Nathan: a parent Nathan instance as an upstream (NATH-51)

One Nathan instance (the **child**) can let people sign in with their account on another Nathan instance (the **parent**). The first use is Insure's dedicated instances, `insure-id-stg.gmac.io` and `insure-id.gmac.io`, which federate to the gmacko parent at `id.gmac.io`. The child keeps its own users, sessions, clients, admission policy, administrators and signing keys. The parent is only a sign-in method there, like Google or GitHub.

It is provider id `nathan` in the shared provider registry (`src/shared/providers.mjs`), so it has the same lifecycle as the six social providers ([providers.md](providers.md)): one credential source, encrypted storage, Studio add/rotate/enable/disable, a recorded test sign-in, isolation when its credentials can't be used, and audit events.

## Configuration

| Field | Stored | Notes |
| --- | --- | --- |
| Parent issuer | `config` (clear) | Exactly the issuer the parent publishes. For a Nathan parent this is `https://<parent host>/api/auth`, e.g. `https://id.gmac.io/api/auth`. HTTPS, no trailing slash, query or fragment. It can't be the child's own origin. |
| Client ID | `client_id` (clear) | The client registered on the parent. |
| Client secret | `secret_fields` | AES-256-GCM under `NATHAN_CONFIG_KEY`, AAD `nathan:provider:v2:nathan:clientSecret`. Never returned by any API. |
| Button name | `config` (clear, optional) | Plain text, 1 to 40 characters (`A-Z a-z 0-9 space . ' & ( ) _ -`). "gmacko ID" shows **Sign in with gmacko ID**; empty shows **Sign in with Nathan**. |
| Trust the parent's `email_verified` (same owner) | `config` (clear) | Required; the only accepted value is `true`. See below. |

The CLI equivalent is `node scripts/nathan.mjs providers add nathan --apply` (Worker secret `NATHAN_PROVIDER_NATHAN`), with the same precedence rules as the other providers.

**Configured after install, never as the first administrator's sign-in (review B1).** The hosted installer and the CLI setup wizard (`npm run wizard`) offer only Google, GitHub, Apple, Discord, Twitch and X for the first administrator, and the installer's server refuses `nathan` whatever its form sends. Its bootstrap step also refuses to bind an account the upstream can reach (linked to `nathan`, or the upstream configured in D1). The installer binds the first administrator without deleting factors or issuing an enrollment code, so a compromised parent could register its own passkey on the owner's account first and keep it, while an honest owner linked only to `nathan` would be stuck at `ENROLLMENT_CODE_REQUIRED` with nothing able to issue a code. Configure the upstream on the child after install, with `nathan child upstream` (the child kit, NATH-23) or in Identity Studio, and bind an owner the parent can reach with `nathan child promote`, which wipes the owner's factors and issues the code. `nathan admin promote` (and `nathan-worker-admin promote`) refuses an account linked to `nathan`, and any instance with the upstream configured (the D1 provider row or the `NATHAN_PROVIDER_NATHAN` Worker secret), and points to `child promote` (review S2).

**Once configured, assume the parent touched every factor.** Nathan doesn't record where a passkey or authenticator app came from, so removing the upstream later doesn't make the factors already on the instance local again. If the upstream was ever configured on an instance, even if it has since been removed, delete the account's passkeys and authenticator apps (with backup codes) before any `nathan admin promote`. Prefer `nathan child promote`, which does that, revokes every session and issues the one-time enrollment code in one D1 batch. `admin promote` only checks whether the upstream can reach the account now: a link to `nathan`, the D1 provider row or the `NATHAN_PROVIDER_NATHAN` secret. The installer's bootstrap step checks the same three (re-review SF-2).

**Discovery only.** There are no hand-entered endpoints. On save (and once per isolate every ten minutes afterwards) Nathan reads `<issuer>/.well-known/openid-configuration`, without following redirects, and requires:

- `issuer` equal to the configured issuer, character for character;
- `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint` and `jwks_uri` all HTTPS on the issuer's own origin, so a discovery document can never send the client secret, the access token or the browser to another host;
- at least one asymmetric ID token algorithm (`EdDSA`, `ES*`, `RS*`, `PS*`); `none` and `HS*` are never accepted. A Nathan parent signs with EdDSA (Ed25519);
- if advertised: the `code` response type, PKCE `S256` and `client_secret_basic`.

A save that fails any of these is refused and audited (`oauth_provider_update` / `failed_validation`), with the reason code in the message. If the parent's discovery fails later, the provider is turned off on its own (`nathan_provider_health` reason `unusable_credentials`, the NATH-17 isolation rule): its button disappears and its sign-in is refused, and every other method keeps working. It comes back by itself when discovery succeeds again; a failure is retried after one minute.

## The flow

Callback to register on the parent: **`https://<child host>/api/auth/callback/nathan`**. Studio shows it with a copy button.

1. The hosted button starts Better Auth's redirect flow through its first-party `genericOAuth` plugin (`src/auth/nathan-upstream.mjs`): authorization code, PKCE S256, `state` (kept in D1 and bound to the browser by a signed `SameSite=Lax` cookie), a `nonce`, and scopes `openid email profile`.
2. The parent signs the user in (its own passkeys, providers and MFA) and redirects back. Better Auth checks the RFC 9207 `iss` parameter against the issuer.
3. The child exchanges the code at the discovered token endpoint with `client_secret_basic` and the PKCE verifier.
4. The ID token is **required and verified**: signature against the parent's JWKS, the discovered algorithms, `iss`, `aud` (and `azp` when there are several audiences), `exp` and `iat` (30 s skew), and the `nonce` stored in this authorization's state.
5. A Nathan parent puts email and profile claims in UserInfo, not in the ID token (OIDC Core 5.4 allows this for the code flow). The child reads the discovered UserInfo endpoint with the access token from the same exchange and uses it only when its `sub` equals the verified ID token's `sub` (OIDC Core 5.3.2).
6. The account key is **issuer-qualified**: `account.accountId = "<issuer>#<sub>"`. Pointing the provider at another issuer can never sign in to accounts the previous one created.

A client-submitted ID token (`/sign-in/social` or `/link-social` with `idToken`) is refused for every provider (`ID_TOKEN_SIGN_IN_DISABLED`), and the upstream's verifier also refuses any ID token that didn't come from this child's own code exchange.

## Trust, admission and linking

**Email trust.** An account is created or linked only when both of these hold:

1. the parent asserts `email_verified` exactly `true` (the boolean; `"true"` doesn't count) for a well-formed address, and
2. an administrator has marked this parent as trusted for email verification.

Anything else is refused outright: no account, no placeholder address, no linking. Refusals are audited as `nathan_upstream_signin` by `system:nathan-upstream`, with outcome `refused_<reason>`: `email_unverified`, `untrusted_upstream`, `invalid_claims`, `userinfo_subject_mismatch`, `userinfo_unavailable`, `id_token_missing`, `id_token_invalid`, `id_token_nonce` or `client_id_token`.

**Why this differs from enterprise OIDC.** Enterprise OIDC connections ([saml.md](saml.md), `src/auth/enterprise-oidc-policy.mjs`) never trust an IdP's `email_verified` (`trustEmailVerified: false`). A customer's IdP can assert any address, so the only proof Nathan accepts there is the connection's DNS-verified domain. That rule doesn't fit a parent Nathan: its users have arbitrary addresses (gmail and others) that no domain proof covers. The parent, though, is another Nathan instance run by the **same owner**. It proves addresses itself, by email verification or through providers that verify them under the rules in [providers.md](providers.md). So the child accepts the parent's `email_verified`, but only after an administrator explicitly ticks "Trust the parent's email_verified (same owner)". The trust is a property of this configuration, never of the provider name. Don't tick it for a parent operated by someone else. Anyone who controls that parent could then sign in to or create any account here whose address they can mark verified.

**Admission.** Account creation goes through the installation's admission policy ([admission.md](admission.md)) like every other method, with method `social:nathan`. Invitation-only (the default) creates an account only for an address with an open invitation, which a verified parent address can claim. Self-service creates it for any verified parent address. A refused sign-in returns to `/sign-in?error=ACCOUNT_NOT_ADMITTED`. Like a verified social address, a verified parent address replaces a provisional password account someone squatted on an invited address.

**Linking** follows the same rules as social providers ([providers.md](providers.md#email-trust-and-account-linking)). No provider is trusted by name (`trustedProviders: []`). A parent account links to an existing child account only when the parent's address is verified, the child account's address is already verified (`requireLocalEmailVerified`), and the addresses are equal. Different-email linking and profile overwrite are off.

**No borrowed assurance.** The child takes only `sub`, `email`, `email_verified`, `name` and `picture` (HTTPS only) from the parent. The parent's `amr`, `acr` (Nathan sends `acr: "0"`), `auth_time` and any `nathan_amr`/`nathan_acr` claims are ignored. A sign-in through the parent creates no `nathan_admin_assurance` row, so tokens the child issues carry no `nathan_amr`/`nathan_acr` from it, and it never counts as the child's administrator step-up. MFA on the parent isn't local MFA. Administrator rights on the child still need the child's verified-email allowlist and an explicit grant; parent administrators get nothing automatically.

**No administrator credentials from a parent session.** Issuer-qualified account ids don't isolate one parent from another: implicit email linking attaches whichever trusted parent's subject to the existing verified user with that address. So a compromised parent can get a child session for any account whose address it marks verified. The child records each session that the `nathan` callback creates (`nathan_upstream_sessions`, migration 0039), and also the session Better Auth issues in its place when such a session enables, disables or first verifies an authenticator app (review S3). For an administrator (the `admin` role, or the bound bootstrap owner), such a session can't enroll, replace or remove a passkey or authenticator app, generate backup codes, change any other credential, or end sessions (`/revoke-session`, `/revoke-sessions`, `/revoke-other-sessions`) (`UPSTREAM_SESSION_CREDENTIALS`, whatever the security profile), until that session has verified an already enrolled factor. Better Auth doesn't ask for the TOTP code on a redirect sign-in, so an administrator with an authenticator app can step up in the same session; a factor enrolled in that session never counts. Privileged Studio and MCP access from a parent session always needs that local step-up too, even where `NATHAN_ADMIN_STEPUP_REQUIRED` is off (review S2). Removing the last passkey, or the authenticator app, needs a passkey verified in the same session; a TOTP step-up isn't enough (`LAST_FACTOR_REMOVAL`, review N3). Ordinary users can still add a passkey from a parent session. Migration 0040 signed out every session of an account linked to `nathan` once, because sessions from before 0039 carry no marker (review S4).

**The operator vouches for an administrator's first factor (review B1).** An administrator with no passkey and no verified authenticator app enrolls the first one only from a session that redeemed a one-time enrollment code on `/security`, when the parent can reach the account (it is linked to `nathan`, or the session is a parent session) or an operator issued a code for it. That holds for a local session as much as a parent one; any other attempt gets `ENROLLMENT_CODE_REQUIRED`. The codes come from:

- `nathan child promote`, which deletes all of the owner's passkeys and authenticator apps (with backup codes), revokes every session and issues the code in the same D1 batch, and prints it once in the operator's terminal ([child-provisioning.md](child-provisioning.md#owner-promotion));
- an administrator grant in Studio (review S1). Every grant now signs the grantee out everywhere. When this instance has the Nathan upstream configured, or the grantee is linked to `nathan`, the grant also deletes the grantee's factors and returns a code once to the granting administrator, because Nathan can't tell which factors a parent session enrolled. The grantee then re-enrolls with the code.

A grant to someone who is already an active administrator, when the upstream can reach them, is refused with `admin_reenrollment_conflict` (409): it would have to wipe a working administrator's factors, and the last-passkey trigger (migrations 0028/0029) protects them. To make an administrator re-enroll, revoke the grant and grant it again.

**The database enforces it too (migration 0041, review S1).** The request gate checks once per request, so a passkey registration or TOTP verification that passed the gate just before a promote or grant batch could insert its factor just after the batch and survive the wipe. D1 triggers refuse to add a passkey or authenticator app to a user, or to verify one, while that user's enrollment code is unredeemed (outstanding, expired or voided): `ENROLLMENT_CODE_REQUIRED` from `RAISE(ABORT)`. Redeeming the code marks it used before the redeeming session enrolls, so the legitimate path passes; the gate still lets only that session enroll. Once the first passkey, or a verified authenticator app, exists, its code row is deleted, so a spent code never demands a new one later (for example after the upstream is removed and the user is granted again).

**A parent session can void the code.** Five wrong codes for one user void the outstanding code, and a parent session for that account can submit them, so a compromised parent can deny the owner enrollment (it still can't enroll a factor). The audit shows it as `admin_enrollment_code` / `failed` rows. The remedy: disable the Nathan upstream on the child (Studio, or remove the `NATHAN_PROVIDER_NATHAN` secret), then run `nathan child promote` again (or revoke and re-grant an administrator), which wipes again and issues a new code. With the upstream off the parent can't void it again, so the owner signs in with another of the child's methods (for example a child-specific Google or GitHub client; email-code sessions can't redeem), redeems the code and enrolls. Turn the upstream back on afterwards only if the parent is trusted again.

Administrators the parent can't reach, such as a Cloudflare-authorized bootstrap owner on an instance without the upstream, keep the installation's usual first-factor rules.

The pending, not yet promoted owner of a new child is an ordinary user, as before, and can add factors from a parent session. That exemption is kept on purpose, but it no longer matters: promotion deletes whatever that account holds, so nothing a parent session enrolled before promotion carries into administrator rights.

## Studio lifecycle

Identity Studio → **Social login providers** → **Nathan upstream**. Everything in [providers.md](providers.md#studio-rules) applies:

- Save/rotate (verified, enrolled administrator; audited `oauth_provider_update`), which also re-reads discovery. Saving enables the provider and voids its test.
- Enable/disable with `CONFIRM ENABLE nathan` / `CONFIRM DISABLE nathan`, under the last-login-method rule.
- **Test sign-in.** Sign in through the parent as an account linked to a child administrator. The test is recorded against the credential version.
- Isolation: if `NATHAN_CONFIG_KEY` can't decrypt the row, or the parent's discovery fails, only this provider turns off.
- The card links to the parent's Identity Studio (`<issuer origin>/studio`) once an issuer is saved.

## Owner steps

On the **parent** (for example id.gmac.io), in Identity Studio → OAuth clients, register one client per child:

| Field | Value |
| --- | --- |
| Name | e.g. `Insure ID (staging)` / `Insure ID (production)` |
| Kind | `external` (confidential; not public) |
| Redirect URI | `https://<child host>/api/auth/callback/nathan`, e.g. `https://insure-id-stg.gmac.io/api/auth/callback/nathan` |
| Scopes used | `openid email profile` (the child requests no others) |

Studio creates it with `client_secret_basic`, PKCE required and consent on. Copy the client secret: it's shown once. People see the parent's consent page the first time they sign in to each child.

On each **child**, in Identity Studio → Social login providers → Nathan upstream: issuer `https://id.gmac.io/api/auth`, the client ID and secret, an optional button name (e.g. `gmacko ID`), tick the trust box, save, then run **Test sign-in** as an administrator. Choose the admission mode (invitation-only by default) under Account admission.

## Relation to the fleet plan

This is the first, compatible step of track C ("Federation") in [plans/2026-11-22-dogfood-studio-fleet.html](plans/2026-11-22-dogfood-studio-fleet.html): the child adds the parent as an upstream with an exact issuer, endpoints and keys pinned through discovery, issuer-qualified subjects, and the child's admission policy still deciding who gets an account. Admin power on a child still comes only from a child-side grant. Not included yet: fleet enrollment codes (the administrator enrollment codes above are a different, local mechanism), the parent fleet registry, management credentials and the per-child "auto-admit parent users" switch (today, use self-service admission or invitations). The trust flag here is the per-child opt-in that the fleet's enrollment consent will later set.

## Not verified yet

Federation is tested end to end between two built Nathan Workers in workerd (`tests/runtime/nathan-upstream.test.mjs`), and the verifier's rejections (issuer, audience, nonce, expiry, signature, algorithm) in `tests/nathan-upstream.test.mjs`. A live run against id.gmac.io needs the owner's client registration above.
