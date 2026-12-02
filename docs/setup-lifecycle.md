# Nathan setup lifecycle: initial administrator, OAuth, enterprise SSO, SCIM and MFA

Nathan has one customer-owned identity runtime and one control plane. The **Cloudflare installer wizard** creates the first safe configuration; **Identity Studio** manages the same configuration after the initial bootstrap.

> **Security status:** The source, schema, unit tests and Worker dry-run bundles are implemented. Cloudflare OAuth, SCIM, SAML and WebAuthn protocol flows still require full real-account integration testing before production deployment.

## 1. Create the initial identity authority

The installer connects to a Cloudflare account with authorization-code + PKCE, chooses a managed DNS zone and a unique IdP hostname (recommended \`login.example.com\`), and checks Worker/database/domain conflicts.

New accounts are admitted by the installation's admission policy: invitation-only by default, with invitations created in Identity Studio, or self-service ([admission.md](admission.md)). The installer's first administrator is always admitted with the verified installer email.

The installer identity is the **root bootstrap authority**. The initial admin email must match its verified Cloudflare OAuth account email. There is no public "first visitor becomes admin" endpoint, default password or invitation link.

The wizard collects credentials for one of six social providers (Google, GitHub, Apple, Discord, Twitch or X), with exact \`https://login.example.com/api/auth/callback/<id>\` callback instructions from the shared registry. The first provider credentials are encrypted using AES-256-GCM in the customer's D1 database; \`NATHAN_CONFIG_KEY\` is generated and stored as a Worker secret. It is not written to the installer database or a source file.

The optional selections at initial install:
- **Domain-wide SSO:** one OIDC issuer for the root and approved subdomains.
- **Enterprise SSO:** compile the SSO plugin; configure OIDC providers and DNS verification in Studio after bootstrap.
- **SCIM directory:** optionally create a disabled transactional directory-only connection with a one-time bearer token.
- **MFA profile:** New installations default to Standard. Administrators enroll a passkey (recommended) or an authenticator app. Business requires both and a recent passkey sign-in. Federated AAL2/AAL3 assertion enforcement remains disabled until validated.

The Worker is uploaded privately and starts with an inactive flag. The installer applies migrations, installs secrets, disables workers.dev/preview ingress, attaches the exact custom domain, activates the IdP, and checks discovery/JWKS.

## 2. Claim the initial administrator safely

The installer writes \`nathan_bootstrap_status\` with the Cloudflare account's user ID and approved email. After deploying, the intended administrator:

1. Signs into Nathan using the configured social provider (or a supported enterprise IdP once verified).
2. Completes verified email authentication using **exactly the Cloudflare-verified bootstrap email**.
3. Returns to the wizard. It checks the verified Better Auth user, binds its stable user ID to the original Cloudflare installer identity, and promotes only that account to the initial admin role.
4. Opens \`https://login.example.com/security?setup=admin\`, chooses a passkey or authenticator app, saves any recovery codes privately, and selects **Complete initial setup**. Business requires enrollment of both methods.
5. Selects **Open Identity Studio** after verification. In new Standard installations, a successful passkey sign-in or authenticator code verifies the current session for 15 minutes. Confirming app enrollment with its first code counts. In Business, verification requires a passkey.
6. Returns to the installer. It will not complete until the server-side bootstrap state says complete.

Cloudflare identity verification, verified user identity, recorded bootstrap state and secure authenticator enrollment are independent controls.

**Important:** This product-specific recent passkey control does not automatically establish NIST AAL2 or AAL3, especially for users originally authenticated through upstream federation. Nathan must not issue elevated \`acr\` claims without verified evidence.

## 3. Identity Studio once deployed

Visit \`https://login.example.com/studio\` as a fully enrolled administrator. Settings are **real backend operations**, not decorative toggles.

| Feature | Wizard | Identity Studio |
| --- | --- | --- |
| Cloudflare account and DNS discovery | Yes | Read-only realm inventory after setup |
| IdP hostname, Worker and D1 provisioning | Yes | Deployment CLI / reviewed infrastructure change |
| Initial administrator | Cloudflare owner and verified account | See bootstrap status; add/revoke additional verified admins |
| Social login (Google, GitHub, Apple, Discord, Twitch, X) | Setup guides; encrypted first provider | Guided setup, add/rotate/enable/disable, test sign-in, encrypted runtime configuration |
| OIDC provider and RP clients | Enabled with initial Worker | Register individual external/Worker/gateway clients, including reviewed subdomain batches |
| Enterprise OIDC federation | SSO plugin opt-in | Register provider, obtain DNS TXT challenge, verify domain before login |
| Enterprise SAML federation | SSO plugin opt-in | Create from validated IdP metadata (disabled), verify domain, enable, choose provisioning, rotate certificates ([saml.md](saml.md)) |
| SAML applications (Nathan as IdP) | Nothing until an administrator generates a signing key | Generate and rotate the IdP signing key, register SPs bound to an application (disabled), enable/disable, update ([saml-idp.md](saml-idp.md)) |
| SCIM directory | Optional disabled initial directory connection | Create, list, enable/disable and rotate bearer token |
| Passkeys / TOTP | Enrollment required to complete initial admin | Self-service enrollment, authenticator inspection and passkey reauthentication |
| Hosted email sign-in | Off on a fresh installation | Configure the sender and enable `ENABLE_EMAIL_OTP` on the identity Worker. See [hosted email sign-in](oidc.md#hosted-email-sign-in). |
| MFA posture | Standard or Business profile | View effective policy and *increase* admin requirements without redeploying |
| Additional administrators | Not during initial install | Grant an existing verified user and revoke additional admins with session termination |
| Plugin code changes | Pinned Worker release | Requires reviewed build/deploy, not hot-loaded arbitrary JavaScript |

### OAuth providers and encryption

Each provider has one credential source: the CLI's \`NATHAN_PROVIDER_<ID>\` Worker secret, else credentials encrypted in \`nathan_oauth_providers\` (Studio or installer), else legacy Worker secrets. Credentials are never copied between sources, and Studio reports any that are present but unused. Disabling a provider never falls back to other credentials. A single conditional D1 write prevents disabling a provider unless another enabled provider has a test sign-in by a current administrator against its current credentials (or password/enterprise SSO is enabled and usable by an administrator). Changing credentials by any path voids the test. See [providers.md](providers.md).

A parent Nathan instance can also be a sign-in method ("Sign in with Nathan", provider id \`nathan\`, NATH-51). It is configured with the parent's exact issuer, a client registered in the parent's Studio for \`https://<this host>/api/auth/callback/nathan\`, and an explicit "trust the parent's email_verified (same owner)" flag, and has the same lifecycle as the social providers. Endpoints come only from the parent's discovery document. Account creation still follows this instance's admission policy, and the parent's MFA never counts as local assurance. See [nathan-upstream.md](nathan-upstream.md).

\`NATHAN_CONFIG_KEY\` is held in Cloudflare Workers Secrets; losing it renders managed provider credentials undecryptable. Operators must back up the key in a separate secure secrets manager and rotate credentials deliberately. Encryption at rest does not eliminate the need for access controls, database backups, key rotation, and incident handling.

### Enterprise OIDC federation

A registered enterprise provider starts **untrusted**. Better Auth's SSO plugin requires proving ownership of the claimed domain through a TXT record, such as \`_better-auth-token-acme-entra.acme.example\`. Nathan displays the actual provider-generated token, never invents one. Identity Studio calls the domain-verification endpoint only for a verified and currently authorized administrator.

Direct Better Auth SSO management HTTP endpoints are blocked; only authenticated Studio management APIs may register, update, or verify enterprise providers.

### Enterprise SAML federation

Inbound SAML connections (NATH-10) are created in Identity Studio from validated IdP metadata, start disabled, can only be enabled after the same DNS TXT domain verification, and never create accounts unless the connection uses just-in-time provisioning for its verified domain. Nathan requires signed assertions, rejects repeated SAML parameters, SHA-1, IdP-initiated responses and replays, and supports certificate rotation (compare-and-swap, so concurrent rotations cannot overwrite each other). Metadata checks, including fetches of admin-supplied metadata URLs, are audited. Encrypted assertions, signed AuthnRequests and single logout are not supported. Setup per IdP: [saml.md](saml.md). Live IdP tenants have not yet been tested.

### SCIM 2.0

SCIM is not the same as SSO. It provisions directory identities and group data, whereas OIDC/SAML authenticate users.

Nathan stores SCIM connection metadata and **one-way SHA-256 hashes** of its high-entropy bearer tokens in D1. The directory itself uses one SQLite-backed Durable Object per connection with atomic transactions. Its endpoints are \`/scim/v2/<connectionId>/Users\` and \`/Groups\`; each connection has a scoped, independently revocable token.

New connections are **directory-only**: users and groups are staged transactionally, and nothing is linked, created, granted or revoked. Turning on linking per connection (NATH-11) adds identity linking by immutable externalId (first link only by a verified email on the verified domain), optional just-in-time creation, fail-closed deprovisioning with session and token revocation and back-channel logout, and explicit group mapping. SCIM never assigns admin rights or application roles. Setup for Okta and Entra: [scim.md](scim.md).

Better Auth's official SCIM plugin depends on interactive transaction features unavailable on D1; Nathan therefore uses its own outpost storage boundary. Do not enable the official D1-backed plugin as though it were equivalent.

### Additional administrators

The root owner comes from Cloudflare-authorized bootstrap. Additional admins must first sign in and verify their email, then be explicitly approved in Studio by an administrator whose session meets the installation’s verification policy. The grant records the exact Better Auth user ID and verified email. Revoking a grant removes access and invalidates Better Auth sessions. The bootstrap root cannot be revoked by a normal Studio endpoint.

### Authentication policy

The wizard offers Standard or Business. The CLI and hosted wizard configure Standard with `NATHAN_ADMIN_STEPUP_REQUIRED=true` and `NATHAN_ADMIN_STEPUP_METHOD=passkey-or-totp`. On an existing deployment with step-up enabled, omitting the method keeps passkey-only verification. Studio can tighten its effective policy from Standard, such as requiring both enrolled authenticators or a recent passkey for privileged management. On shared issuers configured for passkey-or-TOTP verification, before requiring a recent passkey, the owner and every enabled delegate must enroll one. Future delegates must enroll a passkey before promotion. If a delegate was already locked out under an older override, revoke their grant, have them enroll a passkey as an ordinary user, then restore their grant. The initial owner uses Cloudflare operator recovery. Dedicated Access-protected management hosts keep their existing first-key enrollment after promotion. A routine web toggle cannot lower a deployment's hard security floor. OAuth redirect validation, cookie protections, MFA proof verification and default-deny authorization are never tradeable convenience features.

## 4. Recovery, upgrades and key custody

**No unauthenticated HTTP break-glass backdoor.** If the only administrator is locked out, recovery belongs to an authorized Cloudflare account operator with audited D1/Workers access and a documented change procedure. Do not simply set \`emailVerified\` or update an OAuth redirect URI to take over an account.

Before upgrades, back up D1, Worker secrets (through a proper secret-management escrow), compiled release manifest and DNS/route plans. Migrations are pinned and hash-checked. Test key rotation without dropping existing JWKS signing keys prematurely.

## 5. Validation before production

See [staging-checklist.md](staging-checklist.md). Integration tests must cover:
- Cloudflare OAuth identity → Better Auth verified user → secure bootstrap → MFA enrollment → verification with the configured administrator authenticator.
- Wrong Cloudflare owner, email mismatch, replayed installer job, forged session cookie and MFA-bypass attempts.
- Setup and rotation of all six social providers from wizard, Studio and CLI without leaking client secrets or the Apple key.
- Enterprise OIDC registration, TXT ownership verification, untrusted-provider rejection and account-linking safety.
- Sign in with Nathan against the real parent: discovery from the exact issuer, a verified and an unverified parent address, admission refusal and invitation claim, linking to a verified child account, and a Studio test sign-in ([nathan-upstream.md](nathan-upstream.md)).
- SCIM group/user CRUD, duplicate externalId rejection, disabled connection, token rotation/revocation, PATCH and concurrency, with no automatic auth access.
- Added admin grant and revocation, including online authorization checks and expired bearer tokens.
- Live Cloudflare D1, Workers and SQLite Durable Object behavior, recovery drills and independent protocol review.

Only a staging test with a real Cloudflare account can validate the end-to-end deployment and OAuth callback behavior. A green CI build alone is not evidence of production IAM safety.
