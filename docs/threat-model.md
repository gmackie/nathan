# Nathan threat model (v0.1, pre-release)

Nathan is an identity provider. An attacker who compromises its signing keys, OAuth clients, session records, or policy rules can potentially compromise every relying application. This document is a **threat-model draft**, not a completed assessment.

## Assets and trust boundaries

**Critical assets:** Better Auth users and credentials, passkeys/TOTP secrets, signed OAuth codes/tokens, signing keys, verified federation claims, upstream IdP credentials, OIDC client registry, administrator sessions, Cloudflare API/OAuth tokens, private Worker routes, gateway session handles, email recovery links, and audit events.

**Boundaries:** public Internet to Cloudflare Worker; browser to Nathan IdP; IdP to its D1 database; browser to gateway; gateway to private Worker through service binding; hosted installer to Cloudflare account API; Nathan to external upstream IdPs; trusted core to third-party plugins/extensions.

**Attackers:** unauthenticated Internet clients, malicious registered OAuth clients, compromised end-user sessions, tenants attempting cross-tenant impersonation, compromised OAuth providers, malicious npm plugins, insider admins and attackers with Cloudflare deploy permissions.

### Shared Studio hostname

The public issuer and the administrator hostname share a Worker and database. The public host refuses the Studio namespace. The administrator host checks the exact Cloudflare application assertion, local email allowlist and current custodian status before opening any management cookie. Nathan checks its session and factor policy for privileged calls. A separate Access policy controls external MFA. Access application or IdP policy changes therefore require an administrator sign-in rehearsal. The public issuer remains the audience and source of metadata for relying applications.

### Application tenants and Kanbanger

A confidential app machine client can request entitlements only for its bound application. It may assert workspace actors for tenant operations when it has the write scope. A compromised client with that scope can act as other workspace members within the same application. Nathan checks current grants before each mutation and guards the write against concurrent authority changes. Store the machine secret only on the app server and give readers a separate read-only client.

Passkey-backed instance administration additionally requires a signed ID token for the same Nathan subject and a client bound to the same app. Nathan checks the exact current passkey session. Account admission is separately opt-in because it can let new verified identities create Nathan accounts. Direct tenant grants cannot create app-wide administrators. Workspace keys and subject mappings must be immutable in the app.

With external Nathan sign-in, the upstream can assert verified email for federated workspace users. App-owned Nathan reserves local app administrator accounts against upstream linking and records prior upstream reach even after unlinking. Use fresh local identities for app administrators on installations with incomplete historical linking records.

Staging must exercise the 60-second fail-closed boundary on browser and machine requests, trust in the Access email issuer, cross-app isolation, last-owner races, admission invitation expiry and revocation, and back-channel logout. A local runtime suite is one part of verification.

## Threat register

| ID | Threat | Required defense | Current state |
| --- | --- | --- | --- |
| T01 | Forged ID/access tokens | Strict JWT issuer, audience, signature algorithms, JWKS and key rotation | Implemented in gateway/SDK; live tests pending |
| T02 | Authorization code interception | S256 PKCE, exact redirect, single-use code | Better Auth + gateway configured; E2E pending |
| T03 | OAuth login CSRF / mix-up | Random state, nonce, issuer check, short-lived encrypted flow state | Gateway implementation; E2E pending |
| T04 | User-to-user token substitution | Token audience/resource binding, session/account checks | Partial; test matrix pending |
| T05 | Unverified email claim | Never promote unverified email into application identity | Gateway email forwarding hardened |
| T06 | MFA bypass through social or passkey login | Central verified AAL/ACR, step-up, enrollment and recovery | **Not complete**; high profile must fail closed |
| T07 | Direct upstream Worker bypass | Remove all public routes, previews and workers.dev; verify bindings | Installer checks visible exposure; audit pending |
| T08 | Header spoofing | Strip incoming identity headers before trusted forwarding | Implemented; integration tests pending |
| T09 | Session fixation or replay | Opaque random handles, hashed D1 storage, host-only Secure HttpOnly cookies | Implemented; concurrency tests pending |
| T10 | Session persists after logout | Verified signed back-channel logout, revoked D1 record | Receiver built; interoperability pending |
| T11 | Cross-origin state-changing request | Same-origin check + CSRF protections | Gateway/Studio/installer protected; browser tests pending |
| T12 | Cached private responses | Explicit no-store and origin-only proxy | Gateway hardened |
| T13 | Credential stuffing / distributed brute-force | Atomic shared rate-limit storage, provider-specific rules | D1-backed rate limits configured; load testing pending |
| T14 | Rogue OAuth client registration | Admin allowlist and Better Auth clientPrivileges, DCR disabled | Implemented; privilege regression tests pending |
| T15 | Installer token theft | Encrypt D1 tokens, host-only cookies, no browser token exposure | Hosted preview implemented; live review pending |
| T16 | Plugin supply-chain compromise | Pinned lockfile, independent review, no arbitrary runtime eval | Initial controls; release attestation pending |
| T17 | Signing key exfiltration or unexpected rotation | Least-privilege secrets, verified rotation and secure backup | **Not complete** |
| T18 | Audit-log manipulation | External tamper-evident export and administrative separation | D1 audit events exist; immutable export pending |
| T19 | D1 race / transaction failure | Atomic one-time operations, idempotent migrations, adversarial concurrency tests | Unit schema tests only; load tests pending |
| T20 | Cloudflare zone or OAuth scope confusion | Exact account/hostname inspection, least privilege, explicit plan diff | Preview checks implemented; real account tests pending |
| T21 | Account takeover through social email linking (unverified Discord/X/GitHub emails, provider squatting) | No provider trusted by name; link only on provider-verified email to a verified local user; unverified/absent emails become `.invalid` placeholders; GitHub primary+verified only (NATH-9) | Implemented and workerd-tested against mocked providers; live provider verification pending |
| T22 | Theft or misuse of the Apple .p8 signing key | Encrypted under NATHAN_CONFIG_KEY with provider+field AAD, never returned by any API; only ≤1 h ES256 client secrets minted in memory (NATH-9) | Implemented; key rotation is a manual Studio update |
| T23 | Administrator lockout or stale credentials through provider management (shadowed rotations, tests against old credentials, concurrent disables) | One credential source per provider with no copying; Studio refuses saves while the CLI secret exists and reports unused credentials; tests bound to a keyed credential version; disable requires an enabled provider tested by a current admin (or admin-usable password/SSO) in one conditional D1 write; all denials audited (NATH-9) | Implemented; unit and workerd tests, including concurrent disables |
| T24 | Forged, replayed or downgraded SAML assertion; rogue enterprise IdP claiming foreign addresses | Pinned IdP certificates, signed assertions, Nathan's pre-parse message guard (one of each SAML parameter, so the checked message is the processed one; SHA-1/MD5, DTD and encrypted content rejected), audience/recipient/issuer/timestamp checks, SP-initiated InResponseTo, assertion-ID replay cache, DNS-verified domain, account creation and linking limited to that domain | NATH-10: implemented and workerd-tested with a test IdP; live IdP tenants pending ([saml.md](saml.md)) |
| T25 | Remote MCP client over-reach (NATH-14) | Public-client DCR limited to MCP catalog scopes, per-scope consent with session-bound single-use tickets, effective scopes = grant ∩ current permissions, sensitive scopes never implied, code replay revokes the grant (including concurrent use); refresh reuse revokes it after a 60 s same-client grace (NATH-56: a replay within the window gets the rotation's own next refresh token back, sealed in the used marker only for the window, so the chain never forks; at most 5 replays per token, audited); grants slide 30 days per refresh, capped at 90 days from consent, ≤ 30 s cached grant checks; anonymous registration capped (1,000 unused, pruned after 24 h, at most 50 stored registrations per address per day, bounded metadata). Accepted risk: an attacker with 20 or more addresses can keep the unused pool full and make new registrations answer 503 until slots age out; existing connections keep working | Implemented and workerd-tested; deployed and real-client tests pending |
| T26 | Nathan as a SAML IdP (NATH-12): forged or replayed AuthnRequests, assertions delivered to an attacker's ACS, parser differentials in the request guard, signing-key theft, access beyond the bound app, unverified assurance in assertions | One strict binding parser whose values are the ones processed (one of each parameter, canonical encoding, no body on GET); registered and enabled SP; exact registered ACS URLs only (no wildcards), never a post to an unregistered URL; per-SP signed-request requirement with Redirect signatures over the received octets and POST requests processed from the signed bytes; 5-minute freshness and single-use request IDs; signed single-use resume handle; issuance only after NATH-13 allows the bound app and ban, SCIM, admission and email state pass; assertions signed with RSA-SHA256/exclusive c14n by xml-crypto, ≤ 5-minute validity, audience/recipient/InResponseTo set; Worker-generated RSA key sealed under NATHAN_CONFIG_KEY with purpose AAD, never returned, rotated with a ≥ 24 h published overlap; AuthnContextClassRef only from passkey evidence; IdP-initiated off by default and confirmed by same-origin POST; an unsigned AuthnRequest (no valid SP signature naming Nathan as Destination) answered with a session older than the request needs the user's confirmation on Nathan's own page (no script, no framing, Continue/Cancel by same-origin POST with a single-use, 5-minute, session-bound token; unsigned IsPassive refused), so a forged cross-site request cannot silently post an assertion; AssertionConsumerServiceIndex resolved by registered index value; request bodies read with byte limits (chunked too); every refusal names its reason code; every SP change and assertion audited without content. Residual risk: a user who confirms a request they did not start; the assertion still only reaches that SP's registered ACS | Implemented and workerd-tested against samlify's SP; live SP tenants and staging pending ([saml-idp.md](saml-idp.md)) |
| T27 | Email proof guessing, reuse, account enumeration and administrative escalation | Five-minute, single-use browser-bound proof, address/IP and instance limits, background delivery with a neutral reply, admission checked again at redemption, enrolled TOTP and session-specific administrator restrictions. Mailbox control can authenticate an eligible account without an enrolled second factor. | See [hosted email sign-in](oidc.md#hosted-email-sign-in) and the [staging checklist](staging-checklist.md#hosted-email-sign-in). |
| T28 | Agent-driven OIDC client registration over the admin MCP server (NATH-57): secret exposure in transcripts, redirect hijack, duplicate or orphaned clients | Same write gate as every MCP write (deployment opt-in, nathan:admin, verified allowlisted admin, the token's `sid` a live session passing admin assurance and step-up) plus an exact confirm string per call; exact HTTPS redirect URIs only (loopback IP literals for public clients), realm hosts refused; clients start disabled; update, rotate and delete limited to clients registered through MCP, so an agent cannot repoint Studio, gateway or MCP-admin clients; a redirect change or rotation on a live client disables it, revokes its tokens and consents and requires Identity Studio to re-enable it; new clients carry no Nathan API scopes; secrets never in results or audit rows, sealed (ECDH-ES P-256, A256GCM) to a one-time key held in a local 0600 file and parked 10 minutes for one pickup; idempotent per app and stage with a claimed row. Accepted risk: a fresh stepped-up admin token lets an agent enable a new client without anyone looking in Studio, and anyone holding a handoff ID can burn its pickup, which then needs a rotation | Implemented, unit- and workerd-tested; security review and deployment pending |
| T29 | Abuse of the built-in `nathan-mcp` admin client (NATH-59): phishing an owner into authorizing it, silent re-authorization, code interception, tampering with its row | Public client with PKCE S256 required and fixed redirects (the issuer's own copy-back page, loopback `/callback` with only the port varying); authorization by GET only, `prompt=consent` forced, `prompt=none` refused and stored consents deleted on each authorization, so consent is never silently reused; the consent screen warns of administrator access and names the redirect; no refresh tokens; `NATHAN_MCP_FIRST_PARTY_CLIENT=false` or a Studio disable turns it off; an administrator-created row under the same ID is never taken over; tokens still need a verified allowlisted administrator with a live, assured `sid` for `/mcp`, and step-up plus confirm strings for writes; the row is rebuilt from `NATHAN_ISSUER` on use and every change is audited, while an owner's disable sticks; no dynamic registration. Accepted risks: any local process can listen on a loopback port, and the copy-back code can be phished like a device code, so an owner who approves a consent screen started by someone else gives them a 5-minute administrator token | Implemented, unit- and workerd-tested; security review and deployment pending |

## Security release gates

1. Successful login and token issuance against a real Cloudflare D1/staging Worker deployment; verify code exchange, PKCE, nonce, JWKS, userinfo and session revocation.
2. Unauthorized client registrations and scope escalations rejected by both public Better Auth endpoints and Nathan Studio.
3. Cross-client access tokens and wrong-audience tokens rejected; verify public clients never receive bearer secrets reserved for confidential clients.
4. Gateway upstream unreachable through every public route, preview and Workers.dev path, including Cloudflare routing changes during install.
5. Passkey/TOTP/SSO enrollment, identity linking, MFA step-up and recovery proven with browser E2E tests and the selected assurance profile.
6. Key rotation, downtime, failed email delivery, migration crash, D1 concurrency and OAuth provider outage recover safely and fail closed.
7. External security review, third-party dependency review, operational monitoring, backups and incident response drills completed.

Do not advertise production-grade access, FAPI 2.0, NIST AAL2/AAL3, SOC 2, ISO 27001, HIPAA or FedRAMP compliance until the corresponding independently validated controls and deployment obligations are satisfied.

## Useful references

- OAuth 2.0 Security Best Current Practice (RFC 9700)
- OpenID Connect Core 1.0 and Back-Channel Logout 1.0
- JWT Best Current Practices (RFC 8725)
- NIST SP 800-63-4 digital identity guidance
- OWASP ASVS 5.0
- Cloudflare Workers security and secret management documentation
