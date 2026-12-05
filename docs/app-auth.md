# Standalone application sign-in

The ClassCheck web Worker renders the browser pages and calls a separately installed Nathan Worker over the `NathanAppAuth` service binding. Each environment has its own D1 database, keys, management Access audience and client registrations. Configure the binding with `props: { applicationId: "classcheck" }`. Nathan also checks the installed application ID, its enabled registry entry and the exact public origin.

| Environment | OIDC issuer | Management |
| --- | --- | --- |
| Staging | `https://beta.classcheck.io/api/auth` | `https://id-stg.classcheck.io` |
| Production | `https://classcheck.io/api/auth` | `https://id.classcheck.io` |

The web client registers exactly `/auth/callback` on its ClassCheck origin, requires S256 PKCE, and authenticates at the token endpoint with HTTP Basic. The resource is the same origin followed by `/api`. Each request to the named fetch binding uses the public ClassCheck origin. The API checks the registered client-to-resource link. The consumer preserves separate Set-Cookie fields, host-only scope, the original same-origin browser Origin and Sec-Fetch-Site, and the client IP supplied by its trusted Cloudflare edge. Pass narrowly selected Nathan cookies and use manual redirect handling.

| Private request | ClassCheck behavior |
| --- | --- |
| GET `/api/auth/.well-known/openid-configuration`, `/api/auth/jwks` | Read issuer metadata and signing keys through the server binding. |
| GET `/api/auth/oauth2/authorize` | Start a registered authorization with state, nonce, exact callback, resource and S256. Render the ClassCheck page selected by the redirect or JSON URL. |
| POST `/sign-in/context` | Submit JSON with the signed `oauth_query`. A valid response provides the registered client name, scopes, login hint and enterprise SSO configuration for the sign-in or consent page. |
| POST `/sign-in/email/request` | Submit `email` and the signed `oauth_query`. Preserve the `__Host-nathan-email` cookie. The neutral 202 reply includes a `flowId`. |
| POST `/sign-in/email/verify` | Submit `{flowId,code}` from the six-digit form or the fragment of the same-browser link on `/sign-in/email`. Clear the fragment before making the request. For `twoFactorRedirect`, collect the enrolled authenticator and submit `{flowId,totp}`. Follow the validated continuation and preserve the Nathan session cookie. |
| POST `/api/auth/oauth2/consent` | Submit `{accept,oauth_query}` using the signed query on the ClassCheck consent page. An approved subset in `scope` must include `openid` so the callback receives a verified identity. |
| POST `/api/auth/oauth2/token` | Exchange a grant using form encoding and the same resource. Verify ID-token signature, issuer, audience, expiration and nonce, then match UserInfo subject before applying verified email. |
| GET `/api/auth/oauth2/userinfo` | Send the issued ClassCheck resource access token. |
| POST `/api/auth/oauth2/revoke`, `/api/auth/sign-out` | Revoke the applicable grant with the registered client and clear the Nathan session and ClassCheck session. |

The app binding exposes protocol operations. ClassCheck handles credential entry, consent, errors and redirects. A scanned email link performs no server-side verification on GET. A recipient on another device enters the digits in the original tab. Operators establish their management identity behind Access, then use an authenticator app or passkey on the ClassCheck management origin for Studio access. Public app sign-in cannot claim an operator invitation.

## App Review codes

Apple App Review cannot receive the emailed sign-in code. For an explicit allowlist of (OIDC client, email) pairs, an operator can issue a static **review code** that substitutes for the six emailed digits on that client's hosted email flow. Use it only for the ClassCheck Parent and Driver native clients and only for dedicated reviewer accounts.

**How it works.** The reviewer requests an email code as usual, then enters the review code (43 base64url characters) in the same code field. ClassCheck's own code form must accept that length as well as six digits. `POST /sign-in/email/verify` takes `{flowId,code}` exactly as before. There is no new endpoint. Nathan reads the client only from the flow's issuer-signed `oauth_query`, which was bound to the browser cookie when the flow was requested. It accepts the code only when a `nathan_review_logins` row exists for that exact `client_id` and normalized email, is unrevoked and unexpired, and its digest matches. A Parent code fails on a Driver or web flow and for any other address. A matching code retires the flow's pending emailed proof and mints a fresh one for the same flow generation. Better Auth then completes the sign-in through the normal admission hooks, session claim and OIDC continuation. The flow is consumed. The review code stays reusable until it expires or is revoked. Each successful use updates `last_used_at` and `use_count`.

**Eligibility, checked at every redemption and again when the session is created.** Nathan applies the emailed-code account rules: bans, SCIM deprovisioning, enterprise SSO domains and app membership. It also refuses the bootstrap owner (`nathan_bootstrap_status.admin_email` or `admin_user_id`), any `NATHAN_ADMIN_EMAILS` address, the `admin` role or any other non-`user` role, any `nathan_admin_grants` row, an unverified mailbox, enrolled TOTP or a registered passkey, a subject without an active app provision, and a client that is not an enabled public native registration. A review code never proves a mailbox and never creates or promotes an account.

**Resource required.** A review code completes only an authorization whose signed query names at least one `resource`, each linked to the client (otherwise `refused_resource`). Every grant is therefore a JWT grant that Nathan re-checks on issue and on every refresh; an opaque grant would skip that check. ID tokens use Better Auth's default lifetime and cannot be revoked, so backends must authorize with access tokens, not ID tokens.

**Neutral failure.** A wrong, unbound, expired, revoked or ineligible review code returns the same `400` and body as a wrong emailed code, and takes the same failing Better Auth credential path. It counts against the same per-IP, per-flow (5), per-address (5 per 10 minutes, 15 per day) and instance-wide refusal limits. Nothing in the response reveals whether an address has a review login.

**The session stays bound to its client.** The session is recorded in `nathan_email_otp_sessions` with `method='review_code'` and the client in `review_client_id`. It is not a general single-sign-on session, and it counts only while its review login is unrevoked, unexpired and still has the code the session was created with (`review_code_hash`), so a rotated or re-added code ends every earlier session. Scheduled maintenance deletes sessions that no longer count, and a database trigger revokes every OAuth token issued under a review session whenever that session ends (sign-out, revoke, rotate, prune or ban), so no grant outlives its review session. Two bounded windows remain: after a login expires, an existing session is pruned on the next scheduled run (about a minute), and an issued JWT access token stays valid for apps that verify it locally until it expires (at most 900 seconds). Nathan refuses `/oauth2/authorize`, `/oauth2/continue` and `/oauth2/consent` with `403 access_denied` unless the request's `client_id`, read where Better Auth reads it, names the bound client, every `resource` is linked to that client, and the session still counts. It refuses authorization-code and refresh grants under the same rules with `invalid_grant`. Every other Better Auth endpoint refuses the session: credentials, linked accounts, session listing and revocation, organizations and JWT minting. A review session can never enroll, remove or change a credential, whatever the account's role. The MCP authorization server, the SAML IdP and app Workers' cookie principals treat it as signed out. Every email-session restriction also applies, so it is never admin step-up and never opens Studio.

**Assurance.** Resource access tokens carry `nathan_amr: ["review_code"]` (not `email`) and never `nathan_acr` or `nathan_auth_time`.

**Storage and audit.** D1 stores only `base64url(SHA-256(JSON["nathan-review-login:v1", client_id, email, code]))`. The code is 256 bits from a CSPRNG, so an unkeyed digest cannot be brute-forced. The operator script computes the digest offline, without the Worker's `BETTER_AUTH_SECRET`. Comparison is constant-time. Each use writes a `review_code_sign_in` audit row: on success `succeeded` with the subject as actor and the client as target; on failure `rejected`, `refused_inactive`, `refused_resource` or `refused_ineligible`. Adds, rotations and revocations write `review_login_add`, `review_login_rotate` and `review_login_revoke`. Audit rows name the client and subject ID, never the code, its digest or the address.

**Threat model.** A review code is a standing, shareable credential for a real account. Anyone holding it, together with the address, can sign in to that one client as that one subject until it expires or is revoked, without access to the mailbox. Contain the risk by:

- using a dedicated reviewer account that holds only demo data;
- binding each code to one client and address;
- using short expiry (90 days by default, at most 365);
- excluding all administrative identities and second factors;
- recording distinct evidence so APIs can refuse `review_code` where they need mailbox proof; and
- auditing every use and change.

Rotate after every App Review submission that shared the code, and revoke when review ends. Rotation and revocation both end the sessions the previous code created and revoke their refresh and access-token records. JWT access tokens that were already issued stay valid until they expire, at most 900 seconds. The procedure is in [the ClassCheck deployment guide](../deploy/classcheck-id/README.md#app-review-codes).
