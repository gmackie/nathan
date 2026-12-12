# Nathan integration for Kanbanger v1

Requires a Nathan build with migrations through 0064. Nathan owns app access, instance roles, and workspace membership. Kanbanger owns workspace contents and the permissions attached to each workspace role. Each installation uses an explicit Nathan app registration and its own clients.

## OIDC contract

Request `openid email profile` from the issuer's discovery document. Use the authorization-code flow with PKCE S256, state, nonce, and one registered HTTPS callback. Verify the ID token against the issuer's JWKS, expected issuer, client audience, nonce, subject, and expiry. A client bound to the Kanbanger profile receives a `kanbanger` object in its ID token and UserInfo.

```json
{
  "v": 1,
  "admin": false,
  "workspaces": { "acme": "owner", "ops": "member" }
}
```

Validate the [v1 schema](kanbanger-v1.schema.json) and fail closed on absent or invalid claims. Optional fields may be added within v1. Workspace keys are immutable and independent of display slugs. The complete membership map uses the highest applicable role in order `owner`, `admin`, `member`, `guest`. A missing key means there is no active membership. Nathan refuses an oversized projection.

In the ID token and UserInfo, `admin` requires both the app-wide `instance_admin` role and verified passkey evidence for the exact live Nathan session. `admin_step_up: true` indicates the role exists and the current sign-in needs passkey authentication. UserInfo reflects current state and can differ from an older ID token. Nathan does not emit this workspace projection on access tokens. Only a bound OIDC client receives it.

Key accounts by the exact issuer and public `sub`. First-time linking to an existing Kanbanger account requires Nathan's verified email and the existing verified-account linking policy. Preserve the local user ID, API keys, MCP refresh tokens, and consents when reconciling.

## Machine credentials and entitlements

POST an OAuth client-credentials form to the discovered token endpoint with HTTP Basic client authentication and the explicit `resource` set to the issuer **origin** plus `/entitlements`. For example, the resource for `https://login.example.test/api/auth` is `https://login.example.test/entitlements`. Use `scope=nathan:entitlements.read` for reads and request `nathan:tenants.write` when the client provisions workspaces.

`GET /apps/v1/entitlements` accepts exactly one query parameter. `subject` is the URL-encoded string `<issuer>#<sub>`. `email` is a verified-email bootstrap lookup, meant for Access mode. Kanbanger must verify the Access application JWT before using its email and bind subsequent lookups to the linked Nathan subject. A first email lookup can accept a pending invitation for a verified Nathan account.

```json
{
  "sub": "user-1",
  "subject": "https://login.example.test/api/auth#user-1",
  "email": "person@example.test",
  "active": true,
  "allowed": true,
  "reason": "granted",
  "claim": { "v": 1, "admin": false, "workspaces": { "acme": "owner" } },
  "adminSessionActive": false,
  "observedAt": "2026-12-08T12:00:00.000Z",
  "maxAgeSeconds": 60
}
```

The machine projection reports whether the current app-wide admin role exists. For an instance administrator, send the server-held ID token in `Nathan-Actor-Token` when refreshing entitlements. Require both `claim.admin` and `adminSessionActive` for instance administration. `adminSessionActive` verifies that the presented token's exact passkey session and client are still active, and defaults to false without proof. Refresh proactively or ask the user to sign in again when that ID token expires.

A missing, unverified, or unrelated subject returns `404`. `active: false`, `allowed: false`, and `404` each deny authorization. Replace Nathan-managed memberships on sign-in and on each successful refresh. Treat the earlier of `observedAt + 60 seconds` and the adapter's local cache deadline as expiration. Check this deadline on every protected browser, API key, MCP, and device-token request. Fail closed if the refresh fails. A known denial applies immediately. Preserve credentials so they can be used again if access returns. Verify signed back-channel logout separately and end matching browser sessions.

## Tenant provisioning

Use the app-bound machine token and transmit an `actor` equal to the authenticated Nathan subject. Nathan checks current grants for that actor. The machine client is trusted to represent workspace actors within its bound app. An operation using instance-admin authority additionally needs `Nathan-Actor-Token: <ID token>`, issued to a bound OIDC client for that same app and actor. Nathan verifies the JWT and its exact live passkey session. Keep both credentials server-side.

| Request | Payload or query | Success |
| --- | --- | --- |
| `POST /apps/v1/tenants` | JSON `{actor,key,name}` | `201`, tenant and creator's owner grant |
| `GET /apps/v1/tenants/{key}/members` | `?actor=<sub>` | `200`, `{members:[{sub,email,role,sources}],invitations?}` |
| `PUT /apps/v1/tenants/{key}/members` | JSON with `actor`, `role` and exactly one of qualified `subject` or `email` | `200` for a grant, `202` for a pending invitation |
| `DELETE /apps/v1/tenants/{key}/members/{sub}` | JSON `{actor}` | `200`, app-managed grant removed |
| `DELETE /apps/v1/tenants/{key}/members/{email}?kind=email` | JSON `{actor}` | `200`, pending invitation or app-managed grant removed |

URL-encode subject and email path segments. Workspace creation requires an allowed actor and the self-service policy, or an instance admin with proof. Owners and workspace admins manage members. Owner grants require an owner or a passkey-authenticated instance admin. A member can remove their own direct app-managed grant. Changes that would remove the last effective owner return `409 last_owner`. Studio and group grants remain independently managed. Member changes include `managedElsewhere` sources where applicable. Only workspace managers receive pending invitation details in member listings.

Invitations expire after 30 days and materialize for the exact verified Nathan email. Kanbanger sends the invitation email. The separately enabled app policy may also authorize a Nathan account-admission invitation for that address. The machine client cannot grant `instance_admin` or manage other Nathan apps.

Error responses use `{error: "<code>"}`. Expect 400 for malformed input, 401 for invalid credentials, 403 for insufficient scope or authority, 404 for unavailable resources, 409 for conflict, 429 for rate limiting, and 503 for an unavailable authority. A `409 state_changed` means the underlying authorization state changed. Read current state before retrying. Limits are 600 reads and 120 writes per fixed minute per client. Responses carry `Cache-Control: no-store`.

## Deployment modes

- **Access for Kanbanger and Nathan IAM.** Kanbanger verifies Access's signed application JWT for its exact team issuer and app audience on every Access-authenticated request. Use a login method that proves the email, preferably Nathan. Kanbanger calls Nathan for roles. For instance administration, require Nathan OIDC passkey authentication and match the subject to the existing Access link.
- **Access for Nathan IAM only.** Configure Nathan's protected management origin and Access team and audience. Nathan verifies Access at the management origin and still enforces a verified, allowlisted local administrator and session assurance. Keep OIDC and the app machine API on the issuer hostname. Kanbanger authenticates through Nathan OIDC.
- **Nathan without Access.** Nathan protects management with local administrator enrollment and session assurance. Kanbanger uses the same OIDC and machine API configuration as mode 2.

- **External Nathan sign-in with an app-owned Nathan issuer.** Kanbanger connects to its own Nathan issuer using the same OIDC and machine API contract as mode 3. Its Nathan instance uses the external Nathan as a trusted upstream sign-in method. The app-owned issuer owns account admission, subjects, sessions, workspace roles, invitations, token signing and logout. Use its discovery, keys, client IDs, and `<issuer>#<sub>` for every Kanbanger request. The external issuer's client is a separate registration for the app-owned Nathan's upstream callback.

Mode 4 is for Nathan installations whose operators are trusted to assert verified email. A federated account can hold workspace roles. Instance administrators use a separate, app-owned Nathan account that has never been linked to an external Nathan identity. The app-owned Nathan verifies its passkey locally. Nathan refuses upstream sign-in for a reserved local app admin and withholds instance-admin authority for an identity with recorded upstream history, including after unlinking. Use freshly provisioned local admin accounts when upgrading an installation where links may already have been removed.

The 60-second entitlement deadline measures changes in Kanbanger's own Nathan. Signing out or disabling an account at the upstream alone does not automatically end sessions already issued by the app-owned Nathan. Suspend the local account or revoke its grants and sessions there when immediate offboarding is required.

For a self-hosted installation, use [the operator runbook](../kanbanger.md) and its exact registration steps. The integration uses HTTPS and works across Cloudflare accounts.
