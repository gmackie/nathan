# Nathan operations and incident response

**Draft operational runbook.** Validating procedures against a real staging deployment is a required release gate.

## Deployment ownership

Every installation is owned by the customer's Cloudflare account: one Auth Worker, D1 identity database, custom identity hostname, optional per-app gateway Workers and session databases. For external OIDC clients no gateway or DNS migration is required.

The hosted installer is separate infrastructure. Its OAuth authorization and encrypted installer sessions must not be shared with identity data or gateway sessions.

## Before the first deployment

- Confirm the target Cloudflare account and zone in the preview. Do not overwrite existing DNS or worker routes without an explicit change plan.
- Configure a test user and independent recovery administrator; verify the primary admin is email-verified and explicitly allowlisted.
- Export a copy of the current identity schema and deployment manifest, and back up D1 before migrating.
- Generate Better Auth schema from the pinned CLI and ensure the checked-in migration agrees. Maintain a known-good Worker deployment version.
- Keep the upstream Worker private when using gateway mode, and audit direct route/preview leakage before cutover.
- Provision separate restricted tokens for deployments and for day-to-day administration.

## Credential and key management

- Better Auth secret: generate 32+ bytes of cryptographically random material and store in Workers Secrets; use an approved overlapping-rotation mechanism where available. Do not store secrets in any committed config.
- OIDC signing keys: never assume a database-backed signing key is HSM-protected. High-assurance deployments require approved external signing controls and key-rollover tests.
- OAuth provider secrets: use masked CLI entry and Workers Secrets. Plan for provider client ID/secret rotation and rollback. A provider whose stored credentials stop decrypting (for example after a `NATHAN_CONFIG_KEY` change or a D1 restore) is turned off on its own, without affecting other sign-ins. Alert on a non-zero `detail.socialProviders.unavailableCount` in `GET /healthz` (public, so it is only a count; Studio names the providers and reasons) and on `oauth_provider_unavailable` audit rows, then repair or disable the provider in Studio ([providers.md](providers.md)).
- Gateway session encryption key: a new random key invalidates encrypted in-flight PKCE states; changing it does not rotate hashed D1 session cookies, but can interrupt login attempts. Test rollovers.
- Hosted installer encryption key: encrypted Cloudflare OAuth sessions require the original key until expiry. Rotate deliberately, clearing installer sessions if necessary.
- Revoke leaked Cloudflare OAuth grants and API tokens immediately.

## Access reviews and recovery

Admin privileges require verified identity, Better Auth admin role, and allowlisted address. Treat changes to this allowlist as privileged configuration. Reevaluate administrators, client registry access, allowed redirects and active gateway exposure regularly.

Provision two independently controlled recovery paths. Never disable MFA or issue an unverified role promotion as a quick fix. Account recovery must be signed, short-lived, single-use and audited.

## Incident response

1. **Contain:** disable a compromised OAuth client (IdP can stop issuing new tokens), isolate its gateway, revoke sessions and block unsafe routes. For IdP compromise, suspend token issuance and inform relying parties.
2. **Identify:** collect the IdP/installer/gateway release hashes, deployment logs and immutable security events. Avoid logging secrets, raw tokens, user passwords or MFA material.
3. **Revoke/rotate:** OAuth client credentials, upstream IdP secrets, Cloudflare API tokens, Better Auth secret and signing keys as appropriate. Handle JWKS overlap and ensure relying parties reject old keys after retirement.
4. **Restore:** deploy a previously validated Worker version and restore D1 only from a tested backup. Check migrations and the client registry before reopening.
5. **Verify:** retest PKCE, signing keys, client audience, logouts, gateway origin isolation, account linking, MFA and recovery.
6. **Postmortem:** create a documented timeline, customer notifications where required, impact assessment and security tests preventing recurrence.

## Data retention and audit

D1 audit entries are not append-only storage. For regulated deployments, export events to a separate write-once/tamper-evident destination under an independent security principal. Define retention, minimization and deletion obligations by customer jurisdiction and use case.

## Upgrade and rollback

Use version-pinned Better Auth packages, plugin versions and lockfile. Before upgrades, generate and review plugin schema changes, validate staging, back up D1 and test key/session compatibility. For down migrations and irreversible data changes, explicitly document recovery steps rather than assuming Worker rollback undoes database migrations.

## Open operational questions

- Verified D1 restore method and recovery objectives, depending on deployment volume.
- AAL and identity-proofing evidence retention for enterprise customers.
- Third-party email delivery and outage behavior.
- Periodic drift detection of DNS, Workers routes, client redirects and MFA policies.
- Security update policy and signing-key rollovers supported by Better Auth.

## Reconciling the two 0063 migrations

D1 records the full filename. Keep both `0063_app_tenants.sql` and
`0063_fleet_owner_start.sql` unchanged. They are independent. The tenant
migration must precede `0064_app_admin_upstream_isolation.sql`. Migration
`0065_disabled_mcp_audiences.sql` adds two insert guards without rewriting
rows. Apply it before upgrading the auth Worker. Verify both guards in
sqlite_master and all 66 filenames. On Worker rollback, retain the guards
and disabled registrations. Never recreate an audience enabled.

Before upgrading, capture a recovery bookmark and compare the D1 ledger
and schema with the deployed revision. Use Wrangler's migration list for the
target database. Check the pending files against the following table.

| Starting history | Expected pending migrations through 0064 |
| --- | --- |
| Through 0062 | Both 0063 files, then 0064 |
| Through 0062 plus fleet | Tenant 0063, then 0064 |
| Through 0062 plus tenant | Fleet 0063, then 0064 |
| Tenant 0063 and isolation 0064 | Fleet 0063 |

Stop on unknown files, schema drift or a missing dependency. Never mark a
migration as applied by editing the ledger. After upgrading, verify all 65
filenames through 0064, compare the schema with a fresh install, check
foreign keys and compare client IDs, disabled flags and redirect URIs.
Application order can differ between installations.

## Dataflare issuer telemetry

The managed gmacko issuers can export request counts, HTTP 5xx outcomes and latency
to Observe. The production project is `nathan`, and the staging project is
`nathan-staging`. Create or verify those projects at `https://observe.gmac.io`.
Set `NATHAN_DATAFLARE_SERVER_KEY` as a Worker secret through the stage's deployment
secret store. Use the Observe server ingest key. Requests are sent only when both
the project and key are present.

The exporter sends a fixed route group, HTTP status, timestamps and random span
identifiers. It omits request URLs, headers, bodies, response contents, account
identifiers and exceptions. The credential pages require no client script.
Delivery runs in the background and has a short timeout.

Verify on staging before enabling the production secret. Request `/healthz` and
OIDC discovery, then check the project's OTLP endpoint metrics in Dataflare.
Confirm the `health` and `auth` groups receive traffic and inspect a stored span
for the expected attributes. Remove the stage's export secret and redeploy to
pause export.
