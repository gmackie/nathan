# Identity Studio JSON API v1

`/studio/api/v1/*` is the typed management API behind Identity Studio (NATH-24). The Kumo Studio SPA
(NATH-26), Cloudflare Access admin mode (NATH-25) and parent-to-child fleet management (NATH-27) all
build on it. Legacy management routes call the same service functions as their `/studio/api/*`
counterparts. The People workspace also uses bounded directory read projections described below;
these retain the same administrator and assurance boundary. The legacy routes and server-rendered
account administration keep working.

Code: `src/auth/studio-api/` (router, `authorizeStudioRequest`, one module per area).
Schemas: `src/auth/studio-api/schemas.ts` (imports only zod, shared with the SPA).

## Envelope

Success:

```json
{ "ok": true, "data": { "...": "the legacy route's JSON body, unchanged" } }
```

Failure:

```json
{ "ok": false, "error": { "code": "validation_failed", "message": "…", "issues": [{ "path": "kind", "code": "invalid_value", "message": "…" }] } }
```

Every response has `Cache-Control: no-store`. Messages are safe to show and never echo submitted
values. `issues` appears only with `validation_failed`.

## Authorization

Every route goes through `authorizeStudioRequest(request, env, auth, { action, write, stepUp })`:

1. Writes (POST) only: `Origin` must equal the issuer origin and `Sec-Fetch-Site` must not be
   `cross-site` (`cross_origin`), and `Content-Type` must be `application/json` (`unsupported_media_type`).
2. A Nathan session is required (`unauthenticated`).
3. The user must be a verified, explicitly granted administrator: the completed bootstrap owner or
   an enabled `nathan_admin_grants` row, verified email, `admin` role and `NATHAN_ADMIN_EMAILS`
   (`not_admin`).
4. Admin assurance (`stepUp: "admin-policy"`, every route): completed bootstrap and enrolled
   authenticators (`enrollment_incomplete`) and, when the policy requires it, a passkey verification
   of this session in the last 15 minutes (`step_up_required`).

These are the legacy checks (`isAdminPrincipal` + `mayAdminister`). The principal is a
discriminated union, `{ kind: "nathan-admin", userId, email, sessionId }` today. NATH-25 (Access) and
NATH-27 (fleet token) add kinds in `authorize.ts`. The audit actor is the administrator's user id.

## Validation and audit

The order is: route, then authorization, then body byte limit (`payload_too_large`), then JSON
(`invalid_json`), then schema and service.

The schema is the contract, and the service stays the authority. A write that fails the schema
never reaches the service. The router audits the refused write with the route action and
`refused_schema`, then returns `400 validation_failed` with issues that omit input values.
Services repeat their current-state checks and audit accepted operations and service-level refusals.
Nothing reaches a service before authorization succeeds.

## Error codes

| Code | Status | Meaning |
| --- | --- | --- |
| `unauthenticated` | 401 | No Nathan session |
| `cross_origin` | 403 | Write without same-origin `Origin`, or `Sec-Fetch-Site: cross-site` |
| `not_admin` | 403 | Signed in, but not a verified, granted administrator |
| `enrollment_incomplete` | 403 | Admin bootstrap or authenticator enrollment incomplete |
| `step_up_required` | 403 | Recent passkey verification required by the admin policy |
| `unsupported_media_type` | 415 | Write without `Content-Type: application/json` |
| `payload_too_large` | 413 | Body over the route's limit |
| `invalid_json` | 400 | Body is not JSON |
| `validation_failed` | 400 | Input does not match the schema (`issues`), or a service input check (client status, app confirmation, SCIM review filter) |
| `not_found` | 404 | Unknown route, or unknown application/group/SCIM connection on a read |
| `method_not_allowed` | 405 | Known route, other method (`Allow` header) |
| `operation_rejected` | 409 | The service refused the change (its safe message) |
| `admin_reenrollment_conflict` | 409 | `POST /admins/grant` for an active administrator whom the Nathan upstream can reach: the grant would have to wipe their factors. Revoke the grant, then grant again (NATH-51) |
| `unavailable` | 503 | Feature not configured (domain realm) |

## Endpoints

All paths are below `/studio/api/v1`. Bodies are JSON. Limits are the legacy route's limits.

| Method | Path | Action | Schema | Limit | Service |
| --- | --- | --- | --- | --- | --- |
| GET | `/status` | status.read | — | | `studioStatus` |
| GET | `/plugins` | plugins.read | — | | plugin catalog (candidates) |
| GET | `/bootstrap` | bootstrap.read | — | | `bootstrapStatus` (the administrator's own setup state; NATH-39) |
| GET | `/audit` | audit.read | — | | `recentAudit` (latest 75) |
| GET | `/users` | users.read | optional `q` (name or email, up to 254 characters) | | `listUsers` |
| GET | `/users/account?id=` | users.account.read | `accountQuery` | | `accountView` |
| POST | `/users/sessions/end` | users.sessions.end | `sessionEndInput` | 2 KB | `endSession` |
| POST | `/users/sessions/end-all` | users.sessions.end-all | `signOutEverywhereInput` | 2 KB | `signOutEverywhere` |
| POST | `/users/consents/revoke` | users.consents.revoke | `consentRevokeInput` | 2 KB | `revokeConsent` |
| POST | `/users/mcp-connections/revoke` | users.mcp-connections.revoke | `mcpConnectionRevokeInput` | 2 KB | `revokeMcpConnection` |
| POST | `/users/block` | users.block | `blockInput` | 2 KB | `blockAccount` |
| POST | `/users/unblock` | users.unblock | `unblockInput` | 2 KB | `unblockAccount` |
| GET | `/audit/search` | audit.search | `auditSearchQuery` | | `searchAudit` |
| GET | `/audit/facets` | audit.facets | — | | `auditFacets` |
| GET | `/audit/record` | audit.record.read | `auditRecordQuery` | | `recordActivity` |
| POST | `/audit/export` | audit.export | `auditExportInput` | 4 KB | `exportAudit` |
| GET | `/admins` | admins.read | — | | `listAdminGrants` |
| POST | `/admins/grant` | admins.grant | `adminGrantInput` | 4 KB | `grantAdmin` |
| POST | `/admins/revoke` | admins.revoke | `adminRevokeInput` | 4 KB | `revokeAdminGrant` |
| GET | `/clients` | clients.read | — | | `listClients` |
| POST | `/clients` | clients.create | `clientCreateInput` | 8 KB | `createOAuthClient` |
| POST | `/clients/status` | clients.status | `clientStatusInput` | 4 KB | `setOAuthClientStatus` |
| GET | `/apps` | apps.read | — | | `listApplications` |
| POST | `/apps` | apps.upsert | `applicationUpsertInput` | 16 KB | `upsertApplication` |
| POST | `/apps/status` | apps.status | `applicationStatusInput` | 16 KB | `setApplicationStatus` |
| GET | `/realm` | realm.read | — | | `loadVerifiedRealm` |
| GET | `/realm/clients` | realm.clients.read | — | | `listRealmClients` |
| POST | `/realm/clients` | realm.clients.create | `realmClientInput` | 8 KB | `registerRealmClient` |
| POST | `/realm/clients/batch` | realm.clients.batch | `realmClientBatchInput` | 8 KB | `registerRealmClientsBatch` |
| GET | `/providers` | providers.read | — | | `providerStatus` |
| POST | `/providers` | providers.upsert | `providerUpsertInput` | 16 KB | `upsertSocialProvider` |
| POST | `/providers/status` | providers.status | `providerStatusInput` | 16 KB | `setSocialProviderEnabled` |
| POST | `/providers/test` | providers.test | `providerTestInput` | 16 KB | `beginProviderTest` |
| GET | `/sso` | sso.read | — | | `listSso` |
| POST | `/sso/oidc` | sso.oidc.register | `ssoOidcRegisterInput` | 16 KB | `registerEnterpriseOidc` |
| POST | `/sso/token` | sso.domain.token | `ssoDomainInput` | 16 KB | `requestEnterpriseVerification` |
| POST | `/sso/verify` | sso.domain.verify | `ssoDomainInput` | 16 KB | `verifyEnterpriseDomain` |
| GET | `/saml` | saml.read | — | | `listSamlConnections` |
| POST | `/saml/preview` | saml.preview | `samlPreviewInput` | 160 KB | `previewSamlMetadata` |
| POST | `/saml/connections` | saml.connections.create | `samlConnectionCreateInput` | 160 KB | `createSamlConnection` |
| POST | `/saml/status` | saml.status | `samlStatusInput` | 160 KB | `setSamlConnectionEnabled` |
| POST | `/saml/provisioning` | saml.provisioning | `samlProvisioningInput` | 160 KB | `setSamlProvisioning` |
| POST | `/saml/certificates` | saml.certificates.add | `samlCertificateAddInput` | 160 KB | `addSamlCertificate` |
| POST | `/saml/certificates/retire` | saml.certificates.retire | `samlCertificateRetireInput` | 160 KB | `retireSamlCertificate` |
| GET | `/saml-idp` | saml-idp.read | — | | `samlIdpOverview` |
| POST | `/saml-idp` | saml-idp.apply | `samlIdpInput` (`op`) | 160 KB | `applySamlIdpOperation` |
| GET | `/scim/connections` | scim.connections.read | — | | `listScimConnections` |
| POST | `/scim/connections` | scim.connections.create | `scimConnectionCreateInput` | 16 KB | `createScimConnection` |
| POST | `/scim/status` | scim.status | `scimStatusInput` | 16 KB | `setScimConnectionEnabled` |
| POST | `/scim/rotate` | scim.rotate | `scimRotateInput` | 16 KB | `rotateScimToken` |
| GET | `/scim/connection?id=&reviewState=&reviewOffset=` | scim.connection.read | `scimConnectionQuery` | | `scimConnectionView` |
| POST | `/scim/settings` | scim.settings | `scimSettingsInput` | 4 KB | `updateScimSettings` |
| POST | `/scim/mappings` | scim.mappings | `scimMappingInput` (`op`) | 4 KB | `changeScimMapping` |
| GET | `/scim/outbox?id=` | scim.outbox.read | `scimOutboxQuery` | | `scimOutboxView` |
| POST | `/scim/outbox` | scim.outbox.skip | `scimOutboxInput` | 4 KB | `skipScimOutbox` |
| POST | `/scim/users` | scim.users.apply | `scimUserInput` (`op`) | 4 KB | `scimUserOperation` |
| GET | `/rbac?app=` | rbac.read | `rbacQuery` | | `rbacOverview` |
| GET | `/rbac/groups` | rbac.groups.read | — | | `listGroups` |
| GET | `/rbac/group?id=` | rbac.group.read | `rbacGroupQuery` | | `groupMembers` |
| POST | `/rbac` | rbac.apply | `rbacInput` (`op`) | 64 KB | `applyRbacOperation` |
| GET | `/directory/user?id=` | directory.user.read | `directoryUserQuery` | | `directoryProfile` |
| GET | `/directory/people` | directory.people.read | Bounded search, department, employee type, state and page query | Default 24, maximum 100 rows | People directory projection |
| GET | `/directory/person?id=` | directory.person.read | `directoryUserQuery` | One person with bounded group/report previews | Person projection |
| GET | `/directory/org?id=` | directory.org.read | Optional focus ID and bounded page query | Default 24, maximum 100 rows | Reporting branch projection |
| GET | `/directory/settings` | directory.settings.read | — | | `directorySettings` |
| POST | `/directory` | directory.apply | `directoryInput` (`op`: `set`, `ladder`, `priority`) | 32 KB | `applyDirectoryOperation` |
| GET | `/groups?search=&kind=&attention=` | groups.read | `groupsQuery` | | `listGroups` |
| GET | `/groups/detail?id=&offset=&search=` | groups.detail.read | `groupDetailQuery` | | `groupDetail` |
| GET | `/groups/open-approval?id=&requestId=` | groups.openApproval.read | `groupApprovalQuery` | One scoped durable request and current capabilities | `groupApprovalState` |
| POST | `/groups/open-approval` | groups.openApproval.apply | `groupApprovalInput` (`submit`, `approve`, `reject`, `cancel`, `execute`) | 4 KB; forced recent passkey | `applyGroupApproval` |
| GET | `/groups/generators` | groups.generators.read | — | | `listGenerators` |
| POST | `/groups/preview` | groups.preview | `groupPreviewInput` | 32 KB | `previewRule` (read-only) |
| POST | `/groups/generators/preview` | groups.generators.preview | `generatorPreviewInput` | 32 KB | `previewGenerator` (read-only) |
| POST | `/groups` | groups.apply | `groupInput` (`op`) | 32 KB | `applyGroupOperation` |
| GET | `/people/settings` | people.settings.read | — | | `peopleAdminSettings` (NATH-67) |
| POST | `/people/settings` | people.settings.apply | `peopleSettingsInput` (`confirm`: `CONFIRM PEOPLE SETTINGS`) | 4 KB | `setPeopleSettings` |
| POST | `/directory/clients` | directory.clients.create | `directoryClientInput` | 64 KB | `createDirectoryClient` |
| GET | `/tokens` | tokens.read | — | | `tokenOverview` |
| POST | `/tokens` | tokens.apply | `tokenInput` (`op`) | 8 KB | `applyTokenOperation` |
| GET | `/mcp` | mcp.read | — | | `mcpOverview` |
| POST | `/mcp` | mcp.apply | `mcpInput` (`op`) | 64 KB | `applyMcpOperation` |
| GET | `/admission` | admission.read | — | | `admissionOverview` |
| POST | `/admission` | admission.apply | `admissionInput` (`op`) | 4 KB | `applyAdmissionOperation` |
| GET | `/security-policy` | security-policy.read | — | | `effectiveAdminPolicy` |
| POST | `/security-policy/tighten` | security-policy.tighten | `securityPolicyTightenInput` | 2 KB | `tightenAdminPolicy` |

Typed confirmation strings (`confirm`) are unchanged; see each service for the exact text. Not in
this API: the bootstrap endpoints under `/security/api/*` (the account page's setup flow, which
must work before someone is an administrator; `GET /bootstrap` above is the read-only admin view of
the same state) and the provider test landing page `/studio/providers/test-complete`, which are not
admin management actions.

The Identity Studio SPA (NATH-39, `src/ui/pages/studio/`) uses only this API.

## Differences from the legacy routes

- One envelope and stable error codes. Legacy routes return `{ error }` with route-specific
  statuses, and v1 uses the codes above. Service refusals are always 409 in v1, where some legacy
  routes used 400.
- Anonymous requests get 401 (legacy: 403).
- RBAC `grant.revoke` requires the selected application ID in `app` and the grant ID in `id`. The grant must belong to that application.
- Body limits count bytes and are enforced while reading (`readBoundedText`). Legacy routes count
  characters after reading.

### Parent enrollment invitations

Set `NATHAN_FLEET_PARENT=true` on the intended parent. Fleet enrollment is available to a current, verified Nathan administrator whose email is on `NATHAN_ADMIN_EMAILS` and who has verified an administrator authenticator in the last 15 minutes, whatever the step-up policy. On a shared issuer with Cloudflare Access (`NATHAN_ADMIN_ORIGIN`) and on dedicated installations, the session must also match the identity verified by management ingress. The parent audits every enrollment proof it signs or refuses for a child (`fleet_invitation_proof`, actor `fleet-child:<child issuer>`, target the invitation id), never the code or key material. In **Fleet enrollment**, enter the exact child issuer to obtain a ten-minute invitation. The parent stores the code digest and seals a separate ES256 private key under its instance encryption key. Studio shows the code once. Canceling the invitation clears the digest and sealed key. An expired invitation can be replaced.

This endpoint prepares a parent-side offer. The child’s local consent and authenticated redemption are required before a parent can read child data or manage roles.

### Owned child consent

On a child in the same Cloudflare account, set `NATHAN_FLEET_PARENT_ISSUER` to the exact public parent issuer ending in `/api/auth`. Bind `NATHAN_FLEET_PARENT_SERVICE` to the parent Worker's named `NathanFleetEnrollment` entrypoint with `props.childIssuer` set to the exact public child issuer. An embedded parent also exports that entrypoint from its application Worker. Parent invitation issuance requires the Access-protected Studio described above. The child requires verified owner enrollment and recent administrator verification.

The child owner opens **Parent connection**, pastes the one-time JSON from the parent and chooses **Verify invitation**. The child sends a fresh challenge to the configured parent binding. The parent signs with the invitation's private key only while that invitation is open. The child checks the signature, key fingerprint, nonce, invitation ID, both issuers and expiry. Recording consent verifies the parent again. Every permission starts unchecked. The owner can withdraw consent through the same panel. This step creates a pending local consent. Activating a relationship requires reciprocal proof and acknowledgment. The child stores the public key and selected permissions. It never persists the invitation code.

### Parent fleet registry

`GET /fleet/instances` (`fleet.instances.read`) lists the parent's provisioned children from `nathan_fleet_instances` (migration 0036): issuer, app, stage, hostname, ownership, state, Worker and who registered it. The child provisioning CLI writes these rows with operator Cloudflare authority and an audit record in the same batch (see [child-provisioning.md](child-provisioning.md)). A registry row grants nothing. It has the same access rule as the other `fleet.*` routes.

### Clients that start disabled

`POST /clients` accepts `startDisabled: true`. Nathan reserves the registration before the Better Auth insert, and a trigger (migration 0037) disables the new client in the same statement. The response returns the one-time secret only after it confirms that the client is disabled and linked to the reservation. Otherwise it disables the client, withholds the secret and returns 409. The audit outcome is `succeeded_disabled`. Studio checks **Start disabled** by default. Enable the client with `POST /clients/status` once the application is configured. Apps that sign in through their own child follow [app-signin-gmacko.md](app-signin-gmacko.md).


## Account administration

`GET /users/account?id=<userId>` returns `{user, block, sessions, signInMethods, connectedApps, access, truncated}`.
Session records carry IDs, timestamps, and stored user agent and IP address. Sign-in methods
include linked providers, passkey labels and dates, and enrollment and verification flags.
Connected apps include OIDC clients and remote MCP grants. The access view uses the same
principal grants as the directory API. See [People](people.md) for block and logout behavior.

All account POSTs take `userId` and an exact `confirm` value. The email placeholder uses
the current account email in lowercase.

| Path | Additional input | Exact confirmation | Response data |
| --- | --- | --- | --- |
| `/users/sessions/end` | `sessionId` | `CONFIRM END SESSION <sessionId>` | `id, sessionId, ended, current, accessTokens, refreshTokens, logoutNotifications, logoutDelivered` |
| `/users/sessions/end-all` | | `CONFIRM SIGN OUT EVERYWHERE <email>` | `id, email, sessions, accessTokens, refreshTokens, mcpConnections, logoutNotifications, logoutDelivered, note` |
| `/users/consents/revoke` | `clientId` | `CONFIRM REVOKE CONSENT <clientId> <email>` | `id, clientId, revoked, consents, accessTokens, refreshTokens, logoutNotifications, logoutDelivered, note` |
| `/users/mcp-connections/revoke` | `grantId` | `CONFIRM REVOKE CONNECTION <grantId>` | `id, grantId, clientId, resource, revoked` |
| `/users/block` | optional `reason` | `CONFIRM BLOCK <email>` | `id, email, blocked, source, replaced, sessions, accessTokens, refreshTokens, logoutNotifications, logoutDelivered, note` |
| `/users/unblock` | optional `directoryOverride` | `CONFIRM UNBLOCK <email>` or, when explicitly overriding, `CONFIRM UNBLOCK <email> OVERRIDE DIRECTORY <connection>` | `id, email, blocked, directoryOverride, note` |

## Audit search and export

- `GET /audit/search` accepts optional `actor`, `action`, `outcome`, case-sensitive `target` prefix, and inclusive `from` and `to` (Unix seconds or ISO 8601). Returns `{events, nextCursor, hasMore, limit}`. Pass `nextCursor` unchanged with the same filters to continue the snapshot. Pages default to 50 and cap at 200. Each event includes `id, actor, actorEmail, action, target, outcome, created_at`.
- `GET /audit/facets` returns `{actions, outcomes, actors, oldest, newest, truncated}`. The actor list summarizes recent activity with entries shaped as `{actor, email, events}`.
- `GET /audit/record` requires `id` and accepts `kind` (`user`, `connection`, or `record`), `limit` and `cursor`. Returns the search envelope plus `id` and `kind`. Events also include `relation` (`actor`, `target`, or `both`).
- `POST /audit/export` requires `format` (`csv` or `json`) and accepts the search filters and cursor plus a numeric `limit`. Exports default to 1,000 rows and cap at 5,000. Returns `{format, contentType, filename, count, limit, truncated, nextCursor, content}` with the serialized file in `content`. Each export writes an audit event.
