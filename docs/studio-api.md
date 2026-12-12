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
| GET | `/admins` | admins.read | — | | `listAdminGrants` |
| POST | `/admins/grant` | admins.grant | `adminGrantInput` | 4 KB | `grantAdmin` |
| POST | `/admins/revoke` | admins.revoke | `adminRevokeInput` | 4 KB | `revokeAdminGrant` |
| GET | `/clients` | clients.read | `clientListQuery` (optional `q`, `link`, `app`, `offset`, `limit`) | | `listClients`, or `searchClients` when a list parameter is given |
| POST | `/clients` | clients.create | `clientCreateInputV2` | 16 KB | `createOAuthClient` |
| POST | `/clients/status` | clients.status | `clientStatusInput` | 4 KB | `setOAuthClientStatus` |
| GET | `/clients/detail?id=` | clients.detail.read | `clientQuery` | | `clientDetail` |
| GET | `/clients/impact?id=` | clients.impact.read | `clientQuery` | | `clientImpact` |
| POST | `/clients/rename` | clients.rename | `clientRenameInput` | 4 KB | `renameClient` |
| POST | `/clients/redirects` | clients.redirects | `clientRedirectsInput` | 16 KB | `replaceRedirects` |
| POST | `/clients/logout` | clients.logout | `clientLogoutInput` | 16 KB | `setLogout` |
| POST | `/clients/rotate` | clients.rotate | `clientRotateInput` | 4 KB | `rotateClientSecret` |
| POST | `/clients/delete` | clients.delete | `clientDeleteInput` | 4 KB | `removeClient` |
| POST | `/clients/appearance` | clients.appearance | `clientAppearanceInput` | 8 KB | `setClientAppearance` |
| GET | `/clients/admin-mcp` | clients.adminMcp.read | — | | `listAdminMcpClients` |
| POST | `/clients/admin-mcp` | clients.adminMcp.register | `adminMcpClientInput` | 16 KB | `registerAdminMcpClient` |
| GET | `/apps` | apps.read | — | | `listApplications` |
| POST | `/apps` | apps.upsert | `applicationUpsertInput` | 16 KB | `upsertApplication` |
| POST | `/apps/status` | apps.status | `applicationStatusInput` | 16 KB | `setApplicationStatus` |
| GET | `/applications?q=&offset=&limit=` | applications.read | `applicationListQuery` | | `searchApplications` |
| GET | `/applications/detail?id=` | applications.detail.read | `applicationQuery` | | `applicationDetail` |
| POST | `/applications/name` | applications.name | `applicationNameInput` | 4 KB | `setApplicationName` |
| POST | `/applications/clients` | applications.clients.apply | `clientApplicationInput` (`op`: `link`, `unlink`) | 4 KB | `linkClientApplication`, `unlinkClientApplication` |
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

The Applications API tab sends `startDisabled: true` for `POST /tokens` with `op: "machine.create"`. The trigger in migration 0056 recognizes the empty redirect list for client credentials. Enable the machine or agent client explicitly after configuring it. Calls that omit the flag keep their previous behavior.

### Client lifecycle

Schemas for this section and the next are in `src/auth/studio-api/schemas-applications.ts`. The service is `src/auth/client-lifecycle.ts`, which the admin MCP client tools use as well ([mcp.md](mcp.md#registering-app-clients-nath-57)). The MCP tools keep their narrower rules: clients registered over MCP only, the live-client lockdown and sealed secret delivery.

Each write is its own route and action. The service audits `attempted`, then `succeeded`, `refused` (a rule or input refusal) or `failed`. The success row is the first statement of the change's batch and is written only if the client is still in the state that was checked, so a concurrent change is refused and nothing is written. Refusals are `409 operation_rejected` with the service's message, and an unknown client is `404 not_found`. No response, error or audit row holds a client secret, except the one-time result of `/clients/rotate`.

| Route | Body | Result |
| --- | --- | --- |
| `POST /clients/rename` | `{ clientId, name }` (1 to 100 printable characters, no `<` or `>`) | `{ clientId, name, previous }` |
| `POST /clients/redirects` | `{ clientId, redirectUris: [1 to 5], confirm: "CONFIRM REDIRECTS <clientId>" }` | `{ clientId, redirectUris, previous, disabled, ended: { consents, refreshTokens, accessTokens, people }, note }` |
| `POST /clients/logout` | `{ clientId, endSession, postLogoutRedirectUris: [0 to 5] }` | `{ clientId, postLogoutRedirectUris, endSession, previous, note }` |
| `POST /clients/rotate` | `{ clientId, confirm: "CONFIRM ROTATE <clientId>" }` | `{ client_id, client_secret, client_secret_expires_at: 0, rotated: true, disabled, note }` |
| `POST /clients/delete` | `{ clientId, confirm: "CONFIRM DELETE <clientId>" }` | `{ clientId, deleted: true, origin, removed: { consents, refreshTokens, accessTokens, people, resources, application, registration, realmHostname }, note }` |
| `POST /clients/appearance` | `{ clientId, appearance }` (the appearance object, or `null` to clear) | `{ clientId, appearance }` |

**Redirect URIs** are exact and must already be in normal form: no wildcard, fragment, backslash or whitespace. The rules are those of the client's kind, the same ones that applied when it was created. Creation goes through Better Auth, which also refuses an HTTPS redirect on a loopback host and a back-channel logout URI on a private or reserved address. A change writes the client directly, so it applies those refusals itself: it never stores a URI that creating a client of the same kind would refuse.

- Studio web clients: an HTTPS URL. Native clients: an app-claimed HTTPS URL or a reverse-domain private-use scheme. The host of an HTTPS URL is a DNS name of two or more labels: not `localhost`, not an IP address, and without a trailing dot.
- Gateway clients: exactly one URI, on `/__nathan/callback`. The back-channel logout URI moves with its origin, so the host must also be publicly routable (not under `.localhost`, not a cloud metadata name).
- Clients registered over MCP: the registration tool's rules (not the issuer's host; `http` only for `127.0.0.1` and `[::1]`, on public clients).
- Admin MCP clients (linked to `<issuer>/mcp`): those rules, plus an exact callback path and no query.
- Domain-wide SSO clients: exactly one callback, on the registered hostname, with a literal path. The realm registration is updated with it. Another hostname is another registration.
- No client may gain a host inside the verified realm that it does not already use. That host registers through domain-wide SSO.

A redirect change deletes the client's consents, its refresh tokens, its stored access tokens and any authorization code not yet redeemed. A JWT access token already issued still verifies at a resource server until it expires, within 15 minutes. The client is not disabled. The audit row holds the old and the new list.

**Sign-out.** `postLogoutRedirectUris` follow the same exact rules, and need `endSession: true`. `endSession: false` with an empty list clears both columns. ID tokens issued afterwards carry the session ID a logout hint needs ([app-oidc.md](app-oidc.md#rp-initiated-logout)).

**Rotation** stores only the hash of the new secret, in the statement that replaces the old one, so the old secret is refused at once. The response shows the new secret once, under the keys the create response uses. Tokens and consents are kept. A sealed copy of the old secret still waiting for an MCP pickup is dropped.

**Delete** removes the client with its tokens, consents, unredeemed codes, resource links, principal kind, application link, logout participation and every registration record (MCP, domain-wide SSO, start-disabled). App Review logins for it are revoked and kept.

**Appearance** is the object `resolveAppearance` validates (`variables`, `layout`, `wordmark`, `logo`), layered over the instance appearance. Any other key is refused, so no CSS and no URL can be stored. The hosted sign-in and consent pages read it for the client named by an authorization query that Better Auth signed. They never read it for a bare `client_id` parameter, a disabled client or an admin MCP client.

**What each client allows.** `GET /clients/detail` returns `capabilities` with an entry per operation, `{ allowed, reason? }`. Enable and disable (`POST /clients/status`) are allowed for every client.

| Client | Rename | Redirects | Sign-out | Rotate | Delete | Appearance | Application link |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Studio web or native client | Yes | Yes | Yes | Confidential only | Yes | Yes | Yes |
| Registered over MCP (sign-in) | Yes | Yes | Yes | Confidential only | Yes | Yes | Yes |
| Domain-wide SSO client | Yes | One callback, same hostname | Yes | Confidential only | Yes | Yes | Yes |
| Gateway client | Yes | One `/__nathan/callback` | No | Yes | Yes | Yes | Yes |
| Admin MCP client (linked to `/mcp`) | Yes | Admin MCP rules | No | Confidential only | Yes | No | No |
| Machine or agent client (client credentials) | Yes | No | No | Yes | Yes | No | Yes |
| Gatekeeper directory client, People API client | Yes | No | No | Yes | Yes | No | No |
| Built-in `nathan-mcp` | No | No | No | No | No | No | No |

**Reads.** `GET /clients/detail?id=` returns `{ client, capabilities, impact }`. `client` has `id`, `name`, `disabled`, `origin` (`studio`, `mcp-registered`, `realm`, `machine`, `directory`, `people`, `first-party`), `adminMcp`, `gateway`, `native`, `public`, `hasSecret`, `interactive`, `authMethod`, `applicationType`, `grantTypes`, `redirectUris`, `postLogoutRedirectUris`, `endSession`, `backchannelLogoutUri`, `resources`, `principalKind`, `application`, `registration`, `realm`, `appearance`, `createdAt` and `updatedAt`. It never has the secret or its hash. `GET /clients/impact?id=` returns `{ clientId, consents, refreshTokens, accessTokens, people, resources, pendingHandoffs, confirm: { redirects, rotate, delete }, note }`: what a change would end (refresh and access tokens that are live), and the exact confirm strings. A dialog reads it before a destructive change.

`GET /clients` without a list parameter is unchanged: `{ clients }`, the newest 100, each `{ id, name, redirectUris, disabled, authMethod }`. With `q` (name, client ID or redirect URI), `link` (`linked` or `unlinked`), `app`, `offset` or `limit` (1 to 100, default 50) it returns `{ clients, page: { offset, limit, total, nextOffset } }`, and each row adds `origin`, `adminMcp`, `gateway`, `public`, `interactive`, `grantTypes`, `principalKind`, `application`, `linkable` and `createdAt`. In this form `disabled` is a boolean.

**Creation.** `POST /clients` takes `redirectUri` (one URI, as before) or `redirectUris` (1 to 5, each already in normal form), never both. A gateway client has exactly one. `startDisabled` covers several URIs (migration 0056). `application` links the new client to an existing application; the response then has `application`, or `application: null` with `applicationNote` if the client was created and the link could not be made.

**Admin MCP clients.** `POST /clients/admin-mcp` `{ name, redirectUris: [1 to 5] }` registers a public PKCE client of Nathan's own admin MCP server: `http` only on `127.0.0.1` or `[::1]`, each URI with a callback path and no query, linked to the `/mcp` resource only. It is created disabled and has no secret. The response is `{ created, clientId, name, disabled: true, redirectUris, tokenEndpointAuthMethod: "none", resource, scopes, next }`. Enable it with `POST /clients/status`. Every sign-in shows the consent screen. It has no MCP registration record, so the MCP tools cannot change or enable it. On a shared issuer with Cloudflare Access the route refuses. `GET /clients/admin-mcp` returns `{ resource, scopes, clients, builtIn: { clientId, present, deploymentEnabled }, available, note }`, the clients that can get `/mcp` tokens, each with `firstParty`, `registration`, `linkedToResource` and `capabilities`.

### Applications

`GET /applications` returns `{ applications, page, unlinkedClients }`. Each application is `{ id, name, hostname, enabled, accessMode, createdAt, updatedAt, counts: { clients, audiences, mcpServers, samlServiceProviders, roles, grants } }`. `q` matches the id, hostname or display name. `GET /apps` is unchanged.

`GET /applications/detail?id=` returns `{ application, clients, clientsPage, access, audiences, mcpServers, samlServiceProviders, unlinkedClients }`:

- `clients`: the clients linked to this application, as list rows.
- `access`: `{ mode, permissions, roles, grants: { users, groups }, roleList: [{ key, description, permissions, grants }] }`.
- `audiences`: the application's token audiences, `{ identifier, accessTokenTtl, disabled, clients: [{ id, name, application }] }`. The clients are those an administrator linked to the audience; `application` says which application each belongs to, if any.
- `mcpServers`: `{ identifier, name, enabled, connections, clients }`. `samlServiceProviders`: `{ id, name, entityId, enabled, nameIdFormat, requirePasskey, updatedAt }`.

A client is on an application's page only through an explicit link (`nathan_application_clients`, migration 0056). `POST /applications/clients` `{ op: "link" | "unlink", clientId, app }` sets or removes it, audited as `client_app_link` and `client_app_unlink`, and returns `{ clientId, application, linked }`. A client has at most one application: linking a linked client is refused until it is unlinked. Nothing links a client by hostname, suffix or redirect URI, and the link is not read for any access decision. Clients with no link are listed by `GET /clients?link=unlinked`; `linkable: false` marks the ones that belong to Nathan itself.

`POST /applications/name` `{ id, name }` sets the display name (1 to 100 printable characters), and `name: null` clears it. It is audited as `application_rename` and returns `{ id, name }`. The application's id stays its key everywhere.
