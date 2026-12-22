# Admin MCP server

For same-owner parent, child and app onboarding, start with [the local fleet MCP server](fleet-mcp.md). The individual CLI and manual steps below remain available for recovery and other configurations.

For agents with their own identity whose changes a person approves on their phone with a passkey, see [Agent principals and phone-approved plans](agents.md).

For the new **Tools, Tasks, Events, Resources, Prompts, and Capabilities** workspace, People/approval read tools, and current extensions, see [MCP workspace](mcp-workspace.md). Open it in Studio at `#/mcp-server`.

This page covers Nathan's own administration endpoint. To protect **your** application's MCP server (`<application root>/mcp`) with per-scope consent and a tool catalog that Nathan's SDK enforces inside the application, see [remote-mcp.md](remote-mcp.md). The admin endpoint deliberately stays on administrator-registered clients and session-bound step-up checks ([why](remote-mcp.md#design-decisions)).

Nathan exposes a stateless, OAuth-protected Model Context Protocol endpoint at `https://login.example.com/admin/mcp`. The original `/mcp` address continues to serve existing administrator clients by default.

MCP clients use a JWT access token issued to the exact endpoint. For `/admin/mcp`, discover its OAuth resource at `/.well-known/oauth-protected-resource/admin/mcp`, then sign in with `nathan:read` or `nathan:admin`. Nathan checks the current administrator allowlist, role, account status, and session assurance on each call. Clients should send the bearer token without a browser cookie.

When `NATHAN_MCP_BY_ROLE_ENABLED="true"`, `/mcp` also accepts `nathan:member` for the member directory and own-group tools. A group owner must explicitly consent to `nathan:groups.manage` and use a live session with a recent passkey to change membership. Administrator clients can keep their administrator scopes or migrate to `/admin/mcp`, which advertises those scopes during discovery. Apply the identity migrations before connecting existing registered clients to the new address.

When a [mounted application](embedded-worker.md#serve-the-applications-mcp-at-mcp) opts into site mode, the site's OAuth and catalog serve `/mcp` and administrator tools use `/admin/mcp`. Use the appropriate audience when reconnecting.

## Device-bound agent MCP

When `NATHAN_AGENTS_ENABLED=true`, an enrolled agent can use the same MCP endpoints with its own proof of possession. Follow [agent enrollment](agents.md) first. The CLI uses `/admin/mcp`. For an integration that uses `/mcp`, sign that exact URL instead. Mounted sites reserve `/mcp` for the site.

1. Sign the client assertion for `POST /agents/token`. Its `aud` is the issuer origin plus `/agents/token`. Include a `resource` claim containing the full, exact MCP URL. Omitting it selects the REST API under `/agents`, whose tokens cannot be used on MCP.
2. Check the response for `token_type: "DPoP"`, the chosen `resource`, `principal_kind: "agent"`, `sub` equal to the agent ID and `act.sub` equal to the owner ID. Send `Authorization: DPoP <access_token>` and a fresh `DPoP` proof including `htm: "POST"`, the exact endpoint in `htu`, and the token hash in `ath`. No browser cookie is needed. Both MCP wire versions use the same proof checks.
3. Call `nathan_agent_status` with `{}` to check the enrolled identity. Call `nathan_plan_submit` with `{summary, steps}`, including the exact confirmation string on each nested write. A single ordinary change covered by a current Steward grant returns a result directly. Otherwise only the submission response carries the approval URL. The approver checks the request on their phone and signs the decision with a passkey.
4. Poll `nathan_plan_status` with `{planId}` to see that agent's own step receipts. Refresh the five-minute token with a fresh signed assertion when needed. The CLI handles the proofs automatically.

5. For [conditional onboarding](agents.md#provision-commons-ai-after-release), include the plan-only `nathan_client_activate_registered` final step. Deliver at `awaiting_readiness` and call `nathan_plan_resume` with only `{planId}`. REST callers use `POST /agents/plans/<planId>/resume` with `{}` and the agent REST audience. The release service independently checks delivery and readiness. Retry the same plan ID with fresh proofs through completion.

The agent catalog contains these four tools. It omits submission and resume when writes are disabled. Agent tokens have no human session, directory, resource, approval or direct administrator write permissions. Every request checks the current owner, enrolled key, activation and exact audience. Suspending an agent invalidates its tokens. Restoring the same key starts a new activation.

### Optional migration from session-based writes

**Defer cutover.** Leave `NATHAN_MCP_REQUIRE_AGENT_PLANS` unset or false. The [registered-client workflow](remote-mcp.md) still requires the administrator MCP tools `nathan_mcp_resource_set_registered_only`, `nathan_mcp_registered_client_create` and `nathan_mcp_registered_client_set_disabled`. Agent plans cannot call them. Studio cannot replace that workflow. Keep the existing administrator session checks and dedicated passkey approvals for setting changes and activation.

Before retiring bearer writes, verify a replacement for all three operations, including disabled creation, immediate revocation and request-bound human approval. Migrate all agents and announce retirement one release in advance.

Setting `NATHAN_MCP_REQUIRE_AGENT_PLANS=true` retires the built-in `nathan-mcp` sign-in, returns HTTP 410 at `/oauth/agent-callback`, and refuses administrator writes from all bearer sessions, including tokens issued before cutover. Registered OAuth clients retain their authorized reads. The member and Studio permissions are unchanged. This switch is off by default and does not enable agent access or writes. Keep both `NATHAN_AGENTS_ENABLED` and `NATHAN_MCP_WRITE_ENABLED` enabled for plan submission.

The following sections describe the legacy client and bearer administrator workflow before cutover.

## The nathan-mcp client (NATH-59)

Every Nathan has a built-in public client, **`nathan-mcp`**, for its own admin MCP server, so an agent can reach `/mcp` on a fresh issuer without anyone registering a client in Identity Studio.

| | |
| --- | --- |
| `client_id` | `nathan-mcp` |
| Type | Public, PKCE `S256` required, no secret |
| Redirect URIs | `https://<issuer host>/oauth/agent-callback`, `http://localhost/callback`, `http://127.0.0.1/callback`. For the loopback forms any port is accepted (RFC 8252 section 7.3); the path must be exactly `/callback`. |
| Resource and scopes | `resource=https://<issuer host>/mcp`, `openid nathan:read nathan:admin` (`offline_access` is accepted, because `/mcp` advertises it, but yields nothing). Authorization code grant only, no refresh tokens: an administrator token lasts 5 minutes, then the agent asks again. |
| Consent | Always shown. For this client (and every client linked to the `/mcp` resource, NATH-68) Nathan accepts authorization by GET only, adds `prompt=consent`, refuses `prompt=none` and deletes any stored consent on each new authorization, so no path can reuse a remembered consent. The screen warns that this is administrator access and names where the code will go. |

The row is created from `NATHAN_ISSUER` on the first authorization request that names `nathan-mcp`, and put back into this shape if it is changed. Each change is audited as `first_party_client` (`created`, `linked`, `reconciled`). Reconciling also clears outbound URLs, keys, an owner, principal kinds and other resource links that someone added to it.

**Turning it off.** Disable it in Studio (it stays disabled), or set `NATHAN_MCP_FIRST_PARTY_CLIENT=false` on the deployment to refuse it entirely. Deleting the row is not enough, because the next authorization creates it again. A `nathan-mcp` client that an administrator created themselves (without Nathan's first-party marker) is left alone.

The client grants nothing by itself. A token is issued only after a signed-in user consents, and `/mcp` still requires everything below: a verified, allowlisted administrator whose token `sid` is a live session passing admin assurance, plus step-up and a confirm string for writes.

**Sign in without copying URLs.** Use the registered client callback. For the built-in client, start a loopback listener on an available port and use `http://127.0.0.1:<port>/callback` as the exact redirect URI for both authorization and token exchange. Validate the returned state and issuer and redeem the code with the original S256 verifier. T3 Code uses its own registered callback.

When administrator verification has expired, choose **Use your passkey** on the grant page. An enrolled authenticator app is also offered where policy permits it. Nathan checks the current session again, shows the same request and waits for **Allow**. **Deny** needs no extra verification. A cancelled prompt grants nothing. An expired authorization request still needs to be restarted by the client.

On a mounted MCP site, selecting **groups:manage** may require a passkey. Verification keeps the checkbox choices and replaces the one-time ticket for the new session without extending its lifetime. Choose **Allow selected access** to finish, or clear the group permission to continue with read access.

**Fallback for agents without a local listener.** The agent creates a PKCE verifier and sends the owner to:

```text
https://<issuer host>/api/auth/oauth2/authorize?response_type=code&client_id=nathan-mcp
  &redirect_uri=https://<issuer host>/oauth/agent-callback&scope=openid%20nathan:admin
  &resource=https://<issuer host>/mcp&state=<random>&code_challenge=<S256 of verifier>&code_challenge_method=S256
```

The owner signs in, approves, and lands on a page that asks them to copy the address back to the agent, and only to an agent they started themselves: like a device code, a pasted code is phishable, and whoever redeems it acts as that administrator for 5 minutes. The page has no script and shows no query value. The agent then redeems the code at `/api/auth/oauth2/token` with its verifier. Agents that can listen locally use `http://127.0.0.1:<port>/callback` instead.

**Why not dynamic client registration?** Open registration on the issuer would let anyone create lookalike clients that request `nathan:admin`, and would need its own rate limits, pruning and consent rules. A single fixed first-party client gives every agent the same path with nothing to register. Remote MCP servers for apps keep their own DCR ([remote-mcp.md](remote-mcp.md)).

**MCP host compatibility.** Since NATH-68, `/mcp` also speaks standard Streamable HTTP (2025-06-18 and 2025-11-25), so MCP hosts built on the official SDKs can connect directly; see [Protocol](#protocol) and [Adding Nathan to T3 Code](#adding-nathan-to-t3-code-nath-68).

## Client registration

Use the built-in `nathan-mcp` client above, or from Identity Studio register a **MCP administrator** application with an exact HTTPS redirect URI, such as an agent's OAuth callback. Public clients require PKCE and do not receive a client secret. Ask for the \`resource=https://login.example.com/mcp\` authorization parameter and the \`nathan:read\` scope. Since NATH-68 these clients, like `nathan-mcp`, always get the consent screen. For a loopback callback (a desktop MCP host such as T3 Code), use `nathan_client_register` with `purpose: "admin-mcp"` instead.

In **Access tokens for Gatekeeper and APIs**, set each agent's client to principal kind **agent**. Its tokens then say `principal_kind: agent` even while acting for an administrator. The MCP endpoint still checks the administrator behind the token on every call.

## Protocol

`/mcp` is stateless (no `Mcp-Session-Id`, no SSE stream: `GET` is 405) and answers one JSON-RPC message per `POST`. The `MCP-Protocol-Version` header picks one of two dialects:

- **2026-07-28**: Nathan's strict adapter. It supports discovery, tools, resources/templates, prompts, completion, Skills, and the opt-in current Tasks/Events extensions. The client sends `MCP-Protocol-Version`, `Mcp-Method`, the method's required `Mcp-Name`, and matching `params._meta`. See the [workspace compatibility guide](mcp-workspace.md#compatibility-and-extension-decisions).
- **Standard Streamable HTTP, 2025-06-18 and 2025-11-25 (NATH-68)**, as the official SDKs speak it. `initialize` needs no version header; Nathan answers with the client's `protocolVersion` when it supports it, otherwise 2025-11-25. Every later message must carry a supported `MCP-Protocol-Version` header (no header, or 2025-03-26 and older, is a 400). `notifications/initialized` and other notifications (and responses) get `202` with no body. `ping`, `tools/list` and `tools/call` work as in the spec; an unknown tool is `-32602`, an unknown method `-32601`; batches are refused.

Both dialects enforce the same Origin, bearer, current-client, administrator/session, rate-limit, and 64 KiB streamed request-body checks. The rate limit counts notifications too. Tools, the write gate, confirm strings and audit are shared. A request without a token gets `401` with `WWW-Authenticate: Bearer resource_metadata="https://<issuer host>/.well-known/oauth-protected-resource", scope="nathan:read nathan:admin offline_access"`.

**Why the challenge names all three scopes.** The SDK picks scopes from the challenge first, then from `scopes_supported` in the protected-resource metadata, and only then from its own configuration (SEP-835). With only `nathan:read` advertised, every SDK client would be read-only and get no refresh token. The consent screen shows what is asked for; `nathan:admin` writes still need everything in [How a caller proves it may write](#how-a-caller-proves-it-may-write), and `offline_access` gives a refresh token only to clients allowed the `refresh_token` grant (not `nathan-mcp`).

## Read tools

- \`nathan_status\`
- \`nathan_clients_list\`
- \`nathan_apps_list\`
- \`nathan_sso_list\`
- \`nathan_audit_recent\`
- App access: \`nathan_app_access_get\` (one application's permissions, roles and grants), \`nathan_mcp_resources_list\` (remote MCP servers, their catalogs and live connections).
- \`nathan_client_approval_status\` (NATH-68): whether a client is enabled, and whether a passkey approval asked for with \`nathan_client_set_disabled\` is \`pending\`, void or decided (\`lastDecision\`: \`requested\`, \`approved\`, \`denied\`, \`expired\`, \`voided_changed\`). It never returns the approval link.
- Groups (NATH-65, see [groups.md](groups.md)): \`nathan_groups_list\` (\`attention: true\` for groups that need action), \`nathan_group_get\`, \`nathan_group_preview\` (who a rule matches and whether a change would freeze), \`nathan_group_generators_list\`.

## Write tools

On a shared issuer with Cloudflare Access (`NATHAN_ADMIN_ORIGIN` set), administrator operations live in Studio on the verified management hostname. Both MCP administrator endpoints are disabled, including administrator scopes at the token endpoint. The optional role mode can expose member tools on the public issuer with `nathan:member`.

By default, the server **does not advertise write tools**. To opt in, deploy the IdP with \`NATHAN_MCP_WRITE_ENABLED=true\`, grant a registered client \`nathan:admin\` on the MCP resource, and authenticate an existing administrator session. Every call must provide the operation's exact confirmation string.

- \`nathan_app_set_enabled\`: \`CONFIRM ENABLE app-id\` or \`CONFIRM DISABLE app-id\`.
- \`nathan_client_set_disabled\`: \`CONFIRM DISABLE client-id\` or \`CONFIRM ENABLE client-id\`.
- \`nathan_client_register\`, \`nathan_client_update_redirects\`, \`nathan_client_rotate_secret\`, \`nathan_client_delete\`: see [Registering app clients](#registering-app-clients-nath-57).
- Groups (NATH-65), through the same service, rules and audit as Studio:

  | Tool | Confirmation |
  | --- | --- |
  | \`nathan_group_create\` | \`CONFIRM CREATE GROUP <id>\` |
  | \`nathan_group_set_rule\` | \`CONFIRM RULE <group>\` |
  | \`nathan_group_member\` (static groups) | \`CONFIRM MEMBER <add or remove> <group> <email>\` |
  | \`nathan_group_override\` (include, exclude or none; optional \`expiresAt\`) | \`CONFIRM OVERRIDE <INCLUDE, EXCLUDE or NONE> <group> <email>\` |
  | \`nathan_group_owner\` | \`CONFIRM OWNER <group> <email>\` (secondary), \`CONFIRM TRANSFER <group> TO <email>\` (primary), \`CONFIRM REMOVE OWNER <group> <email>\` (none) |
  | \`nathan_group_unfreeze\` (pass \`fingerprint\` from \`nathan_group_get\` → \`held.fingerprint\`) | \`CONFIRM UNFREEZE <group>\` |
  | \`nathan_group_attest\` | \`CONFIRM ATTEST <group>\` |
  | \`nathan_group_generator\` | \`CONFIRM GENERATOR <id>\` |
  | \`nathan_group_delete\` | \`CONFIRM DELETE GROUP <group>\` |

  Emails in confirmations are lowercase. The MCP principal is a stepped-up administrator, so group tools act with administrator rights. Group owners who are not administrators use the \`/groups\` page.

- App access as code: register an application, its permissions and roles, role grants, a remote MCP server, a token audience and a machine client, through the services, request schemas, limits and audit that Studio uses (`src/auth/mcp-access.ts`):

  | Tool | Confirmation |
  | --- | --- |
  | \`nathan_app_register\` (`id`, `hostname`; starts disabled, approved access mode) | \`CONFIRM REGISTER APP <id>\` |
  | \`nathan_app_rbac_sync\` (`manifest` as in Studio's Permissions and roles as code; `dryRun`; `prune` also needs `confirmPrune` \`CONFIRM PRUNE <app>\`; `accessMode: any_signed_in` is refused, set it in Studio) | \`CONFIRM RBAC SYNC <app>\` |
  | \`nathan_role_grant\` (`principalType` user with `email`, or group with `group`) | \`CONFIRM GRANT <app>/<role> <email or group>\` |
  | \`nathan_role_revoke\` (`grantId` from \`nathan_app_access_get\`) | \`CONFIRM REVOKE GRANT <grantId>\` |
  | `nathan_mcp_resource_register` with `identifier`, `app`, `name` and optional `scopes`, `aliases`, `full`, `excludedScopes` (permissions never granted to MCP clients, see [remote-mcp.md](remote-mcp.md#permissions-a-server-never-grants)). New servers start disabled. Use a separate `nathan_mcp_resource_set_enabled` operation after review. Replacing a catalog preserves the current status, requires `confirmUpdate` set to `CONFIRM UPDATE MCP <identifier>` and returns the previous catalog. | `CONFIRM REGISTER MCP <identifier>` |
  | `nathan_mcp_resource_register` with the same fields and `enabled: false` creates a **new** server with token issuance disabled. Existing identifiers are refused, even with `confirmUpdate`. | `CONFIRM REGISTER DISABLED MCP <identifier>` |
  | \`nathan_mcp_resource_set_enabled\` | \`CONFIRM ENABLE MCP <identifier>\` or \`CONFIRM DISABLE MCP <identifier>\` |
  | \`nathan_mcp_resource_set_registered_only\` (`identifier`, `enabled`; either direction returns a passkey approval link and never switches it itself; approving "on" revokes every self-registered connection to the server for good; see [remote-mcp.md](remote-mcp.md#administrator-registered-clients-only)) | \`CONFIRM REGISTERED CLIENTS ONLY <identifier>\` (on) or \`CONFIRM OPEN REGISTRATION <identifier>\` (off) |
  | \`nathan_mcp_registered_client_create\` (`resource`, `name`, `redirectUris`; public, S256 PKCE, bound to that one server, created disabled, never expires) | \`CONFIRM REGISTER MCP CLIENT <name> FOR <resource>\` |
  | \`nathan_mcp_registered_client_set_disabled\` (`disabled: true` disables at once; `disabled: false` returns a passkey `approvalUrl`, as \`nathan_client_set_disabled\` does for Studio-only clients; follow it with \`nathan_client_approval_status\`) | \`CONFIRM DISABLE MCP CLIENT <clientId>\` or \`CONFIRM ENABLE MCP CLIENT <clientId>\` |
  | \`nathan_token_audience_register\` (`identifier`, `app`; a plain audience for machine clients, not an MCP server) | \`CONFIRM REGISTER AUDIENCE <identifier> FOR <app>\` |
  | \`nathan_machine_client_create\` (`name`, `audience`, `sealTo`; the secret is sealed for one pickup at `/mcp/handoff`, as for \`nathan_client_register\`) | \`CONFIRM MACHINE CLIENT <name> FOR <audience>\` |
  | `nathan_directory_client_create` (`name`, `sealTo`) | `CONFIRM DIRECTORY CLIENT <name>` |

  To stage a private policy audience, verify that `tools/list` advertises `enabled` on `nathan_mcp_resource_register`. Check that the dedicated application's only permission is `authzen:evaluate`. Send these arguments with the exact approved application and URL.

  ```json
  {
    "app": "gatekeeper-runway",
    "identifier": "https://gatekeeper-runway.example.test/mcp",
    "name": "Runway policy",
    "enabled": false,
    "scopes": { "authzen:evaluate": { "sensitive": true } },
    "confirm": "CONFIRM REGISTER DISABLED MCP https://gatekeeper-runway.example.test/mcp"
  }
  ```

  Check `created: true` and `enabled: false` in the result. Read back the owner, disabled status and scope with `nathan_mcp_resources_list`. This overview is capped. In Studio, check the exact server’s connections at `GET /studio/api/v1/mcp/servers/connections?identifier=<encoded URL>` and require `total: 0`. On a timeout, missing result or existing identifier, inspect the exact server before retrying. Never fall back to enabled registration. Enabling the server later requires separate approval and `nathan_mcp_resource_set_enabled`. Application status and role grants are independent.

  A directory reader can read this issuer’s entire directory, including group membership and application roles. Use a separate name and one-time public P-256 key for each consumer and environment. Nathan fixes the grant to `client_credentials`, the scope to `nathan:directory.read` and the audience to the issuer origin plus `/directory`. Issuance requires enabled MCP writes with a verified administrator or an approved agent plan. Directory and machine clients remain disabled after sealed delivery. Submit a separate passkey-approved plan with `nathan_client_set_disabled` and `disabled: false` for the exact client ID. Newly registered MCP resources also require explicit activation.

  For automation, `deliverDirectoryClient` in [scripts/lib/directory-client.mjs](../scripts/lib/directory-client.mjs) takes a pinned issuer, a client name, the current tool names, an authenticated MCP call function and a protected delivery callback. The callback receives the client ID and secret in memory and must acknowledge the matching ID after storage. The helper returns only the ID and delivery status.

  The result contains `clientId`, `name`, `tokenRequest` and `handoff`. Pick up the JWE once at the receipt’s issuer-bound endpoint. With Llavero, use the agent helper and DPoP at `/agents/handoff`. Validate its key thumbprint, issuer, client ID, handoff ID, expiry and `registration: "directory"` before delivering directly to protected storage. Never log the response or copy the secret through chat. After an uncertain result, reconcile the client and delivery receipt before retrying. A retry can reclaim an unlinked reservation after one hour only if no client has its name or registration marker. Nathan audits the recovery. Existing clients, including renamed clients, retain their reservations. Disable a lost or superseded client in Studio and verify the directory rejects its access token. Delete the retired client in Studio before reusing the name. Switching off the tool prevents future registrations and leaves existing clients unchanged.


  These are narrower than Studio: \`nathan_app_register\` never changes an existing application's hostname, any-signed-in access is Studio-only, an identifier whose trailing-slash twin is registered is refused, remote MCP servers and audiences are never moved to another application, and removing a server or revoking a user's MCP connection stays in Studio.

Every write checks current admin status, current session status, account role, the scope, and an explicit operation-specific confirmation. Successful and unsuccessful write attempts are recorded in \`nathan_security_audit\`.

**Scope limitation:** Changing a client's disabled status may not revoke access tokens previously issued to it; token expiry or separate token revocation is necessary.

## Publishing reviewed tools over admin MCP

Use `nathan_mcp_resources_list` to check the application, exact resource identifier and available scopes. The application and server must be enabled, with tool enforcement on. Review each tool against the upstream catalog first. Nathan checks the declared effect and permissions but cannot verify what the upstream implementation does.

For example, send this input to `nathan_mcp_catalog_preview` for an example server that exposes `bob__list` and `cloudflare__get`.

```json
{
  "app": "dashboard",
  "identifier": "https://dashboard.example.test/mcp",
  "tools": {
    "bob__list": { "effect": "read", "scopes": ["mcp:call"] },
    "cloudflare__get": { "effect": "read", "scopes": ["mcp:call"] }
  }
}
```

Review reads and writes separately. Each read needs an explicit `read` effect and at least one current scope.

For writes, use the registered `gatekeeper` application at `https://gatekeeper.gmac.io/mcp`. Include only gateway names (`<source>__<tool>`) that Gatekeeper already binds and allows in its active release. Give each one the `write` or `destructive` effect that matches what it can do, and exactly `mcp:call`. Nathan keeps no list of permitted writes: the stepped-up administrator's review is the approval, and Gatekeeper still authorizes every call. A new write needs no Nathan change. Nathan cannot check a declared effect against what the tool does, and on the Portal reads and writes both need only `mcp:call`. A write published as a read starts enabled when a Portal connection turns on, so take effects from Gatekeeper's review. Each published write and its effect is audited as `mcp_catalog_writes`.

```json
{
  "app": "gatekeeper",
  "identifier": "https://gatekeeper.gmac.io/mcp",
  "tools": {
    "kanbanger__create_task": { "effect": "write", "scopes": ["mcp:call"] },
    "cloudflare__execute": { "effect": "destructive", "scopes": ["mcp:call"] }
  }
}
```

Check `additions` and `unchanged`. A write review must say `CONFIRM PUBLISH MCP WRITES`, or `CONFIRM PUBLISH MCP DESTRUCTIVE WRITES` when any tool is destructive. Matching tools stay unchanged. Disabled tools and conflicting permissions block the request. To publish, send the same arguments to `nathan_mcp_catalog_publish` with the returned `review` and exact `confirm`. Use the same administrator session, client and MCP endpoint. The review expires after five minutes or at access token expiry, whichever comes first. Preview again after a catalog edit.

Publication requires admin MCP writes. It only adds entries in Identity Studio. It leaves upstream connections, write controls, grants and existing tools untouched. Preview the same input again to verify that no additions remain.

## Switching a tool off in Identity Studio

An administrator can switch any tool of this server off in Identity Studio, read or write (migration 0059). A switched-off tool is not listed by `tools/list`, refuses `tools/call` with `Tool switched off in Identity Studio` (JSON-RPC `-32602`) before any argument is read, on both wire versions, and is reported `available: false`, `switchedOff: true` in the inventory (`GET /studio/api/v1/mcp/server` and `nathan://server`). A refused call of a switched-off write tool is audited `mcp_write` with outcome `refused_switched_off`.

**The switch only subtracts.** Its table can hold "off" and nothing else, so nothing Studio does makes a tool available that the deployment disables: `NATHAN_MCP_WRITE_ENABLED`, `NATHAN_MCP_TASKS_ENABLED` and `NATHAN_MCP_EVENTS_ENABLED` stay the ceiling, and Studio shows them read-only (`toolSwitches.deployment`). Removing a switch returns the tool to that ceiling. When both apply, the inventory reports the deployment's reason.

`POST /studio/api/v1/mcp/server/tools` (administrator with completed enrollment and step-up, same-origin JSON, audited as `mcp_admin_tool_off` and `mcp_admin_tool_restore`, refusals included):

- `tool.off` `{name, confirm: "CONFIRM SWITCH OFF MCP TOOL <name>"}`
- `tool.restore` `{name, confirm: "CONFIRM RESTORE MCP TOOL <name>"}`

Both answer `{name, switchedOff, deploymentAllows, note}`. Restoring a tool follows the deployment's settings. Apply migration 0059 before deploying this version so the endpoint can read the switch table.

This is separate from the tool catalog of a remote MCP server, which an application's own SDK enforces ([remote-mcp.md](remote-mcp.md#tools-and-the-gate)).

## Registering app clients (NATH-57)

These tools let an agent put an app on a Nathan issuer without anyone clicking through Identity Studio. No tool result, error or audit row contains a client secret.

| Tool | Confirm string | What it does |
| --- | --- | --- |
| `nathan_client_register` | `CONFIRM REGISTER <app>/<stage>` | Creates an OIDC client for one app and stage. It starts **disabled**. With `requirePasskeyApproval: true` its first enable also needs a person's [passkey approval](#write-tools) (an existing restriction is never lowered). Confidential web apps (default; `client_secret_basic` or `client_secret_post`) or public PKCE clients (`clientType: "public"`). A retry for the same app and stage returns the existing client with `created: false` and issues nothing. With `purpose: "admin-mcp"` the confirm is `CONFIRM REGISTER ADMIN MCP <app>/<stage>` and it creates a public client for this server instead ([T3 Code](#adding-nathan-to-t3-code-nath-68)). |
| `nathan_client_update_redirects` | `CONFIRM REDIRECTS <clientId>` | Replaces the redirect URI list. |
| `nathan_client_rotate_secret` | `CONFIRM ROTATE <clientId>` | Replaces the secret. The old one stops working at once. |
| `nathan_client_set_disabled` | `CONFIRM ENABLE <clientId>` | Brings the client online once the app is deployed (or `DISABLE`). For a client only a person may enable (below), returns a passkey approval link instead. |
| `nathan_client_delete` | `CONFIRM DELETE <clientId>` | Deletes the client and its tokens, consents and pending handoffs. |

Update, rotate and delete act only on clients created by `nathan_client_register` that Studio has not since linked to an API resource or principal kind (an admin MCP registration's own `/mcp` link is expected). Studio, realm, gateway and MCP-administrator clients are managed in Identity Studio, so an agent cannot repoint them.

**Live clients need a person.** While a client has never been enabled (onboarding), MCP can change its redirects, rotate its secret and enable it. Once it is live, a redirect change or rotation over MCP disables it, deletes its tokens and consents, and marks it (`studio_enable_required`) so that only a person can enable it again. The same applies to a live client disabled over MCP, so disable, change redirects, enable can't take it over. Otherwise a stolen agent token could rotate a running app's secret, point its redirect at another host and receive its users' sign-ins. A redirect change also always deletes the client's consents. New clients are limited to `openid profile email offline_access`.

The same holds, at every point in their life, for clients that can get administrator MCP tokens: `purpose: "admin-mcp"` registrations, any client linked to the `/mcp` resource, and the built-in `nathan-mcp`.

**How a person enables one (owner decision, 2026-12-07).** `nathan_client_set_disabled {disabled: false}` on such a client does not enable it and is not an error. It returns

```json
{ "clientId": "…", "disabled": true, "approvalRequired": true,
  "approvalUrl": "https://<issuer host>/approve/oauth-client/<token>", "expiresAt": 1765100000,
  "reasons": ["disabled_live", "redirects_changed"], "note": "…" }
```

The agent hands `approvalUrl` to an administrator, then polls `nathan_client_approval_status` until `state` is `enabled` (or `lastDecision` says `denied`, `expired` or `voided_changed`). The approval:

- is one-time and expires after 10 minutes; a new request for the client replaces the old one. Nathan stores only the SHA-256 of the 256-bit token, and the token is never audited;
- is bound to the client and a fingerprint of every `oauthClient` column except `disabled`, `createdAt` and `updatedAt` (redirect and post-logout URIs, scopes, grants, client authentication and secret, JWKS, back-channel logout, consent and PKCE settings, name, metadata and the rest) and of its resource links. Any change voids it: database triggers (migration `0055` for updates, `0054` for deletes and resource links) delete it in the same transaction as the change, and the page recomputes the fingerprint before showing or applying it. `tests/client-approval-coverage.test.mjs` fails when the table gains a column the trigger doesn't compare;
- records who asked (`oauth_client_enable_approval` / `requested`, with the token's administrator as actor), the MCP OAuth client whose token asked, and why the client needs a person (`reasons`: `admin_mcp` for administrator MCP access; `redirects_changed`, `secret_rotated` or `disabled_live` for a change or disable over MCP after it was live; `changed_or_disabled_live` for marks made before migration `0055`). After a redirect change it also records the redirect URIs the client had before the first such change.

The `mcp_write` audit row for a `nathan_client_set_disabled` call that only asked for approval has the outcome `approval_requested`, not `succeeded`.

`/approve/oauth-client/<token>` shows nothing about the request until the visitor is a signed-in, allowlisted administrator who meets the admin assurance policy **and** verified a passkey on this session **after the approval was requested**, in the last 15 minutes, with a verification that has not yet decided another approval. Without that it offers only "Use your passkey", a passkey sign-in through Better Auth that records the evidence, then reloads. So every approval or denial takes its own passkey tap: the decision records the verification it used (`nathan_oauth_client_approval_evidence_uses`, migration `0055`) in its own transaction, and a used verification only gets the step-up again. Studio's own step-up evidence is not touched. The page then shows the client's name (as registered, not verified), client ID, the MCP client that asked, why the client needs a person, exact redirect URIs (and, after a redirect change, the ones before it), post-logout redirect URIs, scopes, resources, grants, client authentication method, whether PKCE is required, and who asked. **Approve and enable** and **Deny** post a same-origin form with a CSRF token bound to the session and the approval. Approve re-checks the fingerprint, then enables the client (stamping `updatedAt`, as Studio's enable does; Better Auth 1.7 keeps no client cache), clears `studio_enable_required`, deletes the approval and writes `oauth_client_enable` / `succeeded_passkey_approval` and `oauth_client_enable_approval` / `approved` in one transaction guarded by the approval row and the passkey verification's use, so an expired, reused, replaced or voided link, or a reused verification, changes nothing. Deny's audit row is guarded the same way. The page never redirects. A stolen admin MCP token can ask, but can't approve: that needs the administrator's passkey.

Enabling or disabling the client in Identity Studio (**Applications**) still works as before, and settles any pending approval.

**Redirect URIs** must be exact: 1 to 5 absolute URLs in normal form, `https` with a DNS host name, and no wildcard (`*` or `%2a`), fragment, userinfo, backslash or whitespace. `http` is accepted only for `127.0.0.1` and `[::1]` on public clients; `localhost` is refused. The issuer's own host is refused, and hosts inside a verified domain-wide realm go through the realm flow ([domain-wide-sso.md](domain-wide-sso.md)).

### Sealed secret delivery

The secret leaves Nathan only encrypted to a one-time key that the caller makes locally:

```sh
node scripts/nathan.mjs client key
# → {"sealTo": {"kty":"EC","crv":"P-256","x":"…","y":"…"}, "keyThumbprint": "…", "keyFile": "~/.nathan/handoff-keys/<thumbprint>.jwk"}
```

1. Pass `sealTo` to `nathan_client_register` (or `nathan_client_rotate_secret`). The private key stays in the 0600 key file and never goes through a tool call; a `sealTo` that contains `d` is refused.
2. Nathan encrypts `{issuer, client_id, client_secret, registration, handoff}` as a compact JWE (`ECDH-ES`, `A256GCM`) for a single pickup within 10 minutes. Conditional onboarding always uses agent DPoP at `POST /agents/handoff`, including local custody. Send `{handoff,checkOnly:true}` to verify the stage-bound recipient without consuming the envelope. Other standalone handoffs use `POST /mcp/handoff`. With Llavero configured, agent plans deposit the JWE in Llavero and require the enrolled agent at `POST /agents/handoff`. The result returns only `clientId`, the handoff ID, the key thumbprint and a ready-made `deliver` command.
3. Run the `deliver` command from the result:

```sh
node scripts/nathan.mjs client deliver --handoff nh_… --issuer https://id.gmac.io/api/auth \
  --app levelforge --stage staging --cwd ~/work/levelforge --apply
```

`client deliver` checks that the issuer's discovery document names the exact `--issuer`, and that `forge` works for the app in `--cwd`. Then it picks up the handoff, decrypts it locally and confirms that the payload names this issuer, handoff, app and stage (`--app` is required, and a client registered for `staging` is never delivered to `production`). Finally it runs `forge secret set <KEY> --stage <stage> --stdin` for `NATHAN_ISSUER`, `NATHAN_CLIENT_ID` and `NATHAN_CLIENT_SECRET`, discarding forge's output. Use `--issuer-key`, `--client-id-key` and `--client-secret-key` for other names, and `--skip-issuer` when `NATHAN_ISSUER` is already set. forge's stderr is passed on with the values redacted. If forge fails, the sealed copy (never the plaintext) stays next to the key and the same command can be run again. On success the key and sealed copy are deleted. The key directory (`~/.nathan/handoff-keys`, or `NATHAN_HANDOFF_DIR`) must be a real directory owned by you; it is kept at mode 0700, files are never read through symbolic links, and leftovers older than a day are pruned.

A handoff that expired or was already picked up cannot be recovered: rotate the secret. Anyone holding a handoff ID can use up its pickup, but cannot decrypt it; pickups are audited as `handoff_pickup` with the issuing administrator and the caller's IP address.

### End-to-end: one app, two stages

```text
client key                                                → sealTo
nathan_client_register {app, stage:"staging", name, redirectUris:[…], sealTo, confirm:"CONFIRM REGISTER app/staging"}
client deliver --handoff … --app app --stage staging --cwd <app repo> --apply
(deploy staging)
nathan_client_set_disabled {clientId, disabled:false, confirm:"CONFIRM ENABLE <clientId>"}
(repeat with a new key for stage "production")
```

### How a caller proves it may write

All of the following, checked on every call: `NATHAN_MCP_WRITE_ENABLED=true` on the deployment; an access token issued by this Nathan for the `/mcp` resource with `nathan:admin` (5-minute lifetime); a subject that is a verified, non-banned, allowlisted administrator; the token's `sid` naming a live session of that administrator that passes admin assurance (completed enrollment and, when the policy requires it, a passkey or TOTP verification in the last 15 minutes); the per-administrator rate limit; and the tool's exact confirm string. Registration then calls Better Auth's own `adminCreateOAuthClient` with that same session, so Better Auth's client-privilege check runs as well. In practice the owner signs in to an MCP client with a fresh passkey verification, and the agent's writes stop working when that verification goes stale.

### Owner approval

Admin MCP clients (`purpose: "admin-mcp"`, NATH-68) are the exception to this section: an agent can only ask to enable them, and an administrator approves with a passkey (or enables them in Identity Studio), because whoever completes their sign-in gets administrator MCP access. See [Live clients need a person](#write-tools).

A client created through MCP starts disabled and does nothing until an explicit, confirmed enable. There is no separate approve-in-Studio step, because the stepped-up administrator session behind the token already is a human approval from the last 15 minutes. Requiring Studio would bring back the manual step this flow removes. The cost is that an agent holding such a token can bring a *new* client online without anyone looking at it in Studio; changing a live one needs Studio (above). The mitigations are exact redirect URIs, an audit row for every attempt (`mcp_client_*`, `mcp_secret_handoff`, visible in `nathan_audit_recent`), the disabled-first flow, and the short token and step-up lifetimes. Deployments that want a human in the loop can leave writes off and use Studio.

## Safety properties

No unauthenticated public tools, no self-service credential recovery, no untrusted plugin execution in the auth Worker, and no secrets in tool output. Requests are per-admin rate-limited in D1, disallow cross-origin requests, enforce a maximum body size, and reject DPoP-bound tokens because proof verification is not implemented here.

If an OAuth client cannot use either dialect, do not disable the checks; use the Identity Studio web UI.

## Adding Nathan to T3 Code (NATH-68)

T3 Code's MCP client is the official TypeScript SDK with a **pre-registered public client**. Nathan has no dynamic client registration (see above), so the owner registers T3 once, by explicit action, and T3 is configured with the client ID.

**1. Register the client (owner).** From an MCP session as the owner (for example an agent signed in through `nathan-mcp`, on a deployment with `NATHAN_MCP_WRITE_ENABLED=true`), call `nathan_client_register` with `purpose: "admin-mcp"`:

```json
{
  "app": "t3", "stage": "desktop", "name": "T3 Code", "purpose": "admin-mcp",
  "redirectUris": ["http://127.0.0.1:3773/oauth/mcp-client/callback",
                   "https://<relay>.t3coderelay.com/oauth/mcp-client/callback"],
  "confirm": "CONFIRM REGISTER ADMIN MCP t3/desktop"
}
```

List only the redirect URIs T3 really uses: the desktop loopback callback and, if you use the relay, your own relay origin. The result names the new `clientId`. The client is:

| | |
| --- | --- |
| Type | Public, `token_endpoint_auth_method: none`, PKCE `S256` required, application type `native`, no secret |
| Grants | `authorization_code` and `refresh_token` |
| Scopes and audience | `openid offline_access nathan:read nathan:admin`, linked to the `https://<issuer host>/mcp` resource only (Better Auth issues `/mcp` tokens only to linked clients) |
| Redirect URIs | Exact. `http` only on `127.0.0.1` or `[::1]` (not `localhost`), every URI with a callback path and no query, no wildcards. Better Auth lets a loopback port vary (RFC 8252 section 7.3), never the host or path: the registered port is ignored, so any local process listening on that host and path can receive a code. Use it only on machines you trust. |
| Consent | Forced at every authorization, like `nathan-mcp`: GET only, `prompt=consent` added, `prompt=none` refused, stored consents dropped. |
| Enabling | Created **disabled**, and `nathan_client_set_disabled` never enables it, at any point in its life: it returns a one-time `approvalUrl` that an administrator approves with a fresh passkey (or the administrator enables it in Identity Studio, **Applications**). A redirect change on a live client disables it again and voids a pending approval. The same holds for every client linked to `/mcp`, including `nathan-mcp`. |

`nathan_client_update_redirects` and `nathan_client_delete` manage it afterwards; `nathan_client_rotate_secret` does not apply (no secret).

**2. Approve it with your passkey.** Have the agent call `nathan_client_set_disabled` with `{"clientId": "<clientId>", "disabled": false, "confirm": "CONFIRM ENABLE <clientId>"}`. The result has `approvalRequired: true` and an `approvalUrl`. Open it within 10 minutes as an allowlisted administrator, choose **Use your passkey** (each approval needs its own tap, after the request), check that the client ID, the asking MCP client and the redirect URIs are exactly the ones you registered, and choose **Approve and enable**. The agent sees `state: "enabled"` in `nathan_client_approval_status`. If the link expired or the client changed, ask for a new one. (Enabling it in Identity Studio, **Applications**, also works.)

**3. Add the server in T3 Code.**

```json
{
  "url": "https://id.gmac.io/mcp",
  "auth": { "type": "oauth", "clientId": "<clientId from step 1>", "scopes": ["nathan:read", "nathan:admin", "offline_access"] }
}
```

Staging is `https://nathan-stg.gmac.io/mcp`, with its own registration (client IDs are per issuer). The SDK follows the `401` to the protected-resource metadata and Better Auth's authorization-server metadata (`/.well-known/oauth-authorization-server/api/auth`), sends `resource=https://<issuer host>/mcp` on authorize, token and refresh, and opens the browser. Sign in as an allowlisted administrator (with a fresh passkey or TOTP verification for writes) and approve the consent screen.

**What T3 gets.** Access tokens for `/mcp` last 5 minutes with `nathan:admin` (15 with only `nathan:read`). The refresh token rotates on each use and keeps working only while the administrator browser session named by its `sid` is live; when that session ends or loses admin assurance, `/mcp` refuses the tokens and T3 asks you to sign in again. Write tools are listed only when the deployment enables MCP writes and the session is stepped up, and each write still needs its confirm string.

**Note on scopes.** The SDK asks for the scopes in Nathan's `401` challenge (`nathan:read nathan:admin offline_access`) before the ones configured in T3 (see [Protocol](#protocol)), so the `scopes` above are a fallback. To keep T3 read-only, leave MCP writes off on the deployment or do not step up.

## Provisioning a SCIM connection

With MCP writes enabled and a stepped-up administrator session, run
`node scripts/nathan.mjs client key`. Pass the returned public `sealTo` JWK to
`nathan_scim_create` along with `id`, `domain`, and `confirm: "CONFIRM CREATE SCIM <id>"`.
The connection starts disabled and directory-only. A duplicate ID is rejected
and leaves the existing credential intact.

Save the tool result object containing `sealed` and `keyThumbprint` as JSON. Decrypt
it on the same machine to a new private file.

```sh
node scripts/nathan.mjs client open-scim --origin https://nathan-stg.gmac.io \
  --connection entra-test --input result.json --output entra-token
```

The command writes the bearer token with mode 0600 and removes the local
decryption key. Import the token into the provisioning app and remove the token
file. Use `nathan_scim_set_enabled` with `enabled: true` and
`confirm: "CONFIRM ENABLE <id>"` before testing the connector. Studio manages
linking, just-in-time provisioning, and credential rotation.
