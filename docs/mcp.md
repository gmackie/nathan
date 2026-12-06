# Admin MCP server

This page covers Nathan's own administration endpoint. To protect **your** Worker as a remote MCP server with per-scope consent, see [remote-mcp.md](remote-mcp.md). The admin endpoint deliberately stays on administrator-registered clients and session-bound step-up checks ([why](remote-mcp.md#design-decisions)).

Nathan exposes a stateless, OAuth-protected Model Context Protocol endpoint at \`https://login.example.com/mcp\`.

**Security:** Never supply Better Auth cookies to MCP. MCP requires a resource-bound JWT access token issued to \`https://login.example.com/mcp\`, with \`nathan:read\` or \`nathan:admin\` scopes. The resource metadata is discoverable at \`/.well-known/oauth-protected-resource\`. All requests are checked against the current Nathan identity store: email must be verified, user must be in the admin role and in \`NATHAN_ADMIN_EMAILS\`, and account must not be suspended.

## The nathan-mcp client (NATH-59)

Every Nathan has a built-in public client, **`nathan-mcp`**, for its own admin MCP server, so an agent can reach `/mcp` on a fresh issuer without anyone registering a client in Identity Studio.

| | |
| --- | --- |
| `client_id` | `nathan-mcp` |
| Type | Public, PKCE `S256` required, no secret |
| Redirect URIs | `https://<issuer host>/oauth/agent-callback`, `http://localhost/callback`, `http://127.0.0.1/callback`. For the loopback forms any port is accepted (RFC 8252 section 7.3); the path must be exactly `/callback`. |
| Resource and scopes | `resource=https://<issuer host>/mcp`, `openid nathan:read nathan:admin`. Authorization code grant only, no refresh tokens: an administrator token lasts 5 minutes, then the agent asks again. |
| Consent | Always shown. For this client Nathan accepts authorization by GET only, adds `prompt=consent`, refuses `prompt=none` and deletes any stored consent on each new authorization, so no path can reuse a remembered consent. The screen warns that this is administrator access and names where the code will go. |

The row is created from `NATHAN_ISSUER` on the first authorization request that names `nathan-mcp`, and put back into this shape if it is changed. Each change is audited as `first_party_client` (`created`, `linked`, `reconciled`). Reconciling also clears outbound URLs, keys, an owner, principal kinds and other resource links that someone added to it.

**Turning it off.** Disable it in Studio (it stays disabled), or set `NATHAN_MCP_FIRST_PARTY_CLIENT=false` on the deployment to refuse it entirely. Deleting the row is not enough, because the next authorization creates it again. A `nathan-mcp` client that an administrator created themselves (without Nathan's first-party marker) is left alone.

The client grants nothing by itself. A token is issued only after a signed-in user consents, and `/mcp` still requires everything below: a verified, allowlisted administrator whose token `sid` is a live session passing admin assurance, plus step-up and a confirm string for writes.

**Agent sign-in without a local listener.** The agent creates a PKCE verifier and sends the owner to:

```text
https://<issuer host>/api/auth/oauth2/authorize?response_type=code&client_id=nathan-mcp
  &redirect_uri=https://<issuer host>/oauth/agent-callback&scope=openid%20nathan:admin
  &resource=https://<issuer host>/mcp&state=<random>&code_challenge=<S256 of verifier>&code_challenge_method=S256
```

The owner signs in, approves, and lands on a page that asks them to copy the address back to the agent, and only to an agent they started themselves: like a device code, a pasted code is phishable, and whoever redeems it acts as that administrator for 5 minutes. The page has no script and shows no query value. The agent then redeems the code at `/api/auth/oauth2/token` with its verifier. Agents that can listen locally use `http://127.0.0.1:<port>/callback` instead.

**Why not dynamic client registration?** Open registration on the issuer would let anyone create lookalike clients that request `nathan:admin`, and would need its own rate limits, pruning and consent rules. A single fixed first-party client gives every agent the same path with nothing to register. Remote MCP servers for apps keep their own DCR ([remote-mcp.md](remote-mcp.md)).

**MCP host compatibility.** `/mcp` speaks only the stateless MCP 2026-07-28 protocol (below). MCP hosts that start with an `initialize` handshake from an older protocol version cannot use it directly yet; they get a 400. Until then, use the agent sign-in above and call `/mcp` with the 2026-07-28 headers.

## Client registration

Use the built-in `nathan-mcp` client above, or from Identity Studio register a **MCP administrator** application with an exact HTTPS redirect URI, such as an agent's OAuth callback. Public clients require PKCE and do not receive a client secret. Ask for the \`resource=https://login.example.com/mcp\` authorization parameter and the \`nathan:read\` scope.

In **Access tokens for Gatekeeper and APIs**, set each agent's client to principal kind **agent**. Its tokens then say `principal_kind: agent` even while acting for an administrator. The MCP endpoint still checks the administrator behind the token on every call.

This initial implementation uses Nathan's own strict stateless JSON-RPC adapter with MCP protocol version **2026-07-28**. It supports \`server/discover\`, \`tools/list\`, and \`tools/call\`. The client must send \`MCP-Protocol-Version\`, \`Mcp-Method\`, \`Mcp-Name\` (when invoking tools), and matching \`params._meta\`. Production client-compatibility tests against the official MCP SDK are still required.

## Read tools

- \`nathan_status\`
- \`nathan_clients_list\`
- \`nathan_apps_list\`
- \`nathan_sso_list\`
- \`nathan_audit_recent\`
- Groups (NATH-65, see [groups.md](groups.md)): \`nathan_groups_list\` (\`attention: true\` for groups that need action), \`nathan_group_get\`, \`nathan_group_preview\` (who a rule matches and whether a change would freeze), \`nathan_group_generators_list\`.

## Write tools

On a shared issuer with Cloudflare Access (`NATHAN_ADMIN_ORIGIN` set), the admin MCP is **disabled**. It does not move to the administrator hostname: management ingress routes neither `/mcp` nor `/api/auth/oauth2/*`, and the public issuer refuses `/mcp` and any authorization, consent or token request for `nathan:read`, `nathan:admin` or the `/mcp` resource. That includes a refresh grant whose stored scopes or resources include them, even when the request names none. Without `NATHAN_ADMIN_ORIGIN`, nothing changes.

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

Every write checks current admin status, current session status, account role, the scope, and an explicit operation-specific confirmation. Successful and unsuccessful write attempts are recorded in \`nathan_security_audit\`.

**Scope limitation:** Changing a client's disabled status may not revoke access tokens previously issued to it; token expiry or separate token revocation is necessary.

## Registering app clients (NATH-57)

These tools let an agent put an app on a Nathan issuer without anyone clicking through Identity Studio. No tool result, error or audit row contains a client secret.

| Tool | Confirm string | What it does |
| --- | --- | --- |
| `nathan_client_register` | `CONFIRM REGISTER <app>/<stage>` | Creates an OIDC client for one app and stage. It starts **disabled**. Confidential web apps (default; `client_secret_basic` or `client_secret_post`) or public PKCE clients (`clientType: "public"`). A retry for the same app and stage returns the existing client with `created: false` and issues nothing. |
| `nathan_client_update_redirects` | `CONFIRM REDIRECTS <clientId>` | Replaces the redirect URI list. |
| `nathan_client_rotate_secret` | `CONFIRM ROTATE <clientId>` | Replaces the secret. The old one stops working at once. |
| `nathan_client_set_disabled` | `CONFIRM ENABLE <clientId>` | Brings the client online once the app is deployed (or `DISABLE`). |
| `nathan_client_delete` | `CONFIRM DELETE <clientId>` | Deletes the client and its tokens, consents and pending handoffs. |

Update, rotate and delete act only on clients created by `nathan_client_register` that Studio has not since linked to an API resource or principal kind. Studio, realm, gateway and MCP-administrator clients are managed in Identity Studio, so an agent cannot repoint them.

**Live clients need a person.** While a client has never been enabled (onboarding), MCP can change its redirects, rotate its secret and enable it. Once it is live, a redirect change or rotation over MCP disables it, deletes its tokens and consents, and marks it so that only Identity Studio can enable it again. Otherwise a stolen agent token could rotate a running app's secret, point its redirect at another host and receive its users' sign-ins. A redirect change also always deletes the client's consents. New clients are limited to `openid profile email offline_access`.

**Redirect URIs** must be exact: 1 to 5 absolute URLs in normal form, `https` with a DNS host name, and no wildcard (`*` or `%2a`), fragment, userinfo, backslash or whitespace. `http` is accepted only for `127.0.0.1` and `[::1]` on public clients; `localhost` is refused. The issuer's own host is refused, and hosts inside a verified domain-wide realm go through the realm flow ([domain-wide-sso.md](domain-wide-sso.md)).

### Sealed secret delivery

The secret leaves Nathan only encrypted to a one-time key that the caller makes locally:

```sh
node scripts/nathan.mjs client key
# → {"sealTo": {"kty":"EC","crv":"P-256","x":"…","y":"…"}, "keyThumbprint": "…", "keyFile": "~/.nathan/handoff-keys/<thumbprint>.jwk"}
```

1. Pass `sealTo` to `nathan_client_register` (or `nathan_client_rotate_secret`). The private key stays in the 0600 key file and never goes through a tool call; a `sealTo` that contains `d` is refused.
2. Nathan encrypts `{issuer, client_id, client_secret, registration, handoff}` as a compact JWE (`ECDH-ES`, `A256GCM`) and keeps it for 10 minutes for one pickup at `POST /mcp/handoff`. The result returns only `clientId`, the handoff ID, the key thumbprint and a ready-made `deliver` command.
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

A client created through MCP starts disabled and does nothing until an explicit, confirmed enable. There is no separate approve-in-Studio step, because the stepped-up administrator session behind the token already is a human approval from the last 15 minutes. Requiring Studio would bring back the manual step this flow removes. The cost is that an agent holding such a token can bring a *new* client online without anyone looking at it in Studio; changing a live one needs Studio (above). The mitigations are exact redirect URIs, an audit row for every attempt (`mcp_client_*`, `mcp_secret_handoff`, visible in `nathan_audit_recent`), the disabled-first flow, and the short token and step-up lifetimes. Deployments that want a human in the loop can leave writes off and use Studio.

## Safety properties

No unauthenticated public tools, no self-service credential recovery, no untrusted plugin execution in the auth Worker, and no secrets in tool output. Requests are per-admin rate-limited in D1, disallow cross-origin requests, enforce a maximum body size, and reject DPoP-bound tokens because proof verification is not implemented here.

If the user's OAuth client cannot send the 2026-07-28 metadata and headers, do not disable the checks; use the Identity Studio web UI until an official SDK compatibility layer is added.
