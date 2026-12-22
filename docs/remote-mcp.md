# Remote MCP servers protected by Nathan

Any Cloudflare Worker can be a remote [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-11-25) server with Nathan as its OAuth authorization server (NATH-14). Users choose exactly which scopes a client gets on Nathan's consent page. A client can never do more than the user can: at every token issuance and every request, its scopes are cut down to the user's current permissions on the app.

The design follows ForgeGraph's remote MCP (FORGE-396 granular scopes and consent, FORGE-401 Full access and sensitive scopes). Status: implemented source, tested in workerd. Not yet verified on a deployed Nathan or with third-party MCP products (see [Verification](#verification)).

## The model

Nathan sits in front of applications: usually one, sometimes several. Each application has its MCP server at `<application root>/mcp`. An application at `https://notes.example.com`, secured by a Nathan at `https://login.example.com`, serves its own tools at `https://notes.example.com/mcp`.

| Part | What it is | Where |
| --- | --- | --- |
| The MCP server | The application's own endpoint and tools | `https://notes.example.com/mcp` |
| The authorization server | Nathan: clients, consent, tokens, and the catalog of scopes and tools | `https://login.example.com/mcp-oauth` |
| The gate | Nathan's SDK inside the application, in front of its tools | `mcp.handle()` in the application's Worker |

**Nathan is not in the request path.** An MCP client talks to the application. The application's SDK asks Nathan about each token (cached for at most 30 seconds) and enforces the answer. That makes the SDK a gateway that, in general, only that application uses.

An administrator manages each server in Identity Studio: its address, its scopes, its tools, and which scopes each tool requires. **What is stored in Nathan is authoritative**, and a change reaches the gate within 60 seconds without redeploying the application.

What each layer guarantees:

- **Token scopes are the hard limit.** Nathan decides them when it issues a token and again at every grant check: the token's scopes ∩ the live grant ∩ the user's current permissions ∩ the current catalog. This holds whether or not a gate is deployed.
- **The gate enforces the tool catalog**, for everything that goes through `mcp.handle()`. A tool is allowed for a token when it is switched on, requires at least one scope, and every scope it requires still exists in the catalog and is in the token's effective scopes. See [Tools and the gate](#tools-and-the-gate).
- **Outside the gate, nothing enforces tools.** An application that serves tools on a route that does not go through `mcp.handle()`, or that runs an SDK from before the gate, is limited by its token scopes and its own checks only. Studio shows whether a gate has checked in for a server; it cannot prove what an application does with requests Nathan never sees.

A site [mounted with Nathan](./embedded-worker.md#serve-the-applications-mcp-at-mcp) can serve Nathan's member tools alongside its own tools. Operator-defined scope mappings apply at the site's endpoint.

Open **MCP → Remote MCP servers** in Identity Studio. Select a server to copy its exact endpoint and OAuth metadata URLs, edit scopes and tools, map required scopes, and manage clients and connections. Studio opens the server directly when there is one. Use the **Tools** tab to preview a manifest import and turn enforcement on.

## Protect a remote MCP server on Workers in 5 minutes

You need a Nathan installation (`https://login.example.com`), an Identity Studio administrator with completed enrollment, and a Worker on the same Cloudflare account.

**1. Declare the app and its permissions.** The MCP server is a Nathan application. Its permission keys are its MCP scopes. Use `nathan rbac sync` with a manifest ([RBAC quickstart](quickstart-rbac.md)) or Identity Studio → **Roles and access**:

```json
{
  "app": "notes",
  "permissions": {
    "notes:read": "Read notes",
    "notes:write": "Create and edit notes",
    "notes:export": "Download every note"
  },
  "roles": { "writer": ["notes:read", "notes:write"], "owner": ["notes:read", "notes:write", "notes:export"] }
}
```

Grant the roles to users or groups. A user without a role on the app gets no access through MCP either.

**2. Register the MCP server.** To prepare a private audience before activation, select **Start disabled** under **Server details** in the **Add MCP server** wizard. Check the token issuance status on the review step. The audience starts disabled in the initial write. When authorized, use **Enable server** on the server record. This leaves the application and its grants unchanged.

Identity Studio → **Remote MCP servers**: the resource is the exact HTTPS URL of the MCP endpoint, `<application root>/mcp`, for example `https://notes.example.com/mcp`; the application is `notes`. Optional catalog metadata:

```json
{
  "aliases": { "notes:basic": ["notes:read", "notes:write"] },
  "scopes": {
    "notes:read": { "label": "Read notes", "description": "List and read your notes.", "group": "notes" },
    "notes:write": { "label": "Write notes", "description": "Create and edit notes.", "group": "notes", "requires": ["notes:read"] },
    "notes:export": { "label": "Export every note", "description": "Download all notes at once.", "group": "bulk", "sensitive": true }
  }
}
```

Set **Full access marker** to `notes:full` if you want a Full access checkbox. Registering creates an NATH-15 token audience bound to the app, is audited, and returns the protected-resource metadata the Worker will serve.

**3. Write the Worker.**

```js
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
// Copy Nathan's src/sdk/mcp.mjs and src/shared/security.mjs into nathan/sdk/ and nathan/shared/
// (the relative layout matters) and add the `jose` and `@modelcontextprotocol/sdk` packages.
import { nathanMcp } from "./nathan/sdk/mcp.mjs";

let mcp; // once per isolate, so the grant-check cache works

export default {
  fetch(request, env) {
    mcp ??= nathanMcp(env, { resource: "https://notes.example.com/mcp", resourceName: "Notes",
      scopes: ["notes:read", "notes:write", "notes:export"] });
    // Everything that serves tools goes through mcp.handle: it is the gate.
    return mcp.handle(request, async user => {
      const server = new McpServer({ name: "notes", version: "1.0.0" });
      // Your own scope checks stay: they are all there is until tool rules are enforced, and a second line after.
      if (user.can("notes:read")) server.registerTool("notes_list", { description: "List notes" }, async () => ({ content: [{ type: "text", text: "[]" }] }));
      if (user.can("notes:write")) server.registerTool("notes_write", { description: "Write a note" }, async () => ({ content: [{ type: "text", text: "ok" }] }));
      const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      await server.connect(transport);
      return transport.handleRequest(request);
    });
  }
};
```

`mcp.handle` serves `/.well-known/oauth-protected-resource` (and `/.well-known/oauth-protected-resource/mcp`), answers requests without a usable token with a 401 challenge, applies the gate, and calls your handler with a `user`. Inside, `user.can(scope)` and `user.require(scope)` (a 403 `insufficient_scope` response, or `null`) read the scopes Nathan reports for this token now. List and run a tool only when its scope is there, like the example: until an administrator switches tool rules on for the server, those checks are the only thing between a token and a tool. `user.canCall(name)` and `user.tools` read the tool catalog's answer.

Build `nathanMcp()` once per isolate, as above. Built inside `fetch` it works, but every request then asks Nathan, because the cache belongs to the object.

**The handler must serve the request it was called for.** The gate inspects a copy of the request body and leaves the original for the handler, so pass the same `request` to your transport.

**4. Bind it to Nathan.** In the Worker's Wrangler config:

```jsonc
{
  "vars": { "NATHAN_ISSUER": "https://login.example.com/api/auth" },
  "services": [{ "binding": "NATHAN", "service": "nathan-auth", "entrypoint": "NathanVerifier", "props": { "applicationId": "notes" } }]
}
```

The service binding is the fast, private path for the grant check. Like every `NathanVerifier` call it is app-scoped ([rbac.md](rbac.md)): a binding answers only for MCP servers of the application pinned in its `props`, and an unpinned binding answers nothing. Without it (a Worker on another account), the SDK verifies the token against `https://login.example.com/api/auth/jwks` and asks `POST https://login.example.com/mcp-oauth/grant`, authenticated with the token itself.

**5. Connect a client.** Add `https://notes.example.com/mcp` as a remote MCP server in a client that supports Streamable HTTP and OAuth. It discovers Nathan, registers itself, and opens Nathan's consent page in the browser. Sign in, tick what the client may do, choose **Allow selected access**. Users manage their connections at `https://login.example.com/connections`.

**6. Map the tools, then switch enforcement on.** Until you do, the server works on scopes alone, as it always has. Once the application has answered a `tools/list`, the server's detail (`GET /studio/api/v1/mcp/servers/detail`) lists the tool names its gate saw served. Add each to the catalog with the scopes it requires (`tool.create`, or import them with [`nathan mcp sync`](#keeping-tools-in-the-repository)), check that the detail shows a gate has checked in (`enforcement.gate: "recent"`), and switch enforcement on (`enforcement.set`). From then on a tool that is not in the catalog is denied.

## How it works

| What | Where |
| --- | --- |
| Protected resource (your Worker) | `https://notes.example.com/mcp`, metadata at `/.well-known/oauth-protected-resource[/mcp]` |
| Authorization server issuer | `https://login.example.com/mcp-oauth` |
| Authorization server metadata (RFC 8414) | `https://login.example.com/.well-known/oauth-authorization-server/mcp-oauth` |
| Dynamic registration (RFC 7591) | `POST /mcp-oauth/register` |
| Authorization and consent | `GET` / `POST /mcp-oauth/authorize` |
| Code exchange and refresh | `POST /mcp-oauth/token` |
| Revocation (RFC 7009) | `POST /mcp-oauth/revoke` |
| Grant check for Workers without a binding | `POST /mcp-oauth/grant` (Bearer token, `resource=`) |
| A user's connections | `GET` / `POST /connections` |

- **Authorization code with S256 PKCE only**, public clients only (`token_endpoint_auth_method: none`), exact registered redirect URIs: HTTPS, or HTTP on `localhost`, `127.0.0.1` or `[::1]`. Every parameter must appear once. The redirect carries `iss` (RFC 9207).
- **`resource` is mandatory** on authorization, code exchange and refresh, and must name a registered, enabled MCP server (RFC 8707). Anything else is `invalid_target`.
- **Access tokens** are NATH-15 RFC 9068 JWTs signed with Nathan's keys: `typ: at+jwt`, `iss` `https://login.example.com/api/auth`, `aud` the MCP resource, `sub` the user, `client_id`/`azp` the MCP client, `scope` the effective scopes, `principal_kind: "agent"`, `nathan_grant` the grant id, and a `roles` hint for the app. They live 300 s (Gatekeeper's cap is 900 s). They verify with the [Gatekeeper provider entry](gatekeeper.md#gatekeeper-identity-provider-entry) when its `audience` is the MCP resource, as Gatekeeper kind `agent`.
- **Refresh tokens** rotate on every use. A replayed authorization code revokes the whole grant, including for concurrent exchanges: a code is consumed in one D1 batch that turns it into its used marker and stores the grant only for the request that turned it, so exactly one of two simultaneous requests succeeds and the other revokes the grant. Refresh tokens are consumed the same way, and the used marker records the rotation time.
- **Refresh reuse grace (NATH-56).** A rotated refresh token that its own client presents again within 60 seconds of its rotation (a lost response, a timeout retry, an update restart, or concurrent requests) gets that rotation's own next refresh token back, while it is still the grant's live refresh token, with a freshly signed access token, after the same checks as a refresh (live grant, resource, current permissions, narrowing), instead of revoking the grant. It never mints a second refresh token, so a grant always has one refresh chain and a stolen token cannot fork an undetected one. The next refresh token is kept for this only sealed in the used marker (Better Auth's symmetric encryption, XChaCha20-Poly1305, with a purpose-separated key from the auth secret); once the 60 seconds have passed, the grant's next rotation or the next scheduled maintenance run removes it, and it is deleted with the grant. A seal that no longer decrypts (the auth secret changed) gets `invalid_grant` without revoking. Each replay is counted by compare-and-swap on the marker and audited as `mcp_refresh_grace`; at most 5 per rotated token, and more within the window get `invalid_grant` without revoking. Another client presenting it gets `invalid_grant` and revokes nothing. Revoking a rotated refresh token (RFC 7009) revokes its grant, so a client whose refresh response was lost can still disconnect. Reuse after the 60 seconds revokes the whole grant (`refresh_reuse`), as do markers written before NATH-56, which have no sealed token.
- **Nothing usable now does not burn the refresh token.** If the user currently holds none of the grant's scopes, the refresh fails with `invalid_scope` (`503 temporarily_unavailable` with `Retry-After` while the user is banned) before the refresh token is consumed, so it works again once access is back and is never mistaken for reuse. A code exchange in that state is refused the same way and creates no grant.
- A refresh may send `scope` to narrow the new access token (RFC 6749 §6): the request is intersected with what the grant holds now, so a client that still asks for a scope the user removed keeps working with the rest. It fails with `invalid_scope` only when nothing remains. Without `scope` it gets the whole grant.
- **Lifetimes:** consent ticket 10 minutes, code 5 minutes, access token 300 s, grant 30 days, sliding (NATH-56: each successful refresh moves it to 30 days from that refresh, in the same D1 batch as the rotation, and the new refresh token expires with it; never beyond 90 days from consent, after which the user consents again), client registration 180 days, or 24 hours if the client never obtains a grant.

### Effective scopes and the 60-second guarantee

Effective scopes = the scopes in the token ∩ what the grant holds now (the user may edit it) ∩ the user's current permissions on the app (NATH-13 evaluator: roles, groups, app enabled, user not banned) ∩ the current catalog. Admin-only scopes also need a current Nathan administrator. Nathan computes this at code exchange, at every refresh and at every grant check.

Grant edits, disconnects, client and administrator revocation, permission changes, disabling the server, and every change to its tool catalog or enforcement switch reach the Worker within 60 seconds: the SDK asks Nathan about each token and caches the answer for at most 30 s (`cacheSeconds`, clamped to 0–30). The same answer carries the tools the token may call (`tools: { enforced, allowed, needScopes }`), on the service binding and over HTTPS alike. Without the check, a revoked token could live for its full 300 s, so the SDK never skips it. If Nathan cannot be reached the SDK answers 503 (fail closed). Without a service binding the SDK first verifies the token against Nathan's JWKS: a key set that times out, is invalid, answers other than 200 or cannot be fetched is Nathan being unavailable (503, `Retry-After`), so a client retries instead of discarding a good token; only a problem with the token itself (signature, unknown key id, issuer, audience, expiry, type, not an agent token) answers 401. The short token lifetime limits what a token is worth outside a Nathan-checked server, for example at Gatekeeper, which verifies the signature only.

## Tools and the gate

Nathan stores a tool catalog per MCP server (migration 0058). An administrator creates, edits and deletes tools in Identity Studio and maps each to its required scopes.

A tool record holds:

| Field | Rule |
| --- | --- |
| `name` | The exact name the application serves: 1–128 ASCII letters, digits, `_`, `-` or `.` (the MCP naming rule). A tool with another name cannot be in a catalog, so under enforcement it cannot be called. |
| `title`, `description` | Optional display text, at most 80 and 500 characters, one line. Control, invisible and direction-changing characters are refused, as for client names. |
| `effect` | `read`, `write` or `destructive`. Display only: it explains a tool to an administrator and decides nothing. |
| `provider` | `app` for application tools. Studio selects `nathan` for recognized member-tool names on a mounted site. |
| `scopes` | The scopes the tool requires, at most 20, each a scope of this server's catalog (not an alias and not the Full access marker). |
| `enabled` | The on/off switch. |

A server holds at most 200 tools.

**When a tool is allowed.** A tool is allowed for a token when it is switched on, requires at least one scope, and every scope it requires still exists in the server's catalog and is in the token's effective scopes. Nothing else allows it:

- A tool with no scope is not allowed. Studio flags it `unmapped`.
- A tool that requires a scope that no longer exists is not allowed. Studio flags it `missing_scope`. Deleting a scope therefore never leaves a tool callable without it: the requirement stays on the tool until an administrator changes it.
- A tool that is switched off is not allowed (`off`).

**Enforcement is a per-server switch**, off until an administrator switches it on. It is off for every server that existed before the catalog, so nothing deployed changes behavior, and a newly registered server starts with it off too.

- **Off:** the gate does not interfere. Scopes work exactly as before, and the application's own checks decide which tools exist. The catalog can be filled and reviewed in this state.
- **On:** the gate enforces the catalog. A tool that is not in the catalog is denied.

### What the gate does

`mcp.handle(request, handler)` enforces the catalog at the protocol level, so it does not depend on the application's own checks. While enforcement is on, for every request that carries a body:

- **`tools/call` for a tool that is not allowed is refused before the handler runs.** The answer is a JSON-RPC error with the request's `id`: code `-32602`, `Tool not available: <name>`, with HTTP 200. When the only reason is a scope the token lacks, the answer is HTTP 403 with `WWW-Authenticate: Bearer error="insufficient_scope", scope="<the scopes the tool requires>", resource_metadata="…"` and JSON-RPC code `-32003`, so a client can ask the user for more.
- **A batch that contains a disallowed call is refused whole.** Every request in it gets an error and none runs.
- **`tools/list` results are filtered to the allowed tools**, in JSON responses and in event-stream responses (each event is read, filtered and written again; other events, comments and fields pass unchanged).
- **What the gate cannot read, it refuses.** A request body over 1 MiB (`maxInspectBytes`, 1 KiB–8 MiB), a body that is not JSON, or a message that is not a JSON-RPC object gets 413 or 400 instead of reaching the handler. A `tools/list` answer that is not JSON or an event stream, is compressed, is over 4 MiB, or holds an event that is not JSON is replaced by a JSON-RPC error (502, or an error event that ends the stream). The unfiltered list is never passed on.
- **Every other method passes through untouched**, including streaming responses: the handler's own `Response` object goes out.
- **If Nathan cannot be reached, the answer is still 503.**

The call check is the security boundary. Filtering the list is a courtesy to clients; do not rely on it to keep a tool secret.

A route that does not serve MCP but is wrapped in `mcp.handle` (for example a file upload) can opt out with `mcp.handle(request, handler, { gate: false })`. The handler's own checks are then all there is for that route.

For code that wants the answer: `user.canCall(name)` is what the gate would decide (always `true` while enforcement is off, because the gate has no opinion then), and `user.tools` is `{ enforced, allowed }`, where `allowed` lists the tools the catalog allows this token now even while enforcement is off.

### What the gate tells Nathan

With the grant check it already makes, the gate sends its version and the tool names it saw in `tools/list` answers. Nathan stores:

- **when a gate last checked in** for the server, at most once every ten minutes. Studio shows the configured switch and the reported check-in time. Operators verify enforcement at the application endpoint.
- **the tool names served**, only when a name is new. Studio offers the ones that are not in the catalog as "served by the application, not in the catalog", so an administrator can add them without typing.

Nothing is written per request. Both are reported by the SDK, and over HTTPS by anyone who holds a token for the server, so both are display data: they grant nothing, only valid tool names are kept, and at most 200 per server. An administrator can clear the names. Two reports that arrive at the same moment can lose a name until an isolate of the application restarts and reports it again.

### Limits

- **Nathan is not in the network path.** The gate is the SDK inside the application. An application that serves tools outside `mcp.handle` is outside the gate.
- The gate filters `tools/list` responses on the MCP endpoint, including resumed GET event streams. Requests handled by another route need their own application-side checks.
- **The gate reads requests the way `JSON.parse` does.** An application that parses request bodies with something more lenient could disagree with it about what a request says.
- **Token scopes remain the hard limit**, with or without a gate.
- **Tool names are not secret from a connected client.** The grant check's answer lists the tools a token may call and, for the challenge, the tools that are on and mapped but need scopes the token lacks, with those scopes. Over HTTPS that answer goes to whoever presents the token. Tools that are off, unmapped or not in the catalog are never named.
- An older SDK ignores the tool answer in the grant check. Its server keeps working on scopes, and Studio shows `unverified` when enforcement is switched on for it.

### Keeping tools in the repository

Teams that keep tools next to the code can import them. The manifest is the per-application manifest; `nathan mcp` reads only each `mcp` entry's `identifier` and `tools`:

```json
{
  "id": "notes",
  "mcp": [{
    "identifier": "https://notes.example.com/mcp",
    "name": "Notes", "scopes": {}, "full": null, "aliases": {}, "enabled": true,
    "tools": {
      "notes_list":   { "title": "List notes", "effect": "read", "scopes": ["notes:read"] },
      "notes_write":  { "title": "Write a note", "description": "Creates or edits one note.", "effect": "write", "scopes": ["notes:write"] },
      "notes_delete": { "title": "Delete a note", "effect": "destructive", "scopes": ["notes:write"], "enabled": false }
    }
  }]
}
```

```sh
nathan mcp plan notes.manifest.json                 # read-only: the changes, and every difference that stays
nathan mcp sync notes.manifest.json --apply         # apply them
```

The server must already be registered and every scope a tool names must already exist; the import never registers a server, creates a scope or switches enforcement on. **Identity Studio stays the source of truth:**

- A tool that is missing from the catalog is added as declared (`enabled` is the state it starts in).
- A tool the import created gets the manifest's title, description and effect, and gains required scopes the manifest adds.
- A required scope is removed only with `--remove-scopes`, a tool that is off is switched on only with `--enable`, and a tool the manifest no longer lists is deleted only with `--prune`. The first two ask for the typed word `RELAX`, the last for `PRUNE`. An import never switches a tool off.
- A tool created in Studio is never changed. A tool the import created becomes Studio's when an administrator changes its title, description or effect or removes one of its scopes; adding a scope or using the switch keeps it the import's, because an import undoes neither. `tool.update` with `source: "manifest"` hands a tool back.
- `plan` lists every difference the import will not touch, with the reason.

The same import is available in Studio (`sync`, below), where one batch per server is atomic. The CLI audits `mcp_tools_sync` as `cli:<accountId>`: `attempted` before the change, then `succeeded` in the batch that makes it, or `failed`.

## Scope catalog

The catalog is the app's permissions, read live, plus metadata stored with the MCP server (migration 0015):

- **label** and one-sentence **description** for the consent page, and a **group** (`[a-z][a-z0-9_-]*`) it is shown under. Without metadata a permission is shown with its key and its RBAC description.
- **requires**: implied scopes, added transitively when the user allows. They are added only if the user holds them.
- **sensitive**: never implied. No alias, no Full access marker and no `requires` covers a sensitive scope. Studio refuses aliases or `requires` that name one. It is granted only when the user ticks it on its own, and a client that names it in the request sees it preselected but not otherwise.
- **adminOnly**: offered to, and usable by, current Nathan administrators only. Admin-only implies sensitive.
- **aliases**: names for sets of non-sensitive scopes (`notes:basic`). Requests expand them; tokens list concrete scopes.
- **Full access marker** (`notes:full`): stored in the grant as the marker, so it covers every non-sensitive scope, including permissions the app adds later.
- **Reserved**: `openid`, `profile`, `email`, `address`, `phone`, `offline_access` and every `nathan:*` scope are never MCP scopes. A permission with such a key is left out of the catalog. `offline_access` in a request is accepted and ignored (refresh tokens are always issued).

### Consent page

The consent page runs no script. It shows the client's self-reported name and id, the MCP server, the signed-in user and the callback origin, and one checkbox per scope the user can grant now, preselected from the request. The user can untick any of them or tick others, and tick Full access (which makes the server ignore the individual non-sensitive boxes). Requested scopes the user does not hold are listed as unavailable. A request naming a scope outside the catalog is refused with `invalid_scope` before the page; a user with nothing to grant sends the client `access_denied`.

- The page carries a single-use ticket bound to the user and the browser session that loaded it. The answer must come from Nathan's origin (`Origin` and `Sec-Fetch-Site` checked). A missing or opaque `Origin: null` is refused.
- The consent and connections pages are served with `Referrer-Policy: same-origin`, not `no-referrer`: under `no-referrer` browsers send `Origin: null` with a same-origin HTML form post (verified in Chromium; `fetch()` is unaffected), so Allow, Deny, Save and Disconnect would all be refused. `same-origin` still sends no referrer to the client's callback or any other site. The workerd tests derive each form post's `Origin` from the page's policy rather than setting it by hand.
- An empty or invalid selection re-renders the page with an error and leaves the ticket usable. A used, expired or foreign ticket is refused and grants nothing.
- The CSP is `default-src 'none'; script-src 'none'; form-action 'self' <callback origin>`. WebKit applies `form-action` to the redirect after the POST, so the exact, already validated callback origin is allowed. Safari's behavior here is not yet tested in a real browser.
- If the user is not signed in, Nathan stores the authorization URL in a 10-minute `__Host-nathan-mcp-return` cookie, sends them to `/sign-in`, and continues after sign-in. Only `/mcp-oauth/authorize?…` and `/connections` are accepted as return paths.

### Connections page

`/connections` lists the signed-in user's live grants: client, server, dates, the stored selection and what is usable now. **Save permissions** replaces the selection (same rules as consent), **Disconnect** revokes the grant and every token of it. Forms carry a per-session CSRF token and must come from Nathan's origin. Another user's grant looks exactly like a missing one. Administrators see every grant in Studio and can revoke any of them (`CONFIRM REVOKE <grant id>`).

## Client registration

`POST /mcp-oauth/register` accepts RFC 7591 metadata for public clients only: `redirect_uris` (1–5 exact URIs of at most 512 characters, as above), `token_endpoint_auth_method` `none`, `grant_types` from `authorization_code` and `refresh_token`, `response_types` `code`, `client_name` (at most 64 characters), and an optional `scope` (at most 1024 characters) that may name only MCP catalog scopes, aliases and Full access markers (never `openid`, `profile`, `email` or `nathan:*`). Nathan stores only the name, redirect URIs and scope, so one registration row stays under 4 KB. Every other field (informational URIs, contacts, `jwks_uri`, software statements, unknown extensions) is dropped and never stored or echoed; RFC 7591 lets a server ignore metadata it does not use.

Registration is anonymous, so it is bounded so that it cannot fill D1:

- **Unused registrations are short-lived.** A client that has not completed a code exchange within 24 hours of registering is deleted, by the scheduled handler and opportunistically (up to 100 at a time) on every registration. From its first grant on (`first_grant_at`), a registration lives its full 180 days, even if that grant is later revoked.
- **At most 1,000 unused registrations exist at once.** Beyond that, registration answers `503 temporarily_unavailable` with `Retry-After: 3600` until pruning makes room, and Nathan writes one `mcp_client_register` audit row with outcome `refused` per hour. Registered clients keep working. One address may store at most 50 registrations a day, so a single address cannot hold the pool full; an attacker spread over 20 or more addresses still can, until slots age out after 24 hours (accepted risk, threat model T25).
- **Rate limits.** Every attempt, valid or not, counts toward 20 per minute per address. Only registrations that are about to be stored count toward the global 300 per minute, so a flood of invalid requests cannot lock out real clients.

These clients exist only for the MCP authorization server. They are not Better Auth OAuth clients and cannot use `/api/auth` or get OIDC scopes.

**Client ID Metadata Documents are not supported** (`client_id_metadata_document_supported: false`). Better Auth 1.7.14 offers only a discovery seam; the implementation is the separate `@better-auth/cimd` plugin, which needs resolve-once DNS handling that Workers' `fetch` does not provide. Clients fall back to dynamic registration.

## Administrator-registered clients only

Dynamic registration stays open for every server by default. A server can instead accept only clients an administrator registered for it (migration `0066_mcp_registered_clients.sql`):

| | |
| --- | --- |
| Setting | `registered_clients_only` on the server, off by default. Changed only by a person's passkey approval, in either direction: the admin MCP tool `nathan_mcp_resource_set_registered_only` (with its confirm string) never switches it, it returns a one-time approval link (`/approve/oauth-client/<token>`, the NATH-68 page and rules: a fresh passkey tap per decision, CSRF, ten minutes). The approval's fingerprint covers the server's identifier, application, enabled flag, current setting and the requested one; a trigger voids it when any of those change, and a newer request for the server replaces it. Audited as `mcp_resource_registered_only_approval` (`requested`, `approved`, `denied`, `expired`, `voided_changed`, target `<server> registered_only=on|off`) and, when applied, `mcp_resource_registered_only` (`succeeded_passkey_approval`, target `<server> from=<0/1> to=<0/1>`, plus the revoked counts when switching on). |
| Effect when on | A client that registered itself is refused for this server at `/mcp-oauth/authorize` (`unauthorized_client` to its redirect URI), at the consent `POST` (a page shown before the switch can't be answered), at `/mcp-oauth/token` for both the code and the refresh grant (`401 unauthorized_client`), and at every grant check (`mcpGrant` and `POST /mcp-oauth/grant` answer `active: false`), so tokens issued before the switch stop working within the gate's cache window. Other servers are not affected. A request refused because its client was blocked while it ran (by the switch, or a registered client being disabled) answers `unauthorized_client` without being taken for a replay: it uses up no code or refresh token and revokes nothing. |
| Switching it on revokes | **Every self-registered connection to the server, for good**, in the approval's own transaction: their grants (with refresh tokens and reuse markers), unredeemed codes and open consent screens. The approval page says how many before the person approves, and the audit row records `revoked_grants=<n> revoked_pending=<n>`. Registered clients' connections and other servers are untouched. |
| Turning it off | A passkey approval too. Self-registered clients can register and connect again, with new consent; connections revoked when the setting was switched on stay revoked. |
| Registered clients | `nathan_mcp_registered_client_create`: a public client (no secret; S256 PKCE as for every `/mcp-oauth` client) with exact redirect URIs (`https`, or `http` on `127.0.0.1`/`localhost`; matching is exact, port included), bound to exactly one server and refused for every other one whatever its setting. At most 20 per server and names unique per server, both enforced in the database (the count inside the insert, the name by a unique index), so concurrent creates cannot exceed them. It never expires and is never pruned or counted as an unused registration. Audited as `mcp_registered_client_register` (`succeeded_disabled`). |
| Enabling | Created disabled. `nathan_mcp_registered_client_set_disabled {disabled:false}` never enables it: it returns the NATH-68 passkey approval link ([mcp.md](mcp.md)). The approval's fingerprint covers every client column but `disabled` and the bound server's identifier, application, enabled flag and this setting; triggers void it when any of those change, and the page rechecks it. Each decision takes its own fresh passkey tap. Approving audits `mcp_registered_client_enable` (`succeeded_passkey_approval`) and `oauth_client_enable_approval` (`approved`). |
| Disabling | `nathan_mcp_registered_client_set_disabled {disabled:true}`: immediate, audited as `mcp_registered_client_disable`, voids a pending approval and stops the client's tokens at the next grant check. |

### Permissions a server never grants

`nathan_mcp_resource_register` and Studio's `resource.register` take `excludedScopes`: application permissions that the server's MCP catalog never contains (`nathan_mcp_resources.excluded_scopes`, migration 0066; kept when an update omits it; any change is audited as `excluded=<before>-><after>` in the `mcp_resource_register` row, and the previous list is returned with the update). They are never offered on the consent screen, cannot be requested (`invalid_scope`), are never issued or effective, for anyone, administrators included, and no alias or Full access marker can reach them: aliases and Full access only ever cover catalog entries. Registration and Studio refuse an alias member or metadata that names an excluded permission, and refuse an alias name or Full access marker that equals any permission of the application, excluded ones included, so a stored grant can never come to mean one. When the list changes, or the Full access marker is replaced, every token whose meaning changes (a permission newly excluded or no longer excluded, the old marker, and the new marker if a grant still held that name) is dropped from this server's stored grants in the same transaction. When an exclusion is lifted and the marker is kept, every grant holding the marker is first rewritten to the concrete scopes the marker covered before the lift, so Full access does not silently widen. Each change is audited as `mcp_grant_normalize`, naming the grants it changed (and written only when one did); a grant left with nothing is deleted with its refresh tokens, and gets its own `mcp_grant_revoke` row (`reason=normalized_empty`). Grants with the same stored scope are rewritten together (one audit row naming them), so a server with many Full access connections lifts in one bounded transaction; past 200 distinct stored scopes, the most common 200 are rewritten and the remaining grants lose the marker (narrowing only, one `mcp_grant_normalize` row naming them with `reason=rewrite_limit`), so a lift is never refused. Nothing in flight carries a name across a change in its meaning either: any change to a server's exclusions, Full access marker, aliases or scope metadata (registration, Studio `full.set`, `alias.set`, `alias.remove`, `scope.delete`, and `scope.update` of `sensitive`, `adminOnly` or `requires`) ends its live pending consent pages and unredeemed codes in the same transaction, audited as `mcp_pending_revoke` with the counts. Each consent page, code and connections form also carries the configuration it was made under: a consent answered or a code redeemed after a change is refused ("permissions changed", `invalid_grant` at the token endpoint), and the connections form is compared and set on both the configuration and the grant as it was shown, so a page loaded before either changed saves nothing (409; a connection disconnected meanwhile is 404) and a reloaded one shows what the names mean now. Lifting an exclusion therefore never grants the permission to an existing or pending connection: the person has to consent again. Scope metadata is treated the same way. Relaxing a scope's `sensitive` or `adminOnly` flag (Studio `scope.update` with `CONFIRM RELAX MCP SCOPE`, or a registration without the flag) adds it to what Full access covers, so it rewrites every grant holding the kept marker to what the marker covered before (`mcp_grant_normalize`, `reason=scope_relaxed`, with the same 200-string bound and `rewrite_limit` fallback), drops the marker from any grant that took it meanwhile, and ends pending consent pages and codes. Any change to a scope's `sensitive`, `adminOnly` or `requires` ends pending consent pages and codes (`mcp_pending_revoke`, `reason=scope_metadata_changed` in Studio, `catalog_changed` in registration). Making a scope sensitive or changing `requires` rewrites no stored grant: Full access then covers less, and `requires` is applied only when scopes are chosen, never to a stored grant. The configuration a consent page, code and connections form carry includes the server's scope metadata (each scope's `sensitive`, `adminOnly` and `requires`), so a metadata change between showing and answering is refused like any other configuration change. The registration compares and sets the exclusions, Full access marker and aliases it read: a concurrent change makes it fail with a retryable error (`it changed while this request ran; read it again and retry`) instead of silently overwriting. Studio cannot create a scope with an excluded permission's name; lift the exclusion first. Unlike `sensitive` and `adminOnly`, which make a scope harder to grant, an exclusion makes it impossible.

Commons is the example: its roles are cumulative (reader `wiki:read`; editor `wiki:read`, `wiki:edit`; owner adds `wiki:manage`), its MCP server `https://commons.gmac.io/mcp` offers `wiki:read` and `wiki:edit`, and it excludes `wiki:manage`, so an owner's agent tops out at editor.

Deleting a server leaves its registered clients unusable (their binding is not a foreign key, so it can never fall back to "unbound"). Moving a server to another application disables every client registered for it in the same transaction (a trigger, audited `mcp_registered_client_disable` / `succeeded_app_move`), so each needs a fresh passkey approval for the new application.

## Studio API

Every route below is under `/studio/api/v1` and needs an administrator with completed enrollment and step-up. Writes are same-origin JSON with a byte limit, are checked against a schema first, and are audited: `succeeded` in the batch that makes the change, `rejected` when the service refuses it, `refused_schema` when the schema does. Refusals are `409 operation_rejected` with the service's message.

### Servers (the original pair)

`GET /mcp` returns every MCP server with its live catalog and the live grants. `POST /mcp` takes an `op`. The legacy `/studio/api/mcp` routes call the same functions.

- `resource.register` `{identifier, app, name, full?, aliases?, scopes?}`. Identifiers follow the audience rules (exact `https`, no query, fragment or percent-encoding; Nathan's own `/mcp`, `/directory` and `/api/auth` are refused). An identifier that is already a Better Auth token audience is refused. The other way round, the tokens section of Studio (`/studio/api/tokens`) refuses `audience.register`, `audience.remove`, `audience.link` and `audience.unlink` for an identifier registered as an MCP server, so Better Auth never issues tokens for an MCP server and the app binding of its audience changes only here, never diverging from the MCP server's app. Moving a server to another application ends its connections. It replaces the scope metadata, except that the sensitive or administrator-only protection of a name the application no longer has (a deleted permission) is kept, texts and prerequisites reset, so a permission created again under that name inherits it; which names count as deleted is the permission set the registration read, so a permission created concurrently never loses its row. Kept protection rows are retained indefinitely (owner decision, 2026-12-21). Moving a server to another application drops those kept rows (audited as `mcp_scope_protection_dropped`, `reason=app_moved`), so protection never comes from another application's history. It does not touch tools.
- `resource.registerDisabled` accepts the same catalog fields and requires an unused identifier. Apply migration 0065 before deploying the Worker. It prevents concurrent plain and disabled MCP registrations from sharing an identifier. The operation registers the audience, disabled server, scopes and `succeeded_disabled` audit outcome in one transaction. Both registration operations return the stored `enabled` status. Ordinary `resource.register` creates enabled servers and preserves status when editing an existing catalog. Use the distinct disabled operation so an older Worker rejects the request. Never fall back to registering and then disabling.
- `resource.status` `{identifier, enabled, confirm: "CONFIRM ENABLE MCP <id>" | "CONFIRM DISABLE MCP <id>"}`. A disabled server gets no tokens and its tokens fail the grant check.
- `resource.remove` `{identifier, confirm: "CONFIRM REMOVE MCP <id>"}` removes the audience, the server, its tools and every grant, ends its pending consent pages and codes, and disables its administrator-registered clients. Each server row has an instance generation (its rowid): a server created again under the same identifier always gets a greater one than any it had before (the removal audit row records the retired generation as `<identifier> generation=<n>`), and consent pages, codes and connections forms are bound to it, so nothing minted for the old instance is honoured. Any future migration that rebuilds `nathan_mcp_resources` must copy `rowid`; if rows were renumbered, outstanding consent pages, codes and forms would be refused once (fails closed).
- `grant.revoke` `{grantId, confirm: "CONFIRM REVOKE <grantId>"}`.

### A page per server

| Route | Query | Returns |
| --- | --- | --- |
| `GET /mcp/servers` | `q?`, `offset?`, `limit?` (1–50, default 25) | `{issuer, servers, total, offset, limit}`. Each server: `identifier`, `app`, `name`, `enabled`, `endpoint`, `applicationRoot`, `counts {scopes, tools, clients, connections}`, `catalog {state, tools, callable, off, unmapped, missingScope, unavailable, servedNotInCatalog}`, `enforcement {enabled, gate, gateSeenAt, state}`, `updatedAt`. |
| `GET /mcp/servers/detail` | `identifier` | `server`, `application`, `address`, `scopes` (each with the tools that require it), `full`, `aliases`, `tools` (each with `state`, `callable`, `missingScopes`), `catalog`, `served {notInCatalog, names, updatedAt, trusted: false}`, `enforcement`, `counts`, `limits`. |
| `GET /mcp/servers/clients` | `identifier?`, `q?`, `offset?`, `limit?` (1–100) | Dynamically registered clients, with `connections`, `firstUsedAt`, `registeredAt`, `expiresAt`, `redirectUris`, `nameVerified: false`. With `identifier`: the clients connected to that server. Without: every registration. |
| `GET /mcp/servers/connections` | `identifier`, `q?` (person or client), `client?`, `offset?`, `limit?` (1–100) | The server's live grants: `id`, `userId`, `email`, `name`, `clientId`, `clientName`, `scope`, `createdAt`, `updatedAt`, `expiresAt`. |

`address` is what a screen needs to show where the server lives: `endpoint` (the exact URL), `applicationRoot` (the endpoint without its trailing `/mcp`) and `conventional` (whether it is `<application root>/mcp`), `protectedResourceMetadataUrl` and `protectedResourceMetadataUrls` (what the application must serve; the SDK does), `protectedResourceMetadata` (the document), `authorizationServer` (the issuer, `https://login.example.com/mcp-oauth`), `authorizationServerMetadataUrl`, `tokenIssuer`, `jwksUri`, and `applicationHostname` with `hostMatchesApplication`.

`catalog.state` is `empty` (no tools), `attention` (a tool that is on can never be called: unmapped, or mapped to a missing scope) or `ready`. `enforcement.state` is `off`, `enforced` or `unverified` (see [What the gate tells Nathan](#what-the-gate-tells-nathan)). An unknown server is `404 not_found`.

### Scopes: `POST /mcp/servers/scopes`

One scope at a time. Before anything is written the whole catalog goes through the same validation as `resource.register`, so its rules hold after every change: a sensitive scope is never implied by an alias, the Full access marker or `requires`.

- `scope.create` `{identifier, scope, label?, description?, group?, requires?, sensitive?, adminOnly?, permissionDescription?}`. A scope is an application permission, so this creates the permission exactly as Roles and access does (the same statement, `permission.upserted` in the RBAC change feed, and an `rbac_permission_upsert` audit row) in the batch that stores the consent metadata. A permission the application already has is refused: it is already a scope.
- `scope.update` `{identifier, scope, …metadata, confirm?}`. Fields that are not sent keep their stored values. Un-marking a scope as sensitive or administrators-only needs `confirm: "CONFIRM RELAX MCP SCOPE <identifier> <scope>"`.
- `scope.delete` `{identifier, scope, confirm: "CONFIRM DELETE MCP SCOPE <identifier> <scope>"}` deletes the application permission (again as Roles and access does, with `permission.deleted` in the change feed, so every role loses it) and its metadata, and takes it out of this server's aliases and `requires`. Tools that require it keep the requirement and cannot be called. The answer lists `roles` and `toolsBlocked`.
- `alias.set` `{identifier, alias, scopes}`, `alias.remove` `{identifier, alias, confirm: "CONFIRM REMOVE MCP ALIAS <identifier> <alias>"}`.
- `full.set` `{identifier, full, confirm?}`. Changing or removing an existing marker needs `confirm: "CONFIRM CHANGE MCP FULL ACCESS <identifier>"`: connections that held it no longer hold anything through it.

### Tools: `POST /mcp/servers/tools`

- `tool.create` `{identifier, name, title?, description?, effect?, scopes?, enabled?}`.
- `tool.update` `{identifier, name, title?, description?, effect?, scopes?, enabled?, source?}`. Fields that are not sent keep their stored values. A scope the tool already requires may stay after it left the catalog; a new one must exist.
- `tool.delete` `{identifier, name, confirm: "CONFIRM DELETE MCP TOOL <identifier> <name>"}`. While tool rules are enforced, a deleted tool is denied. To block a tool for good, switch it off rather than deleting it: a later import adds a tool that is missing, and switches one on only with `--enable`.
- `enforcement.set` `{identifier, enabled, confirm: "CONFIRM ENFORCE MCP TOOLS <identifier>" | "CONFIRM STOP ENFORCING MCP TOOLS <identifier>"}`. Switching on answers with `denied`: the served names that are not in the catalog.
- `served.clear` `{identifier}` empties the list of names the gate reported.
- `sync` `{identifier, tools, dryRun?, prune?, removeScopes?, enable?, confirmPrune?, confirmRelax?}`: the manifest import ([Keeping tools in the repository](#keeping-tools-in-the-repository)). `dryRun` returns the plan (`ops`, `differences`) and writes nothing. Deleting needs `confirmPrune: "CONFIRM PRUNE MCP TOOLS <identifier>"`; removing a scope or switching a tool on needs `confirmRelax: "CONFIRM RELAX MCP TOOLS <identifier>"`. It is audited `mcp_tools_sync` `attempted` first.

### Clients: `POST /mcp/servers/clients`

- `client.remove` `{clientId, confirm: "CONFIRM REMOVE MCP CLIENT <clientId>"}` deletes a dynamic registration with every connection it has on every server. Its tokens fail the grant check at once, it cannot refresh, and applications refuse it within the cache window. It is not a ban: registration is open, so the same software can register again as a new client, and then needs a person's consent again.
- `client.revoke` `{identifier, clientId, confirm: "CONFIRM REVOKE MCP CLIENT <clientId> ON <identifier>"}` ends all of one client's connections on one server and keeps the registration.

### Consent preview: `POST /mcp/servers/consent-preview`

`{identifier, draft?, scope?, clientName?, redirectUri?, email?, viewer?}` returns the consent page's view model for a draft catalog. It is built by the function the real page uses, issues no ticket and stores nothing.

- `draft` replaces what is stored field by field: `name`, `full`, `aliases`, `scopes` (keyed by scope, as `resource.register` takes it) and `permissions` (key → description: scopes the draft would add). It is validated like a real change.
- `scope` is what the example client asks for (every scope when omitted). `clientName` and `redirectUri` follow the registration rules.
- The viewer is a person with their current access (`email`), or a stand-in who holds every permission: `viewer: "member"` (the default) or `"administrator"`.
- The answer is `{preview: true, ticket: null, viewer, wouldShow, view, catalog}`, where `view` has `clientName`, `clientId`, `redirectOrigin`, `resourceName`, `resource`, `email`, `issuer`, `full`, `entries`, `offered`, `checked` and `unavailable`. `wouldShow` is false when the person holds nothing the server offers; the real client would get `access_denied`.

## Design decisions

**A Nathan-owned grant layer, not Better Auth's consent.** Better Auth 1.7.14's `oauthProvider` keeps a static scope list, validated at authorization and registration, so per-app permission scopes would collide across apps and need a redeploy. Its `/oauth2/consent` accepts only a subset of the originally requested scopes, so a user cannot add one. A refresh `scope` outside the grant is an error rather than an intersection, `resource` is optional on refresh, and nothing can cap the issued `scope` by the user's current permissions. Its database-backed resources can hold per-app audiences, but not per-app catalogs with these consent semantics. So `src/auth/mcp-oauth.ts` owns MCP clients, consent, grants, codes and refresh tokens, like ForgeGraph's `McpOAuth`, and signs access tokens with Better Auth's JWT plugin keys. One-time values are stored as SHA-256 hashes. Consent tickets are consumed with `DELETE … RETURNING`; codes and refresh tokens are turned into their used markers in the same D1 batch that stores what they produce, so a lost race is detected as reuse.

**One token issuer.** The authorization server has its own issuer, `https://login.example.com/mcp-oauth`, because Better Auth already serves `/.well-known/oauth-authorization-server/api/auth` for its own endpoints. Access tokens are issued under Nathan's token issuer, `https://login.example.com/api/auth`, with the same keys, so Gatekeeper, the Nathan SDKs and the directory see one issuer and one subject namespace (`<issuer>#<sub>`). An agent acting for Alice is `principal:<issuer>:sub:u-alice` with kind `agent` in Gatekeeper, not a second identity. MCP clients never read access tokens; resource servers are configured with `NATHAN_ISSUER`, and the authorization server metadata names the `jwks_uri`.

**Nathan's own `/mcp` stays on its current machinery.** The admin MCP endpoint ([mcp.md](mcp.md)) requires a verified, allowlisted administrator whose Better Auth session (`sid`) still exists and meets the installation’s administrator verification policy (`mayAdminister`), and writes need a live session. MCP grants deliberately outlive browser sessions (30 days, sliding with refresh up to 90) and carry no `sid`, so moving `/mcp` onto them would weaken those checks. `nathan:read` and `nathan:admin` are also Nathan administration scopes, not app permissions. Its clients are the built-in first-party `nathan-mcp` public client (NATH-59; always-consent, PKCE, fixed redirects, see [mcp.md](mcp.md#the-nathan-mcp-client-nath-59)) or ones registered by administrators in Studio; there is no dynamic registration for it.

**Gatekeeper action catalogs (design only).** A later import can map a Gatekeeper `MCPProvider` action catalog onto this shape without changing the storage: each action becomes a permission key (the scope) on the app through the RBAC manifest, and its display data becomes scope metadata through `resource.register`:

```json
{ "source": "gatekeeper", "provider": "<MCPProvider id>", "app": "notes", "resource": "https://notes.example.com/mcp",
  "actions": [{ "scope": "notes:write", "label": "Write notes", "description": "Create and edit notes.", "group": "notes",
                "requires": ["notes:read"], "sensitive": false }] }
```

Nathan stays authentication plus roles: servers that need conditions, approvals or policy put Gatekeeper's MCP gateway in front, and Gatekeeper reads roles from Nathan's directory.

## Operations

- **Rate limits** (fixed windows in `nathan_mcp_limits`, keyed by hashes): registration 20/min per address (all attempts), 50/day per address and 300/min overall (stored registrations only), at most 1,000 registrations without a grant; token and revocation 120/min per address; consent pages and answers 30/min per user; connection changes 30/min per user; grant checks 600/min per address.
- **Audit** (`nathan_security_audit`): client registration, consent, grant creation, grant edits, revocation with its reason (`user_disconnect`, `client_revocation`, `refresh_reuse`, `code_replay`, `admin_revocation`), refresh reuse grace exchanges (`mcp_refresh_grace`), and every Studio change: `mcp_scope_create`, `mcp_scope_update`, `mcp_scope_delete` (with the RBAC service's own `rbac_permission_upsert` and `rbac_permission_delete`), `mcp_alias_set`, `mcp_alias_remove`, `mcp_full_set`, `mcp_tool_create`, `mcp_tool_update`, `mcp_tool_delete`, `mcp_tool_enforcement`, `mcp_tools_served_clear`, `mcp_tools_sync`, `mcp_client_remove`, `mcp_client_revoke`.
- **Storage** (migration 0015) uses `nathan_mcp_resources`, `nathan_mcp_scopes`, `nathan_mcp_clients`, `nathan_mcp_grants`, and `nathan_mcp_artifacts`. Deleting a grant removes its tokens. Removing the server, app, client, or user removes the grants. Scheduled cleanup prunes expired rows and registrations that never obtained a grant within 24 hours. The catalog starts in migration 0058 and its storage limit is enforced by migration 0062. Apply the identity migrations before deploying the Worker.
- No CORS is granted, so browser-based MCP clients cannot call the token endpoint cross-origin.

## Verification

`tests/mcp-scopes.test.mjs` and `tests/mcp-sdk.test.mjs` (node) cover the catalog rules, registration rules and bounds, migration 0015 and the SDK's challenges, cache bound and fail-closed behavior, including a mocked JWKS outage (non-200, invalid, timeout, network error: 503) against bad tokens (401). `tests/runtime/remote-mcp.test.mjs` runs the built identity Worker and a sample MCP server Worker (`tests/runtime/fixtures/mcp-server.mjs`, MCP SDK Web Standards transport) in workerd, once with the service binding and once over HTTPS. An MCP TypeScript SDK 1.32.2 client completes discovery, registration, consent narrowed to one scope and a tool call, and the token response's `scope` is what was granted. It also covers every rule above: registration bounds, the per-address and global limits (invalid attempts never count globally), the unused-registration cap with its once-an-hour audit, pruning at registration and in the scheduled handler, resource binding, catalog and reserved scopes, sensitive scopes vs alias and Full access, consent CSRF, ticket replay and empty selection, PKCE and code replay, refresh narrowing and reuse revocation, the sliding grant and its 90-day cap, the 60-second reuse grace, its limit and the removal of sealed tokens after it, concurrent code exchanges (exactly one wins, the grant is revoked) and concurrent refreshes (each gets the same next refresh token within the grace), refreshes that keep their token while nothing is usable or the user is banned, grant edits and disconnect within the cache window, permission removal, revocation, and verification under the Gatekeeper provider entry as kind `agent`.

MCP server management: `tests/mcp-tools.test.mjs` covers the tool rules without I/O (what a record may hold, when a tool is allowed, the gate's reports, the import plan, and migration 0058). `tests/mcp-management.test.mjs` runs the Studio routes and the grant check on node:sqlite: the per-server reads, every scope, tool and client operation with its refusals and audit rows, the catalog rules after single-scope edits, the gate's check-in without a write per request, and the consent preview. `tests/mcp-sdk.test.mjs` covers the gate: calls refused before the handler, batches, bodies it cannot inspect, JSON and event-stream filtering however the bytes are cut, and the cache window. `tests/mcp-cli.test.mjs` covers `nathan mcp plan` and `sync`. In workerd, `tests/runtime/remote-mcp.test.mjs` runs a sample application that checks nothing itself, with the service binding and over HTTPS: with enforcement off it behaves as before; with it on, a tool that is switched off, unmapped, mapped to a scope the token lacks or absent from the catalog is hidden from `tools/list` (JSON and event stream) and its call is refused before the application's handler runs; a Studio change and a deleted scope take effect within the cache window; and a removed client's tokens fail the grant check.

Not yet verified: a deployed Nathan and MCP server on Cloudflare, real browsers (including Safari's `form-action` behavior), and specific MCP products (Claude, ChatGPT, editors), whose OAuth behavior varies. For the gate in particular: it has run against the MCP TypeScript SDK's Streamable HTTP server transport (JSON and event-stream answers) in workerd only, not against other server frameworks, a deployed Worker, or products that resume streams.
