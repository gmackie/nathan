# People, approval observation, and the MCP workspace

The People administrator workspace exposes Nathan's own MCP inventory at `/studio#/mcp-server`: Tools, Tasks, Events, Resources, Prompts, and Capabilities. The existing `/studio#/mcp` screen remains the registry for **other** servers that use Nathan as their OAuth authorization server. Registering a remote resource never creates a runtime connection to its tool catalog.

Two kinds of server, two kinds of tool rule:

| | An application's MCP server | Nathan's own admin MCP server |
| --- | --- | --- |
| Where | `<application root>/mcp`, served by the application | `https://<issuer host>/mcp`, served by Nathan |
| Nathan's part | Authorization server, and the catalog of scopes and tools. Nathan is not in the request path | The server itself |
| Tools | Created, edited, deleted and mapped to scopes in Studio; the mapping is authoritative | The built-in tools; fixed |
| Who enforces | Nathan's SDK inside the application (`mcp.handle`), once the server's enforcement switch is on | Nathan |
| What Studio can switch | Each tool on or off, and enforcement per server | Each tool off, never on beyond the deployment's settings |
| Reference | [remote-mcp.md](remote-mcp.md#tools-and-the-gate), `/studio/api/v1/mcp/servers*` | [mcp.md](mcp.md#switching-a-tool-off-in-identity-studio), `/studio/api/v1/mcp/server*` |

This change is a development implementation, with a draft release gate. It does not deploy an identity provider, enable its optional work extensions, or connect the synthetic Open Approval prototype to production.

## Ownership and authorization

Nathan owns authenticated people, groups, source membership, current ownership, and native execution receipts. People is its UI and entity provider. Atlas consumes stable user/group references; it does not become an editable identity authority. Open Approval owns the private held-change review record. The adapter reads that record through Nathan's existing private service binding.

Every MCP request validates the exact issuer and `/mcp` audience, signature, access-token expiry, current OAuth client enablement, current verified allowlisted administrator, and live session assurance. A task ID or event cursor is never a credential. Tasks are isolated by **administrator subject and OAuth client ID**, and every poll/cancel/update reauthenticates. An optional event filter narrows that scope; it cannot select a different actor.

MCP still has its existing opt-in administration writes. Their native guards, exact confirmation phrases, session checks, and audit remain in effect. Admin MCP clients can only be enabled in Studio. The new Open Approval tools are reads and observation work: they do not expose `decide`, `claim-execution`, `record-result`, or `applyGroupApproval`. Native group unfreeze still refuses to bypass a required Open Approval review.

The browser workspace uses its own authenticated, stepped-up Studio session. Its task/event inventory shows the current administrator's records across their OAuth clients. That is an application read API, not impersonation of those clients and not a protocol `tasks/list` method. The browser inventory carries no delegated OAuth write scope.

## What the workspace shows

| Tab | Data and behavior |
| --- | --- |
| Tools | Searchable actual tool definitions, bounded input/output schemas, effect hints, and current availability, including whether an administrator switched the tool off (`switchedOff`) and the deployment's read-only settings (`toolSwitches`). No arbitrary tool execution form. |
| Tasks | Retained observation tasks, owning client, group, task state, separately observed approval state, timestamp, and saved result. Human-review links pin a valid group/request. |
| Events | Real event descriptors and payload schemas, plus a bounded snapshot of the current administrator's retained task transitions. A client filter only narrows that user's rows. |
| Resources | Authorized directory, reporting, group, approval, and server resources, templates, the MCP App, and workflow resources. |
| Prompts | Current governance explanation and review-preparation prompts, with their required arguments. |
| Capabilities | Runtime extension flags, protocol versions, supported delivery, and explicit compatibility limits. |

The Studio endpoints are `GET /studio/api/v1/mcp/server`, `/mcp/server/tasks`, and `/mcp/server/events`, and `POST /studio/api/v1/mcp/server/tools` for the per-tool switch (it can only switch a tool off or remove that switch; see [mcp.md](mcp.md#switching-a-tool-off-in-identity-studio)). Task/event snapshots accept `offset` and `limit` (maximum 100), with a default page of 24. Events additionally accept `clientId`; actor identity is always obtained from the current Studio session. Their `observedAt`, `hasMore`, scope, and retention notes describe a bounded read, not an unbroken live stream. Refreshing this UI does not advance an MCP task or alter an approval.

## Added tools and ordinary MCP features

| Tool | Behavior |
| --- | --- |
| `nathan_people_list` | Search and filter current People projections, with bounded pagination and facet completeness markers. |
| `nathan_person_get` | Read one opaque user ID, bounded group relationships, reporting relationships, and authorized directory detail. |
| `nathan_org_get` | Read reporting roots or one focused branch. |
| `nathan_approval_get` | Read a sanitized held-change approval, history, counts, native receipt/closure facts, and browser review URL. |
| `nathan_approval_review` | Return that authorized projection and a human-review link; no decision or execution. |
| `nathan_approval_watch` | When enabled, read or durably observe a pinned approval. It never decides or applies a change. |

These supplement the existing identity/client/group administration tools. Every tool's arguments are validated against its advertised schema before dispatch. Results carry an object `structuredContent`, an object output schema, and a text representation. Arrays from older native services are wrapped rather than violating the legacy object-only output contract.

The approval projection intentionally omits bridge secrets, session evidence, execution permits, and the complete changed-member arrays. Exact review stays in the authenticated native group/approval workflow. Counts and history are useful observations, not an authorization token.

Resources include `nathan://server`, `nathan://people`, `nathan://org`, `nathan://groups`, and templates for individual people, reporting branches, groups, and pinned approvals. `nathan_explain_group` and `nathan_review_held_change` prompts read current authorized data. Completion is bounded to supported prompt/resource arguments. Caller-sensitive catalogs and resource reads declare `cacheScope: "private"` and `ttlMs: 0` in current-protocol results, with HTTP `no-store`.

## Tasks: durable observation

Set `NATHAN_MCP_TASKS_ENABLED` to the exact string `"true"` after applying the migrations and staging verification. The default is false. When disabled, the watch tool is not advertised; use the ordinary approval reads. When enabled, a client without the current Tasks capability receives a complete observation and review link instead of a task handle.

For MCP `2026-07-28`, a capable client declares `io.modelcontextprotocol/tasks` in **each request's** client capabilities. The server may return the flat `resultType: "task"` result. There is no modern `tasks/list` or `tasks/result`; `tasks/get` carries a terminal result/error inline. An application inventory is separate.

The task is persisted before its handle is returned. It binds the group, exact approval request, action digest, actor, and client. Concurrent retries reuse the existing active watch. Task updates use a revision compare-and-swap so a stale poll cannot overwrite cancellation. Polling re-reads the pinned authoritative source; a changed identity/digest fails closed. Unavailable upstream state is reported as unavailable rather than manufacturing success.

Limits are explicit: one-hour TTL from creation, five-second suggested polling, 16 active and 128 retained tasks per actor/client pair, 4,096 retained tasks globally, and 16 KiB saved result bounds. Logical expiry is enforced even before bounded physical cleanup runs. These are limits on monitoring, independent of the approval's own expiry.

An observation task has no outstanding client-input requests. `tasks/update` acknowledges unknown/already answered input keys without turning them into authorization. `tasks/cancel` stops monitoring only. Terminal approval or native closure facts can complete monitoring; a request that is merely approved can still await a separate native Apply action.

| Fact | What it proves |
| --- | --- |
| Task `completed` | The observation task reached its stopping condition. |
| Approval `approved` | The private workflow recorded the eligible review decision for that pinned action. |
| Native receipt / approval `applied` | Nathan accepted the guarded authorization once and queued evaluation. |
| `membershipVerified: false` | This workflow has not independently verified finished membership or effective application access. |

Do not collapse these four facts into one green completion state.

## Events: typed, scoped polling

Set `NATHAN_MCP_EVENTS_ENABLED` to `"true"` separately. Both the server flag and the current client's `io.modelcontextprotocol/events` capability are required. `events/list` returns descriptor schemas; `events/poll` returns stable occurrences and an opaque cursor. The implementation advertises only `delivery: ["poll"]`.

| Event | Scope and actual source |
| --- | --- |
| `nathan.mcp.task.changed` | Current actor/client's durable task transitions, optionally one `taskId`. Task observations advance when `tasks/get` reads their source. |
| `nathan.approval.changed` | One explicit `group` and `requestId`: durable Open Approval history plus separately identified Nathan receipt/closure facts. |
| `nathan.directory.changed` | Nathan's existing ordered directory/RBAC feed; optional exact `principalType` and `principalId` pair. It is not a complete profile-attribute change log. |

A null initial cursor starts at the current source position. Cursor signatures bind the actor, OAuth client, event name, normalized arguments, and source positions. A cursor cannot be reused to widen a filter or switch clients. Each request checks authorization again.

Task event retention targets 24 hours and 10,000 rows, with a pruning watermark. Physical pruning runs lazily during watch creation and task-event polling, so stored rows can temporarily exceed that target while inactive; the Studio snapshot applies its time filter and page bound. Directory retention uses the existing 30-day source watermark. Approval history and native receipt/closure facts keep distinct source identities; the adapter does not invent a global causal order across those sources. Pages are capped at 100 occurrences, with `hasMore`, `nextPollMs`, and `truncated` reporting continuation and lost coverage. On a gap, re-read the authoritative resource before acting. No event grants permission or proves effective access.

Starting an approval cursor requires an available source. A subsequent poll with an existing valid cursor can return retained durable history during an upstream outage. An empty page does not prove the source is fresh; use the ordinary approval read's availability and message fields to assess current reachability.

The native Studio Events tab is a separate, authenticated snapshot of retained task transitions. Its pagination is not a protocol cursor. It shows the full descriptor catalog, while approval/directory consumers use their real protocol feeds or underlying authorized reads.

## MCP Apps, Skills, and discovery

The stable Apps resource `ui://nathan/people-review.html` is a self-contained Kumo document with bundled code/styles and no network, remote-asset, frame, or base-URI domains. The five People/approval read tools receive `_meta.ui.resourceUri` only when the client declares the expected `text/html;profile=mcp-app` MIME type. The App performs the separate Apps `ui/initialize` handshake, receives structured tool results, and can request an allowlisted read refresh through the host. It has no credential store and no mutation tools.

Messages are accepted only from the parent host, correlate to outstanding request IDs, and pin the responding origin. Pending requests are bounded, time out, and are released on teardown. A human-review link uses the host's declared link capability. Hosts without Apps support continue to receive the same structured/text result. Passing unit tests is not a claim that every host's sandbox has been interactively tested.

The Beta Skills extension implements `skills/list` and `skills/get`, with two ordinary `resources/read` resources:

- `skill://nathan/people-directory/SKILL.md`
- `skill://nathan/observe-held-change/SKILL.md`

Each skill has its exact frontmatter, a complete file manifest, SHA-256 digest, and raw UTF-8 byte size. It includes no tool permission grant or executable script. Skill loading follows the consuming host's consent and integrity rules. `directoryRead` is not advertised. The server declares Skills support; the specification does not require a reciprocal client extension declaration for list/get.

`GET /mcp/server-card` provides public server identity, exact endpoint, and supported protocol versions. It contains no people, credentials, tool list, or caller-specific permissions. It is unavailable where the admin MCP surface is unavailable, including the public shared issuer in Access mode. Runtime discovery remains authoritative. The implementation pins the inspected Server Card wire schema at `modelcontextprotocol/ext-server-card@28db12c9b4a379489d46e49bf1bd4a991f05c9b7`; the official extension overview lists the feature as Beta while that repository's README still says Experimental.

## Compatibility and extension decisions

| Feature | Implemented behavior |
| --- | --- |
| Current MCP `2026-07-28` | `server/discover`, per-request metadata, exact method/name checks, private cache hints, tools/resources/prompts/completion. |
| Legacy `2025-11-25`, `2025-06-18` | Existing NATH-68 stateless initialize/notification/ping flow, tools, resources, prompts, completion, structured/text fallback. No current work-extension handles. |
| Tasks / Events / Skills | Current protocol methods only. Tasks/Events require exact opt-in flags and per-request client support. |
| MCP Apps | Negotiated read-only view; text and structured data remain usable independently. |
| Client credentials | Not enabled for this human administrator MCP endpoint. Nathan's separate directory service retains its own service-principal contract. |
| Enterprise managed authorization | Not advertised: ordinary OIDC is not an ID-JAG implementation. |
| Elicitation / multi-round-trip input | Not advertised for this read/observation slice. Human review uses the native browser flow. |
| Push, webhooks, `subscriptions/listen`, standalone SSE | Not advertised. Delivery authentication, renewal, origin/SSRF checks, and durable recovery would need separate implementation. |
| Interceptors, variants, extra tool annotations, uploads, filesystems | Experimental candidates only. No undocumented extension identifiers or invented permissions. Pin a reviewed revision before adding a concrete use case. |
| Roots, sampling, logging | Deprecated by current MCP; not added for feature count. |

The installed v1 SDK remains a **legacy compatibility test client**. Its experimental task methods are not used to implement the current Tasks extension. This change avoids an unrelated SDK upgrade or transport migration.

## Migrations and validation

The combined development branch incorporates current main and NATH-68, preserving the Studio-only client enablement fix. Migration order is `0048_email_flow_requests.sql`, `0049_people_publication.sql`, `0050_admin_mcp_clients.sql`, `0051_admin_mcp_offline_access.sql`, `0052_open_approval.sql`, then `0053_mcp_work.sql`. The first four represent reconciled development migrations; do not rename an already-applied production migration in place. An operator must compare deployed migration history before rollout. No deployed migration history is changed by this PR.

MCP server management adds `0054_mcp_tools.sql` (the tool catalog of remote MCP servers, their enforcement switch and the gate's check-in) and `0055_mcp_admin_tool_settings.sql` (the admin server's per-tool switch). Apply both before deploying a Worker that includes them: the remote grant check reads the 0054 columns, and the admin server's `tools/list` and `tools/call` read the 0055 table and fail closed without it. Neither changes existing behavior once applied: enforcement is off for every existing server and no admin tool is switched off.

Apply `0053_mcp_work.sql` before rolling out the full MCP workspace even when both work flags remain false. The flags disable protocol work; the authenticated browser task/event inventories still read the retained tables. Worker startup and the basic server inventory do not themselves query these tables, but the full workspace requires the schema.

Run the ordinary repository gates, including `npm test`, `npm run typecheck`, schema sync, all three Worker builds, release packaging/verification, and `npm run test:runtime`. Focused tests cover work isolation/expiry/concurrency, signed cursor filter binding, real D1 retention, native source events, exact protocol compatibility, Apps/Skills integrity, UI status distinctions, and authorization of the Studio read APIs. The task-source fixture tests are explicit about their injected read port; authenticated dispatcher/runtime tests and the companion Open Approval cross-Worker suite cover the actual boundaries.

This remains a draft until the repository's staging identity, installation, gateway bypass, interactive passkey/UI, and independent security review gates are complete.

## Normative references

- [Current core specification](https://modelcontextprotocol.io/specification/2026-07-28)
- [Official extension stages](https://modelcontextprotocol.io/extensions/overview)
- [Current Tasks](https://tasks.extensions.modelcontextprotocol.io/specification/2026-07-28/tasks)
- [Events Beta](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx)
- [Apps 2026-01-26](https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx)
- [Skills Beta](https://github.com/modelcontextprotocol/ext-skills/blob/c040fe23ec084fbb540390f994a50c8c75e72f7b/specification/beta/skills.mdx)
- [Pinned Server Card schema](https://github.com/modelcontextprotocol/ext-server-card/blob/28db12c9b4a379489d46e49bf1bd4a991f05c9b7/schema.ts)

Reviewed 6 December 2026. Extension stages and host support are independent of this instance's runtime configuration.
