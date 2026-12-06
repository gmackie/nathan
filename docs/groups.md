# Groups (NATH-60)

Nathan groups collect people so administrators can grant them roles in Roles and access ([rbac.md](rbac.md)). **A group never grants anything by itself.** Groups come in three kinds:

| Kind | Membership comes from | Managed by |
| --- | --- | --- |
| `static` | People added by hand, or one mapped SCIM group ([scim.md](scim.md)) | Administrators and owners (SCIM-mapped: the directory) |
| `rule` | A rule over directory attributes, plus overrides | Its rule; owners edit the rule and overrides |
| `generated` | A generator's rule for one attribute value or one manager | Its generator; owners manage overrides |

Directory attributes (manager, cost center, department, division, organization, title, employee type, level, manager or individual contributor) come from SCIM, with Studio overrides as a fallback ([scim.md](scim.md#directory-attributes-nath-61)).

Membership is stored in `nathan_group_members` with a `reason` (`rule`, `override`, `manual`, `scim`, `legacy`). The one access evaluator, tokens and the Gatekeeper change feed treat dynamic memberships like any other.

## Rules

A rule is JSON. It is validated, shown in words everywhere, and compiled to one parameterized SQL condition over the resolved profiles (`src/shared/group-rules.mjs`).

```json
{ "all": [
  { "reportsTo": { "email": "alice@example.com", "depth": "all" } },
  { "level": { "gte": "IC5" } },
  { "match": { "attribute": "costCenter", "op": "in", "value": ["4100", "4120"] } },
  { "not": { "isManager": true } }
] }
```

- `all`, `any`, `not`: combine parts. Nesting is limited to 8 levels and 32 conditions.
- `match`: an `attribute` (`costCenter`, `department`, `division`, `organization`, `employeeNumber`, `title`, `employeeType`, `level`) with `eq`, `neq`, `in` (up to 100 values) or `exists`. Text matches ignore case.
- `level`: `gte` and `lte` by the level ladder (Users → Level ladder). A level that is not on the ladder matches no range.
- `reportsTo`: a manager by `email` (stored as their user id) and `depth` `direct` or `all` (the whole organization below them, at most 32 levels down).
- `isManager`: an explicit HR flag wins; otherwise a person with at least one direct report is a manager.

Blocked (deprovisioned) accounts are never members of rule or generated groups.

**Preview before saving.** Studio, the owners' page and MCP (`nathan_group_preview`) show who a rule matches, who it would add and remove, and whether saving would freeze the group.

## Overrides

Owners can include or exclude one person regardless of the rule. An override is permanent or lasts until a time at most a year away, and can carry a reason. An exclude wins over the rule; an include adds an active account. Expired overrides are removed automatically and audited (`group_override_expire`).

## Owners

Each group has at most one **primary** owner and any number of **secondary** owners. Owners need not be Nathan administrators. They manage their groups on the issuer at **`/groups`**.

| Action | Administrator | Primary owner | Secondary owner |
| --- | --- | --- | --- |
| See the group, preview rules | yes | yes | yes |
| Members of a static group; overrides | yes | yes | yes |
| Change the rule | yes | yes | yes |
| Unfreeze (approve a held change) | yes | yes | no |
| Add, remove or transfer owners | yes | yes | no |
| Delete the group | yes | yes | no |
| Attest | yes | yes | no |
| Create groups and generators, grant roles | yes | no | no |

- An owner never adds themselves, as a member or with an include override, and never removes their own exclusion. Another owner or an administrator does that.
- Transferring the primary role keeps the previous primary owner as a secondary owner (`CONFIRM TRANSFER <group> TO <email>`).
- A blocked owner has no rights. A group without an active primary owner is listed under **Needs attention** in Studio for an administrator.
- Non-owners get "Unknown group" for groups they do not own.

**Step-up:** the owners' page needs a signed-in session to read. Every change needs same-origin JSON and a passkey verification on that session within the last 15 minutes. Without one, the API answers `403 step_up_required` and the page asks the owner to confirm with their passkey. Administrators act through Studio and MCP with Studio's step-up.

## The 25% freeze

A change of membership that is **more than 25% of the group and at least 5 people** does not apply. It is held and the group is **frozen** until its primary owner (or an administrator) reviews and approves it (`CONFIRM UNFREEZE <group>`).

- Changes count over a **24-hour window** against the membership at the window's start. Directories move people one SCIM request at a time, so a large change cannot arrive piecemeal.
- This covers every source: directory syncs, rule edits, overrides and generators.
- A group's first population, and a change the primary owner approved, never freeze. Each starts a new window.
- **Deprovisioning is never held:** a blocked member leaves a frozen group at once.
- While frozen, the held change is recomputed as data changes. If the data that caused it is corrected, nothing is left to approve and the freeze lifts by itself (`group.unfrozen` with cause `resolved`).
- Static groups do not freeze: their members change one at a time, by people.

## Attestation

The primary owner attests a group's membership every quarter. An attestation records the member count and a hash of the member list, with an optional note.

- **90 days** after the last attestation (or creation), the group is **due** and shows so in Studio and on `/groups`.
- **120 days** after it, the group **freezes** (`frozen_reason = 'attestation'`) until the primary owner attests. Attesting unfreezes it.
- Only groups with a primary owner are attested; groups without one are listed for administrators instead.

## Generators

A generator makes one generated group per distinct value of an attribute (cost center, department, division, organization, title, employee type, level) or per manager (direct reports or the whole organization). An optional filter rule narrows the members, for example "cost center 4100 and individual contributors only".

- The generator's owner becomes each group's primary owner. In a per-manager group, the manager is a secondary owner.
- Group ids are stable (`gen-<generator>-<value>-<hash>`); names follow the values.
- A value that disappears does **not** delete its group, which may carry grants. The group is marked **orphaned**, empties through normal evaluation (a large change freezes like any other), and is listed for review.
- Deleting a generator keeps its groups as ordinary rule groups with their last rule.
- Limits: 2,000 values per generator, 5,000 generated groups in total, 500 static and rule groups.

## When evaluation runs

Nathan has no frequent cron, so evaluation is event-driven (`src/auth/groups/engine.ts`):

- After SCIM requests, owner changes and Studio writes, a bounded pass runs after the response (`waitUntil`).
- At most once a minute otherwise, on any request.
- On the daily cron (and the embedded per-minute cron), as a backstop.

Triggers on `nathan_user_profiles` and on account blocking mark all dynamic groups for evaluation. Each pass spends a bounded number of D1 statements and continues where it stopped. Membership is applied with removals first, in batches that each start with a compare-and-set, so concurrent passes never apply a change twice.

## Audit and feed

Every change and every refusal is audited (`group_*` actions; system actions as `system:groups`). The RBAC change feed gets `group.rule_changed`, `group.frozen`, `group.unfrozen`, `group.owner_changed` and `group.attested`, and memberships as `member.added` and `member.removed` with `detail.source = "dynamic"`. Attribute values are never in the feed or the audit log.

## Interfaces

- **Studio → Groups:** everything above, for administrators.
- **`/groups` on the issuer:** the owners' page.
- **Studio API v1:** `/studio/api/v1/groups*` ([studio-api.md](studio-api.md)).
- **Admin MCP:** `nathan_groups_list`, `nathan_group_get`, `nathan_group_preview`, `nathan_group_generators_list` and the confirmation-gated write tools ([mcp.md](mcp.md)).

## Rollout

Apply migrations 0045 and 0046 before deploying the Worker. Existing static groups and their members are unchanged. No group becomes dynamic until an administrator gives it a rule or creates a generator.
