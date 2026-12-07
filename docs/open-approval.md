# People and Open Approval

People can review and apply an existing held group membership change through Open Approval. Nathan remains the authority for the signed-in account, group ownership, rules, membership, and the native mutation. Open Approval stores the approval request, decision, execution claim, and history in a SQLite Durable Object. People displays that same record through its existing authenticated Nathan APIs.

This integration is opt-in for explicitly named groups. It supports Nathan-owned rule and generated groups with a held membership delta. It does not create a general Open Approval administrator credential, extend the read-only directory OAuth scope, or expose directory operations through `NathanVerifier`.

The companion implementation, protocol, and deployment guide are in [gmackie/open-approval](https://github.com/gmackie/open-approval/blob/feat/nathan-integration/docs/nathan-integration.md).

## Review workflow

1. Nathan evaluates a membership rule and holds a change under its existing freeze rules. Blocked/deprovisioned people continue to leave immediately.
2. An administrator or secondary owner opens the group's **Open Approval** tab and requests review of the current held change. The primary owner cannot submit a request they would then approve.
3. The current primary owner reviews the complete additions/removals and approves or rejects the recorded version. They must differ from the requester and must not appear in either side of the delta. Secondary ownership or ordinary membership does not confer this decision authority.
4. An authorized group owner or administrator explicitly applies an approved request. Nathan rechecks the recorded primary owner's current authority, the exact held change, and current membership before consuming a short-lived permit.
5. The native unfreeze, one-time receipt, audit/feed entries, and queued membership evaluation commit together. Open Approval receives the receipt. A lost acknowledgment can be reconciled from Nathan's durable receipt without a second native mutation.

Every command requires the current browser session's actual passkey verification within 15 minutes, including commands issued from Studio. Existing same-origin JSON, account, administrator, owner, and management-ingress restrictions remain in force. A body field cannot supply an actor, administrator entitlement, or authentication evidence.

The implemented profile is `nathan-recent-passkey-v1`. It proves a recently verified passkey assertion under Nathan's existing ceremony. The pinned passkey configuration does not establish verified user verification, MFA, phishing resistance, or a NIST assurance level; the record explicitly says `userVerification: "unknown"`. Independence is enforced by Nathan user ID. It does not resolve duplicate accounts belonging to the same real-world person across distinct Nathan user records or issuers.

## What the record means

| State | Meaning |
|---|---|
| Pending | A specific immutable membership delta is awaiting its eligible primary owner. |
| Approved | That owner approved the recorded request version. No group mutation follows from the decision alone. |
| Executing | Open Approval issued the bounded execution claim. Nathan may still be applying or reporting it. |
| Applied / “Accepted by Nathan” | Nathan consumed the permit and committed native approval, its receipt, and evaluation work. Membership evaluation can continue in bounded passes. |
| Uncertain | The outcome must be reconciled. A timeout does not prove that nothing happened. |
| Stale, expired, rejected, cancelled | That request cannot authorize a fresh change. Changed source facts require a new review. |

`receipt.membershipVerified` is always `false` in this slice. Current membership is visible in the Members tab. Effective access to an application, future expiry, external provisioning, and target readback are separate concerns. The UI never upgrades the receipt to verified effective access.

## Configuration

Deploy the companion private bridge first, with matching issuer, tenant, groups, and a shared random secret. Apply migration `0051_open_approval.sql` through the installation's normal D1 migration process before running the updated Nathan Worker, including when the bridge feature is disabled. This migration adds the approval request/receipt tables and transactional guards, including monotonic membership and ownership change counters. Standard native group operations also use those guards.

This integration follows the email flow and admin MCP migrations through `0050_admin_mcp_offline_access.sql`. Other unmerged feature branches also allocate subsequent migration numbers; whichever change lands later must be rebased and re-sequenced before merging. Preserve the repository's consecutive migration inventory and run its packaging/schema tests after combining those branches.

Merge these bindings and variables into the existing Nathan Worker configuration; retain all existing bindings and variables:

```jsonc
{
  "services": [{
    "binding": "OPEN_APPROVAL",
    "service": "open-approval-nathan",
    "entrypoint": "NathanApprovalBridge"
  }],
  "vars": {
    "NATHAN_OPEN_APPROVAL_ENABLED": "true",
    "NATHAN_OPEN_APPROVAL_TENANT": "your-organization",
    "NATHAN_OPEN_APPROVAL_GROUPS": "[\"platform-operators\"]"
  }
}
```

Install `NATHAN_OPEN_APPROVAL_SECRET` as a Worker secret. It must match the companion's `NATHAN_BRIDGE_SECRET`, contain at least 32 UTF-8 bytes, and never be committed in `vars`, browser code, or the prototype. Nathan sends the canonical issuer `<NATHAN_ISSUER origin>/api/auth`; pin that exact value in the companion.

The feature is disabled when `NATHAN_OPEN_APPROVAL_ENABLED` is unset or not `"true"`. Once enabled, malformed group scope or incomplete configuration fails closed; a missing secret or unavailable service does not restore direct unfreeze for a required group. The shared native group operation enforces the requirement for Studio, owner, and MCP callers. Operators must treat changing the deployment's required-group configuration as a privileged governance change.

The integration has no public callback route. The named private service binding and its secret are for the trusted Nathan adapter only. Open Approval's default public Worker entrypoint returns 404.

## Browser API

| Surface | Read | Commands |
|---|---|---|
| Administrator | `GET /studio/api/v1/groups/open-approval?id=<group>` | `POST /studio/api/v1/groups/open-approval` |
| Current group owner | `GET /groups/api/open-approval?id=<group>` | `POST /groups/api/open-approval` |

Reads may include `requestId` to select a previous durable record. The requested record must belong to the authorized group. Shared UI links pin both group and request. Reads return the record, optional current directory labels, availability, server-computed capabilities, and any confirmed native receipt. Labels help the reviewer; the immutable request binds opaque IDs.

Commands are `submit`, `approve`, `reject`, `cancel`, and `execute`. Submit includes the displayed held fingerprint. Other commands include the recorded request ID and revision. Rejection requires a note; decision/cancellation notes are limited to 500 characters. Nathan derives issuer, actor, session evidence, the complete held set, authority, digest, and downstream idempotency identities on the server.

The protocol is version 1. It hashes the exact target, rule revision, held fingerprint, sorted additions/removals, membership count/hash, and primary owner. The 50-person samples used by the old frozen-change notice are never used as an approval payload. Oversized changes are refused whole rather than truncated.

## Validation and release

The service tests cover interleaved evaluation/approval, membership and owner changes, account blocking, deletion, stale fingerprints, missing configuration, and one-time receipt consumption. UI tests cover record links, escaped labels/notes, complete-delta pagination, and the distinction between approval and observed access.

The companion's `test:nathan` suite boots this actual built Worker and D1 schema together with the real Open Approval Worker and SQLite Durable Object. It exercises real sessions, private service bindings, the approval workflow, changed membership/ownership, and a lost receipt acknowledgment.

Run normal Nathan validation with telemetry disabled for local Worker builds:

```sh
npm test
npm run typecheck
WRANGLER_SEND_METRICS=false DO_NOT_TRACK=1 npm run build:auth
```

Keep the change in draft under `AGENTS.md` until staging OIDC flows, self-hosted installation, gateway-bypass checks, and independent security review are complete. This implementation does not deploy or configure either live service.
