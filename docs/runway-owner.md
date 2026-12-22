# Nathan’s private Runway owner check

NATH-99 supplies an eligibility fact to the approved OpenApproval authority for the separately reviewed manual Runway exception. It cannot authorize a deployment, identify a session, establish human presence or change any grant. General quorum rules still apply to every other policy. No binding, caller, route, migration or deployment is installed here.

## Contract and trust boundary

The named Workers service entrypoint `NathanRunwayOwner` exposes only `await checkRunwayOwner({ issuer, subject, challenge })`. Send exactly three strings. Use the canonical token issuer, the exact Nathan user ID and a fresh lowercase 64-hex digest bound to this operation. The only successful response shape is `{ issuer, subject, challenge, eligible, revision }`. The first three values echo the request. Eligibility is boolean and revision is an opaque nonempty string. An ineligible account returns false. Invalid scope or input, missing generation evidence and database failures reject the RPC with a generic error. Do not log inputs or return errors to the public.

Both sides require independently reviewed, private configuration. Pin `NATHAN_RUNWAY_OWNER_STAGE` and `NATHAN_RUNWAY_OWNER_ISSUER` exactly as follows. Nathan’s own `NATHAN_ISSUER` is the corresponding origin.

| Stage | Token issuer |
| --- | --- |
| `staging` | `https://nathan-stg.gmac.io/api/auth` |
| `production` | `https://id.gmac.io/api/auth` |

Pin `NATHAN_RUNWAY_OWNER_SUBJECT` to Graham’s verified subject for that issuer. Require active installation, required bootstrap and the current explicit Nathan admin email allowlist. On the approved OpenApproval service binding set exactly four static props, `authority` equal to `openapproval` and `stage`, `issuer` and `subject` equal to the reviewed pins. Never take these props from request data.

**Binding control is a prerequisite.** Workers props constrain a deployed binding. Anyone able to install arbitrary bindings can copy them. The protected workflow and account controls must restrict this entrypoint to the exact reviewed OpenApproval Worker and stage, prevent other deployers from creating equivalent bindings and verify the corresponding Nathan database. Leave the exception disabled if these controls cannot be enforced. Do not expose the binding via Runway, the portal, an application Worker or an HTTP proxy.

## Freshness and denial

Each call starts a new `first-primary` D1 session and issues one read. The query checks for a second row in the entire user table, including unpublished, unverified, disabled or banned users. It requires the completed primary bootstrap record, matching ID and primary email, verified allowlisted administrator role and no ban flag or inactive, deleted, unlinked or deprovisioned SCIM link. The exception conservatively rejects a still-set ban flag even after expiry and a deprovisioning override. A directory page or group membership cannot establish exclusivity.

A successful SCIM unlink **disables the exception for that subject**, even after a later link. Unlink clears the live row’s user ID and linked email. The same transaction writes a `user.unlinked` change and a successful `scim_user_unlink` audit entry with the exact `connection:subject` target. The check uses both records independently. The change feed expires after 30 days, so retain the audit history for the lifetime of the exception. Failed attempts and other subjects do not count. Neither a matching email nor a new link proves continuity of the original identity. Use normal independent approvals after unlink. Restoring the exception requires a separately reviewed change.

D1 audit history is not tamper-proof. If history is incomplete or must be purged, disable the exception and invalidate pending decisions first. With neither record available, the current schema cannot distinguish a prior unlink from an account that never used SCIM.

The same statement reads `nathan_app_authz_revision` from upstream `0063_app_tenants.sql` and checks for its user insertion and deletion triggers. A join and departure invalidate the earlier revision even between observations. Other authority changes can also advance it. The digest scopes the generation to the stage and identity and excludes the challenge. Never compare revisions numerically or reuse an old approval after eligibility returns. Database restore, reset, rebinding or pin changes require discarding all outstanding approvals before reactivation.

OpenApproval must produce and enforce fresh, single-use challenges, verify the exact response and require a **new human approval for each deployment leg**. This stateless read verifies format and echoes the challenge. It cannot detect replay or lock membership across calls. Bind the revision at approval, recheck live through final admission, and deny on mismatch, timeout, unavailability, malformed results or any value other than true. Record the decision in the existing approval audit without roster data. No cached fallback.

## Protected installation and rollback

The auth Worker re-exports the class. For initial qualification before that deployment, `src/runway-owner.ts` is also a standalone module with just the named export. Build it separately with `cloudflare:workers` external and verify the reviewed digest and export list. Keep workers.dev and preview URLs disabled, with no routes, custom domains, scheduled tasks, auth secrets or other services. Never attach the full auth Worker environment to this module.

Independent security, Nathan data-owner and protected workflow approval are required for installation and binding changes on each stage. The only permitted data operation is the fixed live primary read. **A raw D1 binding also permits writes.** The source uses only a SELECT, but ordinary D1 binding permissions cannot enforce a read-only grant. Leave a standalone installation blocked unless the platform can confine it to this read with primary consistency and keep the admin allowlist and installation state current. Otherwise use the reviewed Nathan-hosted entrypoint after the normal Nathan deployment. No authority to grant access or install is implied by merging this code.

Before enabling, verify the applied schema and trigger definitions against the reviewed upstream revision, stage binding isolation and denial on a second account in a controlled test instance. Run `node --test tests/runway-owner.test.mjs tests/runtime/runway-owner.test.mjs` from this product with dependencies installed. Both suites use the product migrations, including the revision table and triggers in `0063_app_tenants.sql`. The Worker test verifies that a second account joining and leaving changes the revision and that losing the deletion trigger stops the check. These tests do not qualify live account controls.

To roll back, disable the exception, invalidate outstanding decisions, remove the caller binding and private pins through the protected workflow, and retire any isolated service and data access. Confirm calls fail closed and normal independent approvals still work. Leave identity data, migrations and revision history intact.
