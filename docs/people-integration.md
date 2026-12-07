# People integration

This integration preserves Nathan's merged employee People experience, combines it with the existing administrator workspace feature, and adds an explicitly reviewed machine publication boundary:

| Source | Preserved contribution |
| --- | --- |
| NATH-67 at `f12487db6c48147fda96d1b1bf72699a3d85bc12`, merged into `main` as `42c45a5567700f132c51ddee509a54d6bd13b4fe` | Employee-facing `/people` application, member profiles, photos, organization, availability, celebrations, visibility settings, start-date attribute and migration `0047_people_directory.sql`. |
| Draft [PR #4](https://github.com/gmackie/nathan/pull/4), `feat/people-workspace-ui` at `bca31fac121569c4d4dc95cdc138882371894fa9` | Administrator People workspace, profiles, reporting branches, group experience, directory sources and workspace search. |
| Published People API | Dedicated machine reader credentials, reviewed allowlisted person/group snapshots, atomic publication commands, lifecycle tombstones and a reference-only change feed in migration `0049_people_publication.sql`. |

The integration is based on the updated main commit and preserves the administrator feature head as an additional parent. The existing feature branches and draft PR remain separate review history. This integration resolves their shared Studio navigation while retaining both experiences. Studio opens the administrator People workspace. The Instance navigation includes **Employee directory settings**, and the footer links to the employee directory.

## Data and permissions

| Surface | Audience and authority |
| --- | --- |
| `/studio` and `/studio/api/v1` | Current verified Nathan administrators, with the existing allowlist, enrollment and configured step-up controls. These views retain privileged directory and identity administration. |
| `/people` and `/people/api/*` | Current eligible members and administrators. Membership population, field visibility, profile edits, photo handling and availability use the employee-directory services and their existing settings. |
| `/groups` | Existing group owners and eligible users through the existing group governance service. Seeing a group does not grant membership or ownership. |
| `/people/v1/*` | Dedicated confidential machine clients with the exact People resource and `nathan:people.read` scope. Only active, explicitly published snapshots are returned. No group members, grants or raw HR record are returned. |

The machine publication is an explicit administrator-reviewed export, independent of employee field visibility settings. Changes to an employee profile, HR source or visibility setting do not automatically republish values or rewrite an existing export snapshot. Administrators must review and update or withdraw that export when its permitted distribution changes. Publication commands never write back to employee profiles, HR attributes, group membership or access grants.

Account deletion, account blocking and source deprovisioning without an explicit lifecycle override revoke published person snapshots through database triggers. Group deletion revokes its snapshot. Recovery or unblocking does not automatically republish previously exported values. Dedicated machine clients are also checked online on every read, so disabling the client or removing its People scope revokes an already-issued token.

## Migration order

Apply the normal migration chain through `0046`, then the existing feature migration `0047_people_directory.sql`, then `0048_email_flow_requests.sql` and `0049_people_publication.sql`. Migration `0047` adds employee profile/settings tables and widens the directory attribute key check to admit `startDate`; it rebuilds `nathan_user_attribute_values` while copying the existing values. Migration `0049` adds publication, idempotency, audit-support and change-reference tables and lifecycle triggers. Do not apply either migration out of order or treat a local fixture migration as a production rollout.

No source import connector is deployed by this integration. Existing SCIM and administrator-managed directory attributes remain authoritative. The machine API is a consumer boundary for products such as Atlas, not a source of application entitlement.

## Validation and release

Run the affected suites sequentially when memory is constrained: several UI tests build their own bundles. The combined suite exercises the preserved employee and administrator experiences in addition to publication authentication and persistence. Native runtime tests use the actual built Worker with isolated local D1 data and the Better Auth issuer.

Independent targeted review applied all 48 migrations to a database containing preexisting HR attributes and profiles, checked row preservation and foreign-key integrity, and verified that employee visibility changes and private profile edits do not implicitly copy fields into a publication. That review also found a shared-issuer navigation issue: Studio's member-directory and group links now use the configured public issuer origin, with a rendered regression for separate administrator and issuer hosts. The machine authentication review added an explicit exact-audience check and a negative multiple-audience token case.

The machine publication contract and synchronization procedure are documented in [Published People API](enterprise-people-api.md). Employee behavior is documented in [People](people.md), and administrator behavior in [People workspace](people-workspace.md).

Local typechecking, test fixtures and Worker builds do not establish a live release. Nathan's staging OIDC, self-hosted installation, gateway origin-isolation and independent review gates remain required before a production-ready merge. Environment-specific machine credentials and application registrations must be created through the protected administrative flow, with secrets stored in the deployment secret manager.
