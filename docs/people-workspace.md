# Nathan People workspace

The People directory prototype is the design basis for Nathan's management UI. The implementation runs inside Nathan's existing Kumo Studio island and Worker asset pipeline. It uses the current authenticated Studio API, actual directory profiles and group governance services. No separate Vite application, cross-origin API, fixture directory, or client-side authorization model is installed.

## Entry points

Configured groups also expose an **Open Approval** tab on both the administrator and owner surfaces. It displays the same durable record from the private approval service, the complete reviewed membership delta, current action capabilities, decision history, and native execution receipt. Approval links pin a group and request; they retain the viewer's existing authorization surface. See [People and Open Approval](open-approval.md) for the implemented workflow and opt-in configuration.

| Route | Experience | Access |
| --- | --- | --- |
| `/studio` or `/studio#/people` | Searchable, paginated directory with card and list views | Existing verified administrator and assurance checks |
| `/studio#/people/<encoded-user-id>` | Profile, work attributes, manager, reports, and group relationships | Same administrator boundary |
| `/studio#/org` | Reporting roots, with branches loaded as selected | Same administrator boundary |
| `/studio#/org/<encoded-user-id>` | Manager, selected person, and a bounded page of direct reports | Same administrator boundary |
| `/studio#/groups` or `/studio#/groups/<encoded-group-id>` | Group cards, filters, membership, rules, exceptions, owners and reviews | Existing Studio group capabilities |
| `/studio#/sources` | Directory source authority and links to connections | Same administrator boundary |
| `/studio#/directory-settings` | Existing level ladder configuration | Same administrator and write confirmations |
| `/studio#/people-directory` | Member directory settings: population, field visibility, and celebrations | Same administrator and write confirmations |
| `/studio#/people/directory` | People and account administration | A person’s Account tab shows sessions, factors, connected apps and effective access |
| `/studio#/people/invitations` | Admission and invitations | Create, reissue and revoke invitations |
| `/studio/users` | Legacy entry point | Redirects to the Studio directory and carries the search query |
| `/groups` or `/groups#/groups/<encoded-group-id>` | Groups the current account owns | Existing signed-in owner scope and passkey step-up |
| `/people`, `/people/<id>`, `/people/chart`, `/people/me` | Member directory, profiles, org chart, and personal profile editing | Member population and field-visibility policy; see [people.md](people.md) |

Old `#/users` links resolve to the People directory. Existing application, role, token, MCP, administrator, audit, provider, SCIM, SAML, SSO, fleet and admission panels retain their routes. The personal security and sign-in pages retain their separate credential-page appearance and protections.

## Directory and profiles

The directory is queried on the server and returns one bounded page. Name, email and work-attribute searches operate across the matching database records, rather than filtering a downloaded sample. Department, employee-type and account-state filters preserve the current page boundary. Profile and org navigation carry only opaque record IDs in the hash; names and attribute values are never placed in route URLs.

Administrator profiles show the identity and work fields Nathan actually stores, with initials for avatars. They do not carry over the prototype's remote portraits, fictional biography, availability, skills, favorites, role selector or local edit store. The separate member directory at `/people` uses real member-managed photos, bios, skills, status and time off under its own visibility policy. Editing work attributes from an administrator profile opens the existing directory-override controls; all writes retain the existing service validation, source precedence and audit behavior.

An org view is a navigable branch, not a claim that the entire organization was downloaded. A selected manager's reports are loaded as a bounded page. A profile also shows a bounded preview of reports and group relationships, with links to their workspaces. Missing relationships have explicit empty states. The UI does not invent a manager, team, or membership from an absent attribute.

## Groups and authority

The directory, grid/list group browser, membership workspaces and source overview share stock Kumo components and tokens. Group cards render 24 records per page from the existing authorized group-list response. Rule previews, exceptions, held-change review, ownership transfers, quarterly attestation, generators, and access settings reuse `GroupWorkspace` and its existing clients.

Administrators continue to use `/studio/api/v1/groups*`. Group owners continue to use `/groups/api/*`, see only the groups permitted by those endpoints, and confirm privileged changes with a passkey. The new navigation does not grant group owners access to the administrator directory. Access to the member directory at `/people` follows its separate population policy. Group membership and software ownership are not equivalent to application access: grants remain separate.

## Read projections

The new read endpoints are under the existing Studio router:

- `GET /studio/api/v1/directory/people`: filtered directory page and bounded facets.
- `GET /studio/api/v1/directory/person?id=…`: one profile and bounded report/group previews.
- `GET /studio/api/v1/directory/org?id=…`: roots or the selected person's reporting branch.

These are read-only views of existing identity and directory tables. The administrator projections require no additional schema migration or identity provider; the separate member directory uses migration `0047_people_directory.sql`. The projections return an explicit field allowlist, not Better Auth user/session objects. Credentials, token values, sessions and recovery data are excluded. The router authorizes the request before running a projection, uses the existing admin assurance policy, and returns `Cache-Control: no-store`.

The front end keeps results in component state, uses same-origin requests with `cache: no-store`, and discards superseded loads. It does not persist directory responses in browser storage. Source-specific raw attribute values stay within the authorized administrator read surface; the profile's explicit directory controls manage overrides.

## Development and verification

Use the repository's pinned Node version and dependency lockfile:

```sh
npm ci
npm test
npm run typecheck
npm run build:auth
node --test --test-concurrency=1 tests/runtime/studio-ui.test.mjs tests/runtime/people-directory.test.mjs
```

`npm test` builds the UI assets and runs the unit and rendering suites. `build:auth` is a dry-run Worker bundle; it does not deploy an identity provider. The People styles are included by `scripts/build-ui.mjs` and use Kumo tokens without modifying the hosted credential-page appearance.

The repository's release gates still apply: keep the integration in a draft PR until staging identity flows, installation, gateway-bypass verification, and independent security review are complete. Local tests and builds do not establish production readiness.
