# Published People API

Nathan owns identity, account lifecycle, groups and the private directory. The People API publishes a deliberately smaller, administrator-selected profile for downstream products such as Atlas. Publication does not grant application access or expose group membership.

This integration preserves the existing employee-facing People application from NATH-67 and the administrator People workspace from PR #4. It adds a separate machine publication contract. Employee profiles, photos, org relationships, availability, and group governance remain owned by their existing Nathan services. The protected Studio API is the publication-control surface; it does not edit those employee records or deploy a Workday connector.

## Published fields

| Kind | Allowed profile fields |
| --- | --- |
| `person` | `displayName`, `title`, `department`, `location`, `timeZone`, `bio`, `skills` |
| `group` | `displayName`, `description` |

`displayName` is required for a published record. Unknown fields are rejected, including email, employee number, cost center, compensation, memberships, grants and roles. Text and collection lengths are bounded. The read projection validates the allowlist again before returning stored values.

A publication is an explicit, separately reviewed export snapshot. Employee-facing visibility settings and administrator directory views are not credentials for this API; a dedicated machine client and explicit publication are required. A publication never writes back to an employee profile, HR attribute, group membership or grant.

Changing an upstream HR or directory attribute does not silently publish the new value. A publisher must submit the next profile revision. Blocking or deleting the source user immediately blanks and unpublishes its profile through a database trigger. SCIM deprovisioning without an explicit lifecycle override also unpublishes the profile, even if the account's ban flag has been cleared separately. Deleting a group does the same for its publication. Unblocking or overriding an account does not republish an old profile.

## Protected publication commands

The new routes use the existing `/studio/api/v1` router. Its current administrator session, allowlist, enrollment, configured step-up policy, same-origin JSON and bounded-body checks run before these services. They do not accept caller-supplied administrator identity.

| Method and route | Purpose |
| --- | --- |
| `GET /studio/api/v1/people/publication?kind=person&subject=...` | Inspect a publication, including an unpublished record; a new subject has revision `"0"`. |
| `POST /studio/api/v1/people/publication` | Publish or unpublish with an expected revision and idempotency key. |
| `POST /studio/api/v1/people/clients` | Create a dedicated confidential machine reader. |

Publication example:

```json
{
  "kind": "person",
  "subject": "existing-nathan-user-id",
  "expectedRevision": 0,
  "published": true,
  "profile": {
    "displayName": "Example Person",
    "title": "Engineer",
    "timeZone": "America/Detroit"
  },
  "idempotencyKey": "publish-profile-001"
}
```

The source must exist and be active. An unpublish command sets `published: false` and supplies an empty `profile`. Expected revision `0` means the publication must not exist yet. The guarded D1 batch writes the publication, immutable command result, change reference and security audit together. A stale writer cannot leave a partial publication. The same actor and same canonical command can replay an idempotency key; another actor or changed input receives a conflict.

Client creation requires `{ "name": "Atlas People", "confirm": "CONFIRM PEOPLE CLIENT Atlas People" }`. The resulting client is restricted to the `client_credentials` grant, scope `nathan:people.read` and resource `https://<issuer-host>/people`. Handle its returned secret through the existing secret-delivery process; do not put it in a source file or browser storage.

## Machine reads

Obtain a token from Nathan's existing `/api/auth/oauth2/token` endpoint with `client_secret_basic`, `grant_type=client_credentials`, `scope=nathan:people.read`, and the exact `/people` resource. Tokens for this resource have a maximum configured lifetime of 300 seconds.

The API verifies the signed `at+jwt` issuer and exact string audience, requires `sub === client_id`, rejects delegated user, multiple-audience and confirmation-bound credentials, and checks the current OAuth client row and current client-credentials scopes on every read. Disabling the client or removing its People scope immediately denies an already-issued token. The private `/directory` token cannot be substituted.

| Method and route | Response |
| --- | --- |
| `GET /people/v1/people?cursor=&limit=100` | Published active people, `nextCursor`, and `changeCursor`. |
| `GET /people/v1/groups?cursor=&limit=100` | Published groups using the same pagination contract. |
| `GET /people/v1/entity?kind=group&subject=...` | One currently published record or 404. |
| `GET /people/v1/changes?cursor=0&limit=100` | Ordered publication references and tombstones, `nextCursor`, and `hasMore`. |

List pages include `schemaVersion: 1`, the Nathan token issuer (`https://<issuer-host>/api/auth`), an observation time, and items shaped as `{kind, issuer, subject, revision, profile, publishedAt}`. Limits are 1–200. Cursors are opaque to consumers; list cursors identify the last subject, while change cursors identify the last sequence. All responses are `Cache-Control: no-store`.

### Correct snapshot synchronization

Keep the **change cursor from the first page** when starting a multi-page snapshot. Read all snapshot pages, then replay changes after that initial cursor. Do not replace it with a later page's `changeCursor`: a record on an already-read page could change between pages, and checkpointing the final page's head would skip that update.

For each `upsert` reference, fetch the current entity. For a `delete` reference or an entity that now returns 404, remove it from the consumer's projection. After applying each change page, persist its cursor together with the consumer's projection updates. Replaying the same reference must be harmless. The change feed contains references, revision numbers and timestamps, never raw profile or HR attributes.

## Migration and validation

Apply the additive `0049_people_publication.sql` migration through Nathan's existing migration process before enabling this API. Existing identity and group tables remain authoritative; the new tables are publications, commands, change references and transaction guards.

Validation performed for this change:

```sh
npm run typecheck
npm run build:auth
node --test tests/people-publication.test.mjs tests/studio-api.test.mjs
node --test tests/runtime/people-publication.test.mjs
```

The focused suite covers publication/privacy guards, atomic rollback, tombstones and JWT boundaries. The Studio suite includes authorization checks for every registered route. The runtime test uses the actual built Worker and Better Auth issuer in workerd: it creates the protected client, mints the dedicated token, reads a publication, rejects use against the private directory, unpublishes it and checks live client revocation. It uses isolated fixture identities and secrets.

A separate targeted review examined authentication, privacy, publication persistence, audit and tombstone behavior. These checks do not replace Nathan's existing release policy: staging OIDC/install/gateway verification and independent release review remain required before a production-ready merge.
