# People directory

Nathan has a people directory for the members of an instance, in the style of Pingboard (NATH-67). Members sign in and open:

| Page | What it shows |
| --- | --- |
| `/people` | Search by name, title, department, location or skill, with filters by department and location. Beside the results: who's out today and soon, birthdays and work anniversaries in the next two weeks, and new hires. |
| `/people/<id>` | One person: photo, pronouns, title and department, status, reporting line, manager, direct reports, the details members may see, bio, skills and time off in the next 60 days. |
| `/people/chart` | The org chart, built from manager links. Teams open on demand; `?focus=<id>` centres the chart on one person. |
| `/people/me` | The member's own photo, pronouns, phone, location, time zone, bio, skills, opt-in birthday, status and time off. |

The pages link to `/security` and `/groups`, and those pages link back.

## Who is in the directory

- **Members** are accounts that are not blocked or deprovisioned by SCIM. By default they must also have HR directory data, meaning a resolved profile from SCIM, HRIS or a Studio attribute override (see [scim.md](scim.md), "Directory attributes").
- **Who can look:** only members and Nathan administrators can open the directory, and they see only members. An administrator who is not a member needs a current administrator session, the same as for Studio. On a shared or customer-facing instance, an ordinary sign-up therefore never sees the staff roster.
- **Widening it:** Studio can widen the directory to every active account with a verified email address. Use this only on an instance that only staff use.
- **Turning it off:** an administrator can turn the directory off. While it is off, `/people/api/*` answers `404 people_disabled` to everyone.

## Where the data comes from

- **HR fields** are owned by the attribute sources and never by members: name, title, department, manager, level, division, organization, employee type, cost center, employee number and start date.
  - **Start date** is a new attribute: `urn:nathan:scim:1.0:User:startDate` (`YYYY-MM-DD`), or set in Studio → People directory → a person's profile → Manage directory attributes. Work anniversaries and new hires come from it.
- **Member fields** are kept in their own tables, which sources never write:
  - `nathan_people_profiles`: pronouns, phone, location, time zone, bio, skills, birthday and status.
  - `nathan_people_photos`
  - `nathan_people_time_off`

## Privacy

- **Visibility is enforced on the server.** Name, title, department, manager and reports always show. Administrators choose which other fields members see.
  - **Shown by default:** pronouns, location, time zone, bio, skills, level, division, organization, employee type and start date.
  - **Hidden by default:** email, phone, cost center and employee number.
  - Hidden fields are never sent to a browser and are never matched by search.
  - A name that is just the person's email (SCIM sources that send no display name leave one) shows as "Unnamed member" and is not searchable while email is hidden.
- **Birthdays** are opt-in per person, as a month and day only. An administrator can hide all of them.
- **Time off** shows only its kind (out of office, vacation, working remotely or traveling) and its dates, never a reason.
- **Photos:**
  - Resized in the browser to a square of at most 256 px and 96 KB.
  - The server accepts only JPEG, PNG or WebP, checked by magic bytes against the declared type. SVG is never accepted.
  - Served only to members, with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cross-Origin-Resource-Policy: same-origin` and a private cache of at most an hour, keyed by the photo's etag.
- **Image CSP:** the `/people` pages are the only Nathan pages with `img-src 'self' blob:`. Every other page keeps `img-src 'none'`.
- **Audit and logs:** the audit log records `people_profile_set`, `people_photo_set`, `people_photo_removed` and `people_settings_set` by account, never with values. Values never reach logs, tokens or the RBAC change feed.

## API

`/people/api/*` is same-origin and uses the session cookie:

- **Reads:** `GET /me`, `/search?q=&department=&location=&offset=`, `/facets`, `/person?id=`, `/chart?id=`, `/today` and `/photo?id=&v=`. Every read accepts `today=YYYY-MM-DD`, the browser's local date, which is used only when it is within a day of UTC.
- **Writes:** `POST /apply` with `op` set to one of `profile.set`, `status.set`, `timeoff.add`, `timeoff.remove` or `photo.remove`; and `POST /photo` with the image as the body. Writes must be same-origin, and `/apply` must be JSON.
- **No step-up:** members change only their own fields, and nothing in the directory grants access.

## Studio

Identity Studio → People → **Member directory settings** (`/studio#/people-directory`, `GET`/`POST /studio/api/v1/people/settings`, confirmation `CONFIRM PEOPLE SETTINGS`) sets:
- whether the directory is on;
- who is in it;
- the visible fields;
- whether birthdays and anniversaries show;
- the new-hire window in days (0 turns it off).

The confirmation is flagged as destructive when it widens the directory to every account or shows email or phone.


## Studio account controls

The Studio account API shows a person's sessions, sign-in methods, connected applications
and effective access. Its responses omit session tokens, OAuth tokens and authenticator secrets.

Ending one session revokes its access and refresh tokens and queues any configured OIDC
back-channel logout. Signing out everywhere revokes the account's OIDC tokens and ends all its
sessions. Remote MCP grants can be revoked individually through the connected-apps controls.

Blocking ends sessions and revokes OIDC tokens. Administrators cannot block or unblock themselves,
and blocking protects the bootstrap owner and last active administrator. A directory-deprovisioned
account requires the explicit, recorded SCIM override. Unblocking lets the person sign in again.
The exact confirmations and response fields are in the [Studio API](studio-api.md#account-administration).
