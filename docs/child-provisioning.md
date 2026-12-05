# Provisioning an owned Nathan child (NATH-23)

Every gmacko app gets its own Nathan child linked to the gmacko parent at `https://id.gmac.io/api/auth`. The app keeps its own Better Auth, local sessions and sign-in methods, and adds **Sign in with gmacko** against its child ([app-signin-gmacko.md](app-signin-gmacko.md)).

| | |
| --- | --- |
| Hostname | `id.<app host>`, for example `id.fab.forgegraf.com`, `id.preflight.forgegraf.com`, `id.creator.gmac.io`. Staging and beta use `id.<staging host>`, for example `id.beta.creator.gmac.io`. **Permanent:** passkeys are bound to it. |
| Issuer | `https://id.<app host>/api/auth` |
| Worker and D1 | `nathan-<app>-<stage>-auth`, both. Separate from the app's own Worker and database. |
| Files | `deploy/children/<app>-<stage>/child.json` (manifest, no secrets) and `wrangler.auth.jsonc`. Commit both. |
| Secrets | `BETTER_AUTH_SECRET`, `NATHAN_CONFIG_KEY` (generated) and `NATHAN_ADMIN_EMAILS` (the owner), installed by name and never replaced. |

The kit automates the steps of the Kanbanger beta drill (NATH-55): a separate Worker and D1, migrations, the bootstrap reservation, secrets, and one exact Custom Domain with workers.dev and previews off.

## Certificates for deep hostnames

Universal SSL covers only the apex and one level of subdomain, so it does not cover `id.fab.forgegraf.com`. A Workers Custom Domain gets its own certificate for the exact hostname, at any depth and with no Advanced Certificate Manager subscription ([Cloudflare docs](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/#certificates)). Checked on 2026-11-29 in this account: `beta.fab.forgegraf.com`, `beta.tasks.gmac.io` and `beta.dojo.gmac.io` serve Google Trust Services certificates for their exact names. Issuance takes a few minutes after the attach. `child provision` waits for it, up to 15 minutes. Detaching a domain leaves its certificate behind, so delete it under SSL/TLS → Edge Certificates.

## Safety rules

Every run reads the account's inventory first and again before each step that changes something. It refuses, without changing anything, when:

- a Worker named `nathan-<app>-<stage>-auth` exists but does not serve this issuer from this child's D1;
- a D1 database with that name exists but is neither recorded in `child.json` nor bound by this child's Worker;
- the hostname has any DNS record, unless it is this Worker's own Custom Domain record;
- the hostname is a Custom Domain of another Worker, or this Worker serves any other hostname;
- a zone route pattern (including a wildcard such as `*.fab.forgegraf.com/*`) matches the hostname;
- the hostname is not in an active zone of the account.

The Worker is deployed with `routes: []`, `workers_dev: false` and `preview_urls: false`. The kit disables workers.dev and previews again through the API, installs and re-reads the three secrets, and attaches the hostname only after those checks pass. The attach uses `previews_enabled: false`, so `*.id.<app host>` can never reach a preview. Re-runs resume: no second D1, no second attach, no replaced secret. A different owner email is refused (`Admin bootstrap ownership mismatch`). Wrangler leaves Custom Domains alone when `routes` is empty, so a later `wrangler deploy --config deploy/children/<app>-<stage>/wrangler.auth.jsonc` upgrade keeps the hostname.

## Runbook

Prerequisites: run from the repository root after `npm ci`. Use a Cloudflare API token with Workers Scripts, Workers Routes, D1, DNS read and Zone read for the account, from your secret manager. Never paste it into a command line. Export `CLOUDFLARE_ACCOUNT_ID`, or pass `--account`.

```sh
H="--app fab --stage production --hostname id.fab.forgegraf.com --name FabForge"

# 1. Read-only proposal plus inventory: an empty "conflicts" list is required.
node scripts/nathan.mjs child plan $H

# 2. Provision. Prompts for confirmation and the owner's email (or --owner-email).
#    --bind-parent binds NATHAN_FLEET_PARENT_SERVICE to the parent Worker's NathanFleetEnrollment
#    entrypoint; use it once the parent runs the NATH-27 fleet code (PRs #44/#45).
node scripts/nathan.mjs child provision $H --apply

# 3. Commit deploy/children/fab-production/ (manifest and Wrangler config; no secrets).

# 4. Live checks at any time: /healthz, exact discovery issuer, same-origin JWKS with only public
#    keys, PKCE S256, anonymous /studio and Studio API denied.
node scripts/nathan.mjs child verify $H

# 5. Give the child its parent as a sign-in method ("Sign in with gmacko", NATH-51). Without
#    --apply it prints the client to register on the parent: kind external, redirect
#    https://id.fab.forgegraf.com/api/auth/callback/nathan, scopes openid email profile. Register it
#    in the parent's Studio and keep it enabled. With --apply it checks that the hostname is this
#    child's Worker Custom Domain and that the parent's discovery issuer matches. It asks for the client
#    ID, the secret (hidden), the button name (default gmacko) and confirms the same owner runs both.
#    It then pipes the bundle to `wrangler secret put NATHAN_PROVIDER_NATHAN` and prints no value.
#    A child-specific Google/GitHub client delivered by Llavero (as for NATH-55) also works.
node scripts/nathan.mjs child upstream $H
node scripts/nathan.mjs child upstream $H --apply

#    The owner signs in at https://id.fab.forgegraf.com/sign-in with the reserved, verified address.
#    If the account is linked to the parent ("Sign in with gmacko", provider nathan) at all, even
#    alongside Google or a password, the owner first enrolls a passkey or authenticator app at
#    /security on the child BEFORE promotion. For a parent-only owner this is the only moment a
#    parent session can add a factor: once the account is an administrator, the child refuses every
#    credential change from a parent session (NATH-51, docs/nathan-upstream.md).
#    Promote lists the account's sign-in methods, authenticators and sessions, refuses a parent-linked
#    account with no authenticator, and asks to type PROMOTE <email>: check that every listed
#    authenticator is one you just enrolled yourself, since a compromised parent could also have
#    signed in as the owner and enrolled one. Then bind the reserved owner (see "Owner promotion" below):
node scripts/nathan.mjs child promote $H --apply
#    Promotion revokes every session. The owner signs in again, verifies that passkey or authenticator
#    app (a parent session alone can't manage credentials), then completes Studio verification.
#    Adding or removing factors later needs step-up with an existing one.

# 6. Record the child in the parent's fleet registry (needs migration 0036 on the parent).
node scripts/nathan.mjs child register $H            # proposal
node scripts/nathan.mjs child register $H --apply    # writes the row and its audit record
```

`child register` finds the parent's Worker and D1 from the parent hostname's Custom Domain and the Worker's own `NATHAN_ISSUER` binding. It trusts no supplied names. It writes `nathan_fleet_instances` (ownership `owned`) and a `fleet_instance_register` audit row in one batch. A repeat is recorded as `already_registered`. A different database, Worker or hostname for the same app and stage is refused. **A registry row grants nothing.** Parent management of the child still needs the child owner's local consent (NATH-27). Parent Studio lists the registry under `GET /studio/api/v1/fleet/instances`.

### Owner promotion

`child promote` binds the reserved owner. Before it changes anything, it prints the account:

- every linked sign-in method, with the time it was linked;
- every passkey: name, created time, AAGUID, device type and whether it is backed up;
- every verified authenticator app (Better Auth records no creation time for these);
- every active session: created and expiry time, IP address and user agent. On a child with NATH-51's migration 0039 (`nathan_upstream_sessions`), each session the parent created is marked **FROM PARENT**. An older child does not record this, and promote says so.

If the account is linked to the parent (`nathan`), promote treats the parent as able to sign in as the owner. That holds even when the owner signed up with Google or a password, because implicit linking attaches a verified parent email to the existing user. Without a passkey or verified authenticator app, promote refuses. Otherwise the operator types `PROMOTE <email>`, and should do so only after recognising every authenticator and session listed. Accounts linked only to the child's own methods get the ordinary yes/no.

Promotion runs as one D1 batch. It revokes every session and OAuth token of the user, lets the 0030 trigger bind and audit the owner (`admin_bootstrap`), revokes everything again, and audits the revocation (`owner_promotion_sessions_revoked`). The order is safe even if the batch were not atomic. No session that existed before or during promotion survives, so any session the parent held is gone. Once the owner has an authenticator, a later parent session cannot enroll the first one. The server-side refusal of first-factor enrollment from a parent session comes with NATH-51 (#27).

### Group A targets

Checked read-only on 2026-11-29: no DNS record, Custom Domain or matching route exists for any of these, and no `nathan-<app>-<stage>-auth` Worker yet.

| App | Stage | Hostname | Command flags |
| --- | --- | --- | --- |
| FabForge | production | `id.fab.forgegraf.com` | `--app fab --stage production --name FabForge` |
| FabForge | beta | `id.beta.fab.forgegraf.com` | `--app fab --stage beta --name "FabForge beta"` |
| Preflight | production | `id.preflight.forgegraf.com` | `--app preflight --stage production --name Preflight` |
| Creator | production | `id.creator.gmac.io` | `--app creator --stage production --name Creator` |
| Creator | beta | `id.beta.creator.gmac.io` | `--app creator --stage beta --name "Creator beta"` |

Confirm each app's exact production and staging host in its repository before provisioning. The hostname cannot be changed later without re-enrolling every passkey.

## Registering the app's OIDC client on its child

The app is an OIDC client of its own child, registered explicitly and **disabled until the app is ready** (domain-wide SSO rules). Register exactly one redirect URI. It depends on the app's Better Auth line:

| Better Auth | Redirect URI |
| --- | --- |
| 1.5.x, 1.6.x | `https://<app host>/api/auth/oauth2/callback/nathan` |
| 1.7.2 and later | `https://<app host>/api/auth/callback/nathan` |

The pkg.pr.new e9a2a6d build that some apps pin as "1.5.5" is really 1.7.0-beta.2, and the kit does not support it. Upgrade those apps to 1.7.14 or later first ([app-signin-gmacko.md](app-signin-gmacko.md)).

```sh
node scripts/nathan.mjs child client $H --app-url https://fab.forgegraf.com --better-auth 1.7
```

This prints the exact redirect URI, the Studio path and the equivalent Studio API request. Register through either of these:

- **Studio** (the child owner, after passkey or TOTP verification): `https://id.<app host>/studio` → Applications → Register OIDC client. Choose type External web app, enter the exact redirect URI and keep **Start disabled** checked.
- **Studio API** (same session and step-up): `POST /studio/api/v1/clients` with `{"name","kind":"external","redirectUri","startDisabled":true}`. The client is disabled in the same insert (migration 0037). The one-time secret is returned only once that has been verified. The audit outcome is `succeeded_disabled`.

Deliver the credentials without printing them:

- **ForgeGraph secrets:** from the app's repository, run `node <nathan>/scripts/nathan.mjs child deliver --stage <stage> --issuer https://id.<app host>/api/auth --cwd <app repo> --apply`. It asks for the client ID and the secret (hidden input) and pipes each value to `forge secret set <KEY> --stage <stage> --stdin`. The keys are `NATHAN_ISSUER`, `NATHAN_CLIENT_ID` and `NATHAN_CLIENT_SECRET`; override them with `--issuer-key`, `--client-id-key` and `--client-secret-key`.
- **What deliver checks first:** the issuer is exactly `https://<host>/api/auth` and the child's discovery names exactly that issuer. In Cloudflare, the hostname is the Custom Domain of exactly one Worker and has a DNS record of its own, so no wildcard record or route answers for it. For an `id.<app host>` child, deliver finds the committed manifest (`deploy/children/*/child.json`) with that issuer and requires that Worker to be the manifest's `workerName` in the manifest's account. So run it from the Nathan repository root with `CLOUDFLARE_API_TOKEN` set. The confirmation names the Worker it found.
- **A child provisioned before the kit** at a host other than `id.<app host>` (such as Kanbanger's beta child at `kanbanger-id-beta.gmac.io`) has no manifest. Add `--legacy-host <that exact hostname>`, which must equal the issuer's hostname, and `--account <the account that owns the zone>`. The same Custom Domain and DNS checks run. New children always use `id.<app host>`, and the flag is refused for those hostnames.
- **Llavero:** register the credential and its Worker bindings in Llavero's registry, as for `nathan-kanbanger-beta-google-oauth` (LLAV-45). The owner then approves the delivery policy at keys.gmac.io. Values never appear in the thread.

Deploy the app with the provider configured, then enable the client: Studio → Applications → Re-enable, or `POST /studio/api/v1/clients/status` with `{"clientId","disabled":false}`. Audited as `oauth_client_enable`. A client that is still disabled receives no authorization code.

## What still depends on other work

- **Child sign-in through the parent** (one gmacko passkey everywhere) is NATH-51, PR #27, installed on each child with `child upstream` (step 5). It is a Worker secret, so it overrides Studio; to manage it in Studio later, delete the secret first (see docs/nathan-upstream.md).
- **Owned enrollment without a pasted code** (owner decision, 2026-11-29) builds on the private `NATHAN_FLEET_PARENT_SERVICE` binding (`--bind-parent`) and this registry. Until then the invitation and consent flow of PRs #44/#45 applies.
- The parent must run migration 0036 before `child register`.
