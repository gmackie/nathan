# ClassCheck identity installations

| Stage | ClassCheck web | Nathan management | Worker and D1 |
| --- | --- | --- | --- |
| Staging | beta.classcheck.io | id-stg.classcheck.io | nathan-classcheck-stg-auth |
| Production | classcheck.io | id.classcheck.io | nathan-classcheck-prod-auth |

The ClassCheck web Worker serves end-user pages and calls its own stage’s named Nathan bindings. Cloudflare Access protects every path on the management custom domain. Nathan authenticates management independently and requires recent management-host passkey evidence for Studio. Each environment has its own D1, signing secret, configuration encryption key, confidential web registration, and Access audience.

## Install and deploy

1. Verify the zone, the D1 UUID, and the exact Access application against the stage’s Wrangler config. The management policy allows the designated operator. Check that every path on that hostname is covered, including paths matched by other Access applications.
2. In the ForgeGraph **classcheck-id** stage, set `BETTER_AUTH_SECRET`, `NATHAN_CONFIG_KEY`, `NATHAN_ADMIN_EMAILS`, and `RESEND_API_KEY`. Generate independent keys in each stage. `NATHAN_CONFIG_KEY` is 32 random bytes encoded in unpadded base64url. Both Nathan Workers send mail through Resend as `ClassCheck <noreply@classcheck.io>`. Verify the `classcheck.io` sending domain in the Resend account for each stage. In the **classcheck** stage, store `NATHAN_CLIENT_ID=classcheck-web-staging` or `classcheck-web-production` and its own high-entropy `NATHAN_CLIENT_SECRET`.
3. Run the normal staged deployment from this directory at the reviewed commit. The target applies D1 migrations, uploads the Worker privately and synchronizes the stage secrets. Its config disables workers.dev and version previews. Confirm the remote Worker has the expected D1, all four secrets and the stage-specific Access audience before attaching its management domain.

   ```sh
   cd deploy/classcheck-id
   forge deploy create staging --target auth --ref "$reviewed_sha" --wait
   ```

4. Initialize the fresh database with the stage-specific app, audience, client verifier, app role definitions, and owner invitation. From the **Nathan checkout root**, with an account-authorized `CLOUDFLARE_API_TOKEN`, pass the ClassCheck stage’s confidential credential on standard input. This operation uses the same D1 batch mechanism as Nathan’s administrative CLI. A unique audit receipt makes retries safe and a conflicting existing tenant aborts the transaction.

   ```sh
   (cd "$classcheck_checkout" && forge secret get NATHAN_CLIENT_SECRET --stage "$stage") |
     NATHAN_ADMIN_EMAILS="$(cd deploy/classcheck-id && forge secret get NATHAN_ADMIN_EMAILS --stage "$stage")" \
     node deploy/classcheck-id/bootstrap.mjs "$stage" --apply
   ```

5. From the Nathan checkout root, apply native-client registration and web logout to the installed staging database before its protocol checks. Each command verifies the stage D1 UUID and the installation receipt, commits the change and audit together, and verifies its own receipt on retry.

   ```sh
   node deploy/classcheck-id/native-clients.mjs staging --apply
   node deploy/classcheck-id/web-logout.mjs staging --apply
   ```

6. Attach the exact management custom domain to the private Worker after verifying Access. Confirm the host redirects an anonymous request to Cloudflare Access and that its workers.dev and preview endpoints are disabled. Before promoting production, request two staging sign-ins from the ClassCheck origin with the QA mailbox. Verify both messages arrive from `ClassCheck <noreply@classcheck.io>`. Redeem the code from the first and the link from the second, completing each flow through consent, callback, session and sign-out. Check MFA with an enrolled account and confirm session revocation.

   When the ClassCheck web Worker serves the signed POST receiver at `https://beta.classcheck.io/auth/backchannel-logout`, register it with `node deploy/classcheck-id/web-backchannel.mjs staging --apply`. Verify that a signed notification ends the matching ClassCheck session.

7. After staging verification and production release approval, apply the guarded upgrades to the installed production database before verifying its native and web flows.

   ```sh
   node deploy/classcheck-id/native-clients.mjs production --apply
   node deploy/classcheck-id/web-logout.mjs production --apply
   ```

   ClassCheck controls its rollout mode and retains its previous web Worker version for rollback.

   Once `https://classcheck.io/auth/backchannel-logout` is deployed, run `node deploy/classcheck-id/web-backchannel.mjs production --apply` to register the production receiver. The signed logout contract is documented in [ClassCheck tokens, UserInfo and logout](../../docs/app-oidc.md).

## Management enrollment

The single owner has a seven-day invitation for independent management password enrollment. At the management root, sign in through Cloudflare Access with the approved account and open `/security/setup-owner`. Choose a password and follow the verification email in that browser. The deployment operator can now promote the matching, verified owner using Nathan’s existing CLI. Use a local Nathan config for the same account, exact stage D1 and operator allowlist.

```sh
node scripts/nathan.mjs admin promote "$stage_nathan_config_json" --apply
```

Sign in at the management hostname, open `/security?setup=admin`, enroll a passkey and TOTP, retain the recovery codes, complete setup, and use the new passkey to open Studio. ClassCheck app roles do not grant Studio access.

## Release and rollback

Use the **classcheck-id** ForgeGraph target for subsequent Nathan releases. Verify the app binding and API audience for the stage. Preserve host-only cookie settings and the prior ClassCheck web and Nathan Worker versions. Roll back a Worker version while retaining its D1 and expand-only application data. The one-time bootstrap leaves completed ownership, revoked invitations, disabled clients and all later grants intact on re-execution.

## App Review codes

Apple reviewers cannot receive the emailed code, so give them a review code for a dedicated reviewer account. The purpose, eligibility rules and threat model are described in [Standalone application sign-in](../../docs/app-auth.md#app-review-codes). A review code is a standing credential for a real account. Bind it to one native client and one address, keep expiry short, and rotate or revoke it promptly.

Prerequisites: the reviewer account is admitted through ClassCheck provisioning and has an active membership. It has signed in once with an emailed code so that its mailbox is verified. It holds no admin role, grant, second factor or passkey. Run every command from the Nathan checkout root with an account-authorized `CLOUDFLARE_API_TOKEN`. `add` and `rotate` also need the stage's `NATHAN_ADMIN_EMAILS` so operator addresses are refused locally. D1 refuses them again in the same transaction. Only `classcheck-parent-<stage>` and `classcheck-driver-<stage>` are accepted. Without `--apply`, a change is only described.

```sh
export NATHAN_ADMIN_EMAILS="$(cd deploy/classcheck-id && forge secret get NATHAN_ADMIN_EMAILS --stage "$stage")"
node deploy/classcheck-id/review-logins.mjs staging add --client classcheck-parent-staging --email appreview@classcheck.io           # dry run
node deploy/classcheck-id/review-logins.mjs staging add --client classcheck-parent-staging --email appreview@classcheck.io --apply   # 90 days
node deploy/classcheck-id/review-logins.mjs staging list
```

`add` generates the code locally and never prints it. It writes the code to `~/.config/nathan-review-codes/<stage>/<client>/<email>.code` (file `0600`, directories `0700`) and prints only that path. Paste the code from the file into App Store Connect's review notes and do not copy it anywhere else. `list` shows the client, address, created, rotated, expiry, revocation and last-use times and the use count, never digests.

- **Rotate** after each review cycle that shared the code, or if the file or notes may have leaked: `review-logins.mjs <stage> rotate --client <id> --email <address> [--days 90] --apply`. The previous code stops working when the batch commits, and the sessions it created end with it, as with revoke. JWT access tokens that were already issued stay valid until they expire, at most 900 seconds. Rotation is refused if the account is no longer eligible. In that case revoke instead.
- **Revoke** when review ends or on any suspicion of misuse: `review-logins.mjs <stage> revoke --client <id> --email <address> --apply`. This marks the login revoked. In the same batch, it deletes the sessions that this login created and revokes their OAuth access and refresh tokens. It also removes the local code file. A revoked login can be re-added later with a fresh code.

Each change commits with its `review_login_*` audit row in one D1 batch after the script verifies the stage's D1 UUID. A refused eligibility guard rolls back the whole batch. Check `review_code_sign_in` audit rows for unexpected failures or use outside a review window.
