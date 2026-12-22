# Onboard a same-owner child and application from MCP

Use this path when the parent and child have one operator and the same owner. The operator MCP runs on the owner's workstation. It connects to both Nathan admin MCP servers and opens the browser locally. The owner signs in, creates or verifies a passkey, and decides whether to allow each request on the hosted pages. Never paste a callback, code, approval link or credential into the agent.

## Configure one target

Use a trusted Nathan checkout with Node 24, `npm ci`, Wrangler and an authenticated ForgeGraph CLI. In T3 Code, configure a **stdio** server with command `node` and a single argument of `/absolute/path/to/nathan/scripts/fleet-mcp.mjs`. Use a separate configuration for each target. The workstation needs a browser reachable via macOS `open` or Linux `xdg-open`, with loopback on the same machine.

Supply these values through the operator's process environment. Keep credentials in the environment's secret store and reference them by name. Never put them in a checked-in configuration or server arguments.

| Environment | Meaning |
| --- | --- |
| `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN` | Account containing both issuers. Allow inventory, DNS and Worker settings reads, D1 queries and the specific installation operations needed for this target. Provisioning also needs Worker, D1 and Custom Domain creation. |
| `NATHAN_FLEET_PARENT_ISSUER` | Exact HTTPS issuer ending in `/api/auth`. Its verified, allowlisted bootstrap owner must already have a passkey. |
| `NATHAN_FLEET_OWNER_EMAIL` | Same verified address as the parent owner and child reservation. |
| `NATHAN_FLEET_APP`, `NATHAN_FLEET_STAGE`, `NATHAN_FLEET_HOST` | For example `example`, `staging`, `id.staging.example.com`. The child host fixes the app origin and passkey domain. |
| `NATHAN_FLEET_APP_DIR`, `NATHAN_FLEET_BETTER_AUTH` | Trusted absolute checkout for the destination ForgeGraph project and its Better Auth line, e.g. `1.7`. The standard auth base is `/api/auth`. |
| `NATHAN_FLEET_FORGE_APP_ID` | Required immutable application UUID from the operator-approved ForgeGraph project. The project slug must match `NATHAN_FLEET_APP`. |
| `NATHAN_FLEET_FORGE_SERVER` | Exact trusted HTTPS origin, default `https://forgegraf.com`. The checkout’s `.forgegraph.yaml` must specify the same server and app. |
| `NATHAN_FLEET_WRITE` | Defaults off. Set to `true` only for the approved target. |
| `NATHAN_FLEET_PROVISION` | Defaults off. Set to `true` to authorize provisioning a standard child with owner setup and admin MCP writes enabled. |
| `NATHAN_FLEET_T3` | Defaults off. Set to `true` for a separate public T3 Desktop registration after app activation. |

Use the current Nathan Worker on both issuers with the identity migrations through 0067 (including both [0063 migrations](operations.md#reconciling-the-two-0063-migrations)), the first-party MCP client enabled and explicit `NATHAN_MCP_WRITE_ENABLED=true` for registration. The child kit reserves the owner under the Cloudflare account. New fleet-managed children set `NATHAN_FLEET_OWNER_SETUP=true`. Preserve their generated manifest and Wrangler config in the Nathan repository. The standalone provisioning CLI defaults to writes off and omits fleet setup when regenerating configuration.

Existing attached children need their matching manifest, Worker, parent binding, DNS and D1 reservation. An enrolled child uses its existing local passkey. An unclaimed child requires the standard profile with a single owner and the operator setup flag. Shared Access hosts, dual-factor policies and disputed or previously enrolled identities retain their existing management and recovery processes. This flow never promotes again, deletes factors, or resets a credential.

## Run from the MCP client

1. Call `fleet_plan`. Check the pinned parent, child, ForgeGraph origin and application ID, stage, permissions and provisioning decision. Use the returned confirmation for the intended operation only. Tools cannot change environment targets.
2. Call `fleet_prepare` with the prepare confirmation, then `fleet_status` while the operation runs. New children use the [child kit](child-provisioning.md) with private deployment, secret installation and exact domain checks. The parent owner consents to admin access and approves the disabled child sign-in client with a passkey. The operator delivers its sealed credentials to the child's Worker. A configured, enrolled child skips this setup.
3. In the hosted child flow, sign in through the parent. Check the account and issuer before claiming a fresh instance. Create a local passkey, then verify it when prompted. Registration grants no session assurance. Review the separate **Allow** or **Deny** decision. Switching accounts invalidates the consent attempt for the new account. Restart authorization to change accounts. Access requires the exact administrator, a live session and the requested audience.
4. At `awaiting_app_deployment`, the app registration is disabled. The operator has installed `NATHAN_ISSUER`, `NATHAN_CLIENT_ID` and `NATHAN_CLIENT_SECRET` in the pinned ForgeGraph stage via stdin. Deploy the [app kit](app-signin-gmacko.md) through the app's normal release workflow (NATH-23). Use the updated provider with HTTP Basic client authentication. Existing clients explicitly registered for `client_secret_post` must keep their matching provider settings.
5. After deployment, call `fleet_activate` with the deployed confirmation. Review the exact client and redirect and use the hosted passkey approval. The server checks client status, redirect, authentication method and child health. `clients_enabled` does not establish an app session.
6. Sign in to the deployed app as the owner. Call `fleet_verify` within 15 minutes. It checks for an unrevoked authorization-code exchange on the expected client, owner, session and redirect while the token and session are live. The result contains no token. Verify the app's own session and existing/new account behavior in the app's release checks. Record deployment and health evidence separately.

With the T3 option, also approve the public client on the child. Use the returned public client ID in T3's HTTP server OAuth configuration with the exact child `/admin/mcp` URL. T3 handles its own loopback callback. Use the normal OAuth sign-in command, then check `nathan_status` and tool discovery. The operator uses the separate built-in `nathan-mcp` public client, S256 and a random loopback port. Both flows bind the resource to the exact endpoint. A token issued for `/mcp` cannot be reused on `/admin/mcp`.

## Interruptions and recovery

- `fleet_abort` requests cancellation. Completed writes and hosted decisions persist. In-flight requests can finish. Pending approvals remain subject to their own expiry. Restart the same operation from the same account and directory. Tokens are held in memory only. A fresh authorization is required after restart or expiry.
- The operator arms a ten-minute digest in the child's D1 using independent Cloudflare authority. A one-use loopback page posts the random proof directly to the child. The signed grant, PKCE challenge, state, redirect, issuer, parent subject, verified address and session must agree. Claim and enrollment are audited. Cancellation invalidates the matching unspent grant. Disarming, superseding a start and revoking an unspent grant each record an audit event. A crash leaves the expiry in force. A second active owner session, mismatched identity or conflicting factor stops the claim.
- Confirmations and receipts include the ForgeGraph origin and application ID. Each secret write rechecks the checkout and remote app identity and runs from a private, pinned configuration. Receipts and pending encrypted deliveries use the owner's private handoff directory. An interrupted install can resume there. The registration key is stable. A pending approval can be completed in the open tab. Set `retryApproval: true` only at the owner's request to replace a lost or denied approval. Review collisions, untracked existing secrets, expired pickups, or lost private keys separately. There is no automatic rotation or overwrite. Avoid concurrent operators writing the same destination.
- For a 401, distinguish the expected anonymous discovery challenge from an authenticated initialize failure. Check the exact resource at authorization and token exchange, issuer, client, allowlist, role, session and assurance. The dedicated endpoint accepts `nathan:admin` alone. Writes also need the deployment flag and explicit confirmation. Reauthorize after changing endpoints. Do not log tokens or browser URLs.

## Local verification

Run `npm test`, `npm run test:runtime` and `npm run test:gmacko-kit`. The runtime fixture uses two isolated Workers, software WebAuthn, the official MCP SDK and an app with its own Better Auth session. To include T3's actual OAuth implementation and client pool, set `T3_SERVER_DIR` to a built T3 Code checkout's `apps/server` with dependencies installed and run `node --experimental-transform-types --test tests/runtime/t3-admin-mcp.test.mjs`. This uses in-memory T3 settings and secrets. Authenticated staging, installation, gateway bypass and independent security review remain release gates.
