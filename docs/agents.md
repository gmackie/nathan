# Agent principals and phone approvals

Nathan agents authenticate with their own P-256 keys. They can read their own state, submit ordered plans and read their own receipts. A current standing grant can authorize a single ordinary operation. Every other supported change requires a human passkey decision. Agents cannot approve, create administrator grants or borrow a user's session.

The [design](../../../docs/plans/2026-12-20-agent-approvals-delegation.html) spans six products. This implementation is opt-in. Production and device qualification are separate from installing the code.

## Configuration

**Hosted rollout is gated.** [#170](https://git.forgegraf.com/gmackie/mono/pulls/170) established the [68-file baseline](operations.md#reconciling-the-two-0063-migrations) through 0067. Preserve both 0063 filenames and the original ledger order. The eleven new migrations run from 0068 through 0078. If any earlier draft name was applied, stop and reconcile the ledger before continuing. Never replay a migration under a new name.

The [Runway promotion procedure](../../runway/apps/delivery/docs/nathan-promotion-pair.md) covers the first post-import release through 0067. Before a hosted upgrade, require separate review of the extended SQL hashes, ledger order and recovery evidence. Keep agent routes disabled until the integrated staging, installation, gateway and phone checks pass.

Test migrations through `0078_agent_onboarding.sql` on a disposable database first. Preserve decisions, revocation records and used handoff IDs across rollback. Set `NATHAN_AGENTS_ENABLED=true` for enrollment, the mobile inbox and agent MCP. Set `NATHAN_MCP_WRITE_ENABLED=true` for plans. Existing tool switches still apply. Shared Cloudflare Access installations with a separate administrator origin retain their access boundary. Do not change Access to enable these routes.

| Integration | Private configuration and failure behavior |
| --- | --- |
| Stable | Bind `STABLE` to `stable-registry` entrypoint `NathanRegistry`. Pin the same HTTPS issuer origin on Stable, and use a dedicated per-environment `STABLE_SERVICE_TOKEN` of 32–256 printable non-space characters. A linked identity requires the same active generation, host, owner and key on every use. |
| OpenApproval | Set `NATHAN_PLAN_PROVIDER=openapproval` and `NATHAN_OPEN_APPROVAL_TENANT`. Bind `NATHAN_PLAN_APPROVAL` to `NathanPlanService`. Store a dedicated base64 PKCS8 Ed25519 private key as `NATHAN_PLAN_SIGNING_KEY`. Pin the matching raw public key, origin and tenant in OpenApproval. Configure its durable ledger, receipt signer and independent observer. A configured plan needs a fresh claimed permit. Critical plans require two distinct voters including an administrator. |
| Steward | Bind `STEWARD_GRANTS` to `StewardGrants` and `STEWARD_ISSUER` to `StewardIssuer` on the private `steward-grants` Worker. Bind its `NATHAN_AUTHORITY` back to the private read-only `NathanGrantAuthority` entrypoint on the matching Nathan issuer. Pin the raw Ed25519 public key in Steward as base64 `NATHAN_STEWARD_PUBLIC_KEY`. Configure `NATHAN_STEWARD_TENANT` and a separate base64 PKCS8 Ed25519 `NATHAN_STEWARD_SIGNING_KEY`. The authority must verify signed intent, audience `steward.grants.v1`, expiry, single-use JWT ID and live subject, destination, grant and approval. Agent assertions carry the opaque token digest as session ID. Manager assertions include a human actor and the exact enrollment decision or suspension generation. No management RPC is exposed over MCP. |
| Llavero | Bind `LLAVERO_HANDOFFS` to the private `NathanHandoffs` entrypoint. Set `NATHAN_LLAVERO_TENANT` and a dedicated P-256 private JWK secret `NATHAN_LLAVERO_SIGNING_KEY`. Pin the full issuer ending in `/api/auth`, tenant and public JWK in Llavero. Only the sealed JWE is deposited. The plan stores a receipt. An unavailable configured vault cannot fall back to local pickup. |

With no service bindings, the standalone issuer keeps its own enrollment and noncritical approvals, requires signed human decisions, and stores sealed envelopes for a single pickup. No standing authority is inferred. Changing providers requires reconciliation of existing records. Follow the companion PRs for each service's operator contract.

### gmacko

Configure `NATHAN_GMACKO_REDIRECT_URI` as the exact HTTPS universal link, such as `https://id.gmac.io/oidc/callback`. The first-party native client `gmacko` uses the authorization code flow, S256 PKCE, `prompt=consent`, recent passkey verification on the same live session, scopes `openid nathan:approvals` and resource `<issuer origin>/agents/mobile`. Tokens last at most five minutes. Existing conflicting client settings fail closed. Configure `NATHAN_GMACKO_IOS_APP_ID`, `NATHAN_GMACKO_ANDROID_PACKAGE` and the pinned `NATHAN_GMACKO_ANDROID_ORIGIN` for domain associations. Use the staging package and origin for staging.

Verify the approved staging configuration before distributing a build. Use the staging issuer `https://nathan-stg.gmac.io`, callback `https://nathan-stg.gmac.io/oidc/callback` and package `io.gmac.gmacko.staging`. Derive the iOS application identifier and Android certificate pin from the signed artifacts. Check that `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` return the matching associations and an unauthenticated `GET /agents/mobile` returns 401. On physical devices, verify the callback, a fresh passkey decision, replay refusal and suspension using disposable staging identities. A simulator launch alone leaves those checks outstanding.

The app reads `GET /agents/mobile`, then `GET /agents/mobile/requests/<id>` for a fresh digest and passkey options. It posts the chosen decision, digest, issue time and assertion to that request. Push registration uses `POST /agents/mobile/push`. Bind `NATHAN_AGENT_PUSH` to a queue with an authorized APNs/FCM consumer. Send only the opaque request ID to the device. The inbox works without push. No notification, OAuth token or prior login can approve a request by itself.

## Provision Commons AI after release

Run commands from `products/nathan`. Use the target issuer and the verified Nathan account email for the owner. The email, request ID, release digest and key coordinates below are placeholders. Verify the existing disabled application, its hostname and the declared `owner` role with `wiki:manage` before submitting.

1. Run `node scripts/nathan.mjs agent enroll --origin https://id.gmac.io --name commons-thread --host gmacko-mini`. The CLI stores its key under `~/.nathan/agents` with file mode 0600 and directory mode 0700. The owner compares the key thumbprint, name and host in gmacko within ten minutes and signs the enrollment. This is a one-time step per agent generation.
2. Run `node scripts/nathan.mjs client key`. Insert only its public `sealTo` object in the JSON below. Keep its private key on the receiving host. Have the release operator pin the exact destination, release digest, owner ID and one-time key thumbprint as described below. Use `nathan_agent_status` to check enrollment. The CLI uses DPoP at `/admin/mcp` and obtains its own short-lived token.
3. Submit this payload to `nathan_plan_submit` with `node scripts/nathan.mjs agent plan --origin https://id.gmac.io --file commons.json`. Replace the email in both places. Generate a fresh URL-safe `requestId` of 16–64 characters and keep it with this unchanged file. Use the independently authorized release digest. Save the returned plan ID.

```json
{
  "summary": "Register Commons sign-in, grant its owner, deliver to production and activate after verified deployment",
  "steps": [
    { "tool": "nathan_client_register", "arguments": {
      "app": "commons-ai", "stage": "production", "name": "Commons", "clientType": "confidential",
      "redirectUris": ["https://commons.gmac.io/__nathan/callback"],
      "scopes": ["openid", "profile", "email"], "requirePasskeyApproval": true,
      "sealTo": {"kty": "EC", "crv": "P-256", "x": "REPLACE", "y": "REPLACE"},
      "confirm": "CONFIRM REGISTER commons-ai/production"
    } },
    { "tool": "nathan_role_grant", "arguments": {
      "app": "commons-ai", "role": "owner", "principalType": "user", "email": "graham@example.com",
      "confirm": "CONFIRM GRANT commons-ai/owner graham@example.com"
    } },
    { "tool": "nathan_app_set_enabled", "arguments": {"id": "commons-ai", "enabled": true, "confirm": "CONFIRM ENABLE commons-ai"} },
    { "tool": "nathan_client_activate_registered", "arguments": {
      "issuer": "https://id.gmac.io/api/auth", "app": "commons-ai", "stage": "production",
      "destination": "gmackie/commons-ai", "requestId": "replace_with_unique_id",
      "releaseDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "confirm": "CONFIRM ACTIVATE REGISTERED commons-ai/production"
    } }
  ]
}
```

4. In gmacko the enrolled owner compares the approval code, issuer, target app and stage, role and permissions, scopes, exact callbacks, repository, key thumbprint, release digest and conditions. Approve the entire plan with one fresh passkey. The owner must be a current Nathan administrator. A privileged role, including the administrator role configured by an app claim profile, also requires a different administrator to vote within the quorum window. Workspace roles must be granted within their own workspace. Each person signs once. Agent enrollment and the first gmacko sign-in are separate prerequisites.
5. Run `node scripts/nathan.mjs agent wait --origin https://id.gmac.io --plan <plan-id>`. At `awaiting_readiness`, the grant has a receipt, the app and newly registered client are both disabled, and Nathan has recorded the generated client ID, revision, fingerprint and handoff against this exact plan. Check the first receipt’s `deliver` command privately. Supply the enrolled `--agent-dir`, the receiving `--key-dir` if nondefault, and `--cwd` pointing to the destination repository. Verify the app, stage, destination, client ID and thumbprint before using `--apply` with authorized secret-store access. Never paste a secret, envelope or private key in chat.
6. Run `node scripts/nathan.mjs agent resume --origin https://id.gmac.io --plan <plan-id>` or call `nathan_plan_resume` with only `{"planId":"<plan-id>"}`. While waiting for the release workflow, repeat this same call. Nathan requests deployment at most once when the independent release gate authorizes it. Only a fresh successful delivery and deployment readback can activate the app and client. Check `nathan_plan_status` for `completed` and both final receipts. A timed-out operator session needs no renewal. The CLI signs fresh DPoP requests with the original enrolled key. There is no further administrator login, Safari callback, loopback listener or client-enable approval.

**Verify end-user sign-in separately.** After activation, start a real authorization code flow with S256 PKCE, the exact callback, expected issuer, audience, state and nonce. Verify the ID token and expected identity and access. A provisioning receipt cannot stand in for this check. Keep normal user sign-in and consent requirements.

### Destination and release controls

This opt-in path requires a disabled existing application and an unused sign-in registration. It accepts only a new confidential PKCE client, optional direct user grants for that app, app enablement and the final conditional activation. The last step is plan-only. It cannot name a client ID. Existing registrations, administrator MCP clients, service clients and changes to live clients retain their [dedicated controls](mcp.md#write-tools).

Configure `NATHAN_ONBOARDING_TARGETS` as a JSON array with exactly one entry per app and stage. Copy the final step's issuer, app, stage, destination and releaseDigest, omit confirm and requestId, and add the enrolled administrator's `ownerId` and the public `keyThumbprint` from `client key`. Use the full HTTPS issuer ending in `/api/auth`. A missing or changed pin stops the operation. Pin the private `NATHAN_ONBOARDING` service separately for each environment. The release system retains its own deployment permissions, approval requirements, promotion rules and freezes. A Nathan passkey alone cannot authorize a release.

For an existing same-owner child, set `childIssuer` in both the final step and the pin to the exact `https://id.<app hostname>/api/auth`. Pin `childOwnerId` equal to `ownerId` after verifying ownership at both ends. Use only `<childIssuer>/callback/nathan` as the parent registration redirect. Use `client_secret_basic` with at least `openid profile email` for the upstream provider. The reviewed delivery installs the child’s `NATHAN_PROVIDER_NATHAN` upstream configuration, including verified-email trust. Review that trust explicitly. Different owners, unreviewed child issuers and automatic child registration are excluded. Ordinary app delivery installs `NATHAN_ISSUER`, `NATHAN_CLIENT_ID` and `NATHAN_CLIENT_SECRET`.

The local `forgejo` remote on git.forgegraf.com and the live ForgeGraph repository for the exact app slug must match the reviewed owner/repo. Use an empty destination for these key names. Development targets use the shared development stage. The helper checks the enrolled agent and approved recipient before and after one-time pickup, verifies the sealed envelope, then checks the destination metadata around each write. ForgeGraph lacks atomic create-only writes. Serialize writers to this stage. On interruption, rerun the identical delivery command with the same private directory. Confirmed versions are skipped. Reconcile a lost acknowledgement, stale lock or version conflict from the private release records before taking further action. No caller can replace the key, issuer or destination during resume.

### Private release service contract

Bind the trusted delivery and release controller over a private service binding. These addresses must never be caller-selectable. Both endpoints use JSON POST, no redirects and no credentials in payloads.

- `https://onboarding.internal/v1/readiness` receives the pinned target fields plus `planId`, `planDigest`, `registrationDigest`, `clientId`, `handoffId`, `agentId`, `generation` and a fresh `nonce`. Verify the exact destination, secret versions, issuer ownership, release digest, approval, deployment and health against independent records. A successful pickup alone proves none of these. Return HTTP 200 with only `{"status":"pending"}` while awaiting evidence. For positive replies echo every input field exactly and include `observedAt` in epoch milliseconds within the last 30 seconds, `delivered:true`, `authorized:true` and a unique `deliveryId`.
- To request dispatch add `status:"deployable"`, `readyToDeploy:true` and a unique `authorizationId`. Nathan checks authority again and records a single reservation. It sends that authorization and the original input plus `expiresAt` to `https://onboarding.internal/v1/deploy` with the registration digest as `Idempotency-Key`. The controller must atomically recheck current release authority, expiry and target, deduplicate the request and return 202 on acceptance. A lost reply permits readback only. Do not repeat a possibly committed deployment.
- After deployment, return `status:"ready"`, `deployed:true`, `healthy:true` and the exact `deploymentId` together with the common positive fields. Prior independent deployment of this exact authorized release can satisfy this readback. Explicit refusal, target mismatch, stale evidence, failed gates or revocation prevent activation. The agent cannot supply evidence or an endpoint.
- With [OPEN-7](https://git.forgegraf.com/gmackie/mono/pulls/225), Nathan stages the registration digest under the original short-lived claim. A fresh activation claim binds that registration and the readiness digest. It expires within 30 seconds and never extends the original 15-minute plan. Nathan commits the activation, change feed, audits and receipts together and observes the new claim. Until OpenApproval confirms that receipt, status stays at `awaiting_readiness` even if the activation has committed. Resume reconciles only the existing claim and receipt in that case. A readback can finish after expiry without extending any write permission. Critical plans always require OpenApproval. Test against its companion checkout with `NATHAN_TEST_OPENAPPROVAL_ROOT=/absolute/path/to/products/openapproval node --test tests/agent-staged-permits.test.mjs`.

Keep the original file unchanged for submission retries. Nathan reserves the request and its original deadline before contacting OpenApproval. A lost response cannot extend the approved window. The same request ID returns the existing plan without a new approval link. Changed input requires fresh review. A handoff expires after ten minutes and a plan after 15 minutes. If setup is interrupted before staging, check for partial receipts and a reconciliation audit when the plan expires. Status and resume record the same expiry once. Even without a receipt, check for a reserved registration or a disabled client before retrying. Resume cannot replace an expired plan, replay a permit or recover an ambiguously claimed release by writing twice. For a stopped, expired or uncertain operation, inspect the plan receipts, audit, actual client state and release records. Reconcile partial changes before any new registration.

## Authorization and recovery

- New applications, sign-in clients, machine and directory clients, and MCP resources start disabled. Registering an app or sign-in client and changing app enablement are low risk. Client lifecycle, service credentials, MCP resources and ordinary user role changes are high risk. Privileged role grants require a critical OpenApproval gate. All Nathan votes, including denials, require fresh passkey user verification.
- Stable enrollment pins the issuer and the current registry generation before review. Nathan records the passkey evidence and decision reference before calling Stable. A lost response is resolved by reading back the exact binding, reference and next generation. A mismatch blocks token issuance and use. If dispatch is interrupted, suspend the agent locally, check the audit and registry, then request a fresh enrollment. Never replay the earlier activation.
- A first critical vote shortens the remaining review window to at most 180 seconds. The second reviewer must finish before that deadline. The original signed plan expiry remains unchanged.
- An active direct app owner can decide eligible single-app requests on mobile. New client registration, global changes, mixed-app plans, privileged changes and owner-role changes require administrator authority. The browser approval surface is administrator-only. Decisions bind the actor, session, channel, exact digest, choice and issue time. No signed decision refreshes the general admin write window.
- Enrollment accepts `--initial-grant <file.json>` with for example `{"kind":"expiring","ttlDays":7,"permissions":[{"resource":"app:commons-ai","action":"app.enable"}]}`. Use 1–10 explicit resource/action pairs and a 1–30 day lifetime. The approver sees the exact scope and duration. A requested grant blocks token issuance until Steward acknowledges it. Session and open-ended grants use Steward's separate lifecycle. Only single ordinary app or client enable/disable operations qualify for automatic execution. A failed second check stops the operation.
- A mismatched fingerprint voids a pending plan. Changes to the app admission policy, claim profile or generated client binding stop onboarding before activation. An execution stops on the first failure or lost authority. Completed steps retain their receipts. Reconcile any interrupted `running` plan with the audit and actual target before requesting remaining changes. Never replay a permit. Investigate `reconciliation_required` and `permit_reconciliation_required` audit events before restoring authority.
- Use `POST /agents/mobile/suspend` with one `agentId` or `host`, or the authenticated administrator page `/agents`. Suspension immediately revokes local tokens and pending requests, then propagates to linked services. A live eligible administrator can suspend without another passkey tap. Restore with the same key and host, the original owner and a fresh enrollment decision. Old grants and tokens cannot cross generations.
- Keep `NATHAN_MCP_REQUIRE_AGENT_PLANS` off until the [registered-client management prerequisite](mcp.md#optional-migration-from-session-based-writes) is met. Enabling the switch rejects bearer-session administrator writes and retires the first-party callback with HTTP 410. Keep that response for one release before route removal. The browser emergency path requires a signed reason for approval and records a follow-up review for another administrator. Keep recovery authenticators available. The switch never enables a write by itself.

## Wire format

All proofs are compact JWS with `alg: ES256`, an `iat` within 60 seconds, and a single-use `jti` (16 to 128 URL-safe characters).

| Proof | `typ` | Header | Payload |
| --- | --- | --- | --- |
| Enrollment (`POST /agents/enroll` `{proof}`) | `nathan-agent-enroll+jwt` | `jwk`: the public P-256 key (no `d`) | `aud: <origin>/agents/enroll`, `name`, `host` (agent-supplied labels), optional `initialGrant` |
| Client assertion (`POST /agents/token` `{assertion}`) | `nathan-agent-token+jwt` | — | `iss` = `sub` = agent ID, `aud: <origin>/agents/token`, optional `resource`, `exp` at most 60 s after `iat` |
| DPoP (header `DPoP`, with `Authorization: DPoP <token>`) | `dpop+jwt` | `jwk`: the enrolled key | `htm`, `htu` (origin and path, no query), `ath` (base64url SHA-256 of the token) |

Requests from a browser (`Origin` header) are refused. Enrollment is limited to 10 requests per minute per IP and 50 pending agents. Each agent is limited to 60 requests per minute and 5 pending plans.

## Local Steward contract test

With the companion Steward checkout available, run `NATHAN_TEST_STEWARD_ROOT=/absolute/path/to/products/steward node --test tests/agents.test.mjs` from this package after generating the UI. The optional test uses two in-memory databases and disposable signing keys. It exercises enrollment, both checks on a covered write and the suspension fence. No configured issuer or service is contacted.
