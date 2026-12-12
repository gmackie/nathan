# Mount Nathan in a Cloudflare Worker

Use this mode when an application owns its users, sessions, passkeys, and Kumo Identity Studio. Better Auth runs inside the application's Worker. Each installation has its own HTTPS origin, identity D1, administrator, and secrets. For several applications sharing one account directory and sign-in session, deploy one standalone Nathan issuer and register each application as an OIDC client. [Standalone OIDC guide](https://git.forgegraf.com/gmackie/nathan/src/branch/main/docs/oidc.md)

## Install the Worker package

From the Nathan checkout on Node 22, run `npm ci` and `npm run pack:worker`. Copy `dist/nathan-worker-0.1.0.tgz` to your application's `vendor/` directory, then run this in the application repository.

```sh
npm install ./vendor/nathan-worker-0.1.0.tgz
npm install --save-dev wrangler typescript @cloudflare/workers-types
```

The tarball contains the Worker runtime, the Kumo assets, TypeScript declarations, identity migrations, and the owner bootstrap command. Pin the Nathan revision, tarball integrity and application lockfile in your build. Build a new archive from the chosen revision for each upgrade.

## Mount the runtime

```ts
import { getAppPrincipal, withNathan, type AuthEnv } from "@nathan/worker";
export { NathanService, NathanVerifier, NathanScimDirectory } from "@nathan/worker";

interface Env extends AuthEnv {
  APPLICATION_ID: string;
}

export default withNathan<Env>({
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === "/me") {
      const user = await getAppPrincipal(request, env, env.APPLICATION_ID);
      const headers = { "Cache-Control": "no-store" };
      if (!user) return new Response("Sign-in and application access required", { status: 403, headers });
      return Response.json(user, { headers });
    }
    if (path === "/") return new Response("Library");
    return new Response("Not found", { status: 404 });
  }
});
```

Supply the application ID from trusted deployment configuration. A principal contains `sub`, `email`, `applicationId`, `roles`, and `permissions`. Nathan checks the host-only session and evaluates current access in D1 on each call. An expired session, a disabled or unknown application, a blocked user, or a request to a different origin returns `null`.

## Configure D1 and the issuer

Create a dedicated database with `npx wrangler d1 create library-identity`. Merge these settings into your app's Wrangler configuration, replacing the database ID, hostname, and administrator email. Bind application data under a separate name if the app also uses D1.

```jsonc
{
  "name": "library",
  "main": "src/worker.ts",
  "compatibility_date": "2026-10-27",
  "compatibility_flags": ["nodejs_compat"],
  "workers_dev": false,
  "preview_urls": false,
  "d1_databases": [{
    "binding": "DB",
    "database_name": "library-identity",
    "database_id": "REPLACE_WITH_D1_UUID",
    "migrations_dir": "node_modules/@nathan/worker/migrations"
  }],
  "durable_objects": { "bindings": [{ "name": "SCIM_DIRECTORY", "class_name": "NathanScimDirectory" }] },
  "migrations": [{ "tag": "nathan-scim-v1", "new_sqlite_classes": ["NathanScimDirectory"] }],
  "triggers": { "crons": ["0 * * * *"] },
  "vars": {
    "APPLICATION_ID": "library",
    "NATHAN_ISSUER": "https://library.example.com",
    "NATHAN_INSTANCE_NAME": "Library",
    "NATHAN_ADMIN_EMAILS": "owner@example.com",
    "NATHAN_SECURITY_PROFILE": "business",
    "NATHAN_BOOTSTRAP_REQUIRED": "true",
    "NATHAN_ADMIN_STEPUP_REQUIRED": "true",
    "NATHAN_INSTALL_ACTIVE": "false",
    "ENABLE_PASSWORD": "false",
    "ENTERPRISE_SSO": "false"
  }
}
```

Keep existing Durable Object migration history when adding the SCIM class. The cron runs Nathan's cleanup and the host's scheduled handler. Choose a cadence that suits both. Use an identity installation and separate secrets per stage. Set `NATHAN_ISSUER` to the exact HTTPS origin without a path or trailing slash. Code on that origin and code with its Worker bindings belong to the same trust boundary.

For a Worker serving a single-page app with Workers Static Assets, set `assets.run_worker_first` to `true` and pass unmatched requests from the app's fetch handler to its assets binding. This gives Nathan the sign-in, callback and Studio routes and lets it resume pending sign-ins at `/` before the app serves its shell. [Cloudflare SPA routing](https://developers.cloudflare.com/workers/static-assets/routing/single-page-application/)

1. Apply the identity schema with `npx wrangler d1 migrations apply library-identity --remote`. Use the matching tarball's migrations before deploying each upgrade.
2. For a new Worker, deploy privately with the inactive configuration above before attaching a public route. Use `npx wrangler secret put` to set `BETTER_AUTH_SECRET` (a fresh high-entropy secret of at least 32 characters) and `NATHAN_CONFIG_KEY` (32 random bytes encoded as base64url). Keep the values in your secret manager.
3. Configure a social provider that returns a verified email for the first owner. For Google, register `https://library.example.com/api/auth/callback/google` as the exact callback and set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` as Worker secrets. A fresh invitation-only installation admits the reserved owner through that verified provider. Once Studio is available, configure invitations, verified email delivery or enterprise connections for the other sign-in methods your app needs. [Provider setup](https://git.forgegraf.com/gmackie/nathan/src/branch/main/docs/providers.md)
4. Create `nathan.config.json` in the app repository for the owner command, using the same **account, database, host, and owner** as Wrangler.

```json
{
  "name": "library", "hostname": "library.example.com",
  "accountId": "REPLACE_WITH_32_HEX_CLOUDFLARE_ACCOUNT_ID",
  "database": { "type": "d1", "name": "library-identity" },
  "securityProfile": "business", "adminEmails": ["owner@example.com"], "applications": []
}
```

5. Supply a D1 Edit token for this account via `CLOUDFLARE_API_TOKEN` in your shell's secret environment. Run `npx nathan-worker-admin init` to see the target, then `npx nathan-worker-admin init --apply`. This reserves the first allowlisted owner email and audits the reservation. Repeating the same reservation is safe. New users are invitation-only by default.
6. Set `NATHAN_INSTALL_ACTIVE` to `"true"`, attach your exact application domain, and deploy the app Worker. Sign in at `/sign-in` as the reserved owner through the configured provider. Run `npx nathan-worker-admin promote --apply`, enroll a passkey and TOTP at `/security`, complete initial setup, and sign in with the passkey. Open `/studio`. Owner promotion checks the verified identity and records the change in the same database operation.
7. In Studio, register the protected application with the ID from `APPLICATION_ID`, configure role grants or the desired access mode, and explicitly enable it. Sign in and open `/me` to verify the application sees the expected principal.

## HTTP routes and service-binding RPC

Nathan handles `/api/auth`, `/sign-in` (including hosted email sign-in when enabled), `/consent`, `/security`, `/studio`, `/saml/idp`, `/scim/v2`, `/directory`, `/apps/v1/entitlements`, `/apps/v1/tenants`, `/mcp`, `/admin/mcp`, `/mcp-oauth`, `/connections`, client approval links at `/approve/oauth-client/<token>`, its OAuth metadata, and `/__nathan/ui` assets. The app owns its home page, `/healthz`, and business routes. A pending MCP or SAML sign-in can resume at `/`. Nathan health is available at `/__nathan/healthz`. OIDC discovery is at `/api/auth/.well-known/openid-configuration`.

To call Nathan from another Worker in the account, bind the named entrypoint on the Worker that owns the identity installation.

```jsonc
"services": [{ "binding": "IDENTITY", "service": "library", "entrypoint": "NathanService" }]
```

```ts
import type { NathanService } from "@nathan/worker";

interface PeerEnv {
  IDENTITY: Service<NathanService>;
}

async function discovery(env: PeerEnv) {
  return env.IDENTITY.handle(new Request("https://library.example.com/api/auth/.well-known/openid-configuration"));
}
```

`NathanService.handle(request)` accepts the full HTTP request and returns the original response, including status, redirect location, and cookies. It serves Nathan's protocol and management routes in both deployment modes. Use the canonical HTTPS origin. Forward the original credentials and browser origin for user actions. Studio writes require a verified administrator, the configured passkey assurance, a same-origin JSON request, and the route's normal validation and confirmation. The audit actor is the signed-in administrator. For read-only app authorization, bind `NathanVerifier` with deployment props `{ "applicationId": "library" }` and call `getPrincipal(cookie)`. [Studio API](https://git.forgegraf.com/gmackie/nathan/src/branch/main/docs/studio-api.md)

Bind the full service to trusted peer code that may carry users' credentials. RPC has no edge-verified client IP. Nathan discards IP forwarding headers supplied by a peer, so its calls share the unknown-address rate limit. Public HTTPS requests retain Cloudflare's edge IP attribution.

A separate Nathan Worker can also serve a host application's own origin, with no hostname of its own. Set `NATHAN_ISSUER` to the host's origin, attach no route, and have the host forward Nathan's routes (listed above) to `handle(request)`. Give that binding the props `{ "forwardsClientIp": true }`. Cloudflare's edge sets `CF-Connecting-IP` on the host's origin, so Nathan keeps a valid address from it for rate limits and drops the other forwarding headers. Without the prop, every browser would share one rate-limit bucket. For `GET /`, the host calls `resume(request)` first and returns its response when it isn't null. That finishes a pending MCP or SAML sign-in, as `withNathan` does in a mounted Worker. Nathan's Studio then shares the host's origin, so a script injected into the host's pages runs with an administrator's Studio session. Give the host a strict Content Security Policy.

## Serve the application's MCP at /mcp

Set `NATHAN_MCP_SITE_ENABLED="true"` for a site mounted with `withNathan`. Register the exact issuer URL ending in `/mcp` under the application's ID in Studio. Add the scope mappings for the application's tools and any Nathan member tools, then enable enforcement. Use `/admin/mcp` for administrative tools.

```ts
export default withNathan(app, {
  siteMcp: {
    applicationId: "library",
    scopes: ["library:read", "groups:read"],
    fetch(request, env, ctx, session) {
      return handleLibraryMcp(request, env, ctx, session);
    }
  }
});
```

In the application's MCP router, append `session.memberTools` to its tool list and dispatch those names through `session.callMemberTool(name, arguments)`. Use `session.principal` for the application's authorization checks. The mount checks an application-bound OAuth grant on each request and enforces the catalog before calling the router. The listed member tools depend on the caller's current grant and that catalog.

This integration uses the canonical issuer's origin. Installations with a dedicated Access-only management origin can host their app MCP separately using the [remote Worker SDK](./remote-mcp.md).

## Verify the installation

- From the app origin, verify discovery, successful sign-in, and `/me` with an allowed user. Sign out and verify access is denied. Repeat with an ungranted or disabled app and with a request to an alternate hostname.
- Open Studio with the enrolled owner and fresh step-up. Verify a Studio write creates the expected audit record. Verify a session without recent assurance and a cross-origin write receive a refusal.
- Confirm the host Worker handles its own routes and scheduled events, the D1 migration inventory matches the package, and public preview ingress is disabled. If a peer needs only app access decisions, give it the scoped verifier binding.
