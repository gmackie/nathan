# Kanbanger beta identity

The Nathan child serves `https://kanbanger-id-beta.gmac.io/api/auth`. Its Worker and D1 database are both named `nathan-kanbanger-beta-auth`. The Kanbanger application has a separate Worker and database.

## Deployment

Run Wrangler from the repository root with `--config deploy/kanbanger-beta/wrangler.auth.jsonc`. The configuration leaves custom-domain management separate. On a fresh installation, verify the exact D1 ID, apply its migrations and reserve the local owner with Nathan's `admin init`. Install independent `BETTER_AUTH_SECRET`, `NATHAN_CONFIG_KEY`, and the owner allowlist `NATHAN_ADMIN_EMAILS` as Worker secrets. For upgrades, preserve the installed values.

Verify the D1 and secret bindings and that workers.dev and preview URLs are disabled. Attach only the exact issuer hostname after checking Cloudflare's DNS and Worker domain inventory. Verify `/healthz`, the issuer and `jwks_uri` in `/api/auth/.well-known/openid-configuration`, and anonymous denial at `/studio` and `/studio/api/v1/fleet/child/consents`.

## Local owner sign-in

For GitHub, create a dedicated OAuth App with homepage `https://kanbanger-id-beta.gmac.io` and callback `https://kanbanger-id-beta.gmac.io/api/auth/callback/github`. The owner's verified **primary** GitHub email must match the reservation. Alternatively, a Google Web application with callback `https://kanbanger-id-beta.gmac.io/api/auth/callback/google` can verify the reserved Google address.

Install the chosen provider's client ID and secret through masked terminal prompts. For GitHub, run these separately from the repository root. Use `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` for Google.

```sh
./node_modules/.bin/wrangler secret put GITHUB_CLIENT_ID --config deploy/kanbanger-beta/wrangler.auth.jsonc
./node_modules/.bin/wrangler secret put GITHUB_CLIENT_SECRET --config deploy/kanbanger-beta/wrangler.auth.jsonc
```

The owner signs in at `/sign-in`. After the provider verifies the address, the operator runs `node scripts/nathan.mjs admin promote --apply <child-config.json>` with the child deployment manifest and Cloudflare D1 authorization. The owner then enrolls a passkey or TOTP at `/security` and completes recent verification for Studio.

## Fleet pairing

The configured parent is `https://id.gmac.io/api/auth`. After the parent's Access-protected enrollment service is deployed, bind `NATHAN_FLEET_PARENT_SERVICE` to its `NathanFleetEnrollment` entrypoint with `props.childIssuer` set to `https://kanbanger-id-beta.gmac.io/api/auth`. Generate an invitation for this issuer from parent Studio. The local owner reviews the fingerprint and requested capabilities in child Studio and personally selects which to allow. Child consent records a receipt awaiting parent acknowledgment.
