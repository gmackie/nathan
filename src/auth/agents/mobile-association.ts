import type { AuthEnv } from "../env.ts";
import { mobileResource } from "./mobile-client.ts";
import { b64url } from "./proofs.ts";

const APPLE = "/.well-known/apple-app-site-association";
const ANDROID = "/.well-known/assetlinks.json";
const CALLBACK = "/oidc/callback";

// The native app pins these pairs in app.config.ts. Staging credentials must
// never authorize the production issuer, even after a configuration mix-up.
const PACKAGES = new Map([
  ["https://id.gmac.io", "io.gmac.gmacko"],
  ["https://nathan-stg.gmac.io", "io.gmac.gmacko.staging"]
]);

/** Embedded applications keep their own association routes until explicitly opted in. */
export function ownsMobileAssociation(env: AuthEnv, path: string) {
  return (path === APPLE && Boolean(env.NATHAN_GMACKO_IOS_APP_ID)) ||
    (path === ANDROID && Boolean(env.NATHAN_GMACKO_ANDROID_PACKAGE));
}

// Use the same certificate digest as the native WebAuthn verifier. The DAL
// representation is colon-separated hexadecimal, the app origin is base64url.
function certificate(origin?: string) {
  const digest = /^android:apk-key-hash:([A-Za-z0-9_-]{43})$/.exec(origin ?? "")?.[1];

  if (!digest) return null;
  const bytes = Uint8Array.from(atob(digest.replaceAll("-", "+").replaceAll("_", "/") + "="), c => c.charCodeAt(0));

  if (b64url(bytes) !== digest) return null;

  return Array.from(bytes, b => b.toString(16).toUpperCase().padStart(2, "0")).join(":");
}

function statement(env: AuthEnv, url: URL) {
  const app = PACKAGES.get(url.origin);

  if (!app || url.origin !== env.NATHAN_ISSUER || !mobileResource(env) ||
      env.NATHAN_GMACKO_REDIRECT_URI !== url.origin + CALLBACK) return null;

  if (url.pathname === APPLE) {
    const id = env.NATHAN_GMACKO_IOS_APP_ID;

    if (!id || !/^[A-Z0-9]{10}\./.test(id) || id.slice(11) !== app) return null;

    return { applinks: { details: [{ appIDs: [id], components: [{ "/": CALLBACK }] }] }, webcredentials: { apps: [id] } };
  }

  const fingerprint = certificate(env.NATHAN_GMACKO_ANDROID_ORIGIN);

  if (url.pathname !== ANDROID || app !== env.NATHAN_GMACKO_ANDROID_PACKAGE || !fingerprint) return null;

  return [{
    relation: ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"],
    target: { namespace: "android_app", package_name: app, sha256_cert_fingerprints: [fingerprint] }
  }];
}

export function mobileAssociation(request: Request, env: AuthEnv) {
  const document = statement(env, new URL(request.url));

  if (!document) return new Response(null, { status: 404, headers: { "Cache-Control": "no-store" } });

  if (request.method !== "GET" && request.method !== "HEAD")
    return new Response(null, { status: 405, headers: { Allow: "GET, HEAD", "Cache-Control": "no-store" } });

  return new Response(request.method === "HEAD" ? null : JSON.stringify(document), { headers: {
    "Content-Type": "application/json", "Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"
  } });
}
