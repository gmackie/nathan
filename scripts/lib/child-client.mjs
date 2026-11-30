/**
 * NATH-23: the exact redirect URI an app registers on its child for "Sign in with gmacko".
 * Better Auth's genericOAuth moved its callback in 1.7 ("generic OAuth rewrite"):
 *   1.5.x / 1.6.x  <auth base>/oauth2/callback/nathan
 *   1.7.x          <auth base>/callback/nathan
 * Register exactly one, for the Better Auth line the app runs. Never a wildcard.
 */
export const GMACKO_PROVIDER_ID = "nathan";

export function gmackoRedirectUri({ appUrl, authPath = "/api/auth", betterAuth } = {}) {
  const url = URL.parse(appUrl ?? "");
  if (!url || url.protocol !== "https:" || appUrl.replace(/\/$/, "") !== url.origin || url.hostname.startsWith("id."))
    throw Error("--app-url must be the app's own https origin (not its id. child), for example https://fab.forgegraf.com");
  if (!/^(?:\/[a-z0-9][a-z0-9-]*)+$/.test(authPath)) throw Error("--auth-path must be a plain path such as /api/auth");
  const line = /^1\.(5|6)(?:\.|$)/.test(betterAuth ?? "") ? "legacy" : /^1\.7(?:\.|$)/.test(betterAuth ?? "") ? "modern" : null;
  if (!line) throw Error("--better-auth must name the app's Better Auth line: 1.5, 1.6 or 1.7");
  return url.origin + authPath + (line === "legacy" ? "/oauth2/callback/" : "/callback/") + GMACKO_PROVIDER_ID;
}
