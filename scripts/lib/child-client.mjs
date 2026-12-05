/**
 * NATH-23: the exact redirect URI an app registers on its child for "Sign in with gmacko".
 * Better Auth's genericOAuth moved its callback in 1.7 ("generic OAuth rewrite"):
 *   1.5.x / 1.6.x  <auth base>/oauth2/callback/nathan
 *   1.7.x          <auth base>/callback/nathan
 * Register exactly one, for the Better Auth line the app runs. Never a wildcard.
 */
import { zoneForHostname } from "./cloudflare.mjs";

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

/**
 * The issuer `child deliver` may store as NATHAN_ISSUER: the child's exact https://<host>/api/auth.
 * New children live at id.<app host>. A child provisioned before the kit at another host is
 * accepted only when --legacy-host names that exact hostname.
 */
export function deliveryIssuer(issuer, legacyHost) {
  const url = URL.parse(issuer ?? "");
  if (!url || url.protocol !== "https:" || url.port || issuer !== url.origin + "/api/auth")
    throw Error("--issuer must be the child's exact https://<host>/api/auth issuer");
  if (legacyHost === undefined) {
    if (!url.hostname.startsWith("id."))
      throw Error("--issuer must be an id.<app host> child. For a child provisioned at another host before the kit, add --legacy-host <that hostname>");
    return { issuer, hostname: url.hostname, legacy: false };
  }
  if (legacyHost !== url.hostname) throw Error("--legacy-host must equal the issuer's hostname " + url.hostname);
  if (url.hostname.startsWith("id.")) throw Error("--legacy-host is only for children outside id.<app host>; drop it");
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(legacyHost) || /(?:^|\.)(?:localhost|local|internal|workers\.dev|pages\.dev)$/.test(legacyHost))
    throw Error("--legacy-host must be a public DNS hostname");
  return { issuer, hostname: url.hostname, legacy: true };
}

/**
 * The hostname must be a Worker Custom Domain of exactly one Worker in this Cloudflare account,
 * answered by its own DNS record (never a wildcard), and, when the child's manifest is known,
 * that Worker must be the manifest's. Returns the Worker that serves it.
 */
export async function checkChildHost(api, hostname, { workerName } = {}) {
  const zones = await api.zones();
  const zone = zoneForHostname((Array.isArray(zones) ? zones : []).filter(z => z.status === "active"), hostname);
  if (!zone) throw Error("No active Cloudflare zone in this account contains " + hostname);
  const attached = (await api.workerDomains()).filter(d => d.hostname === hostname);
  if (attached.length !== 1) throw Error(hostname + " is not attached to exactly one Worker as a Custom Domain in this account");
  if (workerName !== undefined && attached[0].service !== workerName)
    throw Error(hostname + " is attached to Worker " + attached[0].service + ", not the child's " + workerName);
  const own = await api.dnsRecords(zone.id, hostname);
  if (!Array.isArray(own) || !own.some(r => r.name === hostname))
    throw Error(hostname + " has no DNS record of its own, so a wildcard could answer for it. Refusing.");
  return { zone: zone.name, worker: attached[0].service };
}

/** The committed kit manifest (deploy/children/<app>-<stage>/child.json) whose issuer is exactly this one. */
export async function manifestForIssuer(issuer, fs) {
  const dirs = await fs.readdir("deploy/children").catch(error => { if (error.code === "ENOENT") return []; throw error; });
  const found = [];
  for (const dir of dirs) {
    let text;
    try { text = await fs.readFile("deploy/children/" + dir + "/child.json", "utf8"); }
    catch (error) { if (error.code === "ENOENT" || error.code === "ENOTDIR") continue; throw error; }
    const manifest = JSON.parse(text);
    if (manifest.issuer === issuer) found.push(manifest);
  }
  if (found.length !== 1)
    throw Error(found.length ? "More than one manifest in deploy/children records " + issuer
      : "No manifest in deploy/children records " + issuer + ". Run child deliver from the Nathan repository root after provisioning the child.");
  const manifest = found[0];
  if (!/^nathan-[a-z0-9-]+-auth$/.test(manifest.workerName ?? "") || !/^[a-f0-9]{32}$/.test(manifest.accountId ?? ""))
    throw Error("The manifest for " + issuer + " has no valid workerName or accountId");
  return manifest;
}

/** The app compares NATHAN_ISSUER with the child's discovery issuer exactly: check it before storing. */
export async function checkDiscoveryIssuer(issuer, fetchImpl = fetch) {
  const discovery = await fetchImpl(issuer + "/.well-known/openid-configuration", { redirect: "manual", signal: AbortSignal.timeout(8000) })
    .then(r => (r.ok ? r.json() : null)).catch(() => null);
  if (discovery?.issuer !== issuer) throw Error("The child's discovery issuer is " + (discovery?.issuer ?? "unreachable") + ", not " + issuer);
}
