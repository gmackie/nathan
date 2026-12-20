/**
 * NATH-23: repeatable provisioning of an owned Nathan child for one app and stage.
 *
 * A child is a separate Worker and D1 database named nathan-<app>-<stage>-auth, serving the
 * issuer https://id.<app host>/api/auth on one exact Workers Custom Domain. The steps follow the
 * NATH-55 Kanbanger beta drill: private deploy first (no routes, workers.dev and previews off),
 * migrations, bootstrap owner reservation, secrets, then the exact hostname, then live checks and
 * the parent's fleet registry.
 *
 * Nothing unrelated is ever overwritten (AGENTS.md). Every run re-reads the account inventory
 * and refuses when the Worker, the D1 database, the hostname's DNS, its Custom Domain or a zone
 * route belongs to something it cannot prove is this child.
 */
import { randomBytes } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { initializeBootstrapOwner } from "./admin-wizard.mjs";
import { ENROLLMENT_CODE_SECONDS } from "../../src/shared/enrollment-code.mjs";
import { zoneForHostname } from "./cloudflare.mjs";

export const DEFAULT_PARENT_ISSUER = "https://id.gmac.io/api/auth";
export const CHILD_SECRETS = ["BETTER_AUTH_SECRET", "NATHAN_CONFIG_KEY", "NATHAN_ADMIN_EMAILS"];
const APP = /^[a-z][a-z0-9-]{0,30}$/;
const STAGE = /^[a-z][a-z0-9]{0,15}$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const EMAIL = /^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/;
const INTERNAL = /(?:^|\.)(?:localhost|local|internal|intranet|lan|home\.arpa|workers\.dev|pages\.dev)$/;

function hostnameValid(host) {
  return typeof host === "string" && host.length <= 253 && host === host.toLowerCase() &&
    host.split(".").length >= 3 && host.split(".").every(label => LABEL.test(label)) && !INTERNAL.test(host);
}

function exactIssuer(value, label) {
  const url = URL.parse(value ?? "");
  if (!url || url.protocol !== "https:" || value !== url.origin + "/api/auth" || !hostnameValid(url.hostname))
    throw Error(label + " must be an exact public https://<host>/api/auth issuer");
  return value;
}

/** Validates the operator's inputs and derives every resource name. Pure; touches nothing. */
export function childPlan({ app, stage, hostname, parentIssuer = DEFAULT_PARENT_ISSUER, accountId, instanceName } = {}) {
  if (!APP.test(app ?? "")) throw Error("--app must be a lowercase slug (letters, digits, hyphens; at most 31 characters)");
  if (!STAGE.test(stage ?? "")) throw Error("--stage must be a lowercase word such as production, staging or beta");
  if (!hostnameValid(hostname)) throw Error("--hostname must be an exact lowercase public DNS name with at least three labels");
  if (!hostname.startsWith("id.")) throw Error("A child's hostname is id.<app host>, for example id.fab.forgegraf.com");
  if (accountId !== undefined && !/^[a-f0-9]{32}$/.test(accountId)) throw Error("--account must be a 32-character Cloudflare account ID");
  parentIssuer = exactIssuer(parentIssuer, "--parent-issuer");
  const origin = "https://" + hostname;
  const issuer = origin + "/api/auth";
  if (issuer === parentIssuer) throw Error("The child hostname is the parent's own hostname");
  const name = "nathan-" + app + "-" + stage + "-auth";
  if (name.length > 63) throw Error("The derived Worker name " + name + " is longer than 63 characters");
  const label = typeof instanceName === "string" && instanceName.trim() ? instanceName.trim().slice(0, 80)
    : app.replace(/(^|-)([a-z])/g, (_, dash, letter) => (dash ? " " : "") + letter.toUpperCase()) + (stage === "production" ? "" : " " + stage);
  return {
    app, stage, hostname, origin, issuer, appHost: hostname.slice(3), parentIssuer,
    parentHostname: new URL(parentIssuer).hostname, accountId, instanceName: label,
    workerName: name, databaseName: name, dir: "deploy/children/" + app + "-" + stage
  };
}

export const manifestPath = plan => plan.dir + "/child.json";
export const configPath = plan => plan.dir + "/wrangler.auth.jsonc";

/** The child's Wrangler configuration, modelled on deploy/kanbanger-beta (NATH-55). */
export function renderWranglerConfig(plan, { databaseId, parentWorker, fleetOwnerSetup, enableMcpWrites } = {}) {
  if (!/^[a-f0-9-]{36}$/.test(databaseId ?? "")) throw Error("A verified D1 database UUID is required");
  if (!/^[a-f0-9]{32}$/.test(plan.accountId ?? "")) throw Error("accountId is required");
  const config = {
    $schema: "../../../node_modules/wrangler/config-schema.json",
    account_id: plan.accountId,
    name: plan.workerName,
    main: "../../../src/auth/worker.ts",
    // Wrangler runs the build from the process directory: run the kit from the repository root.
    build: { command: "node scripts/build-ui.mjs" },
    compatibility_date: "2026-10-27",
    compatibility_flags: ["nodejs_compat"],
    workers_dev: false,
    preview_urls: false,
    // The exact hostname is attached by the provisioning CLI after the private checks, never here.
    routes: [],
    observability: { enabled: true },
    d1_databases: [{ binding: "DB", database_name: plan.databaseName, database_id: databaseId, migrations_dir: "../../../migrations" }],
    vars: {
      NATHAN_ISSUER: plan.origin,
      NATHAN_FLEET_PARENT_ISSUER: plan.parentIssuer,
      NATHAN_INSTANCE_NAME: plan.instanceName,
      NATHAN_INSTALL_ACTIVE: "true",
      NATHAN_BOOTSTRAP_REQUIRED: "true",
      NATHAN_SECURITY_PROFILE: "standard",
      NATHAN_ADMIN_STEPUP_REQUIRED: "true",
      NATHAN_ADMIN_STEPUP_METHOD: "passkey-or-totp",
      NATHAN_MCP_WRITE_ENABLED: enableMcpWrites === true ? "true" : "false",
      ...(fleetOwnerSetup === true ? { NATHAN_FLEET_OWNER_SETUP: "true" } : {}),
      ENABLE_PASSWORD: "false",
      ENABLE_EMAIL_OTP: "false",
      ENTERPRISE_SSO: "false"
    },
    triggers: { crons: ["17 5 * * *"] },
    durable_objects: { bindings: [{ name: "SCIM_DIRECTORY", class_name: "NathanScimDirectory" }] },
    migrations: [{ tag: "nathan-scim-v1", new_sqlite_classes: ["NathanScimDirectory"] }]
  };
  if (parentWorker) {
    if (!/^[a-z0-9-]{1,63}$/.test(parentWorker)) throw Error("Invalid parent Worker name");
    config.services = [{ binding: "NATHAN_FLEET_PARENT_SERVICE", service: parentWorker, entrypoint: "NathanFleetEnrollment",
      props: { childIssuer: plan.issuer } }];
  }
  return config;
}

export function renderConfigFile(plan, options) {
  return "// " + plan.instanceName + " Nathan child (NATH-23 kit). Generated by `node scripts/nathan.mjs child provision`.\n" +
    "// The exact hostname " + plan.hostname + " is attached by the kit after the private checks; keep routes empty.\n" +
    JSON.stringify(renderWranglerConfig(plan, options), null, 2) + "\n";
}

export function hostMatchesPattern(pattern, hostname) {
  const host = String(pattern ?? "").replace(/^[a-z]+:\/\//i, "").split("/")[0];
  if (!host) return false;
  const glob = new RegExp("^" + host.split("*").map(part => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$");
  return glob.test(hostname);
}

function bindingsOf(settings) {
  return Array.isArray(settings?.bindings) ? settings.bindings : [];
}

/** True only for the Worker this kit deployed: it serves this issuer from this D1 database. */
export function workerIsThisChild(settings, plan, databaseId) {
  const bindings = bindingsOf(settings);
  const issuer = bindings.find(b => b.name === "NATHAN_ISSUER" && b.type === "plain_text");
  const db = bindings.find(b => b.name === "DB" && b.type === "d1");
  return issuer?.text === plan.origin && typeof databaseId === "string" && (db?.id === databaseId || db?.database_id === databaseId);
}

/**
 * Pure decision over a read-only inventory snapshot. Returns the refusals plus what already
 * exists, so a re-run resumes instead of duplicating.
 */
export function assessInventory(plan, inventory) {
  const conflicts = [];
  const zone = zoneForHostname((inventory.zones ?? []).filter(z => z.status === "active"), plan.hostname);
  if (!zone) conflicts.push("No active Cloudflare zone in this account contains " + plan.hostname);
  const manifestDb = inventory.manifest?.databaseId;
  const database = inventory.database ?? null;
  const databaseId = database ? database.uuid ?? database.id : null;
  const workerExists = (inventory.workers ?? []).some(w => w.id === plan.workerName);
  const workerOwned = workerExists && workerIsThisChild(inventory.workerSettings, plan, databaseId ?? manifestDb);
  let databaseState = "absent";
  if (database) {
    if ((manifestDb && manifestDb === databaseId) || workerOwned) databaseState = "ours";
    else conflicts.push("D1 database " + plan.databaseName + " exists but is not recorded in " + manifestPath(plan) +
      " or bound by this child's Worker. Refusing to reuse it.");
  } else if (manifestDb) conflicts.push("The manifest records D1 " + manifestDb + " but no database named " + plan.databaseName +
    " exists. Investigate before re-creating it.");
  if (workerExists && !workerOwned)
    conflicts.push("Worker " + plan.workerName + " exists but does not serve " + plan.origin + " from this child's database. Refusing to overwrite it.");
  const domains = inventory.domains ?? [];
  const atHost = domains.filter(d => d.hostname === plan.hostname);
  const foreignDomain = atHost.find(d => d.service !== plan.workerName);
  if (foreignDomain) conflicts.push(plan.hostname + " is attached to Worker " + foreignDomain.service + ". Refusing to move it.");
  const otherHosts = domains.filter(d => d.service === plan.workerName && d.hostname !== plan.hostname).map(d => d.hostname);
  if (otherHosts.length) conflicts.push("Worker " + plan.workerName + " also serves " + otherHosts.join(", ") + ". A child serves exactly one hostname.");
  const attached = atHost.some(d => d.service === plan.workerName);
  if (!attached && (inventory.dns ?? []).length)
    conflicts.push(plan.hostname + " already has DNS records (" + inventory.dns.map(r => r.type).join(", ") + "). Refusing to replace them.");
  // A wildcard that answers for the hostname today serves something: attaching would take that traffic.
  if (!attached && (inventory.wildcards ?? []).length)
    conflicts.push(plan.hostname + " is answered today by wildcard " + [...new Set(inventory.wildcards.map(r => r.name))].join(", ") +
      ". Refusing to shadow it; give the child an explicit record decision first.");
  for (const route of inventory.routes ?? []) {
    if (route.script !== plan.workerName && hostMatchesPattern(route.pattern, plan.hostname))
      conflicts.push("Zone route " + route.pattern + " (" + (route.script || "no Worker") + ") matches " + plan.hostname + ". Remove or narrow it first.");
  }
  return { zone, conflicts, workerExists, workerOwned, databaseState, databaseId, attached };
}

/** Reads everything assessInventory needs. Read-only. */
export async function readInventory(api, plan, manifest) {
  const [zones, workers, database, domains] = await Promise.all([
    api.zones(), api.workers(), api.databaseNamed(plan.databaseName), api.workerDomains()
  ]);
  if (!Array.isArray(zones) || !Array.isArray(workers)) throw Error("Cloudflare inventory unavailable");
  const zone = zoneForHostname(zones.filter(z => z.status === "active"), plan.hostname);
  const [dns, routes] = zone ? await Promise.all([api.dnsRecords(zone.id, plan.hostname), api.zoneWorkerRoutes(zone.id)]) : [[], []];
  const wildcards = zone ? await coveringWildcards(api, zone, plan.hostname) : [];
  const workerSettings = workers.some(w => w.id === plan.workerName) ? await api.workerSettings(plan.workerName) : null;
  return { zones, workers, database, domains, dns: Array.isArray(dns) ? dns : [], routes, wildcards, workerSettings, manifest };
}

/**
 * Wildcard records that DNS would use to answer for `hostname` (RFC 4592 closest encloser):
 * walk up from the parent, checking *.<ancestor>, and stop at the first ancestor that has
 * records of its own, or at the zone apex.
 */
export async function coveringWildcards(api, zone, hostname) {
  const found = [];
  let ancestor = hostname.slice(hostname.indexOf(".") + 1);
  for (;;) {
    const wild = await api.dnsRecords(zone.id, "*." + ancestor);
    if (Array.isArray(wild)) found.push(...wild.filter(r => r.name === "*." + ancestor));
    if (ancestor === zone.name || !ancestor.endsWith("." + zone.name)) return found;
    const own = await api.dnsRecords(zone.id, ancestor);
    if (Array.isArray(own) && own.length) return found;
    ancestor = ancestor.slice(ancestor.indexOf(".") + 1);
  }
}

/**
 * What `child promote` shows before binding the reserved owner, and what it demands.
 * The parent (provider `nathan`, "Sign in with gmacko") vouches for an account as soon as it is
 * linked to it, whatever else is linked: implicit linking attaches it to a user who first signed
 * in with Google or a password. A compromised parent can sign in as the pending owner, replace the
 * owner's passkey or authenticator app with its own and sign out again (NATH-51 review B1). So no
 * factor survives promotion: the batch deletes every passkey and authenticator app and issues a
 * one-time enrollment code that only the operator sees. The listing below is for the operator to
 * spot an intrusion before they continue. For any account linked to `nathan` the operator types
 * PROMOTE <email>. `sessionOrigins` is true when the child records parent sessions (migration 0039).
 */
export function promotionReview({ email, accounts = [], passkeys = [], totp = [], sessions = [], sessionOrigins = false }) {
  const text = value => (value === null || value === undefined || value === "" ? "?" : String(value).replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 120));
  const methods = [...new Set(accounts.map(a => a.providerId))].sort();
  const parentVouched = methods.includes("nathan");
  const lines = [
    "Account " + email,
    "  Sign-in methods (" + accounts.length + "):",
    ...accounts.map(a => "    " + text(a.providerId) + "  linked " + text(a.createdAt)),
    "  Passkeys (" + passkeys.length + "; promotion deletes them all):",
    ...passkeys.map(k => "    " + text(k.name) + "  created " + text(k.createdAt) + "  aaguid " + text(k.aaguid) + "  " + text(k.deviceType) +
      "  " + (k.backedUp ? "backed up" : "not backed up")),
    "  Authenticator apps, verified (" + totp.length + "; promotion deletes them and their backup codes):",
    ...totp.map(t => "    TOTP " + text(t.id).slice(0, 8) + "…  creation time not recorded"),
    // NATH-51 (migration 0039) records the sessions its upstream callback created; older children cannot tell.
    "  Active sessions (" + sessions.length + "; promotion signs out all of them" +
      (sessionOrigins ? "" : "; this child does not record which sign-in method created a session") + "):",
    ...sessions.map(x => "    created " + text(x.createdAt) + "  expires " + text(x.expiresAt) + "  ip " + text(x.ipAddress) + "  " + text(x.userAgent) +
      (sessionOrigins && x.upstream ? "  PARENT SESSION (Sign in with Nathan)" : "") +
      (x.impersonatedBy ? "  impersonated by " + text(x.impersonatedBy) : ""))
  ];
  if (!methods.length) return { lines, refuse: "No linked sign-in method for " + email + "." };
  return { lines, parentVouched, typed: parentVouched ? "PROMOTE " + email : null };
}

/**
 * The owner promotion batch: every session, token, passkey, authenticator app (with its backup
 * codes) and admin assurance row of the user is removed; the 0030 trigger binds the owner and
 * audits the grant; everything is removed again (so nothing created during the batch survives);
 * then a one-time enrollment code is issued (migration 0040; only its digest is stored, the CLI
 * shows the code once) and the revocation and issuance are audited without the code. The order is
 * safe even if a D1 REST batch were not atomic: a failed claim leaves a signed-out account with no
 * factor, which only the operator's code can give a first factor again.
 */
export function ownerPromotionStatements({ userId, email, seed, codeDigest, now = new Date().toISOString(), uuid = () => crypto.randomUUID(),
  codeSeconds = ENROLLMENT_CODE_SECONDS }) {
  if (!/^[0-9a-f]{64}$/.test(codeDigest ?? "")) throw Error("Owner promotion needs an enrollment code digest");
  const revoke = [
    { sql: 'UPDATE "oauthAccessToken" SET revoked=? WHERE userId=? AND revoked IS NULL', params: [now, userId] },
    { sql: 'UPDATE "oauthRefreshToken" SET revoked=? WHERE userId=? AND revoked IS NULL', params: [now, userId] },
    { sql: 'UPDATE "oauthRefreshToken" SET rotationReplayResponse=NULL, rotationReplayExpiresAt=NULL WHERE userId=? AND rotationReplayExpiresAt IS NOT NULL', params: [userId] },
    { sql: 'DELETE FROM "session" WHERE userId=?', params: [userId] },
    { sql: 'DELETE FROM "passkey" WHERE userId=?', params: [userId] },
    { sql: 'DELETE FROM "twoFactor" WHERE userId=?', params: [userId] },
    { sql: 'UPDATE "user" SET "twoFactorEnabled"=0 WHERE id=?', params: [userId] },
    { sql: "DELETE FROM nathan_admin_assurance WHERE user_id=?", params: [userId] }
  ];
  return [
    ...revoke,
    { sql: "INSERT INTO nathan_operator_owner_claim(user_id, email, seed, audit_id) VALUES (?, ?, ?, ?)", params: [userId, email, seed, uuid()] },
    ...revoke,
    { sql: "INSERT INTO nathan_enrollment_codes(user_id, code_digest, issued_by, created_at, expires_at) VALUES (?, ?, ?, unixepoch(), unixepoch() + ?) " +
        "ON CONFLICT(user_id) DO UPDATE SET code_digest=excluded.code_digest, issued_by=excluded.issued_by, created_at=excluded.created_at, " +
        "expires_at=excluded.expires_at, used_at=NULL, session_id=NULL, failed_attempts=0",
      params: [userId, codeDigest, seed, codeSeconds] },
    { sql: "INSERT INTO nathan_security_audit(id, actor, action, target, outcome) VALUES (?, ?, 'owner_promotion_sessions_revoked', ?, 'succeeded')",
      params: [uuid(), seed, userId] },
    { sql: "INSERT INTO nathan_security_audit(id, actor, action, target, outcome) VALUES (?, ?, 'owner_promotion_factors_cleared', ?, 'succeeded')",
      params: [uuid(), seed, userId] },
    { sql: "INSERT INTO nathan_security_audit(id, actor, action, target, outcome) VALUES (?, ?, 'admin_enrollment_code', ?, 'issued')",
      params: [uuid(), seed, userId] }
  ];
}

export async function loadManifest(plan, fs = { readFile }) {
  let text;
  try { text = await fs.readFile(manifestPath(plan), "utf8"); }
  catch (error) { if (error.code === "ENOENT") return null; throw error; }
  const manifest = JSON.parse(text);
  for (const key of ["app", "stage", "hostname", "issuer", "workerName", "databaseName", "parentIssuer"])
    if (manifest[key] !== plan[key]) throw Error(manifestPath(plan) + " records a different " + key + " (" + manifest[key] + ")");
  if (plan.accountId && manifest.accountId !== plan.accountId) throw Error(manifestPath(plan) + " belongs to another Cloudflare account");
  return manifest;
}

export function manifestFor(plan, databaseId, extra = {}) {
  const { app, stage, hostname, issuer, appHost, parentIssuer, accountId, instanceName, workerName, databaseName } = plan;
  return { kit: "nathan-child/v1", app, stage, hostname, issuer, appHost, parentIssuer, accountId, instanceName, workerName, databaseName,
    databaseId, ...extra };
}

async function writeOwned(fs, path, text) {
  await fs.mkdir(dirname(path), { recursive: true });
  await fs.writeFile(path, text, { mode: 0o644 });
}

/** Live public checks. Throws on the first failure. */
export async function verifyChild(plan, { fetch: fetchImpl = fetch } = {}) {
  const get = path => fetchImpl(plan.origin + path, { redirect: "manual", signal: AbortSignal.timeout(8000) });
  const health = await get("/healthz");
  if (!health.ok) throw Object.assign(Error("GET /healthz returned " + health.status), { transient: true });
  const discovery = await get("/api/auth/.well-known/openid-configuration");
  if (!discovery.ok) throw Error("Discovery returned " + discovery.status);
  const metadata = await discovery.json();
  if (metadata.issuer !== plan.issuer) throw Error("Discovery issuer is " + metadata.issuer + ", expected " + plan.issuer);
  const jwksUrl = URL.parse(metadata.jwks_uri ?? "");
  if (!jwksUrl || jwksUrl.origin !== plan.origin) throw Error("jwks_uri is not on the child's own origin");
  if (!metadata.code_challenge_methods_supported?.includes("S256")) throw Error("Discovery does not advertise PKCE S256");
  const jwks = await (await fetchImpl(jwksUrl.href, { redirect: "manual", signal: AbortSignal.timeout(8000) })).json();
  if (!Array.isArray(jwks.keys) || !jwks.keys.length || jwks.keys.some(k => "d" in k)) throw Error("JWKS must hold only public signing keys");
  const studio = await get("/studio");
  if (studio.status !== 401 && studio.status !== 403) throw Error("Anonymous /studio returned " + studio.status);
  const status = await get("/studio/api/v1/status");
  if (status.status !== 401 && status.status !== 403) throw Error("Anonymous Studio API returned " + status.status);
  return { health: health.status, issuer: metadata.issuer, jwksKeys: jwks.keys.length, anonymousStudio: studio.status, anonymousStudioApi: status.status };
}

/** Waits only for certificate issuance and DNS (network errors, 5xx health); a wrong answer is final. */
async function waitForChild(plan, deps) {
  const deadline = deps.now() + (deps.verifyTimeoutMs ?? 15 * 60_000);
  for (;;) {
    let last;
    try { return await verifyChild(plan, deps); }
    catch (error) {
      if (!(error?.transient || error?.name === "TypeError" || error?.name === "TimeoutError")) throw error;
      last = error;
    }
    if (deps.now() > deadline) throw Error("The child did not become reachable: " + last.message);
    deps.log("Waiting for the certificate and DNS of " + plan.hostname + " (" + last.message + ")");
    await deps.sleep(15_000);
  }
}

const randomSecret = bytes => randomBytes(bytes).toString("base64url");

function refuse(prefix, conflicts) {
  return Error(prefix + ":\n- " + conflicts.join("\n- "));
}

/**
 * Creates or resumes the child. deps: { api, run, log, confirm, ownerEmail, parentWorker, fs, fetch, now, sleep }.
 * Every mutation follows a fresh ownership check.
 */
export async function provisionChild(plan, deps) {
  const fs = deps.fs ?? { readFile, writeFile, mkdir };
  const { api, run, log } = deps;
  const ownerEmail = String(deps.ownerEmail ?? "").trim().toLowerCase();
  if (!EMAIL.test(ownerEmail)) throw Error("The child owner's email is required (--owner-email or the prompt)");
  let manifest = await loadManifest(plan, fs);
  let state = assessInventory(plan, await readInventory(api, plan, manifest));
  if (state.conflicts.length) throw refuse("Refusing to provision " + plan.hostname, state.conflicts);
  if (!(await deps.confirm("Provision " + plan.instanceName + " (" + plan.issuer + ") as Worker and D1 " + plan.workerName +
    " in account " + plan.accountId + "?"))) throw Error("Cancelled");

  // 1. D1, recorded in the manifest before anything else so an interrupted run can prove it is ours.
  let databaseId = state.databaseId;
  if (state.databaseState === "absent") {
    const created = await api.createDatabase(plan.databaseName);
    databaseId = created?.uuid ?? created?.id;
    if (!/^[a-f0-9-]{36}$/.test(databaseId ?? "")) throw Error("Cloudflare did not return a valid D1 database UUID");
    log("Created D1 " + plan.databaseName + " (" + databaseId + ")");
  }
  manifest = manifestFor(plan, databaseId, { zoneId: state.zone.id, ...(deps.parentWorker ? { parentWorker: deps.parentWorker } : {}) });
  await writeOwned(fs, manifestPath(plan), JSON.stringify(manifest, null, 2) + "\n");
  await writeOwned(fs, configPath(plan), renderConfigFile(plan, { databaseId, parentWorker: deps.parentWorker, fleetOwnerSetup: deps.fleetOwnerSetup, enableMcpWrites: deps.enableMcpWrites }));

  // 2. Schema and the owner reservation. Both are idempotent.
  await run("npx", ["wrangler", "d1", "migrations", "apply", plan.databaseName, "--remote", "--config", configPath(plan)]);
  await initializeBootstrapOwner(api, databaseId, plan.accountId, ownerEmail);
  log("Reserved the local owner. They prove the address at their first sign-in.");

  // 3. Private Worker (no routes, workers.dev and previews off), then any missing secret by name.
  state = assessInventory(plan, await readInventory(api, plan, manifest));
  if (state.conflicts.length) throw refuse("Inventory changed during provisioning", state.conflicts);
  await run("npx", ["wrangler", "deploy", "--config", configPath(plan)]);
  await api.disableWorkerSubdomain(plan.workerName);
  const present = new Set(await api.workerSecretNames(plan.workerName));
  for (const name of CHILD_SECRETS) {
    if (present.has(name)) continue; // Never replace: that would end sessions or rewrite the allowlist.
    const value = name === "NATHAN_ADMIN_EMAILS" ? ownerEmail : randomSecret(name === "BETTER_AUTH_SECRET" ? 48 : 32);
    await run("npx", ["wrangler", "secret", "put", name, "--config", configPath(plan)], { input: value });
  }
  const names = new Set(await api.workerSecretNames(plan.workerName));
  const missing = CHILD_SECRETS.filter(name => !names.has(name));
  if (missing.length) throw Error("Refusing to attach " + plan.hostname + ": missing Worker secrets " + missing.join(", "));
  const subdomain = await api.workerSubdomain(plan.workerName);
  if (subdomain?.enabled !== false || subdomain?.previews_enabled !== false)
    throw Error("workers.dev or preview URLs are still enabled for " + plan.workerName);

  // 4. The exact hostname, after a last ownership check (an attach can reassign a hostname).
  state = assessInventory(plan, await readInventory(api, plan, manifest));
  if (state.conflicts.length) throw refuse("Refusing to attach " + plan.hostname, state.conflicts);
  if (!state.workerOwned) throw Error("Refusing to attach " + plan.hostname + ": the deployed Worker does not prove it is this child");
  if (!state.attached) {
    const attached = await api.attachWorkerDomain({ hostname: plan.hostname, zoneId: state.zone.id, service: plan.workerName });
    if (attached?.hostname !== plan.hostname || attached?.service !== plan.workerName)
      throw Error("Cloudflare attached " + attached?.hostname + " to " + attached?.service + "; expected exactly " + plan.hostname + " on " + plan.workerName);
    log("Attached " + plan.hostname + " to " + plan.workerName + ". Cloudflare now issues its certificate.");
  }
  const mine = (await api.workerDomains()).filter(d => d.service === plan.workerName).map(d => d.hostname);
  if (mine.length !== 1 || mine[0] !== plan.hostname) throw Error("Worker " + plan.workerName + " serves " + (mine.join(", ") || "nothing") + ", not exactly " + plan.hostname);

  // 5. Public checks.
  const report = await waitForChild(plan, { now: Date.now, sleep: ms => new Promise(r => setTimeout(r, ms)), ...deps });
  return { manifest, report };
}

/** The statements that add (or confirm) one registry row on the parent, with its audit row. */
export function registryStatements(manifest, actor, ownership = "owned") {
  return [
    { sql: `INSERT INTO nathan_fleet_instances(child_issuer,parent_issuer,app,stage,hostname,ownership,account_id,worker_name,database_id,registered_by)
      VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(child_issuer) DO NOTHING`,
      params: [manifest.issuer, manifest.parentIssuer, manifest.app, manifest.stage, manifest.hostname, ownership,
        manifest.accountId, manifest.workerName, manifest.databaseId, actor] },
    { sql: `INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      VALUES (?,?,'fleet_instance_register',?,CASE changes() WHEN 1 THEN 'succeeded' ELSE 'already_registered' END)`,
      params: [crypto.randomUUID(), actor, manifest.issuer] },
    { sql: `SELECT child_issuer,parent_issuer,app,stage,hostname,ownership,account_id,worker_name,database_id
      FROM nathan_fleet_instances WHERE child_issuer=?`, params: [manifest.issuer] }
  ];
}

/** Finds the parent's Worker and D1 from its exact hostname, trusting no supplied names. */
export async function locateParent(api, parentIssuer) {
  const hostname = new URL(parentIssuer).hostname;
  const domain = (await api.workerDomains()).find(d => d.hostname === hostname);
  if (!domain?.service) throw Error("The parent " + hostname + " is not a Worker Custom Domain in this account");
  const bindings = bindingsOf(await api.workerSettings(domain.service));
  const text = name => bindings.find(b => b.name === name && b.type === "plain_text")?.text;
  if ((text("NATHAN_APP_ORIGIN") ?? text("NATHAN_ISSUER")) + "/api/auth" !== parentIssuer)
    throw Error("Worker " + domain.service + " does not serve " + parentIssuer);
  const db = bindings.find(b => b.name === "DB" && b.type === "d1");
  const databaseId = db?.id ?? db?.database_id;
  if (!/^[a-f0-9-]{36}$/.test(databaseId ?? "")) throw Error("Cannot find the parent's D1 binding");
  return { workerName: domain.service, databaseId };
}

/** Adds the child to the parent's registry (migration 0036). The row grants nothing. */
export async function registerChild(api, manifest, { actor, parent } = {}) {
  const located = parent ?? await locateParent(api, manifest.parentIssuer);
  const [tables] = await api.batchDatabase(located.databaseId,
    [{ sql: "SELECT name FROM sqlite_master WHERE type='table' AND name='nathan_fleet_instances'", params: [] }]);
  if (!tables.length) throw Error("The parent has no fleet registry yet (migration 0036). Upgrade the parent, then run `child register` again.");
  const results = await api.batchDatabase(located.databaseId, registryStatements(manifest, actor ?? "cli:" + manifest.accountId));
  const row = results[2]?.[0];
  const expected = { child_issuer: manifest.issuer, parent_issuer: manifest.parentIssuer, app: manifest.app, stage: manifest.stage,
    hostname: manifest.hostname, ownership: "owned", account_id: manifest.accountId, worker_name: manifest.workerName, database_id: manifest.databaseId };
  for (const [key, value] of Object.entries(expected))
    if (row?.[key] !== value) throw Error("The parent registry already records a different " + key + " for " + manifest.issuer + "; reconcile it before retrying");
  return { parent: located, registered: row };
}
