/**
 * NATH-23 child kit: input rules, the refuse-to-overwrite inventory decision, the provisioning
 * order against a fake Cloudflare account, and the parent registry over every migration.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import {
  assessInventory, childPlan, configPath, ownerPromotionStatements, promotionReview, hostMatchesPattern, manifestPath, provisionChild, registerChild, registryStatements,
  renderWranglerConfig
} from "../scripts/lib/child.mjs";
import { checkChildHost, checkDiscoveryIssuer, deliveryIssuer, gmackoRedirectUri, manifestForIssuer } from "../scripts/lib/child-client.mjs";
import { stripJsonc } from "../scripts/lib/wrangler.mjs";
import { UPSTREAM_SECRET, upstreamBundle, upstreamProposal } from "../scripts/lib/child-upstream.mjs";
import { validateProviderCredentials } from "../src/shared/providers.mjs";
import { enrollmentCodeDigest, newEnrollmentCode, normalizeEnrollmentCode } from "../src/shared/enrollment-code.mjs";

const ACCOUNT = "c".repeat(32);
const ZONE = { id: "a".repeat(32), name: "forgegraf.com", status: "active" };
const DB_ID = "11111111-2222-4333-8444-555555555555";
const plan = () => childPlan({ app: "fab", stage: "production", hostname: "id.fab.forgegraf.com", accountId: ACCOUNT, instanceName: "FabForge" });

function migrated() {
  const db = new DatabaseSync(":memory:");
  for (const file of readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort())
    db.exec(readFileSync("migrations/" + file, "utf8"));
  return db;
}

test("child plans accept id.<app host> at any depth and refuse everything else", () => {
  const p = plan();
  assert.equal(p.issuer, "https://id.fab.forgegraf.com/api/auth");
  assert.equal(p.workerName, "nathan-fab-production-auth");
  assert.equal(p.databaseName, p.workerName);
  assert.equal(p.dir, "deploy/children/fab-production");
  assert.equal(childPlan({ app: "creator", stage: "beta", hostname: "id.beta.creator.gmac.io" }).issuer, "https://id.beta.creator.gmac.io/api/auth");
  const bad = [
    { hostname: "fab.forgegraf.com" }, { hostname: "login.fab.forgegraf.com" }, { hostname: "ID.fab.forgegraf.com" },
    { hostname: "id.forgegraf" }, { hostname: "id.fab.workers.dev" }, { hostname: "id.*.forgegraf.com" }, { hostname: "id.fab.forgegraf.com." },
    { app: "Fab" }, { app: "fab_forge" }, { stage: "prod-1" }, { stage: "" }, { app: "a".repeat(40) }, { accountId: "nope" },
    { parentIssuer: "https://id.gmac.io" }, { parentIssuer: "http://id.gmac.io/api/auth" }, { hostname: "id.gmac.io" }
  ];
  for (const change of bad)
    assert.throws(() => childPlan({ app: "fab", stage: "production", hostname: "id.fab.forgegraf.com", ...change }), undefined, JSON.stringify(change));
});

test("the generated configuration is private, holds no secret and binds the parent only on request", () => {
  const p = plan();
  const config = renderWranglerConfig(p, { databaseId: DB_ID });
  assert.deepEqual(config.routes, []);
  assert.equal(config.workers_dev, false);
  assert.equal(config.preview_urls, false);
  assert.equal(config.vars.NATHAN_ISSUER, "https://id.fab.forgegraf.com");
  assert.equal(config.vars.NATHAN_FLEET_PARENT_ISSUER, "https://id.gmac.io/api/auth");
  assert.equal(config.vars.NATHAN_MCP_WRITE_ENABLED, "false");
  for (const secret of ["BETTER_AUTH_SECRET", "NATHAN_CONFIG_KEY", "NATHAN_ADMIN_EMAILS"]) assert.equal(config.vars[secret], undefined);
  assert.equal(config.services, undefined);
  assert.equal(config.d1_databases[0].database_id, DB_ID);
  const bound = renderWranglerConfig(p, { databaseId: DB_ID, parentWorker: "nathan-prod-auth" });
  assert.deepEqual(bound.services, [{ binding: "NATHAN_FLEET_PARENT_SERVICE", service: "nathan-prod-auth", entrypoint: "NathanFleetEnrollment",
    props: { childIssuer: p.issuer } }]);
  assert.throws(() => renderWranglerConfig(p, { databaseId: "x" }));
  // The same variables as the Kanbanger beta child (NATH-55, deploy/kanbanger-beta on PR #46).
  assert.deepEqual(Object.keys(config.vars).sort(), ["ENABLE_EMAIL_OTP", "ENABLE_PASSWORD", "ENTERPRISE_SSO", "NATHAN_ADMIN_STEPUP_METHOD",
    "NATHAN_ADMIN_STEPUP_REQUIRED", "NATHAN_BOOTSTRAP_REQUIRED", "NATHAN_FLEET_PARENT_ISSUER", "NATHAN_INSTALL_ACTIVE", "NATHAN_INSTANCE_NAME",
    "NATHAN_ISSUER", "NATHAN_MCP_WRITE_ENABLED", "NATHAN_SECURITY_PROFILE"]);
});

const settingsFor = (p, dbId = DB_ID) => ({ bindings: [
  { type: "plain_text", name: "NATHAN_ISSUER", text: p.origin }, { type: "d1", name: "DB", id: dbId }
] });

test("inventory assessment refuses unrelated Workers, D1, DNS, domains and routes", () => {
  const p = plan();
  const clean = { zones: [ZONE], workers: [], database: null, domains: [], dns: [], routes: [], workerSettings: null, manifest: null };
  assert.deepEqual(assessInventory(p, clean).conflicts, []);
  assert.equal(assessInventory(p, clean).zone.id, ZONE.id);
  const cases = {
    "no zone": { zones: [{ ...ZONE, name: "gmac.io" }] },
    "pending zone": { zones: [{ ...ZONE, status: "pending" }] },
    "foreign worker": { workers: [{ id: p.workerName }], workerSettings: { bindings: [{ type: "plain_text", name: "NATHAN_ISSUER", text: "https://other.example" }] } },
    "foreign database": { database: { uuid: DB_ID, name: p.databaseName } },
    "missing recorded database": { manifest: { databaseId: DB_ID } },
    "manifest for another database": { database: { uuid: DB_ID }, manifest: { databaseId: "99999999-2222-4333-8444-555555555555" } },
    "dns record": { dns: [{ type: "CNAME", name: p.hostname, id: "r1" }] },
    "domain of another worker": { domains: [{ hostname: p.hostname, service: "fabforge-production" }] },
    "worker serves another host": { workers: [{ id: p.workerName }], workerSettings: settingsFor(p), database: { uuid: DB_ID },
      domains: [{ hostname: "id.other.forgegraf.com", service: p.workerName }] },
    "wildcard route": { routes: [{ pattern: "*.fab.forgegraf.com/*", script: "fabforge-previews" }] },
    "exact route": { routes: [{ pattern: "id.fab.forgegraf.com/*", script: "something" }] },
    "route with a scheme": { routes: [{ pattern: "https://id.fab.forgegraf.com/*", script: "something" }] },
    "covering wildcard record": { wildcards: [{ type: "CNAME", name: "*.fab.forgegraf.com" }] }
  };
  for (const [name, change] of Object.entries(cases))
    assert.ok(assessInventory(p, { ...clean, ...change }).conflicts.length > 0, name);
  // Resumable: our own D1 (recorded), our Worker, and its own attached domain with its DNS record.
  const resumed = assessInventory(p, { ...clean, database: { uuid: DB_ID }, manifest: { databaseId: DB_ID }, workers: [{ id: p.workerName }],
    workerSettings: settingsFor(p), domains: [{ hostname: p.hostname, service: p.workerName }], dns: [{ type: "AAAA" }],
    routes: [{ pattern: "fab.forgegraf.com/*", script: "fabforge" }] });
  assert.deepEqual(resumed.conflicts, []);
  assert.equal(resumed.databaseState, "ours");
  assert.equal(resumed.workerOwned, true);
  assert.equal(resumed.attached, true);
  assert.equal(hostMatchesPattern("*fab.forgegraf.com/*", p.hostname), true);
  assert.equal(hostMatchesPattern("fab.forgegraf.com/*", p.hostname), false);
});

/** A fake account plus wrangler: records every mutation in order. */
function fakeAccount(p, { initial = {} } = {}) {
  const db = migrated();
  const state = { workers: [], database: null, domains: [], dns: [], records: {}, routes: [], secrets: new Map(), subdomain: { enabled: true, previews_enabled: true },
    settings: null, log: [], files: new Map(), attachAs: null, ...initial };
  const api = {
    accountId: ACCOUNT,
    zones: async () => [ZONE], workers: async () => state.workers, databaseNamed: async () => state.database,
    workerDomains: async () => state.domains, zoneWorkerRoutes: async () => state.routes,
    dnsRecords: async (_zone, name) => name === p.hostname ? state.dns : (state.records[name] ?? []),
    workerSettings: async () => state.settings,
    createDatabase: async name => { state.log.push("create-d1"); state.database = { uuid: DB_ID, name }; return state.database; },
    queryDatabase: async (_id, sql, params = []) => { state.log.push("d1-query"); return db.prepare(sql).all(...params); },
    disableWorkerSubdomain: async () => { state.log.push("disable-subdomain"); state.subdomain = { enabled: false, previews_enabled: false }; },
    workerSubdomain: async () => state.subdomain,
    workerSecretNames: async () => [...state.secrets.keys()],
    attachWorkerDomain: async ({ hostname, service }) => {
      state.log.push("attach " + hostname);
      const result = { hostname, service: state.attachAs ?? service };
      state.domains.push(result);
      return result;
    }
  };
  const run = async (cmd, args, options = {}) => {
    assert.equal(cmd, "npx");
    for (const arg of args) assert.doesNotMatch(arg, /@example\.test|secret-value/, "no secret or email in argv");
    if (args.includes("migrations")) state.log.push("migrate");
    else if (args[1] === "deploy") {
      state.log.push("deploy");
      if (!state.workers.some(w => w.id === p.workerName)) state.workers.push({ id: p.workerName });
      state.settings = settingsFor(p, state.database.uuid);
    } else if (args[1] === "secret") {
      state.log.push("secret " + args[3]);
      assert.equal(typeof options.input, "string");
      state.secrets.set(args[3], options.input);
    } else throw Error("unexpected " + args.join(" "));
  };
  const fs = {
    readFile: async path => { if (!state.files.has(path)) throw Object.assign(Error("ENOENT"), { code: "ENOENT" }); return state.files.get(path); },
    writeFile: async (path, text) => { state.log.push("write " + path); state.files.set(path, text); },
    mkdir: async () => {}
  };
  const healthy = async url => {
    const path = new URL(url).pathname;
    if (path === "/healthz") return new Response("ok");
    if (path.endsWith("openid-configuration")) return Response.json({ issuer: p.issuer, jwks_uri: p.origin + "/api/auth/jwks", code_challenge_methods_supported: ["S256"] });
    if (path.endsWith("/jwks")) return Response.json({ keys: [{ kty: "OKP", crv: "Ed25519", x: "x", kid: "k" }] });
    return new Response("denied", { status: path.startsWith("/studio/api") ? 401 : 403 });
  };
  const deps = { api, run, fs, fetch: healthy, log: () => {}, confirm: async () => true, ownerEmail: "Owner@Example.test", now: () => 0, sleep: async () => {} };
  return { db, state, deps };
}

test("provisioning orders D1, manifest, schema, owner, private deploy, secrets and only then the exact hostname", async () => {
  const p = plan();
  const { db, state, deps } = fakeAccount(p);
  const { manifest, report } = await provisionChild(p, deps);
  assert.equal(manifest.databaseId, DB_ID);
  assert.equal(report.issuer, p.issuer);
  const order = state.log.filter(x => !x.startsWith("d1-query"));
  const at = name => order.findIndex(x => x.startsWith(name));
  assert.ok(at("create-d1") < at("write " + manifestPath(p)), "the D1 ID is recorded before anything else");
  assert.ok(at("write " + configPath(p)) < at("migrate"));
  assert.ok(at("migrate") < at("deploy"));
  for (const name of ["BETTER_AUTH_SECRET", "NATHAN_CONFIG_KEY", "NATHAN_ADMIN_EMAILS"]) assert.ok(at("secret " + name) < at("attach"), name);
  assert.ok(at("disable-subdomain") < at("attach"));
  assert.equal(order.filter(x => x.startsWith("attach")).length, 1);
  assert.equal(state.secrets.get("NATHAN_ADMIN_EMAILS"), "owner@example.test");
  assert.match(state.secrets.get("BETTER_AUTH_SECRET"), /^[A-Za-z0-9_-]{64}$/);
  assert.notEqual(state.secrets.get("NATHAN_CONFIG_KEY"), state.secrets.get("BETTER_AUTH_SECRET"));
  assert.deepEqual({ ...db.prepare("SELECT admin_email,state FROM nathan_bootstrap_status").get() }, { admin_email: "owner@example.test", state: "pending" });
  const written = JSON.parse(stripJsonc(state.files.get(configPath(p))));
  assert.deepEqual(written.routes, []);

  // A re-run resumes: no new D1, no second attach, existing secrets are never replaced.
  const before = new Map(state.secrets);
  state.log.length = 0;
  await provisionChild(p, deps);
  assert.equal(state.log.includes("create-d1"), false);
  assert.equal(state.log.some(x => x.startsWith("attach")), false);
  assert.equal(state.log.some(x => x.startsWith("secret ")), false);
  assert.deepEqual(state.secrets, before);
  // Another owner cannot take over the reservation on a re-run.
  await assert.rejects(provisionChild(p, { ...deps, ownerEmail: "someone@example.test" }), /ownership mismatch/);
});

test("provisioning makes no change when anything at the target is not provably this child's", async () => {
  const p = plan();
  for (const initial of [
    { dns: [{ type: "A", name: p.hostname }] },
    { database: { uuid: DB_ID, name: p.databaseName } },
    { workers: [{ id: p.workerName }], settings: { bindings: [] } },
    { domains: [{ hostname: p.hostname, service: "fabforge" }] },
    { routes: [{ pattern: "id.fab.forgegraf.com/*", script: "fabforge" }] }
  ]) {
    const { state, deps } = fakeAccount(p, { initial });
    await assert.rejects(provisionChild(p, deps), /Refusing/);
    assert.deepEqual(state.log, [], JSON.stringify(initial));
  }
  const { state, deps } = fakeAccount(p);
  await assert.rejects(provisionChild(p, { ...deps, confirm: async () => false }), /Cancelled/);
  assert.deepEqual(state.log, []);
  await assert.rejects(provisionChild(p, { ...deps, ownerEmail: "not-an-email" }), /owner/);
});

test("wildcards are found by the closest encloser rule and refuse the attach", async () => {
  const p = plan();
  // *.forgegraf.com would answer id.fab.forgegraf.com only if fab.forgegraf.com had no records.
  const shadowed = fakeAccount(p, { initial: { records: { "*.forgegraf.com": [{ type: "CNAME", name: "*.forgegraf.com" }] } } });
  await assert.rejects(provisionChild(p, shadowed.deps), /wildcard \*\.forgegraf\.com/);
  assert.deepEqual(shadowed.state.log, []);
  const enclosed = fakeAccount(p, { initial: { records: { "*.forgegraf.com": [{ type: "CNAME", name: "*.forgegraf.com" }],
    "fab.forgegraf.com": [{ type: "AAAA", name: "fab.forgegraf.com" }] } } });
  await provisionChild(p, enclosed.deps);
  assert.equal(enclosed.state.domains.at(-1).hostname, p.hostname);
  const direct = fakeAccount(p, { initial: { records: { "*.fab.forgegraf.com": [{ type: "A", name: "*.fab.forgegraf.com" }],
    "fab.forgegraf.com": [{ type: "AAAA", name: "fab.forgegraf.com" }] } } });
  await assert.rejects(provisionChild(p, direct.deps), /wildcard \*\.fab\.forgegraf\.com/);
});

test("an attach that lands on another Worker is an error", async () => {
  const p = plan();
  const { deps } = fakeAccount(p, { initial: { attachAs: "someone-else" } });
  await assert.rejects(provisionChild(p, deps), /expected exactly/);
});

test("a secret that does not land, or workers.dev left on, stops before the hostname is attached", async () => {
  const p = plan();
  const { state, deps } = fakeAccount(p);
  const run = deps.run;
  deps.run = async (cmd, args, options) => { if (args[3] === "NATHAN_CONFIG_KEY") return; return run(cmd, args, options); };
  await assert.rejects(provisionChild(p, deps), /missing Worker secrets NATHAN_CONFIG_KEY/);
  assert.equal(state.domains.length, 0);
  const second = fakeAccount(p);
  second.deps.api.disableWorkerSubdomain = async () => {};
  await assert.rejects(provisionChild(p, second.deps), /workers\.dev/);
  assert.equal(second.state.domains.length, 0);
});

test("a wrong discovery issuer is final, not retried", async () => {
  const p = plan();
  const { deps } = fakeAccount(p);
  let sleeps = 0;
  const fetchImpl = deps.fetch;
  await assert.rejects(provisionChild(p, { ...deps, sleep: async () => { sleeps++; }, fetch: async (url, init) => {
    if (url.endsWith("openid-configuration")) return Response.json({ issuer: "https://elsewhere.example/api/auth" });
    return fetchImpl(url, init);
  } }), /issuer/);
  assert.equal(sleeps, 0);
});

test("the parent registry records an owned child once, audits it and refuses a conflicting record", async () => {
  const parentDb = migrated();
  const parent = { workerName: "nathan-prod-auth", databaseId: "22222222-2222-4333-8444-555555555555" };
  const api = { batchDatabase: async (_id, statements) => {
    parentDb.exec("BEGIN");
    try { const out = statements.map(s => parentDb.prepare(s.sql).all(...s.params)); parentDb.exec("COMMIT"); return out; }
    catch (error) { parentDb.exec("ROLLBACK"); throw error; }
  } };
  const p = plan();
  const manifest = { ...p, databaseId: DB_ID };
  const first = await registerChild(api, manifest, { parent });
  assert.equal(first.registered.ownership, "owned");
  await registerChild(api, manifest, { parent });
  const audit = parentDb.prepare("SELECT actor,outcome FROM nathan_security_audit WHERE action='fleet_instance_register' ORDER BY rowid").all().map(r => ({ ...r }));
  assert.deepEqual(audit, [{ actor: "cli:" + ACCOUNT, outcome: "succeeded" }, { actor: "cli:" + ACCOUNT, outcome: "already_registered" }]);
  await assert.rejects(registerChild(api, { ...manifest, databaseId: "99999999-2222-4333-8444-555555555555" }, { parent }), /different database_id/);
  // Another hostname for the same app and stage is a conflict, not a second row.
  const other = childPlan({ app: "fab", stage: "production", hostname: "id.fabforge.forgegraf.com", accountId: ACCOUNT });
  await assert.rejects(registerChild(api, { ...other, databaseId: DB_ID }, { parent }));
  assert.equal(parentDb.prepare("SELECT count(*) AS n FROM nathan_fleet_instances").get().n, 1);
  const empty = new DatabaseSync(":memory:");
  await assert.rejects(registerChild({ batchDatabase: async (_id, s) => s.map(x => empty.prepare(x.sql).all(...x.params)) }, manifest, { parent }), /migration 0036/);
  assert.equal(registryStatements(manifest, "cli:x").length, 3);
});

test("the app's exact redirect URI follows its Better Auth line", () => {
  assert.equal(gmackoRedirectUri({ appUrl: "https://fab.forgegraf.com", betterAuth: "1.7.26" }), "https://fab.forgegraf.com/api/auth/callback/nathan");
  assert.equal(gmackoRedirectUri({ appUrl: "https://creator.gmac.io", betterAuth: "1.6.27" }), "https://creator.gmac.io/api/auth/oauth2/callback/nathan");
  assert.equal(gmackoRedirectUri({ appUrl: "https://x.gmac.io/", betterAuth: "1.5" }), "https://x.gmac.io/api/auth/oauth2/callback/nathan");
  for (const bad of [{ appUrl: "http://fab.forgegraf.com" }, { appUrl: "https://fab.forgegraf.com/app" }, { appUrl: "https://id.fab.forgegraf.com" },
    { betterAuth: "1.8" }, { betterAuth: undefined }, { authPath: "/api/*" }])
    assert.throws(() => gmackoRedirectUri({ appUrl: "https://fab.forgegraf.com", betterAuth: "1.7", ...bad }), undefined, JSON.stringify(bad));
});

test("deliver accepts id.<app host> issuers, and another host only through an exact --legacy-host", () => {
  assert.deepEqual(deliveryIssuer("https://id.creator.gmac.io/api/auth"), { issuer: "https://id.creator.gmac.io/api/auth", hostname: "id.creator.gmac.io", legacy: false });
  assert.throws(() => deliveryIssuer("https://kanbanger-id-beta.gmac.io/api/auth"), /--legacy-host/);
  assert.deepEqual(deliveryIssuer("https://kanbanger-id-beta.gmac.io/api/auth", "kanbanger-id-beta.gmac.io"),
    { issuer: "https://kanbanger-id-beta.gmac.io/api/auth", hostname: "kanbanger-id-beta.gmac.io", legacy: true });
  for (const [issuer, legacy] of [
    ["https://kanbanger-id-beta.gmac.io/api/auth", "other.gmac.io"],
    ["https://kanbanger-id-beta.gmac.io/api/auth", "KANBANGER-ID-BETA.gmac.io"],
    ["https://kanbanger-id-beta.gmac.io/api/auth", "gmac.io"],
    ["https://id.creator.gmac.io/api/auth", "id.creator.gmac.io"],
    ["http://kanbanger-id-beta.gmac.io/api/auth", "kanbanger-id-beta.gmac.io"],
    ["https://kanbanger-id-beta.gmac.io:8443/api/auth", "kanbanger-id-beta.gmac.io"],
    ["https://kanbanger-id-beta.gmac.io/api/auth/", "kanbanger-id-beta.gmac.io"],
    ["https://kanbanger-id-beta.gmac.io/oauth", "kanbanger-id-beta.gmac.io"],
    ["https://Kanbanger-ID-beta.gmac.io/api/auth", "kanbanger-id-beta.gmac.io"],
    ["https://nathan.workers.dev/api/auth", "nathan.workers.dev"],
    ["https://localhost/api/auth", "localhost"],
    ["https://kanbanger-id-beta.gmac.io/api/auth", ""]
  ]) assert.throws(() => deliveryIssuer(issuer, legacy), undefined, issuer + " " + legacy);
});

function legacyApi({ domains = [{ hostname: "kanbanger-id-beta.gmac.io", service: "nathan-kanbanger-beta-auth" }],
  own = [{ name: "kanbanger-id-beta.gmac.io", type: "AAAA" }] } = {}) {
  return {
    zones: async () => [{ id: "b".repeat(32), name: "gmac.io", status: "active" }],
    workerDomains: async () => domains,
    dnsRecords: async (_zone, name) => (name === "kanbanger-id-beta.gmac.io" ? own : [])
  };
}

test("a child host must be one Worker's Custom Domain with its own DNS record, never wildcard-answered", async () => {
  assert.deepEqual(await checkChildHost(legacyApi(), "kanbanger-id-beta.gmac.io"), { zone: "gmac.io", worker: "nathan-kanbanger-beta-auth" });
  await assert.rejects(checkChildHost(legacyApi(), "kanbanger-id-beta.example.com"), /No active Cloudflare zone/);
  await assert.rejects(checkChildHost(legacyApi({ domains: [] }), "kanbanger-id-beta.gmac.io"), /not attached to exactly one Worker/);
  await assert.rejects(checkChildHost(legacyApi({ domains: [{ hostname: "other.gmac.io", service: "x" }] }), "kanbanger-id-beta.gmac.io"), /not attached/);
  // No record of its own: the *.gmac.io wildcard would answer for it.
  await assert.rejects(checkChildHost(legacyApi({ own: [] }), "kanbanger-id-beta.gmac.io"), /wildcard/);
  await assert.rejects(checkChildHost(legacyApi({ own: [{ name: "*.gmac.io", type: "CNAME" }] }), "kanbanger-id-beta.gmac.io"), /wildcard/);
});

test("deliver stores an issuer only when the child's discovery names exactly that issuer", async () => {
  const issuer = "https://kanbanger-id-beta.gmac.io/api/auth";
  const serving = body => async url => {
    assert.equal(url, issuer + "/.well-known/openid-configuration");
    return { ok: body !== null, json: async () => body };
  };
  await checkDiscoveryIssuer(issuer, serving({ issuer }));
  await assert.rejects(checkDiscoveryIssuer(issuer, serving({ issuer: issuer + "/" })), /discovery issuer is/);
  await assert.rejects(checkDiscoveryIssuer(issuer, serving({ issuer: "https://id.gmac.io/api/auth" })), /discovery issuer is/);
  await assert.rejects(checkDiscoveryIssuer(issuer, serving(null)), /unreachable/);
  await assert.rejects(checkDiscoveryIssuer(issuer, async () => { throw Error("offline"); }), /unreachable/);
});

test("an id.<app host> child must be served by the Worker its manifest records", async () => {
  const api = legacyApi({ domains: [{ hostname: "id.creator.gmac.io", service: "nathan-creator-production-auth" }],
    own: [{ name: "id.creator.gmac.io", type: "AAAA" }] });
  api.dnsRecords = async (_zone, name) => (name === "id.creator.gmac.io" ? [{ name, type: "AAAA" }] : []);
  assert.deepEqual(await checkChildHost(api, "id.creator.gmac.io", { workerName: "nathan-creator-production-auth" }),
    { zone: "gmac.io", worker: "nathan-creator-production-auth" });
  await assert.rejects(checkChildHost(api, "id.creator.gmac.io", { workerName: "nathan-creator-beta-auth" }), /not the child's nathan-creator-beta-auth/);
  // Answered only by *.gmac.io, or by a route: no Custom Domain, so refused.
  api.workerDomains = async () => [];
  await assert.rejects(checkChildHost(api, "id.creator.gmac.io", { workerName: "nathan-creator-production-auth" }), /not attached/);
});

test("deliver finds exactly one committed manifest for the issuer", async () => {
  const files = {
    "deploy/children/creator-production/child.json": JSON.stringify({ issuer: "https://id.creator.gmac.io/api/auth",
      workerName: "nathan-creator-production-auth", accountId: "c".repeat(32) }),
    "deploy/children/creator-beta/child.json": JSON.stringify({ issuer: "https://id.beta.creator.gmac.io/api/auth",
      workerName: "nathan-creator-beta-auth", accountId: "c".repeat(32) })
  };
  const fs = {
    readdir: async () => [...new Set(Object.keys(files).map(f => f.split("/")[2]))].concat(["README.md"]),
    readFile: async path => { if (path in files) return files[path]; throw Object.assign(Error("missing"), { code: "ENOENT" }); }
  };
  assert.equal((await manifestForIssuer("https://id.creator.gmac.io/api/auth", fs)).workerName, "nathan-creator-production-auth");
  await assert.rejects(manifestForIssuer("https://id.fab.forgegraf.com/api/auth", fs), /No manifest/);
  files["deploy/children/creator-copy/child.json"] = files["deploy/children/creator-production/child.json"];
  await assert.rejects(manifestForIssuer("https://id.creator.gmac.io/api/auth", fs), /More than one/);
  delete files["deploy/children/creator-copy/child.json"];
  files["deploy/children/creator-production/child.json"] = JSON.stringify({ issuer: "https://id.creator.gmac.io/api/auth", workerName: "evil", accountId: "c".repeat(32) });
  await assert.rejects(manifestForIssuer("https://id.creator.gmac.io/api/auth", fs), /no valid workerName/);
  const none = { readdir: async () => { throw Object.assign(Error("missing"), { code: "ENOENT" }); }, readFile: fs.readFile };
  await assert.rejects(manifestForIssuer("https://id.creator.gmac.io/api/auth", none), /No manifest/);
});

test("promotion lists every method, factor and session, marks parent sessions, and needs a typed confirmation for a parent account", () => {
  const email = "owner@example.test";
  const nathan = { providerId: "nathan", createdAt: "2026-12-05T10:00:00Z" };
  const google = { providerId: "google", createdAt: "2026-12-01T09:00:00Z" };
  // NATH-51 review B1: promotion wipes every factor, so a parent account needs none beforehand.
  assert.equal(promotionReview({ email, accounts: [nathan] }).refuse, undefined);
  assert.equal(promotionReview({ email, accounts: [nathan] }).typed, "PROMOTE " + email);
  // Finding d, part 1: Google first, then a (compromised) parent linked by verified email. Still parent-vouched.
  const review = promotionReview({ email, accounts: [google, nathan], sessionOrigins: true,
    passkeys: [{ name: "MacBook", createdAt: "2026-12-05T10:05:00Z", aaguid: "fbfc3007-154e-4ecc-8c0b-6e020557d7bd", deviceType: "multiDevice", backedUp: 1 }],
    totp: [{ id: "totp-123456789" }],
    sessions: [{ createdAt: "2026-12-05T10:01:00Z", expiresAt: "2026-12-12T10:01:00Z", ipAddress: "203.0.113.7", userAgent: "Mozilla/5.0\u001b[31m", upstream: 1 },
      { createdAt: "2026-12-05T10:02:00Z", expiresAt: "2026-12-12T10:02:00Z", ipAddress: "203.0.113.8", userAgent: "curl", upstream: 0 }] });
  assert.equal(review.refuse, undefined);
  assert.equal(review.typed, "PROMOTE " + email);
  const shown = review.lines.join("\n");
  // Finding d, part 2: every factor and session individually, so the operator can spot an intrusion.
  for (const fragment of ["google  linked 2026-12-01T09:00:00Z", "nathan  linked 2026-12-05T10:00:00Z",
    "Passkeys (1; promotion deletes them all)", "MacBook  created 2026-12-05T10:05:00Z  aaguid fbfc3007-154e-4ecc-8c0b-6e020557d7bd  multiDevice  backed up",
    "TOTP totp-123…  creation time not recorded", "created 2026-12-05T10:01:00Z  expires 2026-12-12T10:01:00Z  ip 203.0.113.7",
    "PARENT SESSION (Sign in with Nathan)", "promotion signs out all of them"]) assert.ok(shown.includes(fragment), fragment);
  assert.equal(shown.match(/PARENT SESSION/g).length, 1, "only the session the parent created is marked");
  assert.ok(!/\u001b/.test(shown), "control characters from the database never reach the terminal");
  // A child without migration 0039 can't tell where a session came from, and says so.
  assert.ok(promotionReview({ email, accounts: [nathan], sessions: [{ upstream: 1 }] }).lines.join("\n")
    .includes("does not record which sign-in method created a session"));
  // Only the child's own methods: the ordinary confirmation.
  assert.equal(promotionReview({ email, accounts: [google] }).typed, null);
  assert.match(promotionReview({ email, accounts: [] }).refuse, /No linked sign-in method/);
});

test("owner promotion signs out every session and token, deletes every factor and issues an enrollment code in the same batch, and audits it", async () => {
  const db = migrated();
  const email = "owner@example.test", userId = "owner-1", seed = "cli:" + ACCOUNT;
  db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","twoFactorEnabled") VALUES (?,?,?,1,?,?,1)').run(userId, "Owner", email, "2026-12-05", "2026-12-05");
  db.prepare("INSERT OR IGNORE INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES('primary',?,?,'pending')").run(seed, email);
  for (const id of ["parent-session", "owner-session"])
    db.prepare('INSERT INTO "session"("id","expiresAt","token","createdAt","updatedAt","userId") VALUES (?,?,?,?,?,?)').run(id, "2099-01-01", "t-" + id, "2026-12-05", "2026-12-05", userId);
  // NATH-51 review B1: the parent's swapped-in factors, a planted backup-code set and step-up evidence.
  db.prepare('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp","aaguid") VALUES (\'pk-parent\',\'k\',?,\'cred\',0,\'multiDevice\',1,\'fbfc3007-154e-4ecc-8c0b-6e020557d7bd\')').run(userId);
  db.prepare('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf-parent\',\'s\',\'["a","b"]\',?,1)').run(userId);
  db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('parent-session',?,'passkey')").run(userId);
  const code = newEnrollmentCode();
  const codeDigest = await enrollmentCodeDigest(code);
  assert.throws(() => ownerPromotionStatements({ userId, email, seed }), /enrollment code digest/);
  const statements = ownerPromotionStatements({ userId, email, seed, codeDigest, now: "2026-12-05T12:00:00Z" });
  assert.ok(!JSON.stringify(statements).includes(code), "only the digest goes to D1");
  const claim = statements.findIndex(x => x.sql.includes("nathan_operator_owner_claim"));
  for (const table of ['"session"', '"passkey"', '"twoFactor"']) {
    assert.ok(statements.slice(0, claim).some(x => x.sql.startsWith("DELETE FROM " + table)), table + " cleared before the claim");
    assert.ok(statements.slice(claim + 1).some(x => x.sql.startsWith("DELETE FROM " + table)), table + " and again after it");
  }
  db.exec("BEGIN");
  for (const { sql, params } of statements) db.prepare(sql).run(...params);
  db.exec("COMMIT");
  assert.equal(db.prepare('SELECT count(*) AS n FROM "session" WHERE userId=?').get(userId).n, 0);
  assert.equal(db.prepare('SELECT count(*) AS n FROM "passkey" WHERE userId=?').get(userId).n, 0);
  assert.equal(db.prepare('SELECT count(*) AS n FROM "twoFactor" WHERE userId=?').get(userId).n, 0, "the authenticator app and its backup codes");
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_admin_assurance WHERE user_id=?").get(userId).n, 0);
  const user = db.prepare('SELECT role, "twoFactorEnabled" AS tfa FROM "user" WHERE id=?').get(userId);
  assert.deepEqual({ ...user }, { role: "admin", tfa: 0 });
  const issued = db.prepare("SELECT code_digest, issued_by, expires_at - created_at AS ttl, used_at, session_id, failed_attempts FROM nathan_enrollment_codes WHERE user_id=?").get(userId);
  assert.deepEqual({ ...issued }, { code_digest: codeDigest, issued_by: seed, ttl: 1800, used_at: null, session_id: null, failed_attempts: 0 });
  const audits = db.prepare("SELECT action, actor, target, outcome FROM nathan_security_audit WHERE target=? ORDER BY action").all(userId).map(r => ({ ...r }));
  assert.deepEqual(audits, [{ action: "admin_bootstrap", actor: seed, target: userId, outcome: "succeeded" },
    { action: "admin_enrollment_code", actor: seed, target: userId, outcome: "issued" },
    { action: "owner_promotion_factors_cleared", actor: seed, target: userId, outcome: "succeeded" },
    { action: "owner_promotion_sessions_revoked", actor: seed, target: userId, outcome: "succeeded" }]);
  assert.ok(!JSON.stringify(db.prepare("SELECT * FROM nathan_security_audit").all()).includes(code), "never in an audit row");
  // Running promote again (an expired code) replaces the code and resets its state.
  db.prepare("UPDATE nathan_enrollment_codes SET used_at=unixepoch(), session_id='x', failed_attempts=3").run();
  const again = await enrollmentCodeDigest(newEnrollmentCode());
  for (const { sql, params } of ownerPromotionStatements({ userId, email, seed, codeDigest: again })) db.prepare(sql).run(...params);
  assert.deepEqual({ ...db.prepare("SELECT code_digest, used_at, session_id, failed_attempts FROM nathan_enrollment_codes").get() },
    { code_digest: again, used_at: null, session_id: null, failed_attempts: 0 });
  // A claim for another account's seed aborts; nothing is granted.
  const other = migrated();
  other.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,?,?)').run(userId, "Owner", email, "2026-12-05", "2026-12-05");
  other.prepare("INSERT OR IGNORE INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES('primary',?,?,'pending')").run(seed, email);
  assert.throws(() => { for (const { sql, params } of ownerPromotionStatements({ userId, email, seed: "cli:" + "d".repeat(32), codeDigest })) other.prepare(sql).run(...params); },
    /must match the installation owner/);
  assert.notEqual(other.prepare('SELECT role FROM "user" WHERE id=?').get(userId).role, "admin");
});

test("child upstream proposes the parent client for this child and installs only a same-owner bundle", () => {
  const manifest = { issuer: "https://id.beta.creator.gmac.io/api/auth", hostname: "id.beta.creator.gmac.io", parentIssuer: "https://id.gmac.io/api/auth",
    workerName: "nathan-creator-beta-auth", instanceName: "Creator beta" };
  const proposal = upstreamProposal(manifest);
  assert.equal(UPSTREAM_SECRET, "NATHAN_PROVIDER_NATHAN");
  assert.equal(proposal.registerOnParent.redirectUri, "https://id.beta.creator.gmac.io/api/auth/callback/nathan");
  assert.deepEqual(proposal.registerOnParent.studioApi, { method: "POST", url: "https://id.gmac.io/studio/api/v1/clients",
    body: { name: "Creator beta (child sign-in)", kind: "external", redirectUri: "https://id.beta.creator.gmac.io/api/auth/callback/nathan" } });
  assert.deepEqual(proposal.registerOnParent.scopes, ["openid", "email", "profile"]);
  assert.equal(proposal.install.worker, "nathan-creator-beta-auth");
  const typed = { clientId: "parent-client-1", clientSecret: "s".repeat(40) };
  const bundle = upstreamBundle(manifest, { ...typed, sameOwner: true });
  // The issuer always comes from the manifest, and the bundle is what the Worker itself accepts.
  assert.deepEqual(bundle, { issuer: "https://id.gmac.io/api/auth", clientId: "parent-client-1", clientSecret: "s".repeat(40),
    displayName: "gmacko", trustEmailVerified: "true" });
  assert.deepEqual(validateProviderCredentials("nathan", JSON.parse(JSON.stringify(bundle))), bundle);
  assert.throws(() => upstreamBundle(manifest, { ...typed, sameOwner: false }), /same owner/);
  assert.throws(() => upstreamBundle(manifest, typed), /same owner/);
  assert.throws(() => upstreamBundle(manifest, { ...typed, clientSecret: "short", sameOwner: true }), /Client secret/);
  assert.throws(() => upstreamBundle(manifest, { ...typed, displayName: "<script>", sameOwner: true }), /Button name/);
  assert.throws(() => upstreamBundle({ ...manifest, parentIssuer: manifest.issuer }, { ...typed, sameOwner: true }), /child's own issuer/);
  // Validation errors never echo the submitted secret.
  try { upstreamBundle(manifest, { ...typed, clientSecret: "x y z secret-value-123", sameOwner: true }); assert.fail(); }
  catch (error) { assert.ok(!error.message.includes("secret-value-123")); }
});

test("promote marks sessions the parent created when the child records them (NATH-51, migration 0039)", () => {
  const email = "owner@example.test";
  const accounts = [{ providerId: "nathan", createdAt: "2026-12-05T10:00:00Z" }];
  const passkeys = [{ name: "Phone", createdAt: "2026-12-05T10:05:00Z", aaguid: "a", deviceType: "multiDevice", backedUp: 1 }];
  const sessions = [{ createdAt: "2026-12-05T10:01:00Z", expiresAt: "2026-12-12", ipAddress: "203.0.113.7", userAgent: "UA", upstream: 1 },
    { createdAt: "2026-12-05T10:06:00Z", expiresAt: "2026-12-12", ipAddress: "203.0.113.7", userAgent: "UA", upstream: 0 }];
  const tracked = promotionReview({ email, accounts, passkeys, sessions, sessionOrigins: true }).lines.join("\n");
  assert.match(tracked, /created 2026-12-05T10:01:00Z .*  PARENT SESSION \(Sign in with Nathan\)/);
  assert.doesNotMatch(tracked.split("\n").find(l => l.includes("10:06:00Z")), /PARENT SESSION/);
  assert.doesNotMatch(tracked, /does not record/);
  const untracked = promotionReview({ email, accounts, passkeys, sessions }).lines.join("\n");
  assert.match(untracked, /this child does not record which sign-in method created a session/);
  assert.doesNotMatch(untracked, /PARENT SESSION/);

  // The query promote runs, against every migration.
  const db = migrated();
  assert.equal(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='nathan_upstream_sessions'").all().length, 1);
  db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,?,?)').run("u1", "Owner", email, "2026-12-05", "2026-12-05");
  for (const id of ["from-parent", "local"])
    db.prepare('INSERT INTO "session"("id","expiresAt","token","createdAt","updatedAt","userId") VALUES (?,?,?,?,?,?)').run(id, "2099-01-01T00:00:00Z", "t-" + id, id === "local" ? "2026-12-05T11:00:00Z" : "2026-12-05T10:00:00Z", "2026-12-05", "u1");
  db.prepare("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES ('from-parent','u1','nathan')").run();
  const rows = db.prepare(`SELECT s."createdAt",EXISTS(SELECT 1 FROM nathan_upstream_sessions u WHERE u.session_id=s.id) AS upstream FROM "session" s WHERE s."userId"=? AND julianday(s."expiresAt")>julianday('now') ORDER BY s."createdAt" LIMIT 50`).all("u1");
  assert.deepEqual(rows.map(r => r.upstream), [1, 0]);
});

test("enrollment codes: 125 random bits, grouped, normalised, digested with a domain prefix", async () => {
  const code = newEnrollmentCode();
  assert.match(code, /^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){4}$/);
  assert.notEqual(newEnrollmentCode(), code);
  assert.equal(normalizeEnrollmentCode(" " + code.toLowerCase().replace(/-/g, " ") + " "), code.replace(/-/g, ""));
  assert.equal(await enrollmentCodeDigest(code.toLowerCase()), await enrollmentCodeDigest(code));
  assert.match(await enrollmentCodeDigest(code), /^[0-9a-f]{64}$/);
  for (const bad of ["", "short", code + "X", code.replace(/^./, "U"), null, 42, "x".repeat(65)])
    assert.equal(await enrollmentCodeDigest(bad), null, String(bad));
});
