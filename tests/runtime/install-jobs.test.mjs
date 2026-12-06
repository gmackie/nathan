import test, { after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { bundle, migrate, randomKey, cookiesOf, start } from "./helpers.mjs";

const INSTALLER = "https://install.example.test";
const ACCOUNT = "a".repeat(32), ZONE = "b".repeat(32);
const API = "https://api.cloudflare.com/client/v4";
const manifest = {
  version: 1, release: "0.0.0+runtime-test", builtAt: "2026-11-21T00:00:00Z",
  worker: { mainModule: "worker.js", compatibilityDate: "2026-10-27", compatibilityFlags: ["nodejs_compat"], observability: { enabled: true } },
  files: [{ type: "module", name: "worker.js", path: "modules/worker.js", sha256: "0".repeat(64), size: 1, contentType: "application/javascript+module" }]
};

/** A small stateful Cloudflare API fake. */
const fresh = () => ({ databases: [], creates: 0, loseCreateResponse: false, rejectCreate: false, schemaObjects: 0,
  onList: null, manifestGate: null, manifestFetches: 0, query: null, statements: [], secrets: null, secretRows: undefined, secretReads: [] });
const cf = fresh();
beforeEach(() => Object.assign(cf, fresh()));
const ok = result => Response.json({ success: true, result });
async function cloudflare(request) {
  const url = new URL(request.url);
  if (url.origin === "https://dash.cloudflare.com" && url.pathname === "/oauth2/token")
    return Response.json({ access_token: "cf-access", refresh_token: "cf-refresh", expires_in: 3600 });
  if (url.origin !== new URL(API).origin) return new Response("unexpected " + url.href, { status: 599 });
  const path = url.pathname.replace("/client/v4", "") + url.search;
  if (path === "/user") return ok({ id: "cf-user-1", email: "owner@example.test" });
  if (path === "/accounts?per_page=100") return ok([{ id: ACCOUNT, name: "Test" }]);
  if (path.startsWith("/zones?account.id=")) return ok([{ id: ZONE, name: "example.test", status: "active" }]);
  if (path === "/accounts/" + ACCOUNT + "/workers/scripts") return ok([]);
  if (path === "/accounts/" + ACCOUNT + "/workers/domains") return ok([]);
  if (path.startsWith("/zones/" + ZONE + "/dns_records")) return ok([]);
  if (url.pathname.endsWith("/accounts/" + ACCOUNT + "/d1/database") && request.method === "GET") {
    if (cf.onList) await cf.onList();
    // Mirror the real API: substring name filter, 100 per page.
    const name = url.searchParams.get("name") || "", page = Number(url.searchParams.get("page") || 1);
    return ok(cf.databases.filter(d => d.name.includes(name)).slice((page - 1) * 100, page * 100));
  }
  if (path === "/accounts/" + ACCOUNT + "/d1/database" && request.method === "POST") {
    cf.creates++;
    if (cf.rejectCreate) return Response.json({ success: false, errors: [{ message: "quota exceeded" }] }, { status: 400 });
    const db = { uuid: crypto.randomUUID(), name: (await request.json()).name, created_at: new Date().toISOString() };
    cf.databases.push(db);
    // The database exists, but the installer never sees the response.
    if (cf.loseCreateResponse) return Response.json({ success: false, errors: [{ message: "timeout" }] }, { status: 504 });
    return ok(db);
  }
  const secrets = path.match(/^\/accounts\/[a-f0-9]{32}\/workers\/scripts\/([a-z0-9-]+)\/secrets$/);
  if (secrets && request.method === "GET") {
    cf.secretReads.push(secrets[1]);
    if (!Array.isArray(cf.secrets)) return Response.json({ success: false, errors: [{ message: "forbidden" }] }, { status: 403 });
    return ok(cf.secretRows ?? cf.secrets.map(name => ({ name, type: "secret_text" })));
  }
  if (/\/d1\/database\/[a-f0-9-]{36}\/query$/.test(path)) {
    if (cf.query) {
      const { sql, params } = await request.json();
      cf.statements.push(sql);
      return ok([{ success: true, results: cf.query(sql, params) }]);
    }
    return ok([{ success: true, results: [{ n: cf.schemaObjects }] }]);
  }
  return new Response("unexpected " + request.method + " " + path, { status: 599 });
}
async function assets(request) {
  const path = new URL(request.url).pathname;
  if (path === "/release/manifest.json") {
    cf.manifestFetches++;
    if (cf.manifestGate && cf.manifestFetches === cf.manifestGate.fetch) await cf.manifestGate.promise;
    return Response.json(manifest);
  }
  return new Response("not found", { status: 404 });
}

let mf, cookie;
const instances = [];
after(() => Promise.all(instances.map(m => m.dispose())));
async function setup() {
  mf = await start({
    scriptPath: bundle("installer"),
    d1Databases: { INSTALLER_DB: "installer-db-" + crypto.randomUUID() },
    serviceBindings: { ASSETS: assets },
    outboundService: cloudflare,
    bindings: { PUBLIC_ORIGIN: INSTALLER, CF_OAUTH_CLIENT_ID: "cf-client", CF_OAUTH_CLIENT_SECRET: "cf-secret",
      CF_OAUTH_SCOPES: "user-details.read", INSTALLER_ENCRYPTION_KEY: randomKey() }
  });
  instances.push(mf);
  const db = await mf.getD1Database("INSTALLER_DB");
  for (const file of readdirSync("migrations/installer").filter(f => f.endsWith(".sql")).sort())
    await migrate(db, "migrations/installer/" + file);
  const begin = await mf.dispatchFetch(INSTALLER + "/api/login", { redirect: "manual" });
  const state = cookiesOf(begin)["__Host-nathan-installer-state"].value;
  const callback = await mf.dispatchFetch(INSTALLER + "/api/callback?code=c&state=" + state,
    { redirect: "manual", headers: { Cookie: "__Host-nathan-installer-state=" + state } });
  cookie = "__Host-nathan-installer=" + cookiesOf(callback)["__Host-nathan-installer"].value;
}
const post = (path, body) => mf.dispatchFetch(INSTALLER + path, {
  method: "POST", body: JSON.stringify(body),
  headers: { Cookie: cookie, Origin: INSTALLER, "Content-Type": "application/json" }
});
async function startInstall() {
  const response = await post("/api/install/start", {
    accountId: ACCOUNT, hostname: "auth.example.test", name: "nathan-test", realmEnabled: false,
    securityProfile: "business", adminEmail: "owner@example.test"
  });
  assert.equal(response.status, 200, await response.clone().text());
  return (await response.json()).job.id;
}
const status = async id => (await (await mf.dispatchFetch(INSTALLER + "/api/install/status?id=" + id, { headers: { Cookie: cookie } })).json()).job;

test("an interrupted D1 create is adopted on retry instead of failing forever", async () => {
  await setup();
  const id = await startInstall();
  cf.loseCreateResponse = true;
  const first = await post("/api/install/advance", { id });
  assert.equal(first.status, 409, "lost create response surfaces as a retryable error");
  cf.loseCreateResponse = false;
  const retry = await post("/api/install/advance", { id });
  assert.equal(retry.status, 200, await retry.clone().text());
  const job = await status(id);
  assert.equal(job.stage, "schema");
  assert.equal(job.error, null);
  assert.equal(cf.creates, 1, "the retry must adopt, not create a second database");
});

test("a request that read the job before another finished the stage does not re-run it", async () => {
  await setup();
  const id = await startInstall();
  let release;
  // Whichever advance request reaches the release manifest second is held between
  // reading the job and claiming its lease, until the other request has finished.
  cf.manifestGate = { fetch: cf.manifestFetches + 2, promise: new Promise(resolve => { release = resolve; }) };
  const requests = [post("/api/install/advance", { id }), post("/api/install/advance", { id })];
  const tagged = requests.map((p, i) => p.then(response => ({ response, i })));
  const winner = await Promise.race(tagged);
  const firstResponse = winner.response;
  assert.equal(firstResponse.status, 200, await firstResponse.clone().text());
  release();
  const secondResponse = await requests[1 - winner.i];
  assert.equal(secondResponse.status, 409);
  assert.match((await secondResponse.json()).error, /refresh/i);
  const job = await status(id);
  assert.equal(job.stage, "schema");
  assert.equal(job.error, null, "a stale request must not record an error on the job");
  assert.equal(cf.creates, 1);
});

const jobRow = async id => (await mf.getD1Database("INSTALLER_DB"))
  .prepare("SELECT database_create_started_at AS startedAt, stage, error FROM nathan_install_jobs WHERE id=?").bind(id).first();

test("an interrupted create is not adopted once the database contains schema objects", async () => {
  await setup();
  const id = await startInstall();
  cf.loseCreateResponse = true;
  await post("/api/install/advance", { id });
  cf.loseCreateResponse = false;
  cf.schemaObjects = 1;
  const retry = await post("/api/install/advance", { id });
  assert.equal(retry.status, 409);
  assert.match((await retry.json()).error, /not empty/);
  assert.equal((await status(id)).stage, "database");
});

test("a same-named database the job never tried to create is never adopted", async () => {
  await setup();
  const id = await startInstall();
  // Appears after planning (planning refuses existing names) but before this job's create.
  cf.databases.push({ uuid: crypto.randomUUID(), name: "nathan-test-db", created_at: new Date().toISOString() });
  const response = await post("/api/install/advance", { id });
  assert.equal(response.status, 409);
  assert.match((await response.json()).error, /not recorded as owned/);
  assert.equal(cf.creates, 0);
});

test("a definite create rejection clears the marker, so a later database is not adopted", async () => {
  await setup();
  const id = await startInstall();
  cf.rejectCreate = true;
  assert.equal((await post("/api/install/advance", { id })).status, 409);
  assert.equal((await jobRow(id)).startedAt, null);
  cf.rejectCreate = false;
  cf.databases.push({ uuid: crypto.randomUUID(), name: "nathan-test-db", created_at: new Date().toISOString() });
  const retry = await post("/api/install/advance", { id });
  assert.equal(retry.status, 409);
  assert.match((await retry.json()).error, /not recorded as owned/);
});

test("a request whose lease was taken over performs no further Cloudflare writes", async () => {
  await setup();
  const id = await startInstall();
  cf.onList = async () => {
    // Simulate the lease expiring mid-stage and another request claiming the job.
    await (await mf.getD1Database("INSTALLER_DB"))
      .prepare("UPDATE nathan_install_jobs SET lease_token='other-request' WHERE id=?").bind(id).run();
  };
  const response = await post("/api/install/advance", { id });
  assert.equal(response.status, 409);
  assert.match((await response.json()).error, /lease expired/);
  assert.equal(cf.creates, 0, "the stale request must not create a database");
  const row = await jobRow(id);
  assert.equal(row.error, null, "a stale request must not overwrite the new holder's error state");
});

// ---- NATH-51 re-review SF-2: the bootstrap stage checks the NATHAN_PROVIDER_NATHAN Worker secret ----
/** A target D1 at the bootstrap stage: a verified owner account, a pending claim, no upstream in D1. */
function bootstrapDatabase({ reachable = false } = {}) {
  return sql => {
    if (/FROM "user" WHERE lower\("email"\)/.test(sql)) return [{ id: "u-owner", email: "owner@example.test", emailVerified: 1, role: "user" }];
    if (/SELECT cloudflare_user_id,admin_email,admin_user_id,state FROM nathan_bootstrap_status/.test(sql))
      return [{ cloudflare_user_id: "cf-user-1", admin_email: "owner@example.test", admin_user_id: null, state: "pending" }];
    if (/"providerId"=\'nathan\'/.test(sql)) return reachable ? [{ reachable: 1 }] : [];
    if (/SELECT state FROM nathan_bootstrap_status/.test(sql)) return [{ state: "identity_verified" }];
    return [];
  };
}
async function atBootstrap() {
  await setup();
  const id = await startInstall();
  await (await mf.getD1Database("INSTALLER_DB"))
    .prepare("UPDATE nathan_install_jobs SET stage='bootstrap', database_id=? WHERE id=?").bind(crypto.randomUUID(), id).run();
  return id;
}
const promoted = () => cf.statements.some(sql => /UPDATE "user" SET "role"/.test(sql) || /UPDATE nathan_bootstrap_status/.test(sql));

test("SF-2: the bootstrap stage refuses to bind the owner when the identity Worker holds NATHAN_PROVIDER_NATHAN", async () => {
  const id = await atBootstrap();
  cf.query = bootstrapDatabase();
  cf.secrets = ["BETTER_AUTH_SECRET", "NATHAN_PROVIDER_NATHAN"];
  const response = await post("/api/install/advance", { id });
  assert.equal(response.status, 409);
  assert.match((await response.json()).error, /Nathan upstream configured \(Worker secret NATHAN_PROVIDER_NATHAN\)[\s\S]*child promote/);
  assert.deepEqual(cf.secretReads, ["nathan-test"], "it reads the installed Worker's secret names");
  assert.equal(promoted(), false, "no role or claim change");
  assert.equal((await status(id)).stage, "bootstrap");
});

test("SF-2: the bootstrap stage fails closed when the Worker's secret names can't be read", async () => {
  const id = await atBootstrap();
  cf.query = bootstrapDatabase();
  cf.secrets = null;
  const response = await post("/api/install/advance", { id });
  assert.equal(response.status, 409);
  assert.match((await response.json()).error, /can't read the identity Worker's secret names/);
  assert.equal(promoted(), false);
});

test("PR #60 review: secret rows without a string name fail closed instead of passing the check", async () => {
  for (const rows of [[{ secret_name: "NATHAN_PROVIDER_NATHAN" }], [null], [{ name: 7 }]]) {
    const id = await atBootstrap();
    cf.query = bootstrapDatabase();
    cf.secrets = [];
    cf.secretRows = rows;
    const response = await post("/api/install/advance", { id });
    assert.equal(response.status, 409, JSON.stringify(rows));
    assert.match((await response.json()).error, /can't read the identity Worker's secret names/);
    assert.equal(promoted(), false);
  }
});

test("SF-2: without the secret, the link or the D1 row, the bootstrap stage binds the owner as before", async () => {
  const id = await atBootstrap();
  cf.query = bootstrapDatabase();
  cf.secrets = ["BETTER_AUTH_SECRET", "NATHAN_PROVIDER_GITHUB"];
  const response = await post("/api/install/advance", { id });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal((await response.json()).job.actionRequired?.kind, "security-enrollment");
  assert.ok(promoted(), "the owner is bound");
  // The D1 checks still come first: a reachable account is refused before the secret inventory is read.
  const second = await atBootstrap();
  cf.query = bootstrapDatabase({ reachable: true });
  cf.secretReads = [];
  const refused = await post("/api/install/advance", { id: second });
  assert.equal(refused.status, 409);
  assert.match((await refused.json()).error, /upstream can reach this account/);
  assert.deepEqual(cf.secretReads, []);
});
