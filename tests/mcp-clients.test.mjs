/**
 * NATH-57: MCP client registration and sealed secret delivery. Runs the real handlers
 * (src/auth/mcp-clients.ts) against every migration on node:sqlite, with a stand-in for Better
 * Auth's admin client endpoint, and the real `client deliver` against them through a fake forge.
 *
 * The load-bearing property: no tool result, error message or audit row contains a client secret,
 * and only the holder of the one-time private key can read the sealed copy.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, writeFile, chmod, stat, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { WRITE_TOOLS, requiredConfirm, isWriteTool } from "../src/mcp/protocol.mjs";
import { validateRedirectUris, importSealKey, hashClientSecret, clientAuth, registrationKey } from "../src/mcp/client-registration.mjs";
import { makeKey, deliver } from "../scripts/lib/client-command.mjs";

const { createMachineClient, createSealedDirectoryClient, registerClient, updateRedirects, rotateSecret, deleteClient, pickupHandoff } = await import("../src/auth/mcp-clients.ts");
const { setOAuthClientDisabledWithMcp } = await import("../src/auth/admin-service.ts");
const { clientApprovalStatus } = await import("../src/auth/client-approval.ts");

const ORIGIN = "https://id.example.test";
const ISSUER = ORIGIN + "/api/auth";
const ADMIN = "u-admin";
const PRINCIPAL = { actor: ADMIN, scopes: ["nathan:admin"], sessionId: "s-admin" };
const BETA = "https://beta.levelforge.example/api/auth/callback/nathan";
const PROD = "https://levelforge.example/api/auth/callback/nathan";

function setup({ realm = "" } = {}) {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,\'admin\')', ADMIN, "Admin", "admin@example.test");
  run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (?,?,?,unixepoch()+3600,unixepoch(),unixepoch())', "s-admin", "session-token-admin", ADMIN);
  // Better Auth seeds the admin MCP resource from src/auth/instance.ts.
  run('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (?,?,?,?)', "r-mcp", ORIGIN + "/mcp", "mcp", "0");
  const secrets = [], calls = [], inserted = [];
  let failCreate = false;
  const auth = {
    $context: Promise.resolve({ secret: "better-auth-secret-for-tests-0123456789", authCookies: { sessionToken: { name: "__Secure-nathan.session_token" } } }),
    api: {
      adminCreateOAuthClient: async ({ headers, body }) => {
        calls.push({ cookie: headers.get("Cookie"), body });
        if (failCreate) throw Error("refused");
        const n = secrets.length + 1, client_id = "client-" + n;
        const secret = body.token_endpoint_auth_method === "none" ? undefined : "issued-secret-" + n + "-" + crypto.randomUUID();
        secrets.push(secret);
        run('INSERT INTO "oauthClient"("id","clientId","clientSecret","name","redirectUris","disabled","tokenEndpointAuthMethod","userId","createdAt","metadata","scopes","grantTypes","clientCredentialsScopes","requirePKCE") VALUES (?,?,?,?,?,0,?,?,?,?,?,?,?,?)',
          client_id, client_id, secret ? await hashClientSecret(secret) : null, body.client_name, JSON.stringify(body.redirect_uris ?? []), body.token_endpoint_auth_method, ADMIN, "0",
          JSON.stringify(body.metadata ?? null), JSON.stringify(body.scope?.split(" ") ?? []), JSON.stringify(body.grant_types), JSON.stringify(body.client_credentials_scopes ?? []), body.require_pkce ? 1 : 0);
        inserted.push(db.prepare("SELECT disabled FROM oauthClient WHERE clientId=?").get(client_id).disabled);
        for (const resource of body.resources ?? [])
          run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (?,?,?,?)', crypto.randomUUID(), client_id, resource, "0");
        return { client_id, client_secret: secret, client_name: body.client_name };
      }
    }
  };
  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN, NATHAN_REALM_APEX: realm };
  const rows = (sql, ...p) => db.prepare(sql).all(...p).map(r => ({ ...r }));

  return { db, run, env, auth, secrets, calls, rows, inserted, fail: v => { failCreate = v; } };
}

/**
 * NATH-68 owner decision: enabling a Studio-only client over MCP never enables it. It returns a
 * one-time passkey approval link (src/auth/client-approval.ts) and the client stays disabled.
 */
async function assertApprovalOnly(t, clientId) {
  const result = await setOAuthClientDisabledWithMcp(t.env, clientId, false, ADMIN);
  assert.equal(result.approvalRequired, true);
  assert.equal(result.disabled, true);
  assert.match(result.approvalUrl, new RegExp("^" + ORIGIN + "/approve/oauth-client/[A-Za-z0-9_-]{43}$"));
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?', clientId)[0].disabled, 1);
  const token = result.approvalUrl.split("/").pop();
  const stored = JSON.stringify(t.rows("SELECT * FROM nathan_oauth_client_approvals"));
  assert.ok(!stored.includes(token), "only a digest of the approval token is stored");
  assert.ok(!JSON.stringify(t.rows("SELECT * FROM nathan_security_audit")).includes(token), "the token is never audited");
  return result;
}

const sealKey = async () => makeKey({ keyDir: await mkdtemp(join(tmpdir(), "nathan-keys-")) });
const registerArgs = (sealTo, over = {}) => ({ app: "levelforge", stage: "staging", name: "LevelForge beta", redirectUris: [BETA], sealTo, confirm: "CONFIRM REGISTER levelforge/staging", ...over });

/** Everything a caller or auditor could see: results, errors, audit rows and handoff metadata. */
function assertNoSecret(t, secrets, ...visible) {
  const text = JSON.stringify(visible);
  for (const secret of secrets.filter(Boolean)) assert.ok(!text.includes(secret), "a client secret leaked into visible output");
  const audit = JSON.stringify(t.rows("SELECT * FROM nathan_security_audit"));
  for (const secret of secrets.filter(Boolean)) assert.ok(!audit.includes(secret), "a client secret leaked into the audit log");
}

/** A fetch that serves discovery and the real pickup handler. */
function fakeIssuer(t, issuer = ISSUER) {
  return async (url, init = {}) => {
    if (url === ISSUER + "/.well-known/openid-configuration") return Response.json({ issuer });
    if (url === ORIGIN + "/mcp/handoff")
      return pickupHandoff(new Request(url, { method: "POST", headers: init.headers, body: init.body }), t.env);
    return new Response(null, { status: 404 });
  };
}
/** A fake forge that records `secret set` calls (key, stage, stdin) to a file. */
async function fakeForge() {
  const dir = await mkdtemp(join(tmpdir(), "nathan-forge-"));
  const bin = join(dir, "forge"), log = join(dir, "log.jsonl");
  await writeFile(bin, "#!/usr/bin/env node\nconst fs=require('fs');const a=process.argv.slice(2);let i='';process.stdin.on('data',d=>i+=d).on('end',()=>{" +
    "if(process.env.FAKE_FORGE_FAIL&&a[1]==='set')process.exit(3);fs.appendFileSync(" + JSON.stringify(log) + ",JSON.stringify({args:a,stdin:i})+'\\n');console.log('echo '+i);});\n");
  await chmod(bin, 0o755);
  return { bin, entries: async () => (await readFile(log, "utf8").catch(() => "")).trim().split("\n").filter(Boolean).map(JSON.parse) };
}

// ---- Validation ---------------------------------------------------------------------------------

test("redirect URIs must be exact https, with no wildcard, fragment, userinfo or issuer host", () => {
  const ok = (uris, confidential = true) => validateRedirectUris(uris, { issuerOrigin: ORIGIN, confidential });
  assert.deepEqual(ok([BETA, PROD]), [BETA, PROD]);
  for (const bad of ["https://*.levelforge.example/cb", "https://levelforge.example/cb#x", "https://u:p@levelforge.example/cb",
    "https://levelforge.example/cb%2A", "http://levelforge.example/cb", "https://LevelForge.example/cb", "https://levelforge.example",
    "https://id.example.test/cb", "javascript:alert(1)", "https://localhost/cb", "https://10.0.0.1/cb", " https://levelforge.example/cb", "https://levelforge.example/a\\b"])
    assert.throws(() => ok([bad]), undefined, bad);
  assert.throws(() => ok([BETA, BETA]), /Duplicate/);
  assert.throws(() => ok([]), /1-5/);
  assert.throws(() => ok(Array(6).fill(0).map((_, i) => BETA + i)), /1-5/);
  // Loopback http only for public clients, and only as an IP literal.
  assert.deepEqual(ok(["http://127.0.0.1:8123/cb"], false), ["http://127.0.0.1:8123/cb"]);
  assert.deepEqual(ok(["http://[::1]:8123/cb"], false), ["http://[::1]:8123/cb"]);
  assert.throws(() => ok(["http://127.0.0.1:8123/cb"], true), /public/);
  assert.throws(() => ok(["http://localhost:8123/cb"], false), /127.0.0.1/);
});

test("labels, auth methods and seal keys are validated", async () => {
  assert.equal(registrationKey("levelforge", "staging"), "levelforge/staging");
  assert.throws(() => registrationKey("LevelForge", "staging"));
  assert.throws(() => registrationKey("levelforge", "a/b"));
  assert.deepEqual(clientAuth(undefined, undefined), { confidential: true, method: "client_secret_basic" });
  assert.deepEqual(clientAuth("confidential", "client_secret_post"), { confidential: true, method: "client_secret_post" });
  assert.deepEqual(clientAuth("public"), { confidential: false, method: "none" });
  assert.throws(() => clientAuth("confidential", "none"));
  assert.throws(() => clientAuth("public", "client_secret_basic"));
  const { sealTo } = await sealKey();
  await importSealKey(sealTo);
  await assert.rejects(importSealKey({ ...sealTo, d: "AAAA" }), /private key/);
  await assert.rejects(importSealKey({ ...sealTo, x: sealTo.x.slice(0, -2) + "AA" }), /valid P-256/);
  await assert.rejects(importSealKey({ kty: "OKP", crv: "X25519", x: "abc" }), /P-256/);
});

test("every new write tool needs its own exact confirm string", () => {
  for (const name of ["nathan_client_register", "nathan_client_update_redirects", "nathan_client_rotate_secret", "nathan_client_delete"]) {
    assert.ok(isWriteTool(name));
    assert.ok(WRITE_TOOLS.find(t => t.name === name).inputSchema.required.includes("confirm"));
  }
  assert.equal(requiredConfirm("nathan_client_register", { app: "levelforge", stage: "staging" }), "CONFIRM REGISTER levelforge/staging");
  assert.equal(requiredConfirm("nathan_client_update_redirects", { clientId: "c1" }), "CONFIRM REDIRECTS c1");
  assert.equal(requiredConfirm("nathan_client_rotate_secret", { clientId: "c1" }), "CONFIRM ROTATE c1");
  assert.equal(requiredConfirm("nathan_client_delete", { clientId: "c1" }), "CONFIRM DELETE c1");
});

// ---- Registration -------------------------------------------------------------------------------

test("register creates a disabled client as the admin session and returns no secret", async () => {
  const t = setup();
  const { sealTo, keyThumbprint } = await sealKey();
  const result = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  assert.equal(result.created, true);
  assert.equal(result.clientId, "client-1");
  assert.equal(result.disabled, true);
  assert.equal(result.issuer, ISSUER);
  assert.equal(result.handoff.keyThumbprint, keyThumbprint);
  assert.match(result.deliver, /client deliver --handoff nh_[A-Za-z0-9_-]{22} --issuer https:\/\/id\.example\.test\/api\/auth --app levelforge --stage staging /);
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient"')[0].disabled, 1);
  // Better Auth was called as the token's own session, signed like Better Auth signs it.
  assert.match(t.calls[0].cookie, /^__Secure-nathan\.session_token=session-token-admin\.[A-Za-z0-9%]+$/);
  assert.equal(t.calls[0].body.require_pkce, true);
  assert.equal(t.calls[0].body.scope, "openid profile email offline_access", "no Nathan API scopes");
  assert.equal(t.calls[0].body.token_endpoint_auth_method, "client_secret_basic");
  assert.deepEqual(t.calls[0].body.redirect_uris, [BETA]);
  assert.deepEqual(t.rows("SELECT outcome FROM nathan_security_audit WHERE action='mcp_client_register' ORDER BY rowid").map(r => r.outcome), ["attempted", "succeeded_disabled"]);
  // The parked copy is ciphertext only.
  const parked = t.rows("SELECT sealed FROM nathan_mcp_secret_handoffs");
  assert.equal(parked.length, 1);
  assertNoSecret(t, t.secrets, result, parked);
});

test("register is idempotent per app and stage", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const first = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  const again = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  assert.equal(again.created, false);
  assert.equal(again.clientId, first.clientId);
  assert.equal(again.redirectUrisMatch, true);
  assert.equal(again.handoff, undefined);
  const changed = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo, { redirectUris: [BETA.replace("nathan", "gmacko")] }));
  assert.equal(changed.redirectUrisMatch, false);
  assert.equal(t.calls.length, 1, "no second client was created");
  // Production is a separate registration.
  const prod = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo, { stage: "production", name: "LevelForge", redirectUris: [PROD] }));
  assert.equal(prod.created, true);
  assert.notEqual(prod.clientId, first.clientId);
  assertNoSecret(t, t.secrets, first, again, changed, prod);
});

test("a concurrent registration for the same key creates one client", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const outcomes = await Promise.allSettled([1, 2, 3].map(() => registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo))));
  assert.equal(t.calls.length, 1);
  assert.equal(t.rows('SELECT COUNT(*) AS n FROM "oauthClient"')[0].n, 1);
  assert.equal(outcomes.filter(o => o.status === "fulfilled" && o.value.created).length, 1);
});

test("a failed creation leaves no client and no claim, and the retry succeeds", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  t.fail(true);
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo)), /refused/);
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_client_registrations")[0].n, 0);
  assert.equal(t.rows("SELECT outcome FROM nathan_security_audit ORDER BY rowid DESC LIMIT 1")[0].outcome, "failed");
  t.fail(false);
  assert.equal((await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo))).created, true);
});

test("register refuses bad input before creating anything", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const refuse = (over, pattern) => assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo, over)), pattern);
  await refuse({ sealTo: undefined }, /sealTo/);
  await refuse({ sealTo: { ...sealTo, d: "x" } }, /private key/);
  await refuse({ clientType: "public" }, /omit sealTo/);
  await refuse({ redirectUris: ["https://*.levelforge.example/cb"] }, /exact/);
  await refuse({ name: "" }, /name/);
  assert.equal(t.calls.length, 0);
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_client_registrations")[0].n, 0);
});

test("a public PKCE client gets no secret and no handoff", async () => {
  const t = setup();
  const result = await registerClient(t.env, t.auth, PRINCIPAL,
    { app: "levelforge", stage: "mobile", name: "LevelForge app", clientType: "public", redirectUris: ["http://127.0.0.1:7777/cb"], confirm: "x" });
  assert.equal(result.created, true);
  assert.equal(result.handoff, undefined);
  assert.equal(result.tokenEndpointAuthMethod, "none");
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_secret_handoffs")[0].n, 0);
});

// ---- Delivery -----------------------------------------------------------------------------------

test("client deliver picks up once, checks issuer and stage, and pipes the values to forge without printing them", async () => {
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-keys-"));
  const { sealTo, keyFile } = await makeKey({ keyDir });
  const registered = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  const forge = await fakeForge();
  const base = { handoff: registered.handoff.id, issuer: ISSUER, app: "levelforge", stage: "staging", "key-dir": keyDir, apply: true };

  // Refusals that use nothing up: no --apply, wrong discovery issuer.
  await assert.rejects(deliver({ ...base, apply: false }, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } }), /--apply/);
  await assert.rejects(deliver(base, { fetchImpl: fakeIssuer(t, "https://evil.example/api/auth"), forge: { bin: forge.bin } }), /discovery issuer/);
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_secret_handoffs")[0].n, 1, "the handoff is still parked");

  // --app is required and must match the registration.
  await assert.rejects(deliver({ ...base, app: undefined }, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } }), /--app/);
  // Delivering a staging client to production, or to another app, is refused after decryption, and is retryable.
  await assert.rejects(deliver({ ...base, app: "otherapp" }, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } }), /registered for app levelforge/);
  await assert.rejects(deliver({ ...base, stage: "production" }, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } }), /registered for stage staging/);
  assert.equal((await forge.entries()).filter(e => e.args[1] === "set").length, 0);

  const result = await deliver(base, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } });
  assert.deepEqual(result.delivered, ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"]);
  const sets = (await forge.entries()).filter(e => e.args[1] === "set");
  assert.deepEqual(sets.map(e => e.args), ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"].map(k => ["secret", "set", k, "--stage", "staging", "--stdin"]));
  assert.deepEqual(sets.map(e => e.stdin), [ISSUER + "\n", "client-1\n", t.secrets[0] + "\n"]);
  // The delivered secret is the one Better Auth issued (it verifies against the stored hash).
  assert.equal(await hashClientSecret(t.secrets[0]), t.rows('SELECT "clientSecret" FROM "oauthClient"')[0].clientSecret);
  // Key and sealed copy are gone; the handoff was used up and audited.
  assert.deepEqual(await readdir(keyDir), []);
  await assert.rejects(stat(keyFile));
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_secret_handoffs")[0].n, 0);
  const pickupAudit = t.rows("SELECT actor,target,outcome FROM nathan_security_audit WHERE action='mcp_secret_handoff'")[0];
  assert.equal(pickupAudit.outcome, "picked_up");
  assert.equal(pickupAudit.actor, "handoff_pickup", "the unauthenticated picker is not recorded as the admin");
  assert.match(pickupAudit.target, /issued_by=u-admin/);
  assertNoSecret(t, t.secrets, registered, result);
  // A second pickup finds nothing.
  const again = await pickupHandoff(new Request(ORIGIN + "/mcp/handoff", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ handoff: base.handoff }) }), t.env);
  assert.equal(again.status, 404);
});

test("a failed forge call keeps only the sealed copy, and the retry delivers", async () => {
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-keys-"));
  const { sealTo } = await makeKey({ keyDir });
  const registered = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  const forge = await fakeForge();
  const values = { handoff: registered.handoff.id, issuer: ISSUER, app: "levelforge", stage: "staging", "key-dir": keyDir, apply: true };
  process.env.FAKE_FORGE_FAIL = "1";
  try { await assert.rejects(deliver(values, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } }), /exited with status 3/); }
  finally { delete process.env.FAKE_FORGE_FAIL; }
  const files = await readdir(keyDir);
  assert.equal(files.length, 2);
  for (const file of files) {
    assert.equal((await stat(join(keyDir, file))).mode & 0o777, 0o600);
    assert.ok(!(await readFile(join(keyDir, file), "utf8")).includes(t.secrets[0]), "no plaintext secret on disk");
  }
  await deliver(values, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } });
  assert.equal((await forge.entries()).filter(e => e.args[1] === "set").at(-1).stdin, t.secrets[0] + "\n");
});

test("pickup refuses malformed, expired and unknown handoffs", async () => {
  const t = setup();
  const post = (body, contentType = "application/json") => pickupHandoff(new Request(ORIGIN + "/mcp/handoff", { method: "POST", headers: { "Content-Type": contentType }, body }), t.env);
  assert.equal((await post(JSON.stringify({ handoff: "nope" }))).status, 400);
  assert.equal((await post("x".repeat(300))).status, 400);
  assert.equal((await post("{}", "text/plain")).status, 415);
  assert.equal((await post(JSON.stringify({ handoff: "nh_" + "A".repeat(22) }))).status, 404);
  t.run("INSERT INTO nathan_mcp_secret_handoffs(id,client_id,key_thumbprint,sealed,created_by,expires_at) VALUES (?,?,?,?,?,unixepoch()-1)", "nh_" + "B".repeat(22), "c", "k", "jwe", ADMIN);
  assert.equal((await post(JSON.stringify({ handoff: "nh_" + "B".repeat(22) }))).status, 404);
  assert.equal((await pickupHandoff(new Request(ORIGIN + "/mcp/handoff"), t.env)).status, 405);
});

// ---- Update, rotate, delete ---------------------------------------------------------------------

test("rotate replaces the secret, seals the new one, and never returns it", async () => {
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-keys-"));
  const first = await makeKey({ keyDir });
  const registered = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(first.sealTo));
  const before = t.rows('SELECT "clientSecret" FROM "oauthClient"')[0].clientSecret;
  const second = await makeKey({ keyDir });
  const rotated = await rotateSecret(t.env, PRINCIPAL, { clientId: registered.clientId, sealTo: second.sealTo, confirm: "x" });
  assert.equal(rotated.rotated, true);
  assert.equal(rotated.handoff.keyThumbprint, second.keyThumbprint);
  const after = t.rows('SELECT "clientSecret" FROM "oauthClient"')[0].clientSecret;
  assert.notEqual(after, before);
  const forge = await fakeForge();
  await deliver({ handoff: rotated.handoff.id, issuer: ISSUER, app: "levelforge", stage: "staging", "key-dir": keyDir, apply: true }, { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } });
  const delivered = (await forge.entries()).find(e => e.args[2] === "NATHAN_CLIENT_SECRET").stdin.trim();
  assert.equal(await hashClientSecret(delivered), after, "the delivered secret matches the stored hash");
  assertNoSecret(t, [...t.secrets, delivered], registered, rotated);
});

test("update, rotate and delete apply only to clients registered through MCP", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  t.run('INSERT INTO "oauthClient"("id","clientId","clientSecret","name","redirectUris","disabled","tokenEndpointAuthMethod") VALUES (?,?,?,?,?,0,?)',
    "studio", "studio-client", "hash", "MCP admin", JSON.stringify(["https://agent.example/cb"]), "client_secret_basic");
  await assert.rejects(updateRedirects(t.env, PRINCIPAL, { clientId: "studio-client", redirectUris: ["https://attacker.example/cb"] }), /Identity Studio/);
  await assert.rejects(rotateSecret(t.env, PRINCIPAL, { clientId: "studio-client", sealTo }), /Identity Studio/);
  await assert.rejects(deleteClient(t.env, PRINCIPAL, { clientId: "studio-client" }), /Identity Studio/);
  assert.equal(t.rows('SELECT "redirectUris" FROM "oauthClient" WHERE "clientId"=\'studio-client\'')[0].redirectUris, JSON.stringify(["https://agent.example/cb"]));
  assert.deepEqual(t.rows("SELECT action,outcome FROM nathan_security_audit WHERE outcome='failed'").map(r => r.action),
    ["mcp_client_redirects", "mcp_client_rotate", "mcp_client_delete"]);
});

test("update redirects validates and replaces the list", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  await assert.rejects(updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: ["https://*.levelforge.example/cb"] }), /exact/);
  const next = [BETA, "https://beta2.levelforge.example/api/auth/callback/nathan"];
  const result = await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: next });
  assert.deepEqual(result.redirectUris, next);
  assert.deepEqual(result.previous, [BETA]);
  assert.equal(t.rows('SELECT "redirectUris" FROM "oauthClient"')[0].redirectUris, JSON.stringify(next));
});

test("delete removes the client, its tokens, handoffs and registration, so the key can be registered again", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  t.run('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (?,?,?,?,0,0)', "consent-1", clientId, ADMIN, "openid");
  const result = await deleteClient(t.env, PRINCIPAL, { clientId });
  assert.equal(result.deleted, true);
  for (const table of ['"oauthClient"', '"oauthConsent"', "nathan_mcp_secret_handoffs", "nathan_mcp_client_registrations"])
    assert.equal(t.rows("SELECT COUNT(*) AS n FROM " + table)[0].n, 0, table);
  assert.equal((await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo))).created, true);
});

test("hosts inside a verified domain-wide realm are sent to the realm flow", async () => {
  const t = setup();
  t.env.NATHAN_ISSUER = "https://login.example.test";
  t.env.NATHAN_REALM_APEX = "example.test";
  t.run("INSERT INTO nathan_domain_realms(apex,issuer_hostname,account_id,zone_id,registered_by,registration_mode) VALUES ('example.test','login.example.test','acct','zone','installer','approved-only')");
  const { sealTo } = await sealKey();
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo, { redirectUris: ["https://app.example.test/cb"] })), /domain-wide SSO/);
  assert.equal(t.calls.length, 0);
  assert.equal((await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo))).created, true, "hosts outside the realm still register");
});

test("--skip-issuer leaves NATHAN_ISSUER alone", async () => {
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-keys-"));
  const { sealTo } = await makeKey({ keyDir });
  const registered = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  const forge = await fakeForge();
  const result = await deliver({ handoff: registered.handoff.id, issuer: ISSUER, app: "levelforge", stage: "staging", "key-dir": keyDir, apply: true, "skip-issuer": true },
    { fetchImpl: fakeIssuer(t), forge: { bin: forge.bin } });
  assert.deepEqual(result.delivered, ["NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"]);
  assert.deepEqual((await forge.entries()).filter(e => e.args[1] === "set").map(e => e.args[2]), ["NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"]);
});

test("redirect changes and rotation on a live client disable it, revoke its grants and leave re-enabling to Studio", async () => {
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-keys-"));
  const { sealTo } = await makeKey({ keyDir });
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  // Onboarding: while it was never enabled, MCP may change and enable it.
  await rotateSecret(t.env, PRINCIPAL, { clientId, sealTo: (await makeKey({ keyDir })).sealTo });
  await setOAuthClientDisabledWithMcp(t.env, clientId, false, ADMIN);
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient"')[0].disabled, 0);
  t.run('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (?,?,?,?,0,0)', "consent-1", clientId, ADMIN, "openid");

  const moved = await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: ["https://attacker.example/cb"] });
  assert.equal(moved.studioEnableRequired, true);
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient"')[0].disabled, 1);
  assert.equal(t.rows('SELECT COUNT(*) AS n FROM "oauthConsent"')[0].n, 0, "consents for the old destination are gone");
  await assertApprovalOnly(t, clientId);
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient"')[0].disabled, 1);
  // Studio's enable clears the lock (src/auth/studio-api/clients.ts); simulate it, then rotation locks it again.
  t.run("UPDATE nathan_mcp_client_registrations SET studio_enable_required=0");
  await setOAuthClientDisabledWithMcp(t.env, clientId, false, ADMIN);
  const rotated = await rotateSecret(t.env, PRINCIPAL, { clientId, sealTo: (await makeKey({ keyDir })).sealTo });
  assert.match(rotated.note, /Identity Studio/);
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient"')[0].disabled, 1);
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_secret_handoffs WHERE client_id=?", clientId)[0].n, 1, "older handoffs for the client are dropped");
  assert.deepEqual(t.rows("SELECT outcome FROM nathan_security_audit WHERE action IN ('mcp_client_redirects','mcp_client_rotate') AND outcome LIKE 'succeeded%' ORDER BY rowid").map(r => r.outcome),
    ["succeeded", "succeeded_disabled_studio_enable_required", "succeeded_disabled_studio_enable_required"]);
});

test("NATH-68 review B1: a live client disabled over MCP is enabled again only in Studio, so disable, redirect, enable can't take it over", async () => {
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-keys-"));
  const { sealTo } = await makeKey({ keyDir });
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  // Onboarding: never enabled, so MCP may disable and enable it freely.
  await setOAuthClientDisabledWithMcp(t.env, clientId, true, ADMIN);
  await setOAuthClientDisabledWithMcp(t.env, clientId, false, ADMIN);
  // Live now. Disable over MCP, then a redirect change on the disabled client, then enable: refused.
  await setOAuthClientDisabledWithMcp(t.env, clientId, true, ADMIN);
  const moved = await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: ["https://attacker.example/cb"] });
  assert.ok(moved);
  await assertApprovalOnly(t, clientId);
  // Asking again replaces the earlier approval: one pending approval per client.
  await assertApprovalOnly(t, clientId);
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals")[0].n, 1);
  // Review S3: the approval records the asking MCP client, why a person must enable the client and
  // the redirects it had before the change, for the page to show.
  const asked = await setOAuthClientDisabledWithMcp(t.env, clientId, false, ADMIN, "agent-client");
  assert.deepEqual(asked.reasons, ["disabled_live", "redirects_changed"]);
  assert.deepEqual(t.rows("SELECT requester_client_id, reasons, previous_redirect_uris FROM nathan_oauth_client_approvals"),
    [{ requester_client_id: "agent-client", reasons: "disabled_live redirects_changed", previous_redirect_uris: JSON.stringify([BETA]) }]);
  // A second redirect change keeps the redirects of the live app, not the attacker's intermediate ones.
  await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: ["https://attacker2.example/cb"] });
  assert.equal(t.rows("SELECT studio_enable_previous_redirects AS p FROM nathan_mcp_client_registrations WHERE client_id=?", clientId)[0].p, JSON.stringify([BETA]));
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals")[0].n, 0, "the redirect change voided the approval");
  // A disable over MCP of a client that is already disabled is not a reason.
  await setOAuthClientDisabledWithMcp(t.env, clientId, true, ADMIN);
  assert.equal(t.rows("SELECT studio_enable_reasons AS r FROM nathan_mcp_client_registrations WHERE client_id=?", clientId)[0].r, "disabled_live redirects_changed");
  // The built-in admin MCP client is never enabled over MCP either.
  t.run('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","createdAt") VALUES (?,?,?,?,1,?)', "nathan-mcp", "nathan-mcp", "Nathan MCP", "[]", "0");
  assert.deepEqual((await assertApprovalOnly(t, "nathan-mcp")).reasons, ["admin_mcp"]);
});

test("a registration whose claim was taken over does not link or deliver its client", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  // While the first call is inside Better Auth, its claim goes stale and a second caller takes it over.
  const original = t.auth.api.adminCreateOAuthClient;
  t.auth.api.adminCreateOAuthClient = async input => {
    t.run("UPDATE nathan_mcp_client_registrations SET claim_token='someone-else', claimed_at=unixepoch()");
    return original(input);
  };
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo)), /taken over/);
  assert.equal(t.rows('SELECT COUNT(*) AS n FROM "oauthClient"')[0].n, 0, "its client was removed");
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_mcp_secret_handoffs")[0].n, 0, "nothing was parked");
  assert.equal(t.rows("SELECT claim_token FROM nathan_mcp_client_registrations")[0].claim_token, "someone-else", "the other caller's claim is untouched");
});

test("clients Studio linked to an API resource are not managed over MCP", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  t.run("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES (?,'agent',?)", clientId, ADMIN);
  await assert.rejects(updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: [PROD] }), /Identity Studio/);
  await assert.rejects(rotateSecret(t.env, PRINCIPAL, { clientId, sealTo }), /Identity Studio/);
});

test("deliver refuses a key directory that is a link or open to others", async () => {
  const { symlink, mkdir: mk } = await import("node:fs/promises");
  const real = await mkdtemp(join(tmpdir(), "nathan-real-"));
  const link = join(await mkdtemp(join(tmpdir(), "nathan-link-")), "keys");
  await symlink(real, link);
  await assert.rejects(makeKey({ keyDir: link }), /not a link/);
  const open = join(real, "open");
  await mk(open, { mode: 0o777 });
  await chmod(open, 0o777);
  await makeKey({ keyDir: open });
  assert.equal((await stat(open)).mode & 0o777, 0o700, "group and world access are removed");
});

// ---- NATH-68: admin MCP clients (T3 Code) -------------------------------------------------------

const T3 = "http://127.0.0.1:3773/oauth/mcp-client/callback";
const RELAY = "https://desk.t3coderelay.example/oauth/mcp-client/callback";
const adminMcpArgs = (over = {}) => ({ app: "t3", stage: "desktop", name: "T3 Code", purpose: "admin-mcp", redirectUris: [T3, RELAY],
  confirm: "CONFIRM REGISTER ADMIN MCP t3/desktop", ...over });

test("an admin MCP registration has its own confirm string", () => {
  assert.equal(requiredConfirm("nathan_client_register", adminMcpArgs()), "CONFIRM REGISTER ADMIN MCP t3/desktop");
  assert.equal(requiredConfirm("nathan_client_register", { app: "t3", stage: "desktop" }), "CONFIRM REGISTER t3/desktop");
  const schema = WRITE_TOOLS.find(t => t.name === "nathan_client_register").inputSchema;
  assert.deepEqual(schema.properties.purpose.enum, ["sign-in", "admin-mcp"]);
});

test("an admin MCP client is public, native, linked to /mcp only, scoped for the admin MCP, and Studio must enable it", async () => {
  const t = setup();
  const result = await registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs());
  assert.equal(result.created, true);
  assert.equal(result.purpose, "admin-mcp");
  assert.equal(result.disabled, true);
  assert.equal(result.handoff, undefined);
  assert.equal(result.resource, ORIGIN + "/mcp");
  const body = t.calls[0].body;
  assert.equal(body.token_endpoint_auth_method, "none");
  assert.equal(body.application_type, "native");
  assert.equal(body.require_pkce, true);
  assert.equal(body.skip_consent, false);
  assert.deepEqual(body.grant_types, ["authorization_code", "refresh_token"]);
  assert.deepEqual(body.resources, [ORIGIN + "/mcp"]);
  assert.deepEqual(body.scope.split(" ").sort(), ["nathan:admin", "nathan:read", "offline_access", "openid"]);
  assert.deepEqual(body.redirect_uris, [T3, RELAY]);
  assert.deepEqual(t.rows("SELECT purpose, studio_enable_required FROM nathan_mcp_client_registrations"), [{ purpose: "admin-mcp", studio_enable_required: 1 }]);
  await assertApprovalOnly(t, result.clientId);
  assert.ok(t.rows("SELECT target FROM nathan_security_audit WHERE outcome='succeeded_disabled'")[0].target.includes("purpose=admin-mcp"));
  // Its redirects remain manageable over MCP despite the /mcp link, with the same rules.
  const updated = await updateRedirects(t.env, PRINCIPAL, { clientId: result.clientId, redirectUris: [T3] });
  assert.deepEqual(updated.redirectUris, [T3]);
  await assert.rejects(updateRedirects(t.env, PRINCIPAL, { clientId: result.clientId, redirectUris: ["http://127.0.0.1:3773/"] }), /callback path/);
  // Retrying returns the client; the same key with the other purpose is refused.
  assert.equal((await registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs())).created, false);
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs({ purpose: undefined, clientType: "public", confirm: "x" })), /purpose admin-mcp/);
  await deleteClient(t.env, PRINCIPAL, { clientId: result.clientId });
  assert.equal(t.rows('SELECT COUNT(*) AS n FROM "oauthClientResource"')[0].n, 0);
});

test("admin MCP registrations refuse confidential clients, bare-origin, query, localhost and wildcard redirects", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs({ clientType: "confidential", sealTo })), /public/);
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs({ sealTo })), /omit sealTo/);
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs({ tokenEndpointAuthMethod: "client_secret_basic" })), /PKCE/);
  for (const uri of ["http://127.0.0.1:3773/", "http://127.0.0.1:3773/cb?x=1", "http://localhost:3773/cb", "https://*.t3coderelay.example/cb", "https://id.example.test/cb"])
    await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs({ redirectUris: [uri] })), Error, uri);
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs({ purpose: "root" })), /purpose/);
  assert.equal(t.calls.length, 0, "nothing was created");
});

test("a sign-in public loopback client is native; a sign-in client linked to /mcp is still Studio's", async () => {
  const t = setup();
  const result = await registerClient(t.env, t.auth, PRINCIPAL,
    { app: "levelforge", stage: "mobile", name: "LevelForge app", clientType: "public", redirectUris: ["http://127.0.0.1:7777/cb"], confirm: "x" });
  assert.equal(t.calls[0].body.application_type, "native");
  assert.equal(t.calls[0].body.resources, undefined);
  assert.equal(t.calls[0].body.scope, "openid profile email offline_access");
  t.run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (?,?,?,?)', "l1", result.clientId, ORIGIN + "/mcp", "0");
  await assert.rejects(updateRedirects(t.env, PRINCIPAL, { clientId: result.clientId, redirectUris: ["http://127.0.0.1:7777/cb2"] }), /Identity Studio/);
});

test("migration 0050 lets the seeded admin MCP resource keep offline_access, touching nothing else", async () => {
  const { readFileSync } = await import("node:fs");
  const t = setup();
  const OLD = '["nathan:read","nathan:admin"]';
  t.run('UPDATE "oauthResource" SET "allowedScopes"=? WHERE "identifier"=?', OLD, ORIGIN + "/mcp");
  t.run('INSERT INTO "oauthResource"("id","identifier","name","allowedScopes","createdAt") VALUES (?,?,?,?,?)', "r2", "https://api.example.test/mcp", "x", '["nathan:api"]', "0");
  t.run('INSERT INTO "oauthResource"("id","identifier","name","allowedScopes","createdAt") VALUES (?,?,?,?,?)', "r3", "https://api.example.test/other", "x", OLD, "0");
  t.db.exec(readFileSync("migrations/0051_admin_mcp_offline_access.sql", "utf8"));
  assert.deepEqual(t.rows('SELECT "identifier","allowedScopes" FROM "oauthResource" ORDER BY "identifier"'), [
    { identifier: "https://api.example.test/mcp", allowedScopes: '["nathan:api"]' },
    { identifier: "https://api.example.test/other", allowedScopes: OLD },
    { identifier: ORIGIN + "/mcp", allowedScopes: '["nathan:read","nathan:admin","offline_access"]' }
  ]);
});

test("NATH-68: an ordinary, never-enabled sign-in client still enables over MCP directly", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  const enabled = await setOAuthClientDisabledWithMcp(t.env, clientId, false, ADMIN);
  assert.equal(enabled.disabled, false);
  assert.equal(enabled.approvalRequired, undefined);
  assert.equal(t.rows('SELECT "disabled" FROM "oauthClient"')[0].disabled, 0);
  assert.equal(t.rows("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals")[0].n, 0);
  assert.equal((await clientApprovalStatus(t.env, clientId)).state, "enabled");
});

test("NATH-68: a pending approval is reported without its link, expires, and is voided by any change to the client", async () => {
  const t = setup();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, adminMcpArgs());
  assert.equal((await clientApprovalStatus(t.env, clientId)).state, "none");
  const requested = await assertApprovalOnly(t, clientId);
  const status = await clientApprovalStatus(t.env, clientId);
  assert.equal(status.state, "pending");
  assert.equal(status.enabled, false);
  assert.equal(status.needsPerson, true);
  assert.equal(status.needsPlan, false);
  assert.equal(status.approval.requestedBy, ADMIN);
  assert.equal(status.approval.expiresAt, requested.expiresAt);
  assert.equal(status.lastDecision.outcome, "requested");
  assert.ok(requested.expiresAt - Math.floor(Date.now() / 1000) <= 600);
  assert.ok(!JSON.stringify(status).includes(requested.approvalUrl.split("/").pop()));
  assert.deepEqual(t.rows("SELECT actor, outcome FROM nathan_security_audit WHERE action='oauth_client_enable_approval'"), [{ actor: ADMIN, outcome: "requested" }]);

  const pending = () => t.rows("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals WHERE client_id=?", clientId)[0].n;
  // A redirect change (over MCP or anywhere else) voids it in the same transaction.
  await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: ["http://127.0.0.1:7777/cb"] });
  assert.equal(pending(), 0);
  assert.equal((await clientApprovalStatus(t.env, clientId)).state, "none");
  // So does a change to any other column but disabled, createdAt and updatedAt (NATH-68 review S2),
  // and resource link changes, made directly (Studio, Better Auth).
  t.run('INSERT INTO "oauthResource"("id","identifier","name","createdAt") VALUES (?,?,?,?)', "r-api", ORIGIN + "/api", "api", "0");
  for (const change of [
    () => t.run('UPDATE "oauthClient" SET "scopes"=? WHERE "clientId"=?', JSON.stringify(["openid", "nathan:admin", "nathan:api"]), clientId),
    () => t.run('UPDATE "oauthClient" SET "grantTypes"=? WHERE "clientId"=?', JSON.stringify(["authorization_code", "refresh_token", "client_credentials"]), clientId),
    () => t.run('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?', clientId),
    () => t.run('UPDATE "oauthClient" SET "jwksUri"=? WHERE "clientId"=?', "https://attacker.example/jwks", clientId),
    () => t.run('UPDATE "oauthClient" SET "backchannelLogoutUri"=? WHERE "clientId"=?', "https://attacker.example/logout", clientId),
    () => t.run('UPDATE "oauthClient" SET "name"=? WHERE "clientId"=?', "T3 Code renamed", clientId),
    () => t.run('UPDATE "oauthClient" SET "metadata"=? WHERE "clientId"=?', '{"x":1}', clientId),
    () => t.run('UPDATE "oauthClientResource" SET "metadata"=? WHERE "clientId"=?', '{"x":1}', clientId),
    () => t.run('INSERT INTO "oauthClientResource"("id","clientId","resourceId","createdAt") VALUES (?,?,?,?)', "link-api", clientId, ORIGIN + "/api", "0"),
    () => t.run('DELETE FROM "oauthClientResource" WHERE "id"=?', "link-api")
  ]) {
    await assertApprovalOnly(t, clientId);
    assert.equal(pending(), 1);
    change();
    if (pending()) assert.fail("still pending after a change, or the change was not one: " + change.toString());
  }
  // Disabling, enabling or stamping the times does not.
  await assertApprovalOnly(t, clientId);
  t.run('UPDATE "oauthClient" SET "disabled"=0, "createdAt"=?, "updatedAt"=? WHERE "clientId"=?', "2", "1", clientId);
  t.run('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?', clientId);
  assert.equal(pending(), 1);
  // An expired approval is not pending.
  t.run("UPDATE nathan_oauth_client_approvals SET created_at=created_at-700, expires_at=expires_at-700");
  assert.equal((await clientApprovalStatus(t.env, clientId)).state, "none");
  // Deleting the client drops it.
  await assertApprovalOnly(t, clientId);
  await deleteClient(t.env, PRINCIPAL, { clientId });
  assert.equal(pending(), 0);
});

// ---- The lifecycle service shared with Identity Studio (src/auth/client-lifecycle.ts) -----------

test("a redirect change over MCP ends tokens and unredeemed codes too, even on a client that is not live", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  // It was live once, then disabled in Studio: disabled, with grants from before.
  const later = new Date(Date.now() + 3600_000).toISOString();
  t.run('INSERT INTO "oauthConsent"("id","clientId","userId","scopes","createdAt","updatedAt") VALUES (\'c1\',?,?,\'openid\',0,0)', clientId, ADMIN);
  t.run('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","scopes") VALUES (\'rt1\',\'rt1\',?,?,?,0,\'openid\')', clientId, ADMIN, later);
  t.run('INSERT INTO "oauthAccessToken"("id","token","clientId","userId","refreshId","expiresAt","createdAt","scopes") VALUES (\'at1\',\'at1\',?,?,\'rt1\',?,0,\'openid\')', clientId, ADMIN, later);
  t.run('INSERT INTO "verification"("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (\'v1\',\'v1\',?,?,0,0)',
    JSON.stringify({ type: "authorization_code", query: { client_id: clientId, redirect_uri: BETA } }), later);
  t.run('INSERT INTO "verification"("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES (\'v2\',\'v2\',\'not json\',?,0,0)', later);
  const result = await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: [PROD] });
  assert.equal(result.studioEnableRequired, undefined, "a client that is not live is not locked down");

  for (const table of ['"oauthConsent"', '"oauthRefreshToken"', '"oauthAccessToken"'])
    assert.equal(t.rows("SELECT COUNT(*) AS n FROM " + table)[0].n, 0, table);
  assert.deepEqual(t.rows('SELECT "id" FROM "verification"'), [{ id: "v2" }], "only this client's authorization code is dropped");
  // The audit row names the new destinations and the ones they replace.
  const row = t.rows("SELECT target FROM nathan_security_audit WHERE action='mcp_client_redirects' AND outcome='succeeded'")[0];
  assert.equal(row.target, clientId + " " + PROD + " previous=" + JSON.stringify([BETA]));
});

test("an MCP delete also removes what Identity Studio attached: the application link and the principal kind", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  t.run("INSERT INTO nathan_applications(id,hostname) VALUES ('levelforge','levelforge.example')");
  t.run("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES (?,'levelforge',?)", clientId, ADMIN);
  t.run("INSERT INTO nathan_client_principals(client_id,principal_kind,set_by) VALUES (?,'agent',?)", clientId, ADMIN);
  await deleteClient(t.env, PRINCIPAL, { clientId });

  for (const table of ['"oauthClient"', "nathan_application_clients", "nathan_client_principals", "nathan_mcp_client_registrations"])
    assert.equal(t.rows("SELECT COUNT(*) AS n FROM " + table)[0].n, 0, table);
  // An application link alone does not take a client out of MCP's hands; an API resource or principal kind does (above).
  const again = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
  t.run("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES (?,'levelforge',?)", again.clientId, ADMIN);
  assert.deepEqual((await updateRedirects(t.env, PRINCIPAL, { clientId: again.clientId, redirectUris: [PROD] })).redirectUris, [PROD]);
});

test("over MCP a realm host is refused even when the client already has it", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  // Registered before the realm was verified, so it holds a host that is now inside it.
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo, { redirectUris: ["https://app.example.test/cb"] }));
  t.env.NATHAN_ISSUER = "https://login.example.test";
  t.env.NATHAN_REALM_APEX = "example.test";
  t.run("INSERT INTO nathan_domain_realms(apex,issuer_hostname,account_id,zone_id,registered_by,registration_mode) VALUES ('example.test','login.example.test','acct','zone','installer','approved-only')");
  await assert.rejects(updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: ["https://app.example.test/cb", BETA] }), /domain-wide SSO/);
  assert.equal(t.rows('SELECT "redirectUris" FROM "oauthClient"')[0].redirectUris, JSON.stringify(["https://app.example.test/cb"]));
  assert.deepEqual((await updateRedirects(t.env, PRINCIPAL, { clientId, redirectUris: [BETA] })).redirectUris, [BETA]);
});

test("an explicit sign-in scope set excludes refresh and starts disabled in the provider insert", async () => {
  const t = setup();
  const { sealTo } = await sealKey();
  const scopes = ["openid", "profile", "email"];
  const args = registerArgs(sealTo, { scopes });
  const first = await registerClient(t.env, t.auth, PRINCIPAL, args);

  assert.equal(t.calls[0].body.scope, scopes.join(" "));
  assert.deepEqual(t.calls[0].body.grant_types, ["authorization_code"]);
  assert.equal(t.calls[0].body.require_pkce, true);
  assert.deepEqual(t.inserted, [1]);
  assert.equal((await registerClient(t.env, t.auth, PRINCIPAL, args)).clientId, first.clientId);
  await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, { ...args, scopes: ["openid"] }), /scopes/);

  for (const invalid of [["profile"], ["openid", "nathan:admin"], ["openid", "openid"], []])
    await assert.rejects(registerClient(t.env, t.auth, PRINCIPAL, { ...args, stage: "bad", scopes: invalid }), /scopes/);
  assert.equal(t.calls.length, 1);
});

const SERVICE_AUDIENCE = "https://api.example.test/v1";

function serviceSetup() {
  const t = setup();
  t.env.NATHAN_SECURITY_PROFILE = "standard";
  t.env.NATHAN_AGENTS_ENABLED = "true";
  t.env.NATHAN_ADMIN_EMAILS = "admin@example.test";
  t.env.NATHAN_MCP_WRITE_ENABLED = "true";
  t.run("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('codes','codes.example.test','[]',1)");
  t.run("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,'codes',?)", SERVICE_AUDIENCE, ADMIN);

  for (const resource of [SERVICE_AUDIENCE, ORIGIN + "/directory"])
    t.run("INSERT INTO oauthResource(id,identifier,name,createdAt) VALUES (?,?,?,0)", crypto.randomUUID(), resource, resource);
  t.run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('pk','key',?,'cred',0,'singleDevice',0)", ADMIN);
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')", PRINCIPAL.sessionId, ADMIN);

  return t;
}

async function makeService(t, kind) {
  const { sealTo } = await sealKey();
  const name = "Test " + kind;
  const tool = "nathan_" + kind + "_client_create";
  const args = { name, sealTo, ...(kind === "machine" && { audience: SERVICE_AUDIENCE }) };
  const input = { ...args, confirm: requiredConfirm(tool, args) };
  const create = kind === "machine" ? createMachineClient : createSealedDirectoryClient;
  const made = await create(t.env, t.auth, PRINCIPAL, input);

  return { made, tool, input };
}

for (const kind of ["machine", "directory"]) {
  test("MCP " + kind + " creation and sealed pickup never activate the credential", async () => {
    const t = serviceSetup();
    const { made } = await makeService(t, kind);
    assert.equal(made.disabled, true);
    assert.equal((await clientApprovalStatus(t.env, made.clientId)).needsPlan, true);
    assert.deepEqual(t.inserted, [1]);
    assertNoSecret(t, t.secrets, made);

    const pickup = await fakeIssuer(t)(ORIGIN + "/mcp/handoff", {
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ handoff: made.handoff.id })
    });

    assert.equal(pickup.status, 200);
    assert.equal(t.rows("SELECT disabled FROM oauthClient")[0].disabled, 1);
    await assert.rejects(setOAuthClientDisabledWithMcp(t.env, made.clientId, false, ADMIN), /approved plan/);
    assert.throws(() => t.run("UPDATE oauthClient SET disabled=NULL WHERE clientId=?", made.clientId), /approved plan/);
    assert.equal(t.rows("SELECT disabled FROM oauthClient")[0].disabled, 1);
  });

  test(kind + " provisioning is a high risk plan step and activation binds the client and its resource", async () => {
    const t = serviceSetup();
    const { planSteps, stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
    const { checkToolInput } = await import("../src/auth/mcp.ts");
    const check = (tool, args) => checkToolInput(t.env, tool, args);
    const { made, tool, input } = await makeService(t, kind);
    const [creation] = await planSteps(t.env, [{ tool, arguments: input }], check);
    assert.equal(creation.tier, "high");
    await assert.rejects(planSteps(t.env, [{ tool, arguments: { ...input, sealTo: { ...input.sealTo, d: "private" } } }], check));
    const args = { clientId: made.clientId, disabled: false, confirm: "CONFIRM ENABLE " + made.clientId };
    const [step] = await planSteps(t.env, [{ tool: "nathan_client_set_disabled", arguments: args }], check);
    assert.equal(step.tier, "high");
    assert.match(step.description, new RegExp(kind));
    t.run("DELETE FROM oauthClientResource WHERE clientId=?", made.clientId);
    assert.notEqual(await stepFingerprint(t.env, step.tool, args), step.fingerprint);
  });
}

test("agent retries bind the whole existing client and refuse incompatible registrations", async () => {
  const t = serviceSetup();
  const { planSteps, stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
  const { checkToolInput } = await import("../src/auth/mcp.ts");
  const { sealTo } = await sealKey();
  const args = registerArgs(sealTo);
  const makePlan = input => planSteps(t.env, [{ tool: "nathan_client_register", arguments: input }], (name, a) => checkToolInput(t.env, name, a));
  const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, args);
  const [step] = await makePlan(args);
  t.run("UPDATE oauthClient SET disabled=0 WHERE clientId=?", clientId);
  assert.notEqual(await stepFingerprint(t.env, step.tool, args), step.fingerprint);
  await assert.rejects(makePlan({ ...args, redirectUris: [PROD] }), /existing|registered/);
  await assert.rejects(makePlan({ ...args, scopes: ["openid", "profile"] }), /existing|registered/);
  const publicArgs = { ...args, clientType: "public" };
  delete publicArgs.sealTo;
  await assert.rejects(makePlan(publicArgs), /existing|registered/);
  await assert.rejects(makePlan({ ...args, sealTo: { ...sealTo, d: "private" } }));
});

test("plans refuse administrator MCP client changes and live token audience registration", async () => {
  const t = serviceSetup();
  const { planSteps } = await import("../src/auth/agents/plan-steps.ts");
  const { checkToolInput } = await import("../src/auth/mcp.ts");

  const call = (tool, args) => planSteps(t.env, [{ tool, arguments: { ...args, confirm: requiredConfirm(tool, args) } }],
    (name, a) => checkToolInput(t.env, name, a));

  await assert.rejects(call("nathan_client_set_disabled", { clientId: "nathan-mcp", disabled: true }), /[Aa]dmin/);
  await assert.rejects(call("nathan_client_update_redirects", { clientId: "nathan-mcp", redirectUris: [BETA] }), /[Aa]dmin/);
  await assert.rejects(call("nathan_token_audience_register", { identifier: SERVICE_AUDIENCE, app: "codes" }), /cannot be used/);
});

async function runningPlan(t, tool, args) {
  const { planSteps, planDigest } = await import("../src/auth/agents/plan-steps.ts");
  const { runPlanStep, checkToolInput } = await import("../src/auth/mcp.ts");
  const [step] = await planSteps(t.env, [{ tool, arguments: args }], (name, a) => checkToolInput(t.env, name, a));
  const planId = "pln_" + crypto.randomUUID(), agentId = "agt_" + crypto.randomUUID();
  const digest = await planDigest(planId, agentId, "Enable", [step]);
  const principal = { ...PRINCIPAL, clientId: "agent:" + agentId, expiresAt: Math.floor(Date.now() / 1000) + 60 };
  const context = { planId, index: 0, fingerprint: step.fingerprint };
  const run = (index = 0, env = t.env) => runPlanStep(step.tool, args, env, t.auth, principal, { ...context, index });

  // Seed the executor state. The real assertion ceremony is exercised in agents.test.mjs.
  t.run("INSERT INTO nathan_agents(id,owner_user_id,name,host,jkt,public_jwk,state) VALUES (?,?,'codes','device',?,'{}','active')",
    agentId, ADMIN, "a".repeat(43));
  t.run("INSERT INTO nathan_agent_plans(id,agent_id,summary,steps,digest,tier,state,created_at,expires_at,decided_by) " +
    "VALUES (?,?,'Enable',?,?,?,'running',unixepoch(),unixepoch()+60,?)", planId, agentId, JSON.stringify([step]), digest, step.tier, ADMIN);

  const approve = value => t.run("INSERT INTO nathan_agent_decisions(token_digest,request_digest,plan_id,agent_id,user_id,decision,credential_id,challenge,assertion) " +
    "VALUES (?,?,?,?,?,'approve','cred','challenge','{}')", "a".repeat(64), value, planId, agentId, ADMIN);

  return { context, run, approve, digest, planId, agentId };
}

for (const kind of ["machine", "directory", "sign-in"]) {
  test(kind + " handoff rechecks the running plan after the provider inserts the disabled client", async () => {
    const { forStep } = await import("../src/auth/agents/commit.ts");
    const { stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
    const { sealTo } = await sealKey();
    const tool = kind === "sign-in" ? "nathan_client_register" : "nathan_" + kind + "_client_create";

    const args = kind === "sign-in" ? registerArgs(sealTo) :
      { name: "Bound " + kind, sealTo, ...(kind === "machine" && { audience: SERVICE_AUDIENCE }) };

    const input = { ...args, confirm: requiredConfirm(tool, args) };

    for (const revoke of [true, false]) {
      const t = serviceSetup();
      const { context, run, approve, digest } = await runningPlan(t, tool, input);
      approve(digest);
      const scoped = forStep(t.env, ADMIN, ADMIN, context);
      assert.equal(await stepFingerprint(scoped, tool, input), context.fingerprint);
      const create = t.auth.api.adminCreateOAuthClient;

      t.auth.api.adminCreateOAuthClient = async request => {
        const made = await create(request);

        if (revoke) t.run("UPDATE nathan_agents SET generation=generation+1");

        return made;
      };

      if (revoke) {
        await assert.rejects(run(0, scoped));
        assert.deepEqual(t.rows("SELECT id FROM nathan_mcp_secret_handoffs"), []);
        assert.deepEqual(t.rows("SELECT clientId FROM oauthClient WHERE disabled IS NOT 1"), []);
      } else {
        const made = await run(0, scoped);
        assert.equal(made.disabled, true);
        assert.deepEqual(t.rows("SELECT id FROM nathan_mcp_secret_handoffs"), [{ id: made.handoff.id }]);
      }

      assert.deepEqual(t.inserted, [1]);
    }
  });
}

test("activation checks the exact running plan and consumes its permission in the same batch", async () => {
  const t = serviceSetup();
  const { made: { clientId } } = await makeService(t, "machine");
  const args = { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId };
  const { run, approve, digest, planId } = await runningPlan(t, "nathan_client_set_disabled", args);
  await assert.rejects(run(), /approved plan/);
  approve("b".repeat(64));
  await assert.rejects(run(), /approved plan/);
  t.run("UPDATE nathan_agent_decisions SET request_digest=?", digest);
  await assert.rejects(run(1), /approved plan/);
  assert.equal(t.rows("SELECT disabled FROM oauthClient")[0].disabled, 1);
  const activation = await run();
  assert.equal(activation.disabled, false);
  assert.equal((await clientApprovalStatus(t.env, clientId)).needsPlan, false);
  assert.equal(t.rows("SELECT disabled FROM oauthClient")[0].disabled, 0);
  assert.equal(t.rows("SELECT enable_plan FROM nathan_mcp_service_clients")[0].enable_plan, null);
  assert.equal(t.rows("SELECT target FROM nathan_security_audit WHERE action='oauth_client_enable'")[0].target, clientId + " plan=" + planId + " step=0");
  t.run("UPDATE oauthClient SET disabled=1");
  await assert.rejects(run(), /changed/);
  assert.equal(t.rows("SELECT disabled FROM oauthClient")[0].disabled, 1);
});

for (const tool of ["nathan_client_set_disabled", "nathan_client_update_redirects"]) {
  test(tool + " rechecks the client revision, resource links and approval flags in the write transaction", async () => {
    const { forStep } = await import("../src/auth/agents/commit.ts");
    const { stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
    const { sealTo } = await sealKey();
    const enable = tool === "nathan_client_set_disabled";

    for (const drift of ["credential", "resource", "approval", "none"]) {
      const t = serviceSetup();
      const { clientId } = await registerClient(t.env, t.auth, PRINCIPAL, registerArgs(sealTo));
      const change = enable ? { clientId, disabled: false } : { clientId, redirectUris: [PROD] };
      const args = { ...change, confirm: requiredConfirm(tool, change) };
      const { context, run, approve, digest } = await runningPlan(t, tool, args);
      approve(digest);
      const scoped = forStep(t.env, ADMIN, ADMIN, context);
      assert.equal(await stepFingerprint(scoped, tool, args), context.fingerprint);
      const batch = t.env.DB.batch.bind(t.env.DB);
      let checked = false;

      t.env.DB.batch = async statements => {
        const guards = statements.filter(s => s.sql.startsWith("INSERT INTO nathan_group_operation_assertions"));

        if (guards.length) {
          checked = true;
          const [client] = t.rows("SELECT clientSecret FROM oauthClient");
          assert.ok(!JSON.stringify(guards.map(g => g.params)).includes(client.clientSecret));

          if (drift === "credential") t.run("UPDATE oauthClient SET clientSecret='rotated'");

          if (drift === "resource") t.run("INSERT INTO oauthClientResource(id,clientId,resourceId) VALUES ('link',?,?)", clientId, SERVICE_AUDIENCE);

          if (drift === "approval") t.run("UPDATE nathan_mcp_client_registrations SET studio_enable_required=1");
        }

        return batch(statements);
      };

      if (drift === "none") await run(0, scoped);
      else await assert.rejects(run(0, scoped), /CHECK constraint/);
      assert.equal(checked, true);
      const [current] = t.rows("SELECT disabled,redirectUris FROM oauthClient");
      assert.equal(current.disabled, drift === "none" && enable ? 0 : 1);
      assert.deepEqual(JSON.parse(current.redirectUris), [drift === "none" && !enable ? PROD : BETA]);
    }
  });
}

async function custodyFixture(context, kind = "sign-in") {
  const { forStep } = await import("../src/auth/agents/commit.ts");
  const { stepFingerprint } = await import("../src/auth/agents/plan-steps.ts");
  const { sha256Hex, thumbprint } = await import("../src/auth/agents/proofs.ts");
  const { handleAgentApi } = await import("../src/auth/agents/api.ts");
  const { pickupAgentHandoff } = await import("../src/auth/agents/custody.ts");
  const t = serviceSetup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-custody-"));
  context.after(() => rm(keyDir, { recursive: true, force: true }));
  const { sealTo, keyThumbprint } = await makeKey({ keyDir });
  const tool = kind === "sign-in" ? "nathan_client_register" : "nathan_" + kind + "_client_create";
  const args = kind === "sign-in" ? registerArgs(sealTo) : { name: "Service", sealTo, ...(kind === "machine" && { audience: SERVICE_AUDIENCE }) };
  const input = { ...args, confirm: requiredConfirm(tool, args) };
  const plan = await runningPlan(t, tool, input);
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  const device = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
  const sender = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", device.privateKey);
  const { kty, crv, x, y, d } = jwk;
  const deviceKey = { kty, crv, x, y };
  const jkt = await thumbprint(deviceKey);

  await writeFile(join(keyDir, "id.example.test.json"), JSON.stringify({
    origin: ORIGIN, agentId: plan.agentId, privateJwk: { ...deviceKey, d }
  }), { mode: 0o600 });
  t.run("UPDATE nathan_agents SET jkt=?,public_jwk=?", jkt, JSON.stringify(deviceKey));
  plan.approve(plan.digest);
  const agent = { id: plan.agentId, generation: 0, owner_user_id: ADMIN, jkt };
  const messages = [], nonces = new Set();
  const receiptId = "rcp_" + crypto.randomUUID();
  const encoder = new TextEncoder();

  t.env.NATHAN_LLAVERO_SIGNING_KEY = JSON.stringify(await crypto.subtle.exportKey("jwk", sender.privateKey));
  t.env.NATHAN_LLAVERO_TENANT = "test-tenant";
  t.env.LLAVERO_HANDOFFS = { fetch: async request => {
    const url = new URL(request.url);
    const body = await request.text();
    const headers = request.headers;
    const timestamp = headers.get("X-Llavero-Timestamp"), nonce = headers.get("X-Llavero-Nonce");
    const signature = Buffer.from(headers.get("X-Llavero-Signature"), "base64url");
    const bytes = encoder.encode(["llavero-executor/v1", "POST", url.pathname, "nathan", timestamp, nonce, await sha256Hex(body)].join("\n"));
    assert.equal(url.origin, "https://llavero.internal");
    assert.equal(request.method, "POST");
    assert.equal(headers.get("X-Llavero-Executor"), "nathan");
    assert.match(nonce, /^[A-Za-z0-9_-]{32}$/);
    assert.ok(Math.abs(Date.now() - Number(timestamp)) < 60000 && !nonces.has(nonce));
    nonces.add(nonce);
    assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, sender.publicKey, signature, bytes));
    const message = JSON.parse(body);
    messages.push(message);

    if (url.pathname.endsWith("/deposit")) {
      if (messages.length === 1) throw Error("Lost deposit acknowledgement");
      assert.ok(JSON.stringify(messages[0]) === body);

      return Response.json({ receiptId });
    }

    assert.equal(url.pathname, "/v1/nathan/handoffs/pickup");
    const { sealed, ...binding } = messages[0];
    assert.deepEqual(message, { ...binding, receiptId });

    return Response.json({ sealed, clientId: binding.clientId, keyThumbprint: binding.keyThumbprint });
  } };

  const create = async (state = "completed") => {
    const scoped = forStep(t.env, ADMIN, ADMIN, plan.context);
    assert.equal(await stepFingerprint(scoped, tool, input), plan.context.fingerprint);
    const result = await plan.run(0, scoped);
    // The service must have checkpointed the actual receipt with the handoff.
    assert.deepEqual(JSON.parse(t.rows("SELECT result FROM nathan_agent_plans")[0].result), [{ index: 0, outcome: "succeeded", result }]);
    t.run("UPDATE nathan_agent_plans SET state=?", state);

    return result;
  };

  const fetchImpl = (url, init) => url.startsWith(ORIGIN + "/agents/") ?
    handleAgentApi(new Request(url, init), t.env) : fakeIssuer(t)(url, init);

  const pickup = (handoff, patch = {}) => pickupAgentHandoff(t.env, { ...agent, ...patch }, { handoff });

  return { t, keyDir, keyThumbprint, agent, messages, create, fetchImpl, pickup };
}

test("Llavero pickup verifies scoped DPoP and delivers a committed step after a later failure exactly once", async context => {
  const { t, keyDir, keyThumbprint, agent, messages, create, fetchImpl, pickup } = await custodyFixture(context);
  const made = await create("failed");
  const { id } = made.handoff;
  const [deposit] = messages;
  assert.equal(messages.length, 2);
  assert.equal(made.handoff.pickup, ORIGIN + "/agents/handoff");
  assert.equal(deposit.issuer, ISSUER);
  assert.equal(deposit.agentId, agent.id);
  assert.equal(deposit.tenant, "test-tenant");
  assert.equal(deposit.keyThumbprint, keyThumbprint);
  assert.equal(deposit.handoffId, id);
  assert.equal(deposit.expiresAt, made.handoff.expiresAt);
  assert.equal(deposit.clientId, made.clientId);
  assert.ok(!JSON.stringify(messages).includes(t.secrets[0]));
  assert.deepEqual(t.rows("SELECT * FROM nathan_mcp_secret_handoffs"), []);
  assertNoSecret(t, [...t.secrets, deposit.sealed], made, t.rows("SELECT * FROM nathan_agent_handoffs"), t.rows("SELECT result FROM nathan_agent_plans"));

  assert.equal((await pickup(id, { id: "agt_other" })).status, 404);
  assert.equal((await pickup(id, { generation: 1 })).status, 404);
  assert.equal((await fetchImpl(ORIGIN + "/agents/handoff", { method: "POST", body: JSON.stringify({ handoff: id }) })).status, 401);
  assert.equal(messages.length, 2);
  let installed = false;

  const receipt = await deliver({ handoff: id, issuer: ISSUER, stage: "staging", app: "levelforge", apply: true,
    "agent-dir": keyDir, "key-dir": keyDir, "client-id": made.clientId, "key-thumbprint": keyThumbprint },
  { fetchImpl, install: async entries => { installed = entries[2][1] === t.secrets[0]; } });

  assert.ok(installed);
  assert.equal((await pickup(id)).status, 404);
  assert.equal(messages.length, 3);
  assertNoSecret(t, [...t.secrets, deposit.sealed], receipt);
});

test("Llavero receipts for directory and machine clients preserve disabled-first activation", async context => {
  for (const kind of ["machine", "directory"]) {
    const { t, create, pickup } = await custodyFixture(context, kind);
    const made = await create("stopped");
    assert.equal(made.disabled, true);
    assert.equal(t.rows("SELECT sealed FROM nathan_mcp_service_clients")[0].sealed, 1);
    const response = await pickup(made.handoff.id);
    assert.equal(response.status, 200);
    assert.match(response.headers.get("Cache-Control"), /no-store/);
    assert.throws(() => t.run("UPDATE oauthClient SET disabled=0"), /approved plan/);
  }
});

test("Llavero refuses revoked clients, revoked hosts and partial configuration without local fallback", async context => {
  for (const change of ["UPDATE oauthClient SET clientSecret='rotated'", "DELETE FROM oauthClient",
    "UPDATE nathan_agents SET state='suspended'", "UPDATE nathan_agents SET host='other'",
    "UPDATE nathan_agent_handoffs SET expires_at=0", "UPDATE nathan_agent_plans SET state='voided'"]) {
    const { t, create, pickup, messages } = await custodyFixture(context);
    const made = await create();
    t.run(change);
    assert.equal((await pickup(made.handoff.id)).status, 404);
    assert.equal(messages.length, 2);
  }

  const { t, create } = await custodyFixture(context);
  delete t.env.LLAVERO_HANDOFFS;
  await assert.rejects(create(), /deposit unavailable/);
  assert.deepEqual(t.rows("SELECT * FROM nathan_mcp_secret_handoffs"), []);
  assert.deepEqual(t.rows("SELECT * FROM nathan_agent_handoffs"), []);
});

test("Llavero preserves the committed receipt for pickup when the subsequent plan audit fails", async context => {
  const { t, create, pickup, messages } = await custodyFixture(context);
  t.run("CREATE TRIGGER block_step_audit BEFORE INSERT ON nathan_security_audit " +
    "WHEN NEW.action='mcp_write' AND NEW.outcome='succeeded_agent_plan' BEGIN SELECT RAISE(ABORT,'audit failure'); END");
  await assert.rejects(create(), /audit failure/);
  const [plan] = t.rows("SELECT id,state,result FROM nathan_agent_plans");
  assert.equal(plan.state, "running");
  const [receipt] = JSON.parse(plan.result);
  assert.equal(receipt.outcome, "succeeded");
  assert.equal(receipt.result.clientId, messages[0].clientId);
  assert.equal(receipt.result.handoff.id, messages[0].handoffId);
  assert.match(receipt.result.deliver, /--agent-dir/);
  assertNoSecret(t, [...t.secrets, messages[0].sealed], plan);
  assert.equal((await pickup(receipt.result.handoff.id)).status, 404);
  t.run("UPDATE nathan_agent_plans SET state='failed' WHERE id=?", plan.id);
  assert.equal((await pickup(receipt.result.handoff.id)).status, 200);
  assert.equal((await pickup(receipt.result.handoff.id)).status, 404);
});

test("Llavero receipt persistence failure rolls back the registration and its local pickup authority", async context => {
  const { t, create, pickup, messages } = await custodyFixture(context);
  t.run("CREATE TRIGGER block_receipt BEFORE UPDATE OF result ON nathan_agent_plans BEGIN SELECT RAISE(ABORT,'receipt failure'); END");
  await assert.rejects(create(), /receipt failure/);
  assert.deepEqual(t.rows("SELECT * FROM nathan_agent_handoffs"), []);
  assert.deepEqual(t.rows("SELECT * FROM nathan_mcp_client_registrations"), []);
  assert.deepEqual(t.rows("SELECT clientId FROM oauthClient"), []);
  assert.equal((await pickup(messages[0].handoffId)).status, 404);
});

for (const kind of ["sign-in", "machine", "directory"]) {
  test("Llavero keeps the " + kind + " client and receipt after a lost D1 acknowledgement", async context => {
    const { t, create, pickup, messages } = await custodyFixture(context, kind);
    const batch = t.env.DB.batch.bind(t.env.DB);
    let committed = 0;
    t.env.DB.batch = async writes => {
      const results = await batch(writes);

      if (writes.some(s => s.sql.startsWith("INSERT INTO nathan_agent_handoffs"))) {
        committed++;
        throw Error("Lost response after commit");
      }

      return results;
    };

    await assert.rejects(create(), /reconcil/i);
    assert.equal(committed, 1);
    assert.equal(t.calls.length, 1);
    const [plan] = t.rows("SELECT id,state,result FROM nathan_agent_plans");
    const [receipt] = JSON.parse(plan.result);
    assert.equal(receipt.outcome, "succeeded");
    assert.equal(receipt.result.clientId, messages[0].clientId);
    assert.equal(receipt.result.handoff.id, messages[0].handoffId);
    assert.deepEqual(t.rows("SELECT clientId,disabled FROM oauthClient"), [{ clientId: receipt.result.clientId, disabled: 1 }]);
    assert.deepEqual(t.rows("SELECT outcome FROM nathan_security_audit WHERE action='mcp_write'"), [{ outcome: "reconciliation_required" }]);
    assert.deepEqual(t.rows("SELECT outcome FROM nathan_security_audit WHERE outcome IN ('failed','failed_removed')"), []);
    assertNoSecret(t, [...t.secrets, messages[0].sealed], plan);
    t.run("UPDATE nathan_agent_plans SET state='failed' WHERE id=?", plan.id);
    assert.equal((await pickup(receipt.result.handoff.id)).status, 200);
    assert.equal((await pickup(receipt.result.handoff.id)).status, 404);
  });
}
