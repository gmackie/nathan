import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { createHash, createHmac } from "node:crypto";
import { softwarePasskey } from "./passkey-authenticator.mjs";
import { hashPassword } from "better-auth/crypto";
import { COMPAT, bundle, cookiesOf, enrollAdmin, insertSession, migrate, randomKey, start, studioPost, studioShell } from "./helpers.mjs";

const origin = "https://library.example.test";
const adminOrigin = "https://admin.library.example.test";
const secret = randomKey() + randomKey();

const bindings = {
  NATHAN_ISSUER: origin, NATHAN_ADMIN_EMAILS: "admin@example.test",
  NATHAN_SECURITY_PROFILE: "business", NATHAN_INSTALL_ACTIVE: "true",
  ENABLE_PASSWORD: "false", ENTERPRISE_SSO: "false", BETTER_AUTH_SECRET: secret, NATHAN_CONFIG_KEY: randomKey()
};

const identity = (name, scriptPath, vars = {}) => ({
  name, modules: true, ...COMPAT, scriptPath, bindings: { ...bindings, ...vars },
  d1Databases: { DB: name }, durableObjects: { SCIM_DIRECTORY: { className: "NathanScimDirectory", useSQLite: true } }
});

const peer = (target, props, name = target + "-peer") => ({
  name, modules: true, ...COMPAT,
  scriptPath: bundle("embedded-peer"),
  serviceBindings: { IDENTITY: { name: target, entrypoint: "NathanService", ...(props ? { props } : {}) } }
});

let mf, app, rpc, db, admin, ordinaryAdminSession;

before(async () => {
  const mounted = bundle("embedded");
  mf = await start({ workers: [
    // The Node-to-workerd proxy also checks Origin against its test routes.
    { ...identity("library", mounted, { ENABLE_PASSWORD: "true" }), routes: [origin + "/*", "https://alias.example.test/*"] },
    identity("shared", mounted, {
      NATHAN_ADMIN_ORIGIN: adminOrigin, NATHAN_ACCESS_TEAM_DOMAIN: "test.cloudflareaccess.com", NATHAN_ACCESS_AUD: "1".repeat(64)
    }),
    peer("library"), identity("inactive", mounted, { NATHAN_INSTALL_ACTIVE: "false" }),
    identity("standalone", bundle("auth"), { NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_STEPUP_REQUIRED: "true" }), peer("standalone"),
    peer("standalone", { forwardsClientIp: true }, "standalone-edge-peer"),
    identity("dedicated", bundle("auth"), {
      NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_STEPUP_REQUIRED: "true",
      NATHAN_APP_ID: "library", NATHAN_APP_ORIGIN: "https://app.example.test",
      NATHAN_ACCESS_TEAM_DOMAIN: "test.cloudflareaccess.com", NATHAN_ACCESS_AUD: "1".repeat(64)
    }),
    peer("dedicated")
  ] });
  app = await mf.getWorker("library");
  rpc = await mf.getWorker("library-peer");
  db = await mf.getD1Database("DB", "library");

  for (const name of ["library", "shared", "standalone"]) {
    const database = await mf.getD1Database("DB", name);
    const directory = name === "standalone" ? "migrations" : ".nathan/build-embedded/migrations";

    for (const file of readdirSync(directory).filter(f => f.endsWith(".sql")).sort()) await migrate(database, directory + "/" + file);
  }

  admin = await enrollAdmin(db, secret);
  ordinaryAdminSession = await insertSession(db, secret, "admin-1");
});

after(() => mf?.dispose());

test("the host owns its home and business routes, including names adjacent to Nathan routes", async () => {
  for (const path of ["/", "/healthz", "/api/books", "/api/authors", "/apps/v10/entitlements", "/studio-news", "/.well-known/security.txt"]) {
    assert.equal(await (await app.fetch(origin + path)).text(), "library " + path);
  }

  assert.equal(await (await app.fetch(origin + "/", { method: "POST", body: "hello" })).text(), "hello");
  const cookies = admin.cookie + "; __Host-nathan-mcp-return=" + Buffer.from("/connections").toString("base64url");
  const resumed = await app.fetch(origin + "/", { headers: { Cookie: cookies }, redirect: "manual" });
  assert.equal(resumed.headers.get("Location"), origin + "/connections");
  assert.match(resumed.headers.get("Set-Cookie"), /Max-Age=0/);
  const expired = await app.fetch(origin + "/", { headers: { Cookie: "__Host-nathan-saml-idp=expired" } });
  assert.equal(await expired.text(), "library /");
  assert.equal(await (await app.fetch("https://alias.example.test/", {
    headers: { Cookie: cookies }
  })).text(), "library /");
  assert.equal(await (await (await mf.getWorker("inactive")).fetch(origin + "/", {
    headers: { Cookie: cookies }
  })).text(), "library /");
  assert.equal((await (await app.fetch(origin + "/__nathan/healthz")).json()).system, "nathan");
});

test("the embedded issuer owns Kanbanger entitlement and workspace endpoints", async () => {
  for (const path of ["/apps/v1/entitlements", "/apps/v1/tenants/work/members"]) {
    const response = await app.fetch(origin + path);
    assert.equal(response.status, 401, path);
    assert.deepEqual(await response.json(), { error: "invalid_token" });
  }
});

test("the mounted Worker serves OAuth client passkey approvals at their issued links", async () => {
  const response = await app.fetch(origin + "/approve/oauth-client/" + randomKey());
  assert.equal(response.status, 401);
  assert.match(await response.text(), /data-passkey-step-up/);
});

test("shared Access reserves the administrator host and resumes sign-in on the public issuer", async () => {
  const shared = await mf.getWorker("shared");

  for (const path of ["/", "/healthz", "/api/books", "/studio"]) {
    const response = await shared.fetch(adminOrigin + path);
    assert.equal(response.status, 403, path);
    assert.equal((await response.json()).error, "Cloudflare Access required", path);
  }

  assert.equal((await shared.fetch("https://alias.example.test/api/books")).status, 421);
  assert.equal((await shared.fetch(origin + "/studio")).status, 403);
  assert.equal(await (await shared.fetch(origin + "/")).text(), "library /");

  const local = await enrollAdmin(await mf.getD1Database("DB", "shared"), secret);
  const handle = randomKey();
  const signature = createHmac("sha256", secret).update("nathan:saml-idp:resume:v1:" + handle).digest("base64url");

  for (const [cookie, target] of [
    ["__Host-nathan-mcp-return=" + Buffer.from("/connections").toString("base64url"), "/connections"],
    ["__Host-nathan-saml-idp=" + handle + signature, "/saml/idp/continue"]
  ]) {
    const response = await shared.fetch(origin + "/", { headers: { Cookie: local.cookie + "; " + cookie }, redirect: "manual" });
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("Location"), origin + target);
  }
});

test("the host reads an allowed principal only at its canonical origin", async () => {
  async function principal(cookie, base = origin, worker = app) {
    return (await worker.fetch(base + "/me", { headers: { Cookie: cookie } })).json();
  }

  assert.equal(await principal(admin.cookie), null);
  await db.prepare("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('library','library.example.test',1,'any_signed_in')").run();
  assert.deepEqual(await principal(admin.cookie), {
    sub: "admin-1", email: "admin@example.test", applicationId: "library", roles: [], permissions: []
  });
  const other = await mf.getWorker("standalone-peer");
  const separateSession = await other.fetch(origin + "/api/auth/get-session", { headers: { Cookie: admin.cookie } });
  assert.equal(await separateSession.json(), null);
  assert.equal(await principal(""), null);
  const expired = await insertSession(db, secret, "admin-1");
  await db.prepare('UPDATE "session" SET "expiresAt"=? WHERE "id"=?').bind(new Date(0).toISOString(), expired.id).run();
  assert.equal(await principal(expired.cookie), null);
  assert.equal(await principal(admin.cookie, "https://alias.example.test"), null);
  assert.equal(await principal(admin.cookie, origin, await mf.getWorker("inactive")), null);
  await db.prepare("UPDATE nathan_applications SET enabled=0 WHERE id='library'").run();
  assert.equal(await principal(admin.cookie), null);
});

test("scheduled events run both the host job and Nathan maintenance", async () => {
  await db.prepare("CREATE TABLE host_events(name TEXT)").run();
  await db.prepare("INSERT INTO nathan_mcp_limits(id,request_count,expires_at) VALUES ('expired',1,0)").run();
  await app.scheduled({ cron: "0 * * * *" });
  assert.equal((await db.prepare("SELECT name FROM host_events").first()).name, "library cron");
  assert.equal(await db.prepare("SELECT id FROM nathan_mcp_limits WHERE id='expired'").first(), null);
});

test("both Worker modes expose their canonical issuer through the named RPC entrypoint", async () => {
  for (const name of ["library", "library-peer", "standalone", "standalone-peer"]) {
    const worker = await mf.getWorker(name);
    const result = await worker.fetch(origin + "/api/auth/.well-known/openid-configuration");
    assert.equal((await result.json()).issuer, origin + "/api/auth", name);
    const misdirected = await worker.fetch("https://alias.example.test/sign-in");
    assert.equal(misdirected.status, 421);
    await misdirected.text();
  }

  const peerResponse = await rpc.fetch(origin + "/api/books");
  assert.equal(peerResponse.status, 404);
  await peerResponse.text();
  const disabled = await (await mf.getWorker("inactive")).fetch(origin + "/sign-in");
  assert.equal(disabled.status, 503);
});

test("RPC renders Kumo Studio and applies the same credential, step-up, origin and audit rules as HTTP", async () => {
  const path = "/studio/api/v1/apps";

  for (const worker of [app, rpc]) {
    const anonymous = await worker.fetch(origin + path);
    assert.equal(anonymous.status, 401);
    await anonymous.text();
    const stale = await worker.fetch(origin + path, { headers: { Cookie: ordinaryAdminSession.cookie } });
    assert.equal(stale.status, 403);
    assert.equal((await stale.json()).error.code, "step_up_required");

    const denied = await worker.fetch(origin + path, { method: "POST", headers: {
      Cookie: admin.cookie, Origin: "https://alias.example.test", "Content-Type": "application/json"
    }, body: "{}" });

    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error.code, "cross_origin");
  }

  const shell = await rpc.fetch(origin + "/studio", { headers: { Cookie: admin.cookie } });
  assert.equal(shell.headers.get("Cache-Control"), "private, no-store, no-transform");
  await studioShell(rpc, origin, shell);
  const write = await studioPost(rpc, origin, path, { id: "reader", hostname: "reader.example.test" }, admin.cookie);
  assert.equal(write.status, 200, await write.text());
  const list = await app.fetch(origin + path, { headers: { Cookie: admin.cookie } });
  assert.ok((await list.json()).data.applications.some(row => row.id === "reader"));
  assert.equal((await db.prepare("SELECT actor FROM nathan_security_audit WHERE target='reader' AND outcome='succeeded'").first()).actor, "admin-1");
});

test("an RPC request uses Nathan's shared network rate limit", async () => {
  const response = await rpc.fetch(origin + "/mcp-oauth/register", {
    method: "POST", headers: { "Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.10" },
    body: JSON.stringify({ redirect_uris: ["https://reader.example.test/callback"] })
  });

  assert.equal(response.status, 201, await response.text());
  const hash = createHash("sha256").update("unknown").digest("base64url").slice(0, 22);
  const row = await db.prepare("SELECT count(*) AS n FROM nathan_mcp_limits WHERE id GLOB ?").bind("mcp-oauth:register:" + hash + ":*").first();
  assert.equal(row.n, 1);
});

test("a host serving Nathan on its own origin forwards the browser address only when its binding opts in (NATH-58)", async () => {
  const standalone = await mf.getD1Database("DB", "standalone");

  const register = (worker, ip) => worker.fetch(origin + "/mcp-oauth/register", {
    method: "POST", headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip, "X-Forwarded-For": "198.51.100.9" },
    body: JSON.stringify({ redirect_uris: ["https://reader.example.test/callback"] })
  });

  const bucket = async ip => {
    const hash = createHash("sha256").update(ip).digest("base64url").slice(0, 22);

    return (await standalone.prepare("SELECT COALESCE(SUM(request_count),0) AS n FROM nathan_mcp_limits WHERE id GLOB ?").bind("mcp-oauth:register:" + hash + ":*").first()).n;
  };

  const edge = await mf.getWorker("standalone-edge-peer");
  let response = await register(edge, "192.0.2.44");
  assert.equal(response.status, 201, await response.text());
  assert.equal(await bucket("192.0.2.44"), 1);
  assert.equal(await bucket("198.51.100.9"), 0);

  // A malformed address falls back to the shared bucket rather than a caller-chosen key.
  for (const malformed of ["not-an-ip", "::::", "ffff", "999.1.1.1"]) {
    response = await register(edge, malformed);
    assert.equal(response.status, 201, await response.text());
    assert.equal(await bucket(malformed), 0, malformed);
  }

  response = await register(edge, "2001:db8::7");
  assert.equal(response.status, 201, await response.text());
  assert.equal(await bucket("2001:db8::7"), 1);
  const before = await bucket("unknown");
  response = await register(await mf.getWorker("standalone-peer"), "192.0.2.45");
  assert.equal(response.status, 201, await response.text());
  assert.equal(await bucket("192.0.2.45"), 0);
  assert.equal(await bucket("unknown"), before + 1);
});

test("a host that owns its home page resumes a pending sign-in through the RPC entrypoint (NATH-58)", async () => {
  const peer = await mf.getWorker("standalone-peer");
  const pending = "__Host-nathan-mcp-return=" + Buffer.from("/connections").toString("base64url");
  // No Nathan session yet: the host serves its own page.
  assert.equal(await (await peer.fetch(origin + "/", { headers: { Cookie: pending } })).text(), "peer /");
  assert.equal(await (await peer.fetch(origin + "/")).text(), "peer /");
  const standalone = await mf.getD1Database("DB", "standalone");
  const { cookie: session } = await enrollAdmin(standalone, secret, { id: "resume-1", email: "resume@example.test" });
  const resumed = await peer.fetch(origin + "/", { headers: { Cookie: session + "; " + pending }, redirect: "manual" });
  assert.equal(resumed.headers.get("Location"), origin + "/connections");
  assert.match(resumed.headers.get("Set-Cookie"), /Max-Age=0/);
  // Another origin is not the issuer's home page.
  assert.equal(await (await peer.fetch("https://alias.example.test/", { headers: { Cookie: session + "; " + pending } })).text(), "peer /");
});

test("the full RPC entrypoint enforces a dedicated instance's management ingress", async () => {
  const dedicated = await mf.getWorker("dedicated-peer");
  const management = await dedicated.fetch(origin + "/studio", { headers: { Cookie: admin.cookie } });
  assert.equal(management.status, 403);
  assert.equal((await management.json()).error, "Cloudflare Access required");
  const appOrigin = await dedicated.fetch("https://app.example.test/api/auth/.well-known/openid-configuration");
  assert.equal(appOrigin.status, 421);
  await appOrigin.text();
});

test("mounted sign-in and logout control access to a host application route", async () => {
  const email = "reader@example.test", password = randomKey(), now = new Date().toISOString();
  await db.prepare("INSERT INTO nathan_applications(id,hostname,enabled,access_mode) VALUES ('library','library.example.test',1,'any_signed_in') " +
    "ON CONFLICT(id) DO UPDATE SET enabled=1").run();
  await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,?,?)')
    .bind("reader-1", "Reader", email, now, now).run();
  await db.prepare("INSERT INTO account(id,accountId,providerId,userId,password,createdAt,updatedAt) VALUES ('reader-account',?,'credential',?,?,?,?)")
    .bind("reader-1", "reader-1", await hashPassword(password), now, now).run();

  const signIn = await app.fetch(origin + "/api/auth/sign-in/email", {
    method: "POST", headers: { Origin: origin, "Content-Type": "application/json" },
    body: JSON.stringify({ email, password })
  });

  assert.equal(signIn.status, 200);
  const session = cookiesOf(signIn)["__Secure-nathan.session_token"];
  assert.ok(session);
  assert.doesNotMatch(session.raw, /; Domain=/i);
  await signIn.text();

  const headers = { Origin: origin, Cookie: "__Secure-nathan.session_token=" + session.value };
  const me = () => app.fetch(origin + "/me", { headers }).then(response => response.json());
  assert.equal((await me()).sub, "reader-1");

  const signOut = await app.fetch(origin + "/api/auth/sign-out", {
    method: "POST", headers: { ...headers, "Content-Type": "application/json" }, body: "{}"
  });

  assert.equal(signOut.status, 200);
  await signOut.text();
  assert.equal(await me(), null);
});

test("a mounted site exposes app and member tools through a single scoped MCP catalog", async t => {
  const site = await start({ workers: [identity("site", bundle("embedded"), {
    NATHAN_MCP_SITE_ENABLED: "true", NATHAN_MCP_WRITE_ENABLED: "true"
  })] });

  t.after(() => site.dispose());
  const db = await site.getD1Database("DB", "site");
  const root = ".nathan/build-embedded/migrations";

  for (const file of readdirSync(root).filter(f => f.endsWith(".sql")).sort()) await migrate(db, root + "/" + file);
  const admin = await enrollAdmin(db, secret);
  const fetcher = { fetch: (url, init) => site.dispatchFetch(url, { redirect: "manual", ...init }) };
  const resource = origin + "/mcp", issuer = origin + "/mcp-oauth";

  const call = (id, method, token, params = {}) => fetcher.fetch(resource, {
    method: "POST", headers: { "Content-Type": "application/json", ...(token && { Authorization: "Bearer " + token }) },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params })
  });

  assert.equal((await call(1, "tools/list")).status, 401);
  const metadata = await fetcher.fetch(origin + "/.well-known/oauth-protected-resource/mcp");
  assert.deepEqual((await metadata.json()).authorization_servers, [issuer]);
  await db.prepare("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('library','library.example.test',1)").run();
  await db.prepare("INSERT INTO nathan_rbac_roles(app_id,key) VALUES ('library','reader')").run();
  await db.prepare("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('grant','library','reader','user','admin-1','test')").run();
  const readScopes = ["library:read", "groups:read"], writeScope = "groups:manage";
  const writeTool = "nathan_my_group_add_member";

  for (const scope of [...readScopes, writeScope]) {
    await db.prepare("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('library',?)").bind(scope).run();
    await db.prepare("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('library','reader',?)").bind(scope).run();
  }

  const registry = "/studio/api/v1/mcp";
  const post = (path, body) => studioPost(fetcher, origin, registry + path, { identifier: resource, ...body }, admin.cookie);
  const setup = await post("", { op: "resource.register", app: "library", name: "Library" });
  assert.equal(setup.status, 200, await setup.text());

  for (const [name, scope, provider] of [["library_list", "library:read", "app"], ["nathan_my_groups", "groups:read", "nathan"], [writeTool, writeScope, "nathan"]]) {
    const wrote = await post("/servers/tools", { op: "tool.create", name, provider, title: name, scopes: [scope] });
    assert.equal(wrote.status, 200, await wrote.text());
  }

  const enforcement = await post("/servers/tools", { op: "enforcement.set", enabled: true, confirm: "CONFIRM ENFORCE MCP TOOLS " + resource });
  assert.equal(enforcement.status, 200, await enforcement.text());

  const redirect_uri = "http://127.0.0.1:41771/callback";

  const registered = await fetcher.fetch(issuer + "/register", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_name: "Library agent", redirect_uris: [redirect_uri], token_endpoint_auth_method: "none" }) });

  assert.equal(registered.status, 201, await registered.clone().text());
  const { client_id } = await registered.json();
  const formContent = { "Content-Type": "application/x-www-form-urlencoded" };
  const allScopes = [...readScopes, writeScope];

  async function openConsent(cookie) {
    const code_verifier = randomKey() + randomKey();

    const params = new URLSearchParams({ response_type: "code", client_id, redirect_uri, resource, scope: allScopes.join(" "),
      code_challenge: createHash("sha256").update(code_verifier).digest("base64url"), code_challenge_method: "S256", state: randomKey() });

    const response = await fetcher.fetch(issuer + "/authorize?" + params, { headers: { Cookie: cookie } });
    const html = await response.text();
    assert.equal(response.status, 200, response.headers.get("Location") ?? html);
    const ticket = /name="ticket" value="([^"]+)"/.exec(html)?.[1];
    assert.ok(ticket);

    return { html, ticket, code_verifier };
  }

  function approve(cookie, consent, scopes) {
    const body = new URLSearchParams({ ticket: consent.ticket, decision: "allow" });

    for (const scope of scopes) body.append("scope", scope);

    return fetcher.fetch(issuer + "/authorize", { method: "POST", headers: { ...formContent, Cookie: cookie, Origin: origin }, body });
  }

  async function tokens(params) {
    const response = await fetcher.fetch(issuer + "/token", { method: "POST", headers: formContent,
      body: new URLSearchParams({ client_id, resource, ...params }) });

    assert.equal(response.status, 200, await response.clone().text());

    return response.json();
  }

  async function exchange(cookie, consent, scopes) {
    const accepted = await approve(cookie, consent, scopes);
    assert.equal(accepted.status, 303, await accepted.clone().text());
    const code = new URL(accepted.headers.get("Location")).searchParams.get("code");

    return tokens({ grant_type: "authorization_code", code, redirect_uri, code_verifier: consent.code_verifier });
  }

  const consent = await openConsent(admin.cookie);
  const writeCheckbox = /<input\b[^>]*\bvalue="groups:manage"[^>]*>/.exec(consent.html)?.[0];
  assert.ok(writeCheckbox);
  assert.doesNotMatch(writeCheckbox, /\bchecked\b/);
  const { access_token } = await exchange(admin.cookie, consent, readScopes);
  const listed = await call(2, "tools/list", access_token);
  assert.deepEqual((await listed.json()).result.tools.map(tool => tool.name), ["library_list", "nathan_my_groups"]);
  const groups = await call(3, "tools/call", access_token, { name: "nathan_my_groups" });
  assert.deepEqual((await groups.json()).result.structuredContent.groups, []);

  const administrator = await fetcher.fetch(origin + "/admin/mcp", {
    method: "POST", headers: { Authorization: "Bearer " + access_token }, body: "{}"
  });

  assert.equal(administrator.status, 401);
  const disabled = await post("/servers/tools", { op: "tool.update", name: "nathan_my_groups", enabled: false });
  assert.equal(disabled.status, 200, await disabled.text());
  assert.deepEqual((await (await call(4, "tools/list", access_token)).json()).result.tools.map(tool => tool.name), ["library_list"]);

  await t.test("inline passkey rotates the consent ticket without granting or changing scopes", async () => {
    const key = softwarePasskey();
    await db.prepare("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='admin-1'").bind(key.publicKey, key.credentialId).run();
    const stale = await insertSession(db, secret, "admin-1");
    const original = await openConsent(stale.cookie);
    assert.match(original.html, /data-step-up-scope="groups:manage"/);
    assert.doesNotMatch(consent.html, /data-passkey-step-up/);
    const challenge = await fetcher.fetch(origin + "/api/auth/passkey/generate-authenticate-options", { headers: { Origin: origin, Cookie: stale.cookie } });
    const options = await challenge.json();
    const challengeCookies = Object.entries(cookiesOf(challenge)).map(([name, c]) => name + "=" + c.value).join("; ");
    const assertion = key.assert(options.challenge, origin, options.rpId ?? new URL(origin).hostname, "admin-1");

    const verify = (cookie, proof = assertion, from = origin) => fetcher.fetch(issuer + "/authorize", { method: "POST",
      headers: { ...formContent, Cookie: cookie + "; " + challengeCookies, Origin: from },
      body: new URLSearchParams({ ticket: original.ticket, decision: "verify", assertion: JSON.stringify(proof) }) });

    assert.equal((await verify(stale.cookie, assertion, "https://other.example.test")).status, 403);
    assert.equal((await verify(admin.cookie)).status, 400, "wrong session");
    assert.equal((await verify(stale.cookie, { ...assertion, id: "different" })).status, 403);
    const verified = await verify(stale.cookie);
    assert.equal(verified.status, 200, await verified.clone().text());
    const result = await verified.json();
    assert.deepEqual(Object.keys(result), ["ticket"]);
    assert.notEqual(result.ticket, original.ticket);
    const fresh = Object.entries(cookiesOf(verified)).find(([name]) => name.endsWith("nathan.session_token"));
    assert.ok(fresh);
    const cookie = fresh[0] + "=" + fresh[1].value;
    const resumed = { ...original, ticket: result.ticket };
    assert.equal((await approve(stale.cookie, original, allScopes)).status, 400, "old ticket consumed");
    assert.equal((await approve(stale.cookie, resumed, allScopes)).status, 400, "new ticket bound to new session");
    const granted = await exchange(cookie, resumed, [writeScope]);
    assert.ok(granted.scope.split(" ").includes(writeScope));
    assert.ok(!granted.scope.split(" ").includes("library:read"));
    assert.equal((await approve(cookie, resumed, allScopes)).status, 400, "no replay");
  });

  await t.test("group writes require consent on the session that stays verified", async () => {
    const otherSession = await insertSession(db, secret, "admin-1");
    const refused = await approve(otherSession.cookie, await openConsent(otherSession.cookie), allScopes);
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /Sign in with your passkey/);

    const group = "library-team", email = "reader@example.test", now = new Date().toISOString();

    const created = await studioPost(fetcher, origin, "/studio/api/v1/groups", {
      op: "group.create", id: group, name: "Library team", owner: "admin@example.test"
    }, admin.cookie);

    assert.equal(created.status, 200, await created.text());
    await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,?,?)')
      .bind("reader", "Reader", email, now, now).run();

    const writeGrant = await exchange(admin.cookie, await openConsent(admin.cookie), allScopes);
    assert.ok(writeGrant.scope.split(" ").includes(writeScope));
    const args = { name: writeTool, arguments: { group, email, confirm: "CONFIRM ADD MEMBER " + group + " " + email } };

    // Migration 0066: with the site's server on registered clients only, this self-registered
    // client's member write is refused, and nothing changes; switching back readmits it.
    await db.prepare("UPDATE nathan_mcp_resources SET registered_clients_only=1 WHERE identifier=?").bind(resource).run();

    const blocked = await call(5, "tools/call", writeGrant.access_token, args);

    assert.equal(blocked.status, 401, await blocked.clone().text());
    assert.equal(await db.prepare("SELECT 1 AS x FROM nathan_group_members m JOIN \"user\" u ON u.id=m.user_id WHERE m.group_id=? AND u.email=?")
      .bind(group, email).first(), null, "a blocked client changes no membership");
    await db.prepare("UPDATE nathan_mcp_resources SET registered_clients_only=0 WHERE identifier=?").bind(resource).run();

    const result = await call(5, "tools/call", writeGrant.access_token, args);
    assert.equal(result.status, 200, await result.clone().text());
    assert.equal((await result.json()).result.structuredContent.changed, true);

    await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,'admin-1','passkey')").bind(otherSession.id).run();
    await db.prepare('DELETE FROM "session" WHERE "id"=?').bind(admin.id).run();
    const noWrite = await call(6, "tools/call", writeGrant.access_token, args);
    assert.equal(noWrite.status, 403, await noWrite.clone().text());
    assert.match(noWrite.headers.get("WWW-Authenticate"), /insufficient_scope/);
    const refreshed = await tokens({ grant_type: "refresh_token", refresh_token: writeGrant.refresh_token });
    assert.deepEqual(refreshed.scope.split(" ").sort(), [...readScopes].sort());
    assert.deepEqual((await (await call(7, "tools/list", refreshed.access_token)).json()).result.tools.map(tool => tool.name), ["library_list"]);
  });
});

test("agent credentials and approval URLs never reach the host even when agents are disabled", async () => {
  for (const path of ["/agents", "/agents/token", "/agents/plans/plan", "/approve/agent/token", "/approve/plan/token", "/approve/provision/token"]) {
    const response = await app.fetch(origin + path);
    assert.equal(response.status, 404, path);
    assert.doesNotMatch(await response.text(), /library \//);
  }

  assert.equal(await (await app.fetch(origin + "/agents-directory")).text(), "library /agents-directory");
});
