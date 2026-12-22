/**
 * The gateway's MCP resource. `/mcp` takes only a Nathan bearer access token for
 * MCP_RESOURCE (checked by the pinned NATHAN binding), never the session cookie, and forwards an
 * agent principal (its own typ) carrying `act`, `client_id`, `scope`, the app-scoped `groups`,
 * and only the permissions and roles the consented scopes cover. The RFC 9728 metadata documents
 * pass unauthenticated. Every other path keeps the session behaviour.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { decodeProtectedHeader } from "jose";
import { sha256 } from "../../src/gateway/crypto.ts";
import { verifyPrincipal, AGENT_PRINCIPAL_TYPE, PRINCIPAL_TYPE } from "../../src/shared/principal.mjs";
import { bundle, migrateGateway, randomKey, start, COMPAT } from "./helpers.mjs";

const ISSUER = "https://login.example.test/api/auth";
const ORIGIN = "https://wiki.example.test";
const RESOURCE = ORIGIN + "/mcp";
const CLIENT = "gateway-client";
const PRINCIPAL_KEY = randomKey();
const token = name => "eyJhbGciOiJFZERTQSJ9." + Buffer.from(JSON.stringify({ t: name })).toString("base64url") + ".c2lnbmF0dXJl";
const FULL = token("full");
const READ_ONLY = token("read-only");
const NO_ROLE = token("no-role");
const OTHER_AUDIENCE = token("other-audience");
const ENFORCED = token("enforced");
const NO_TOOLS = token("no-tools");
const WITH_MANAGE = token("with-manage");
const ONLY_MANAGE = token("only-manage");
const DUPLICATE_ROLES = token("duplicate-roles");
const LEGACY_RPC = token("legacy-rpc");

const GRANTS = {
  [FULL]: { sub: "person-1", clientId: "nmcp_claudecode", scopes: ["wiki:edit", "wiki:read"] },
  [READ_ONLY]: { sub: "person-1", clientId: "nmcp_codex", scopes: ["wiki:read"] },
  [NO_ROLE]: { sub: "person-2", clientId: "nmcp_codex", scopes: ["wiki:read"] },
  [OTHER_AUDIENCE]: { sub: "person-1", clientId: "nmcp_codex", scopes: ["wiki:read"], resource: "https://elsewhere.example.test/mcp" },
  [ENFORCED]: { sub: "person-1", clientId: "nmcp_codex", scopes: ["wiki:read"], tools: { enforced: true } },
  [NO_TOOLS]: { sub: "person-1", clientId: "nmcp_codex", scopes: ["wiki:read"], tools: null },
  [WITH_MANAGE]: { sub: "owner-1", clientId: "nmcp_codex", scopes: ["wiki:edit", "wiki:manage", "wiki:read"] },
  [ONLY_MANAGE]: { sub: "owner-1", clientId: "nmcp_codex", scopes: ["wiki:manage"] },
  [DUPLICATE_ROLES]: { sub: "dup-1", clientId: "nmcp_codex", scopes: ["wiki:read"] },
  [LEGACY_RPC]: { sub: "legacy-1", clientId: "nmcp_codex", scopes: ["wiki:edit", "wiki:read"] }
};

const ACCESS = {
  "person-1": { allowed: true, roles: ["editor", "reader"], permissions: ["wiki:edit", "wiki:read"], groups: ["design"],
    roleDefinitions: [{ role: "editor", permissions: ["wiki:edit"] }, { role: "reader", permissions: ["wiki:read"] }] },
  "browser-1": { allowed: true, roles: ["reader"], permissions: ["wiki:read"], groups: [], roleDefinitions: [{ role: "reader", permissions: ["wiki:read"] }] },
  "owner-1": { allowed: true, roles: ["editor", "owner", "reader"], permissions: ["wiki:edit", "wiki:manage", "wiki:read"], groups: [],
    roleDefinitions: [{ role: "editor", permissions: ["wiki:edit", "wiki:read"] }, { role: "owner", permissions: ["wiki:edit", "wiki:manage", "wiki:read"] },
      { role: "reader", permissions: ["wiki:read"] }] },
  "dup-1": { allowed: true, roles: ["editor"], permissions: ["wiki:edit", "wiki:read"], groups: [],
    roleDefinitions: [{ role: "editor", permissions: ["wiki:edit"] }, { role: "editor", permissions: ["wiki:read"] }] },
  "legacy-1": { allowed: true, roles: ["editor"], permissions: ["wiki:edit", "wiki:read"], groups: [] }
};

const stub = 'import { WorkerEntrypoint } from "cloudflare:workers";\n' +
  "const GRANTS = " + JSON.stringify(GRANTS) + ";\n" +
  "const ACCESS = " + JSON.stringify(ACCESS) + ";\n" +
  "export class NathanVerifier extends WorkerEntrypoint {\n" +
  "  async resolveAccess({ subject }) { return ACCESS[subject] ?? { allowed: false, roles: [], permissions: [] }; }\n" +
  "  async mcpGrant({ token, resource }) {\n" +
  "    const grant = GRANTS[token];\n" +
  "    if (!grant || resource !== " + JSON.stringify(RESOURCE) + ") return { active: false };\n" +
  "    return { active: true, resource, tools: { enforced: false }, ...grant };\n" +
  "  }\n" +
  "}\n" +
  "export default { fetch() { return new Response(null, { status: 404 }); } };";

const gatewayBindings = extra => ({
  NATHAN_ISSUER: ISSUER, PUBLIC_ORIGIN: ORIGIN, APPLICATION_ID: "commons-ai",
  OIDC_CLIENT_ID: CLIENT, OIDC_CLIENT_SECRET: "s".repeat(40),
  SESSION_ENCRYPTION_KEY: randomKey(), SESSION_TTL_SECONDS: "3600", REQUIRE_AAL2: "false",
  NATHAN_PRINCIPAL_KEY: PRINCIPAL_KEY, ACCESS_CACHE_TTL_SECONDS: "0", MCP_RESOURCE: RESOURCE, MCP_SCOPES: "wiki:read wiki:edit", ...extra
});

let mf, db;
const upstreamSeen = [];

before(async () => {
  const upstream = async request => {
    const url = new URL(request.url);

    upstreamSeen.push({ path: url.pathname, search: url.search, method: request.method, headers: Object.fromEntries(request.headers) });

    return new Response("upstream ok");
  };

  mf = await start({
    workers: [{
      name: "gateway", modules: true, ...COMPAT,
      scriptPath: bundle("gateway"),
      d1Databases: { SESSIONS: "gateway-sessions" },
      serviceBindings: { UPSTREAM: upstream, NATHAN: { name: "nathan-stub", entrypoint: "NathanVerifier" } },
      outboundService: () => new Response("no outbound expected", { status: 599 }),
      bindings: gatewayBindings({})
    }, {
      name: "gateway-aal2", modules: true, ...COMPAT,
      scriptPath: bundle("gateway"),
      d1Databases: { SESSIONS: "gateway-sessions" },
      serviceBindings: { UPSTREAM: upstream, NATHAN: { name: "nathan-stub", entrypoint: "NathanVerifier" } },
      outboundService: () => new Response("no outbound expected", { status: 599 }),
      bindings: gatewayBindings({ REQUIRE_AAL2: "true", ACCEPTED_ACRS: "aal2" })
    }, {
      name: "gateway-bad-scopes", modules: true, ...COMPAT,
      scriptPath: bundle("gateway"),
      d1Databases: { SESSIONS: "gateway-sessions" },
      serviceBindings: { UPSTREAM: upstream, NATHAN: { name: "nathan-stub", entrypoint: "NathanVerifier" } },
      outboundService: () => new Response("no outbound expected", { status: 599 }),
      bindings: gatewayBindings({ MCP_SCOPES: "wiki:read Not A Scope" })
    }, {
      name: "gateway-no-scopes", modules: true, ...COMPAT,
      scriptPath: bundle("gateway"),
      d1Databases: { SESSIONS: "gateway-sessions" },
      serviceBindings: { UPSTREAM: upstream, NATHAN: { name: "nathan-stub", entrypoint: "NathanVerifier" } },
      outboundService: () => new Response("no outbound expected", { status: 599 }),
      bindings: gatewayBindings({ MCP_SCOPES: "" })
    }, {
      name: "nathan-stub", modules: true, ...COMPAT, script: stub
    }]
  });
  db = await mf.getD1Database("SESSIONS", "gateway");
  await migrateGateway(db);
});

after(() => mf?.dispose());

async function browserSession(subject) {
  const handle = randomKey();

  await db.prepare("INSERT INTO nathan_gateway_sessions(id_hash,issuer,client_id,subject,email,expires_at) VALUES (?,?,?,?,?,unixepoch()+3600)")
    .bind(await sha256(handle), ISSUER, CLIENT, subject, "b1@example.test").run();

  return "__Host-nathan-session=" + handle;
}

const post = (headers = {}, url = RESOURCE) => mf.dispatchFetch(url, {
  method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })
});

const last = () => upstreamSeen.at(-1);
const principalOf = entry => verifyPrincipal(entry.headers["x-nathan-principal"], { key: PRINCIPAL_KEY, app: "commons-ai", issuer: ORIGIN });

test("a bearer token reaches the upstream as an agent principal, with its own typ and no legacy identity headers", async () => {
  const before = upstreamSeen.length;
  const response = await post({ Authorization: "Bearer " + FULL, Cookie: await browserSession("browser-1") });

  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(upstreamSeen.length, before + 1);

  const forwarded = last();

  assert.equal(forwarded.headers.authorization, undefined, "the bearer token never reaches the upstream");
  assert.equal(forwarded.headers.cookie, undefined, "the session cookie never reaches the upstream");
  assert.equal(forwarded.headers["x-nathan-subject"], undefined, "legacy headers would name the person, not the agent");
  assert.equal(forwarded.headers["x-nathan-email"], undefined);
  assert.equal(decodeProtectedHeader(forwarded.headers["x-nathan-principal"]).typ, AGENT_PRINCIPAL_TYPE);

  const principal = await principalOf(forwarded);

  assert.ok(principal, "the upstream can verify the principal");
  assert.equal(principal.sub, "person-1", "the person, not the browser session, is the subject");
  assert.deepEqual([...principal.roles], ["editor", "reader"]);
  assert.deepEqual([...principal.permissions], ["wiki:edit", "wiki:read"]);
  assert.deepEqual([...principal.groups], ["design"]);
  assert.deepEqual({ ...principal.act }, { sub: "client:nmcp_claudecode" });
  assert.equal(principal.client_id, "nmcp_claudecode");
  assert.equal(principal.scope, "wiki:edit wiki:read");
  assert.equal(principal.email, null, "the agent path does not add an email the session path would not");
});

test("a read-only token for an editor carries only the read permission and the reader role", async () => {
  const response = await post({ Authorization: "Bearer " + READ_ONLY });

  assert.equal(response.status, 200);

  const principal = await principalOf(last());

  assert.deepEqual([...principal.permissions], ["wiki:read"], "consent bounds the permissions, not the person's roles");
  assert.deepEqual([...principal.roles], ["reader"], "a role implying a permission outside the scope is dropped");
  assert.equal(principal.scope, "wiki:read");
});

test("MCP_SCOPES is a ceiling: wiki:manage never reaches the upstream, and an owner's agent carries at most editor", async () => {
  const response = await post({ Authorization: "Bearer " + WITH_MANAGE });

  assert.equal(response.status, 200);

  const principal = await principalOf(last());

  assert.deepEqual([...principal.permissions], ["wiki:edit", "wiki:read"]);
  assert.equal(principal.scope, "wiki:edit wiki:read");
  assert.deepEqual([...principal.roles], ["editor", "reader"], "owner needs wiki:manage, which is outside the ceiling");

  const before = upstreamSeen.length;
  const manageOnly = await post({ Authorization: "Bearer " + ONLY_MANAGE });

  assert.equal(manageOnly.status, 403, "a token whose only scope is above the ceiling is refused (RFC 6750 insufficient_scope)");
  assert.match(manageOnly.headers.get("WWW-Authenticate"), /error="insufficient_scope", scope="wiki:read wiki:edit"/);
  assert.equal(upstreamSeen.length, before);
});

test("malformed role definitions fail closed: duplicates and a missing list carry no role", async () => {
  assert.equal((await post({ Authorization: "Bearer " + DUPLICATE_ROLES })).status, 200);
  assert.deepEqual([...(await principalOf(last())).roles], [], "a role listed twice is dropped, not kept by its narrower copy");

  assert.equal((await post({ Authorization: "Bearer " + LEGACY_RPC })).status, 200);

  const legacy = await principalOf(last());

  assert.deepEqual([...legacy.roles], [], "an identity Worker that sends no definitions gives an agent no role");
  assert.deepEqual([...legacy.permissions], ["wiki:edit", "wiki:read"]);
});

test("/mcp refuses browser-cookie auth: a valid session without a bearer token is 401", async () => {
  const before = upstreamSeen.length;
  const response = await post({ Cookie: await browserSession("browser-1"), Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" });

  assert.equal(response.status, 401);
  assert.match(response.headers.get("WWW-Authenticate"), /resource_metadata="https:\/\/wiki\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/);

  const page = await mf.dispatchFetch(RESOURCE, { headers: { Cookie: await browserSession("browser-1"), Accept: "text/html" }, redirect: "manual" });

  assert.equal(page.status, 401, "no login redirect on the MCP endpoint either");
  assert.equal(upstreamSeen.length, before);
});

test("lookalike spellings of the MCP and metadata paths are 404, even with a session", async () => {
  const before = upstreamSeen.length;
  const cookie = await browserSession("browser-1");

  for (const path of ["/mcp/", "/MCP", "/%6Dcp", "/mcp;x", "//mcp", "/mcp%2F", "/mcp/.", "/Mcp/",
    "/.well-known/oauth-protected-resource/", "/.well-known/OAUTH-protected-resource/mcp", "/.well-known/oauth-protected-resource//mcp",
    "/%6Dcp;%", "/%6Dcp/%", "/foo/..%2fmcp", "/%2e%2fmcp", "/%5cmcp", "/mcp%00", "/mcp%20", "/mcp.", "/mcp..", "/.well-known/oauth-protected-resource%2Fmcp",
    "/%256Dcp", "/mcp%2520", "/mcp%c2%a0", "/mcp%e2%80%8b", "/mcp%c0%ae", "/\uff4dcp", "/mcp/sse", "/mcp/message", "/MCP/x", "///mcp",
    "/%23/..%2fmcp", "/x%23/..%2Fmcp", "/%3f/..%2fmcp", "/a%3F/..%5Cmcp", "/%25256Dcp", "/x%25252F..%25252Fmcp",
    "/x/%c0%ae%c0%ae/mcp", "/x/%e0%80%ae%e0%80%ae/mcp", "/m%CD%8Fcp", "/m%EF%B8%8Fcp", "/m%E3%85%A4cp", "/mcp%23", "/mcp%3F",
    "/%01mcp", "/m%01cp", "/mcp%01/x", "/mcp%7f", "/%08mcp/", "/.well-known/%01oauth-protected-resource", "/%c1%ad%c1%a3p", "/mcp.json", "/MCP.xml",
    "/%u006dcp", "/m%u0063p", "/%u006d%u0063%u0070", "/.well%u002dknown/oauth-protected-resource",
    "/%uD835%uDC26cp", "/%uD835%uDC26%uD835%uDC1C%uD835%uDC29", "/%uD800mcp"]) {
    const response = await post({ Cookie: cookie, Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" }, ORIGIN + path);

    assert.equal(response.status, 404, path);
  }

  assert.equal(upstreamSeen.length, before, "no variant reached the upstream");

  for (const path of ["/mcp-docs", "/wiki/mcp", "/wiki/MCP%20notes", "/wiki/A%2FB", "/wiki/100%", "/wiki/caf%C3%A9", "/wiki/a%2Eb", "/wiki/a%23b", "/wiki/what%3F", "/wiki/100%2525"]) {
    const response = await mf.dispatchFetch(ORIGIN + path, { headers: { Cookie: cookie } });

    assert.equal(response.status, 200, path + " is an ordinary session path");
  }
});

test("inactive, foreign-audience, malformed, role-less and tool-enforced tokens never reach the upstream", async () => {
  const before = upstreamSeen.length;

  for (const [name, authorization] of [
    ["unknown", "Bearer aaaa.bbbb.cccc"], ["other audience", "Bearer " + OTHER_AUDIENCE], ["not a JWT", "Bearer opaque-token"],
    ["basic", "Basic dXNlcjpwYXNz"]
  ]) {
    const response = await post({ Authorization: authorization });

    assert.equal(response.status, 401, name);
  }

  const noRole = await post({ Authorization: "Bearer " + NO_ROLE });

  assert.equal(noRole.status, 403, "an agent for a person without a role on the app is refused");

  const crossOrigin = await post({ Authorization: "Bearer " + FULL, Origin: "https://evil.example.test" });

  assert.equal(crossOrigin.status, 403, "a page on another origin cannot drive the MCP endpoint");

  const enforced = await post({ Authorization: "Bearer " + ENFORCED });

  assert.equal(enforced.status, 503, "the gateway cannot enforce a tool catalog, so it fails closed");

  const noTools = await post({ Authorization: "Bearer " + NO_TOOLS });

  assert.equal(noTools.status, 503, "an answer that does not say the catalog is off is treated as enforced");
  assert.equal(upstreamSeen.length, before);

  const lowercase = await post({ Authorization: "bearer " + FULL });

  assert.equal(lowercase.status, 200, "the auth scheme is case-insensitive");
});

test("caller-supplied principal headers are dropped on the MCP path", async () => {
  const response = await post({ Authorization: "Bearer " + FULL, "X-Nathan-Principal": "forged", "X-Nathan-Subject": "admin" });

  assert.equal(response.status, 200);
  assert.equal(last().headers["x-nathan-subject"], undefined);
  assert.ok(await principalOf(last()));
});

test("the gateway serves the protected-resource metadata itself; nothing unauthenticated reaches the upstream", async () => {
  const before = upstreamSeen.length;

  const expected = {
    resource: RESOURCE, authorization_servers: ["https://login.example.test/mcp-oauth"], bearer_methods_supported: ["header"],
    scopes_supported: ["wiki:read", "wiki:edit"]
  };

  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    const response = await mf.dispatchFetch(ORIGIN + path + "?probe=1", { headers: { Cookie: await browserSession("browser-1") } });

    assert.equal(response.status, 200, path);
    assert.match(response.headers.get("Content-Type"), /application\/json/);
    assert.deepEqual(await response.json(), expected, path);

    const head = await mf.dispatchFetch(ORIGIN + path, { method: "HEAD" });

    assert.equal(head.status, 200, "HEAD " + path);
    assert.equal(await head.text(), "");

    for (const method of ["POST", "PUT", "DELETE", "OPTIONS"]) {
      const init = { method };

      if (method === "POST" || method === "PUT") init.body = "{}";

      const write = await mf.dispatchFetch(ORIGIN + path, init);

      assert.equal(write.status, 405, method + " " + path);
      assert.equal(write.headers.get("Allow"), "GET, HEAD");
    }
  }

  for (const path of ["/.well-known/oauth-protected-resource/other", "/.well-known/oauth-protected-resource/mcp/extra"]) {
    const response = await mf.dispatchFetch(ORIGIN + path, { headers: { Cookie: await browserSession("browser-1") }, redirect: "manual" });

    assert.equal(response.status, 404, path + ": the gateway owns the whole metadata prefix");
  }

  assert.equal(upstreamSeen.length, before, "the upstream never sees a metadata request");

  const challenge = await post({});

  assert.match(challenge.headers.get("WWW-Authenticate"), /resource_metadata="https:\/\/wiki\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/);
});

test("a malformed or missing MCP_SCOPES is a configuration error (503)", async () => {
  for (const name of ["gateway-bad-scopes", "gateway-no-scopes"]) {
    const gateway = await mf.getWorker(name);
    const response = await gateway.fetch(ORIGIN + "/.well-known/oauth-protected-resource/mcp");

    assert.equal(response.status, 503, name);
  }
});

test("long paths are refused before normalising, and adversarial dot runs stay cheap", async () => {
  const long = await mf.dispatchFetch(ORIGIN + "/" + "a".repeat(5000), { headers: { Cookie: await browserSession("browser-1") } });

  assert.equal(long.status, 414);

  const started = Date.now();

  for (const path of ["/" + ".".repeat(4000) + "x", "/mcp" + "%20".repeat(1300) + "x", "/" + "/.".repeat(2000) + "x"]) {
    const response = await mf.dispatchFetch(ORIGIN + path, { headers: { Cookie: await browserSession("browser-1") } });

    assert.ok([200, 404].includes(response.status), path.slice(0, 20));
  }

  assert.ok(Date.now() - started < 2000, "normalising stays linear in the path length");
});

test("MCP_RESOURCE together with REQUIRE_AAL2 is a configuration error (503), not a 403 after OAuth", async () => {
  const gateway = await mf.getWorker("gateway-aal2");
  const response = await gateway.fetch(RESOURCE, { method: "POST", headers: { Authorization: "Bearer " + FULL }, body: "{}" });

  assert.equal(response.status, 503);
});

test("every other path keeps the session behaviour, and the session principal carries groups but no agent claims", async () => {
  const anonymous = await mf.dispatchFetch(ORIGIN + "/pages/home", { headers: { Accept: "text/html" }, redirect: "manual" });

  assert.equal(anonymous.status, 302);
  assert.match(anonymous.headers.get("Location"), /\/__nathan\/login\?returnTo=/);

  const bearerOnly = await mf.dispatchFetch(ORIGIN + "/pages/home", { headers: { Authorization: "Bearer " + FULL } });

  assert.equal(bearerOnly.status, 401, "a bearer token is not a session outside /mcp");

  const subPath = await mf.dispatchFetch(RESOURCE + "/extra", { headers: { Authorization: "Bearer " + FULL } });

  assert.equal(subPath.status, 404, "the gateway owns the /mcp prefix: only the exact /mcp path exists");

  const page = await mf.dispatchFetch(ORIGIN + "/pages/home", { headers: { Cookie: await browserSession("browser-1") } });

  assert.equal(page.status, 200);
  assert.equal(decodeProtectedHeader(last().headers["x-nathan-principal"]).typ, PRINCIPAL_TYPE);
  assert.equal(last().headers["x-nathan-subject"], "browser-1", "person requests keep the legacy headers");

  const principal = await principalOf(last());

  assert.equal(principal.sub, "browser-1");
  assert.deepEqual([...principal.groups], []);
  assert.equal(principal.act, undefined, "a browser principal is never an agent");
  assert.equal(principal.client_id, undefined);
});
