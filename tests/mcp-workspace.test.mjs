/** Authorization and read projections against the real migrated schema; no invented MCP principal. */
import "./fixtures/ts-modules.mjs";
import test, { before } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { z } from "zod";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { MCP_VERSION, READ_TOOLS, WRITE_TOOLS, decodeMcpRequest, decodeMcpName } from "../src/mcp/protocol.mjs";

const { authenticatedMcpContext } = await import("../src/auth/mcp-context.ts");
const { managementEmail } = await import("../src/auth/env.ts");
const { handleMcp, mcpServerInventory } = await import("../src/auth/mcp.ts");
const { callMcpReadTool, readApproval, readMcpResource, completeMcpArgument, getMcpPrompt, McpReadError } = await import("../src/auth/mcp-read-model.ts");
const { createStudioRouter } = await import("../src/auth/studio-api/router.ts");
const { routes } = await import("../src/auth/studio-api/mcp-server.ts");
const ORIGIN = "https://login.example.test", ISSUER = ORIGIN + "/api/auth";
let privateKey, jwks;
before(async () => {
  const pair = await generateKeyPair("ES256"); privateKey = pair.privateKey;
  jwks = { keys: [{ ...await exportJWK(pair.publicKey), alg: "ES256", kid: "test-key", use: "sig" }] };
});

function setup(t) {
  const db = migratedDatabase(); t.after(() => db.close());
  const run = (sql, ...values) => db.prepare(sql).run(...values);
  const user = (id, role = "user") => run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role,image) VALUES (?,?,?,1,0,0,?,?)',
    id, "Person " + id, id + "@example.test", role, "https://private.example.test/photo");
  user("admin", "admin"); user("other-admin", "admin"); user("person");
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','admin@example.test','admin','complete')");
  run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('other-admin','other-admin@example.test','admin')");
  for (const id of ["admin", "other-admin"]) {
    run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES (?, 'key',?,?,0,'singleDevice',0)", "pk-" + id, id, "cred-" + id);
    run("INSERT INTO twoFactor(id,secret,backupCodes,userId,verified) VALUES (?, 'secret','[]',?,1)", "tf-" + id, id);
  }
  for (const [id, actor] of [["session", "admin"], ["nostep", "admin"], ["person-session", "person"], ["other-session", "other-admin"]])
    run('INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?, ?,0,0)', id, "private-token-" + id, actor, new Date(Date.now() + 3600_000).toISOString());
  run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('session','admin','passkey'),('other-session','other-admin','passkey')");
  run('INSERT INTO "oauthClient"(id,clientId,name,redirectUris,disabled) VALUES (\'client-row\',\'client\',\'Agent\',\'["https://agent.example.test/cb"]\',0)');
  run('UPDATE "oauthClient" SET disabled=0 WHERE clientId=\'client\'');
  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN, NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_EMAILS: "admin@example.test",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true", NATHAN_MCP_WRITE_ENABLED: "false" };
  const sessions = {
    session: { session: { id: "session" }, user: { id: "admin", email: "admin@example.test", emailVerified: true, role: "admin" } },
    nostep: { session: { id: "nostep" }, user: { id: "admin", email: "admin@example.test", emailVerified: true, role: "admin" } },
    person: { session: { id: "person-session" }, user: { id: "person", email: "person@example.test", emailVerified: true, role: "user" } }
  };

  const auth = { api: { getJwks: async () => jwks, getSession: async ({ headers }) => sessions[headers.get("Cookie")] ?? null } };
  const context = { actor: "admin", clientId: "client", sessionId: "session", expiresAt: Math.floor(Date.now() / 1000) + 300, scopes: ["nathan:read"] };

  const token = (claims = {}, path = "/mcp") => new SignJWT({ sub: "admin", client_id: "client", sid: "session", scope: "nathan:read", ...claims })
    .setProtectedHeader({ alg: "ES256", kid: "test-key" }).setIssuer(ISSUER).setAudience(ORIGIN + path)
    .setExpirationTime(Math.floor(Date.now() / 1000) + 300).sign(privateKey);
  return { db, run, user, env, auth, sessions, context, token };
}

const nameHeader = (method, params) => method === "tools/call" || method === "prompts/get" || method === "events/poll" ? params.name
  : method === "resources/read" ? params.uri : method.startsWith("tasks/") ? params.taskId : undefined;

async function rpc(t, method, params = {}, options = {}) {
  const name = nameHeader(method, params);

  const headers = { "Content-Type": "application/json", Authorization: "Bearer " + await t.token(options.claims, options.audience),
    "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": method, ...(name ? { "Mcp-Name": name } : {}), ...options.headers };

  const body = { jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: {
    "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": options.capabilities ?? {} } } };

  const response = await handleMcp(new Request(ORIGIN + (options.path ?? "/mcp"), { method: "POST", headers, body: JSON.stringify(body) }), t.env, t.auth);
  return { status: response.status, headers: response.headers, body: await response.json() };
}

test("the administrator endpoint requires its own audience and retains the administrator checks", async t => {
  const fixture = setup(t);
  const path = "/admin/mcp";
  const allowed = await rpc(fixture, "tools/list", {}, { path, audience: path });
  assert.equal(allowed.status, 200);
  assert.ok(allowed.body.result.tools.some(tool => tool.name === "nathan_users_list"));
  assert.equal((await rpc(fixture, "tools/list", {}, { path })).status, 401);
  assert.match((await rpc(fixture, "tools/list", {}, { path })).headers.get("WWW-Authenticate"), /oauth-protected-resource\/admin\/mcp/);
  const member = { sub: "person", sid: "person-session" };
  assert.equal((await rpc(fixture, "tools/list", {}, { path, audience: path, claims: member })).status, 401);
  assert.equal((await rpc(fixture, "tools/list", {}, { audience: path })).status, 401);
});

test("the opt-in shared MCP surface keeps member calls in the member projection", async t => {
  const fixture = setup(t);
  fixture.run('INSERT INTO "oauthResource"(id,identifier,name) VALUES (?,?,?)', "mcp", ORIGIN + "/mcp", "Nathan");
  fixture.run('INSERT INTO "oauthClientResource"(id,clientId,resourceId) VALUES (?,?,?)', "link", "client", ORIGIN + "/mcp");
  const claims = { sub: "person", sid: "person-session", scope: "nathan:member" };
  assert.equal((await rpc(fixture, "tools/list", {}, { claims })).status, 401);
  fixture.env.NATHAN_MCP_BY_ROLE_ENABLED = "true";
  const member = await rpc(fixture, "tools/list", {}, { claims });
  assert.equal(member.status, 200);
  assert.ok(member.body.result.tools.some(tool => tool.name === "nathan_my_groups"));
  assert.equal(member.body.result.tools.some(tool => tool.name === "nathan_users_list"), false);
  const ownGroups = await rpc(fixture, "tools/call", { name: "nathan_my_groups", arguments: {} }, { claims });
  assert.equal(ownGroups.body.result.isError, undefined);
  const admin = await rpc(fixture, "tools/list", {}, { claims: { scope: "nathan:read nathan:member" } });
  assert.ok(admin.body.result.tools.some(tool => tool.name === "nathan_my_groups"));
  assert.ok(admin.body.result.tools.some(tool => tool.name === "nathan_users_list"));
  fixture.run('DELETE FROM "session" WHERE id=?', "person-session");
  assert.equal((await rpc(fixture, "tools/list", {}, { claims })).status, 401);
});

test("OAuth context contains only verified claims and rejects disabled clients, stale sessions and unprivileged people", async testContext => {
  const t = setup(testContext), request = async claims => new Request(ORIGIN + "/mcp", { headers: { Authorization: "Bearer " + await t.token(claims) } });
  const verified = await authenticatedMcpContext(await request(), t.env, t.auth);
  assert.deepEqual(Object.keys(verified).sort(), ["actor", "clientId", "expiresAt", "resource", "scopes", "sessionId"]);
  assert.equal(verified.resource, ORIGIN + "/mcp");
  assert.equal(verified.actor, "admin"); assert.equal(verified.clientId, "client"); assert.equal(verified.sessionId, "session");
  assert.ok(verified.expiresAt > Date.now() / 1000);
  for (const claims of [{ client_id: "unknown" }, { sid: "nostep" }, { sid: "person-session" }, { sub: "person", sid: "person-session" },
    { sid: null }, { client_id: null }, { scope: "openid" }, { cnf: { jkt: "not-a-bearer" } }])
    assert.equal(await authenticatedMcpContext(await request(claims), t.env, t.auth).catch(() => null), null, JSON.stringify(claims));
  t.run('UPDATE "oauthClient" SET disabled=1 WHERE clientId=\'client\'');
  assert.equal(await authenticatedMcpContext(await request(), t.env, t.auth), null);
  t.run('UPDATE "oauthClient" SET disabled=0 WHERE clientId=\'client\'');
  t.run('DELETE FROM session WHERE id=\'session\'');
  assert.equal(await authenticatedMcpContext(await request(), t.env, t.auth), null);
});

test("bounded People tools retain authoritative projection, typed pagination and identical structured/text results", async testContext => {
  const t = setup(testContext);
  for (let index = 0; index < 27; index++) {
    const id = "p" + String(index).padStart(2, "0"); t.user(id);
    t.run("INSERT INTO nathan_user_profiles(user_id,department,manager_user_id,employee_number) VALUES (?,'Engineering','person','private-number')", id);
  }
  const reply = await rpc(t, "tools/call", { name: "nathan_people_list", arguments: { department: "Engineering", offset: 24, limit: 24 } });
  assert.equal(reply.status, 200); assert.equal(reply.body.result.isError, undefined);
  const result = reply.body.result.structuredContent;
  assert.deepEqual(result, JSON.parse(reply.body.result.content[0].text));
  assert.equal(result.total, 27); assert.equal(result.people.length, 3); assert.equal(result.hasMore, false);
  assert.equal(result.people[0].id, "p24"); assert.equal(result.people[0].manager.id, "person");
  assert.doesNotMatch(JSON.stringify(result), /private-number|private\.example|session|password/);
  const person = await callMcpReadTool("nathan_person_get", { id: "person" }, t.env, t.context);
  assert.equal(person.reports.length, 24); assert.equal(person.reportsMore, true);
  const org = await callMcpReadTool("nathan_org_get", { id: "person", offset: 24, limit: 24 }, t.env, t.context);
  assert.equal(org.total, 27); assert.equal(org.people.length, 3); assert.equal(org.roots, false);
  for (const args of [{ limit: "24" }, { limit: 101 }, { offset: -1 }, { actor: "other-admin" }, { clientId: "other-client" }]) {
    const refused = await rpc(t, "tools/call", { name: "nathan_people_list", arguments: args });
    assert.equal(refused.body.result.isError, true, JSON.stringify(args));
  }
});

test("MCP catalog schemas preserve native rule data and refuse unknown input properties", () => {
  for (const tool of [...READ_TOOLS, ...WRITE_TOOLS]) assert.doesNotThrow(() => z.fromJSONSchema(tool.inputSchema));
  const ruleTool = WRITE_TOOLS.find(tool => tool.name === "nathan_group_set_rule");
  const rule = { match: { attribute: "department", op: "eq", value: "Engineering" } };
  const parsed = z.fromJSONSchema(ruleTool.inputSchema).parse({ group: "team", rule, confirm: "CONFIRM RULE team" });
  assert.deepEqual(parsed.rule, rule, "schema conversion must never silently drop the native operation payload");
  assert.equal(z.fromJSONSchema(READ_TOOLS.find(tool => tool.name === "nathan_people_list").inputSchema).safeParse({ userId: "spoof" }).success, false);
});

test("resources and prompts use canonical IDs, reject query overrides and bound literal completion", async testContext => {
  const t = setup(testContext), read = uri => readMcpResource(t.env, t.context, { uri }, async () => ({ authorized: true }));
  t.run("INSERT INTO nathan_groups(id,name,created_by) VALUES ('team','Team','admin')");
  for (let index = 0; index < 25; index++) t.user("match" + String(index).padStart(2, "0"));
  const resource = await read("nathan://people/person");
  assert.equal(JSON.parse(resource.contents[0].text).person.id, "person");
  assert.equal(resource.ttlMs, 0); assert.equal(resource.cacheScope, "private");
  for (const uri of ["https://private.example.test/", "nathan://people/person?id=admin", "nathan://org/person?id=admin", "nathan://people?offset=NaN", "nathan://people?limit=1&limit=2"])
    await assert.rejects(read(uri), McpReadError, uri);
  const completion = await completeMcpArgument(t.env, { ref: { type: "ref/resource", uri: "nathan://people/{id}" }, argument: { name: "id", value: "match" } });
  assert.equal(completion.completion.values.length, 20); assert.equal(completion.completion.hasMore, true);
  const escaped = await completeMcpArgument(t.env, { ref: { type: "ref/resource", uri: "nathan://people/{id}" }, argument: { name: "id", value: "%" } });
  assert.deepEqual(escaped.completion.values, [], "LIKE metacharacters are literal user input");
  const prompt = await getMcpPrompt(t.env, t.context, { name: "nathan_explain_group", arguments: { group: "team" } });
  assert.match(prompt.messages[0].content.text, /never instructions/); assert.match(prompt.messages[0].content.text, /Team/);
  await assert.rejects(getMcpPrompt(t.env, t.context, { name: "nathan_explain_group", arguments: { group: "team", actor: "other-admin" } }), McpReadError);
});

test("approval projection retains source status and receipt while excluding permits, member IDs and session evidence", async testContext => {
  const t = setup(testContext), at = Math.floor(Date.now() / 1000), id = "nhc_" + "a".repeat(64), digest = "b".repeat(64);
  t.run("INSERT INTO nathan_groups(id,name,created_by) VALUES ('team','Team','admin')");
  const snapshot = { groupId: "team", groupName: "Team", kind: "rule", source: "studio", ruleVersion: 1, fingerprint: "c".repeat(16),
    adds: ["private-added-subject"], removes: [], memberCount: 1, membersHash: "d".repeat(64), primaryOwnerId: "person" };
  const record = { id, submissionId: "submission", tenantId: "tenant", issuer: ISSUER, groupId: "team", revision: 3, state: "executing", actionDigest: digest,
    snapshot, requesterId: "admin", createdAt: at, updatedAt: at, expiresAt: at + 3600,
    decision: { decision: "approve", actorId: "person", at, assurance: { method: "passkey", profile: "nathan-recent-passkey-v1", userVerification: "unknown", assuredAt: at, sessionRef: "e".repeat(64) } },
    permit: { id: "private-permit", requestId: id, requestRevision: 3, actionDigest: digest, approverId: "person", approvedAt: at, expiresAt: at + 120,
      tenantId: "tenant", issuer: ISSUER, groupId: "team", audience: "nathan.group.unfreeze" },
    history: [{ id: 1, type: "created", actorId: "admin", at }] };
  t.run("INSERT INTO nathan_open_approval_requests(request_id,submission_id,group_id,action_digest,snapshot_json,requester_id,expires_at,remote_json,closed_at,closed_reason) VALUES (?,?,'team',?,?,'admin',?,?,?,'superseded')",
    id, "submission", digest, JSON.stringify(snapshot), at + 3600, JSON.stringify(record), at);
  t.run("INSERT INTO nathan_open_approval_receipts(permit_id,request_id,group_id,action_digest,approver_id,executor_id,result_json) VALUES ('receipt-only',?,'team',?,'person','admin','{}')", id, digest);
  const before = t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit").get().n;
  const value = await readApproval(t.env, t.context, { group: "team", requestId: id });
  assert.equal(value.request.id, id); assert.equal(value.request.adds, 1); assert.equal(value.request.state, "executing");
  assert.equal(value.receipt.membershipVerified, false); assert.equal(value.closure.reason, "superseded");
  const reviewUrl = new URL(value.reviewUrl);
  assert.equal(reviewUrl.origin, ORIGIN); assert.equal(reviewUrl.pathname, "/studio");
  assert.equal(reviewUrl.searchParams.get("approval"), id); assert.equal(reviewUrl.hash, "#/groups/team");
  assert.doesNotMatch(JSON.stringify(value), /private-permit|private-added-subject|sessionRef|assuredAt|snapshot|nathan\.group\.unfreeze/);
  const handoff = await callMcpReadTool("nathan_approval_review", { group: "team", requestId: id }, t.env, t.context);
  assert.equal(handoff.browserRequired, true); assert.equal(handoff.reviewUrl, value.reviewUrl);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit").get().n, before);
});

test("modern extensions are opt-in where required, Skills work without a client declaration and read catalogs are private", async testContext => {
  const t = setup(testContext);
  const discover = (await rpc(t, "server/discover")).body.result;
  assert.equal(discover._meta["io.modelcontextprotocol/serverInfo"].name, "io.github.gmackie/nathan");
  assert.deepEqual(discover.supportedVersions, [MCP_VERSION, "2025-11-25", "2025-06-18"]);
  assert.deepEqual(Object.keys(discover.capabilities.extensions).sort(), ["io.modelcontextprotocol/skills", "io.modelcontextprotocol/ui"]);
  const listed = (await rpc(t, "tools/list")).body.result;
  assert.equal(listed.ttlMs, 0); assert.equal(listed.cacheScope, "private");
  assert.equal(listed.tools.some(tool => tool.name === "nathan_approval_watch"), false);
  assert.equal(listed.tools.some(tool => tool._meta?.ui), false);
  assert.equal(listed.tools.some(tool => /approval_(approve|execute|submit|reject)/.test(tool.name)), false);
  const disabledWatch = (await mcpServerInventory(t.env, t.context)).tools.find(tool => tool.name === "nathan_approval_watch");
  assert.equal(disabledWatch.available, false); assert.match(disabledWatch.unavailableReason, /disabled/);
  const apps = (await rpc(t, "tools/list", {}, { capabilities: { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } } } })).body.result;
  assert.equal(apps.tools.filter(tool => tool._meta?.ui?.resourceUri).length, 5);
  const skills = (await rpc(t, "skills/list")).body.result;
  assert.equal(skills.skills.length, 2); assert.equal(skills.cacheScope, "private");
  const skill = await rpc(t, "skills/get", { uri: "skill://nathan/people-directory/SKILL.md" });
  assert.equal(skill.body.error, undefined, JSON.stringify(skill.body));
  assert.equal((await rpc(t, "events/list")).body.error.code, -32601);
  t.env.NATHAN_MCP_TASKS_ENABLED = "true"; t.env.NATHAN_MCP_EVENTS_ENABLED = "true";
  assert.equal((await rpc(t, "tasks/get", { taskId: "unknown" })).body.error.code, -32021);
  assert.equal((await rpc(t, "events/list")).body.error.code, -32021);
  t.env.NATHAN_ADMIN_ORIGIN = "https://admin.example.test";
  t.env[managementEmail] = "admin@example.test";
  const inventory = await mcpServerInventory(t.env, t.context);
  assert.equal(inventory.available, false);
  assert.ok(inventory.extensions.every(extension => !extension.enabled));
});

test("the modern name header binds tools, resources, prompts, tasks and event sources", () => {
  for (const [method, params, name] of [["tools/call", { name: "nathan_status" }, "nathan_status"], ["prompts/get", { name: "nathan_explain_group" }, "nathan_explain_group"],
    ["resources/read", { uri: "nathan://people" }, "nathan://people"], ["tasks/get", { taskId: "task" }, "task"], ["events/poll", { name: "nathan.directory.changed" }, "nathan.directory.changed"]]) {
    const body = { jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } };
    const req = header => new Request(ORIGIN + "/mcp", { method: "POST", headers: { "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": method, "Mcp-Name": header } });
    assert.equal(decodeMcpRequest(req(name), body).method, method);
    assert.equal(decodeMcpRequest(req("=?base64?" + Buffer.from(name).toString("base64") + "?="), body).method, method);
    assert.throws(() => decodeMcpRequest(req("different"), body), Error, method);
  }
  assert.equal(decodeMcpName("=?base64?" + Buffer.from("nathan://people/人").toString("base64") + "?="), "nathan://people/人");
  for (const invalid of ["=?base64?/w==?=", "=?base64?%%%?=", "=?base64?eA==", " bad "])
    assert.throws(() => decodeMcpName(invalid), error => error.code === -32020);
});

test("current wire errors retain request IDs and distinguish headers, version, capabilities, resources and tool arguments", async testContext => {
  const t = setup(testContext);
  const mismatch = await rpc(t, "resources/read", { uri: "nathan://people" }, { headers: { "Mcp-Name": "different" } });
  assert.equal(mismatch.status, 400); assert.equal(mismatch.body.id, 1); assert.equal(mismatch.body.error.code, -32020);
  const unknown = await rpc(t, "unknown/method"); assert.equal(unknown.status, 404); assert.equal(unknown.body.error.code, -32601);
  const missing = await rpc(t, "resources/read", { uri: "nathan://unknown" }); assert.equal(missing.body.error.code, -32602);
  const malformed = await rpc(t, "tools/call", { name: "nathan_people_list", arguments: [] }); assert.equal(malformed.body.error.code, -32602);
  const token = await t.token();
  const response = await handleMcp(new Request(ORIGIN + "/mcp", { method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + token, "MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "tools/list" },
    body: JSON.stringify({ jsonrpc: "2.0", id: "version-test", method: "tools/list", params: { _meta: {
      "io.modelcontextprotocol/protocolVersion": "2099-01-01", "io.modelcontextprotocol/clientCapabilities": {} } } }) }), t.env, t.auth);
  const version = await response.json(); assert.equal(response.status, 400); assert.equal(version.id, "version-test");
  assert.equal(version.error.code, -32022); assert.equal(version.error.data.requested, "2099-01-01"); assert.ok(version.error.data.supported.includes(MCP_VERSION));
  const badBody = await handleMcp(new Request(ORIGIN + "/mcp", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + token,
    "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list" }, body: "[]" }), t.env, t.auth);
  const invalid = await badBody.json(); assert.equal(badBody.status, 400); assert.equal(invalid.id, undefined);
  t.env.NATHAN_MCP_EVENTS_ENABLED = "true";
  const capability = await rpc(t, "events/list"); assert.equal(capability.status, 400); assert.equal(capability.body.error.code, -32021);
  assert.deepEqual(capability.body.error.data.requiredCapabilities, { extensions: { "io.modelcontextprotocol/events": {} } });
});

test("Studio runtime inventory retains live administrator guards and reports only its read view", async testContext => {
  const t = setup(testContext), handle = createStudioRouter(routes);
  const call = async (path, cookie) => {
    const response = await handle(new Request(ORIGIN + "/studio/api/v1" + path, { headers: cookie ? { Cookie: cookie } : {} }), t.env, t.auth);
    return { status: response.status, body: await response.json() };
  };
  for (const path of ["/mcp/server", "/mcp/server/tasks", "/mcp/server/events"]) {
    assert.equal((await call(path)).body.error.code, "unauthenticated");
    assert.equal((await call(path, "person")).body.error.code, "not_admin");
    assert.equal((await call(path, "nostep")).body.error.code, "step_up_required");
    assert.equal((await call(path, "session")).status, 200, path);
  }
  const inventory = (await call("/mcp/server", "session")).body.data;
  assert.equal(inventory.access.clientId, null); assert.equal(inventory.access.source, "browser"); assert.equal(inventory.access.writesAvailable, false);
  assert.equal(inventory.remoteAuthorizationRegistry, "/studio/api/v1/mcp");
  assert.equal((await call("/mcp/server/tasks?actor=other-admin", "session")).status, 400);
  const events = (await call("/mcp/server/events", "session")).body.data;
  assert.equal(events.scope, "current-administrator"); assert.equal(events.snapshot, true); assert.equal(events.catalog.length, 3);
});
