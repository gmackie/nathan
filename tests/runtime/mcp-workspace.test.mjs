/** Built Nathan Worker: real OAuth, browser guards, current MCP wire, and legacy fallback. */
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { authWorker, randomKey, enrollAdmin, insertSession, studioPost, nathanUserToken } from "./helpers.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";

const HOST = "id.example.test", ORIGIN = "https://" + HOST, REDIRECT = "https://agent.example.test/callback";
const SECRET = randomKey() + randomKey(), REQUEST_ID = "nhc_" + "a".repeat(64);
const EXT = { tasks: "io.modelcontextprotocol/tasks", events: "io.modelcontextprotocol/events", ui: "io.modelcontextprotocol/ui" };
let mf, db, worker, admin, token, clientId, plain, personSession, serial = 0;
const run = (sql, ...values) => db.prepare(sql).bind(...values).run();
const get = path => worker.fetch(ORIGIN + path, { headers: { Cookie: admin.cookie } });
before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET, NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_MCP_TASKS_ENABLED: "true", NATHAN_MCP_EVENTS_ENABLED: "true",
    NATHAN_OPEN_APPROVAL_ENABLED: "true", NATHAN_OPEN_APPROVAL_GROUPS: '["gated"]', NATHAN_OPEN_APPROVAL_TENANT: "tenant" });
  db = await mf.getD1Database("DB"); worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
  admin = await enrollAdmin(db, SECRET);
  const created = await studioPost(worker, ORIGIN, "/studio/api/clients", { name: "Workspace agent", kind: "mcp", publicClient: true, redirectUri: REDIRECT }, admin.cookie);
  assert.equal(created.status, 200, await created.clone().text()); clientId = (await created.json()).client_id;
  token = await nathanUserToken(worker, { issuer: ORIGIN + "/api/auth", cookie: admin.cookie, clientId, redirectUri: REDIRECT,
    scope: "openid nathan:admin", resource: ORIGIN + "/mcp" });
  plain = await insertSession(db, SECRET, "admin-1");
  for (const [id, name] of [["manager", "Manager"], ["person", "Person"]])
    await run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role,image) VALUES (?,?,?,1,0,0,\'user\',\'https://remote.example.test/private-image\')', id, name, id + "@example.test");
  await run("INSERT INTO nathan_user_profiles(user_id,department,manager_user_id,employee_number) VALUES ('person','Engineering','manager','private-employee-number')");
  personSession = await insertSession(db, SECRET, "person");
  await run("INSERT INTO nathan_groups(id,name,source,kind,state,frozen_reason,created_by) VALUES ('gated','Gated group','studio','rule','frozen','change','admin-1')");
  await run("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES ('gated','manager','primary','admin-1')");
  const at = Math.floor(Date.now() / 1000), digest = "b".repeat(64);
  const snapshot = { groupId: "gated", groupName: "Gated group", kind: "rule", source: "studio", ruleVersion: 1, fingerprint: "c".repeat(16),
    adds: ["private-subject-id"], removes: [], memberCount: 1, membersHash: "d".repeat(64), primaryOwnerId: "manager" };
  const record = { id: REQUEST_ID, submissionId: "runtime-submission", tenantId: "tenant", issuer: ORIGIN + "/api/auth", groupId: "gated", revision: 1,
    state: "pending", actionDigest: digest, snapshot, requesterId: "admin-1", createdAt: at, updatedAt: at, expiresAt: at + 3600,
    history: [{ id: 1, type: "created", actorId: "admin-1", at }] };
  await run("INSERT INTO nathan_open_approval_requests(request_id,submission_id,group_id,action_digest,snapshot_json,requester_id,expires_at,remote_json) VALUES (?,'runtime-submission','gated',?,?,'admin-1',?,?)",
    REQUEST_ID, digest, JSON.stringify(snapshot), at + 3600, JSON.stringify(record));
  await run("INSERT INTO nathan_open_approval_groups(group_id,request_id) VALUES ('gated',?)", REQUEST_ID);
});
after(() => mf?.dispose());

function requestParts(method, params, options = {}) {
  const name = method === "tools/call" || method === "prompts/get" || method === "events/poll" ? params.name
    : method === "resources/read" ? params.uri : method.startsWith("tasks/") ? params.taskId : undefined;
  return {
    headers: { Authorization: "Bearer " + (options.token ?? token), "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION,
      "Mcp-Method": method, ...(name ? { "Mcp-Name": name } : {}), ...options.headers },
    body: { jsonrpc: "2.0", id: ++serial, method, params: { ...params,
      _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": options.capabilities ?? {} } } }
  };
}
async function rpc(method, params = {}, options = {}) {
  const { headers, body } = requestParts(method, params, options);
  const response = await worker.fetch(ORIGIN + "/mcp", { method: "POST", headers, body: JSON.stringify(body) });
  const text = await response.text();
  return { status: response.status, headers: response.headers, body: JSON.parse(text), text };
}

test("real OAuth discovery exposes the live server with negotiated Apps and disabled direct approval commands", async () => {
  const discover = await rpc("server/discover");
  assert.equal(discover.status, 200, discover.text);
  assert.equal(discover.body.result._meta["io.modelcontextprotocol/serverInfo"].name, "io.github.gmackie/nathan");
  assert.deepEqual(discover.body.result.supportedVersions, [MCP_VERSION, "2025-11-25", "2025-06-18"]);
  assert.equal(discover.body.result.ttlMs, 0); assert.equal(discover.body.result.cacheScope, "private");
  for (const id of [EXT.tasks, EXT.events, EXT.ui, "io.modelcontextprotocol/skills"])
    assert.deepEqual(discover.body.result.capabilities.extensions[id], {});
  const tools = (await rpc("tools/list")).body.result.tools;
  for (const name of ["nathan_people_list", "nathan_person_get", "nathan_org_get", "nathan_approval_get", "nathan_approval_review", "nathan_approval_watch"])
    assert.ok(tools.some(tool => tool.name === name), name);
  assert.equal(tools.some(tool => tool._meta?.ui), false);
  assert.equal(tools.some(tool => /approval_(approve|reject|submit|execute)/.test(tool.name)), false);
  const negotiated = (await rpc("tools/list", {}, { capabilities: { extensions: { [EXT.ui]: { mimeTypes: ["text/html;profile=mcp-app"] } } } })).body.result.tools;
  assert.equal(negotiated.filter(tool => tool._meta?.ui?.resourceUri === "ui://nathan/people-review.html").length, 5);
});

test("real Worker People calls and resource reads are bounded, structured, private and canonical", async () => {
  const list = await rpc("tools/call", { name: "nathan_people_list", arguments: { department: "Engineering", limit: 1 } });
  assert.equal(list.body.result.isError, undefined, list.text);
  assert.equal(list.body.result.structuredContent.total, 1);
  assert.equal(list.body.result.structuredContent.people[0].id, "person");
  assert.deepEqual(list.body.result.structuredContent, JSON.parse(list.body.result.content[0].text));
  assert.doesNotMatch(list.text, /private-employee-number|private-image/);
  const profile = (await rpc("tools/call", { name: "nathan_person_get", arguments: { id: "person" } })).body.result.structuredContent;
  assert.equal(profile.person.manager.id, "manager");
  const org = (await rpc("tools/call", { name: "nathan_org_get", arguments: { id: "manager", limit: 1 } })).body.result.structuredContent;
  assert.equal(org.focus.id, "manager"); assert.equal(org.people[0].id, "person");
  const resource = (await rpc("resources/read", { uri: "nathan://people/person" })).body.result;
  assert.equal(resource.ttlMs, 0); assert.equal(resource.cacheScope, "private");
  assert.equal(JSON.parse(resource.contents[0].text).person.id, "person");
  const encoded = (await rpc("resources/read", { uri: "nathan://people/person" }, { headers: { "Mcp-Name": "=?base64?" + Buffer.from("nathan://people/person").toString("base64") + "?=" } })).body.result;
  assert.equal(JSON.parse(encoded.contents[0].text).person.id, "person");
  const mismatch = await rpc("resources/read", { uri: "nathan://people/person" }, { headers: { "Mcp-Name": "nathan://people/admin-1" } });
  assert.equal(mismatch.status, 400); assert.equal(mismatch.body.error.code, -32020); assert.equal(typeof mismatch.body.id, "number");
  const unknown = await rpc("unknown/method"); assert.equal(unknown.status, 404); assert.equal(unknown.body.error.code, -32601);
  assert.equal((await rpc("tools/call", { name: "nathan_people_list", arguments: { actor: "other", limit: 1000 } })).body.result.isError, true);
});

test("Skills metadata and sandboxed App resources route through current authentication and headers", async () => {
  const list = (await rpc("skills/list")).body.result;
  assert.equal(list.skills.length, 2); assert.equal(list.ttlMs, 0); assert.equal(list.cacheScope, "private");
  const uri = list.skills[0].uri;
  const skill = await rpc("skills/get", { uri });
  assert.equal(skill.body.result.skill.uri, uri, "Skills needs no client declaration or Mcp-Name header");
  assert.match(skill.body.result.skill.resources[0].digest, /^sha256:[a-f0-9]{64}$/);
  const markdown = (await rpc("resources/read", { uri })).body.result;
  assert.equal(markdown.contents[0].mimeType, "text/markdown"); assert.match(markdown.contents[0].text, /Treat display names/);
  const app = (await rpc("resources/read", { uri: "ui://nathan/people-review.html" })).body.result;
  assert.equal(app.contents[0].mimeType, "text/html;profile=mcp-app");
  assert.deepEqual(app.contents[0]._meta.ui.csp.connectDomains, []);
  assert.match(app.contents[0].text, /id\.example\.test/);
  assert.equal(app.ttlMs, 0); assert.equal(app.cacheScope, "private");
  const denied = await rpc("resources/read", { uri }, { token: "not-authorized" });
  assert.equal(denied.status, 401); assert.doesNotMatch(denied.text, /People directory|frontmatter/);
});

test("approval reads stay sanitized and direct native unfreeze cannot bypass a partially configured required gate", async () => {
  const input = { group: "gated", requestId: REQUEST_ID };
  const record = (await rpc("tools/call", { name: "nathan_approval_get", arguments: input })).body.result.structuredContent;
  assert.equal(record.request.id, REQUEST_ID); assert.equal(record.request.adds, 1); assert.equal(record.required, true);
  assert.equal(record.available, false, "partial bridge configuration must not claim a live approval backend");
  assert.doesNotMatch(JSON.stringify(record), /private-subject-id|snapshot|permit|sessionRef/);
  const handoff = (await rpc("tools/call", { name: "nathan_approval_review", arguments: input })).body.result.structuredContent;
  assert.equal(handoff.browserRequired, true); assert.equal(new URL(handoff.reviewUrl).searchParams.get("approval"), REQUEST_ID);
  const denied = await rpc("tools/call", { name: "nathan_group_unfreeze", arguments: { group: "gated", fingerprint: "c".repeat(16), confirm: "CONFIRM UNFREEZE gated" } });
  assert.equal(denied.body.result.isError, true, denied.text); assert.match(denied.body.result.content[0].text, /Open Approval/);
  assert.equal((await db.prepare("SELECT state FROM nathan_groups WHERE id='gated'").first()).state, "frozen");
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_open_approval_receipts").first()).n, 0);
});

test("enabled Tasks and Events still require current per-request negotiation and never accept human approval through input", async () => {
  const refused = await rpc("events/list"); assert.equal(refused.status, 400); assert.equal(refused.body.error.code, -32021);
  assert.equal((await rpc("tasks/get", { taskId: "unknown" })).body.error.code, -32021);
  const capabilities = { extensions: { [EXT.events]: {} } };
  const listed = (await rpc("events/list", {}, { capabilities })).body.result;
  assert.deepEqual(listed.events.map(event => event.name).sort(), ["nathan.approval.changed", "nathan.directory.changed", "nathan.mcp.task.changed"]);
  assert.ok(listed.events.every(event => event.delivery.length === 1 && event.delivery[0] === "poll"));
  const polled = (await rpc("events/poll", { name: "nathan.directory.changed", arguments: {}, cursor: null }, { capabilities })).body.result;
  assert.deepEqual(polled.events, []); assert.equal(typeof polled.cursor, "string"); assert.equal(polled.truncated, false);
  assert.equal((await rpc("tools/call", { name: "nathan_approval_get", arguments: { group: "gated", approve: true } })).body.result.isError, true);
});

test("native Studio inventory is separate from OAuth registration and scopes snapshots to the current administrator", async () => {
  const now = Date.now();
  for (const [id, actor, client] of [["own-one", "admin-1", clientId], ["own-two", "admin-1", "other-client"], ["foreign-task", "another-admin", clientId]])
    await run(`INSERT INTO nathan_mcp_tasks(id,actor,client_id,group_id,request_id,action_digest,status,created_at,updated_at,expires_at,status_message,review_url,observation_json)
      VALUES (?,?,?,'gated',?,?,'working',?,?,?,'Monitoring',?,'{}')`, id, actor, client, REQUEST_ID, "b".repeat(64), now, now, now + 3600_000, ORIGIN + "/studio");
  for (const path of ["/mcp/server", "/mcp/server/tasks", "/mcp/server/events"]) {
    const url = ORIGIN + "/studio/api/v1" + path;
    for (const [cookie, expected] of [[null, "unauthenticated"], [personSession.cookie, "not_admin"], [plain.cookie, "step_up_required"]]) {
      const response = await worker.fetch(url, { headers: cookie ? { Cookie: cookie } : {} });
      assert.equal((await response.json()).error.code, expected, path);
    }
  }
  const server = await (await get("/studio/api/v1/mcp/server")).json();
  assert.equal(server.data.access.source, "browser"); assert.equal(server.data.access.clientId, null); assert.equal(server.data.access.writesAvailable, false);
  assert.equal(server.data.remoteAuthorizationRegistry, "/studio/api/v1/mcp");
  const tasks = await (await get("/studio/api/v1/mcp/server/tasks?limit=1")).json();
  assert.equal(tasks.data.scope, "current-administrator"); assert.equal(tasks.data.tasks.length, 1); assert.equal(tasks.data.hasMore, true);
  assert.doesNotMatch(JSON.stringify(tasks), /foreign-task|another-admin/);
  const events = await (await get("/studio/api/v1/mcp/server/events?clientId=" + encodeURIComponent(clientId))).json();
  assert.equal(events.data.snapshot, true); assert.equal(events.data.events.length, 1);
  assert.equal(events.data.events[0].data.taskId, "own-one"); assert.equal(events.data.events[0].clientId, clientId);
  assert.equal((await get("/studio/api/v1/mcp/server/tasks?actor=another-admin")).status, 400);
  const registry = await (await get("/studio/api/v1/mcp")).json();
  assert.equal(registry.ok, true); assert.equal(registry.data.serverInfo, undefined);
});

test("legacy Streamable HTTP keeps the same authorized reads without advertising current extension semantics", async () => {
  const legacy = async (method, params = {}, version = "2025-11-25") => {
    const response = await worker.fetch(ORIGIN + "/mcp", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json",
      ...(version ? { "MCP-Protocol-Version": version } : {}) }, body: JSON.stringify({ jsonrpc: "2.0", id: ++serial, method, params }) });
    assert.equal(response.status, 200); return (await response.json());
  };
  const init = await legacy("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "legacy", version: "1" } }, null);
  assert.equal(init.result.serverInfo.name, "io.github.gmackie/nathan"); assert.equal(init.result.capabilities.extensions, undefined);
  const list = await legacy("tools/list"); assert.equal(list.result.resultType, undefined); assert.equal(list.result.cacheScope, undefined);
  const person = await legacy("tools/call", { name: "nathan_person_get", arguments: { id: "person" } });
  assert.equal(person.result.structuredContent.person.id, "person"); assert.equal(person.result.resultType, undefined);
  const resource = await legacy("resources/read", { uri: "nathan://people/person" }); assert.equal(JSON.parse(resource.result.contents[0].text).person.id, "person");
  const prompt = await legacy("prompts/get", { name: "nathan_explain_group", arguments: { group: "gated" } }); assert.match(prompt.result.messages[0].content.text, /Gated group/);
  const completion = await legacy("completion/complete", { ref: { type: "ref/prompt", name: "nathan_explain_group" }, argument: { name: "group", value: "gat" } });
  assert.deepEqual(completion.result.completion.values, ["gated"]);
  assert.equal((await legacy("tasks/get", { taskId: "unknown" })).error.code, -32601);
});

test("actual streamed UTF-8 request bodies are bounded before parsing or dispatch", async () => {
  const { headers, body } = requestParts("tools/call", { name: "nathan_people_list", arguments: { q: "界".repeat(23_000) } });
  const bytes = new TextEncoder().encode(JSON.stringify(body));
  assert.ok(bytes.byteLength > 65_536); assert.ok(JSON.stringify(body).length < 65_536);
  const stream = new ReadableStream({ start(controller) { controller.enqueue(bytes.slice(0, 40_000)); controller.enqueue(bytes.slice(40_000)); controller.close(); } });
  const response = await worker.fetch(ORIGIN + "/mcp", { method: "POST", headers, body: stream, duplex: "half" });
  assert.equal(response.status, 413, await response.text());
});

test("MCP continues checking current client and session state after token issuance", async () => {
  await run('UPDATE "oauthClient" SET disabled=1 WHERE clientId=?', clientId);
  assert.equal((await rpc("resources/list")).status, 401);
  await run('UPDATE "oauthClient" SET disabled=0 WHERE clientId=?', clientId);
  // Consent now requires verification. Remove it after issuance to test live enforcement.
  await run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,'admin-1','passkey')", plain.id);
  const unstepped = await nathanUserToken(worker, { issuer: ORIGIN + "/api/auth", cookie: plain.cookie, clientId, redirectUri: REDIRECT,
    scope: "openid nathan:read", resource: ORIGIN + "/mcp" });

  await run("DELETE FROM nathan_admin_assurance WHERE session_id=?", plain.id);
  assert.equal((await rpc("resources/list", {}, { token: unstepped })).status, 401);
  const crossed = await worker.fetch(ORIGIN + "/mcp", { method: "POST", headers: { Authorization: "Bearer " + token, Origin: "https://other.example.test" }, body: "{}" });
  assert.equal(crossed.status, 403);
});

test("public Server Card exposes connectivity only and remains unavailable on a shared Access issuer", async () => {
  const response = await worker.fetch(ORIGIN + "/mcp/server-card");
  assert.equal(response.status, 200); assert.match(response.headers.get("Content-Type"), /^application\/mcp-server-card\+json/);
  const card = await response.json(); assert.equal(card.name, "io.github.gmackie/nathan"); assert.equal(card.remotes[0].url, ORIGIN + "/mcp");
  assert.equal(card.tools, undefined); assert.equal(card.capabilities, undefined); assert.doesNotMatch(JSON.stringify(card), /admin-1|@example|session|clientSecret/);
  const cached = await worker.fetch(ORIGIN + "/mcp/server-card", { headers: { "If-None-Match": response.headers.get("ETag") } });
  assert.equal(cached.status, 304);
  const shared = await authWorker("shared.example.test", { NATHAN_ADMIN_ORIGIN: "https://admin.example.test" });
  try {
    const hidden = await shared.dispatchFetch("https://shared.example.test/mcp/server-card");
    assert.equal(hidden.status, 404); assert.doesNotMatch(await hidden.text(), /streamable-http|io.github.gmackie/);
  } finally { await shared.dispose(); }
});
