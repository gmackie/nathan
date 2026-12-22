/**
 * Nathan's own admin MCP server: the per-tool switch an administrator sets in Identity Studio
 * (migration 0055). Runs the real handleMcp, inventory and Studio route on node:sqlite.
 *
 * The switch can only turn a tool off. A switched-off tool is not listed and not callable on
 * either wire version, and the inventory says why. Nothing here can make a tool available that the
 * deployment disables: NATHAN_MCP_WRITE_ENABLED, NATHAN_MCP_TASKS_ENABLED and
 * NATHAN_MCP_EVENTS_ENABLED stay the ceiling.
 */
import "./fixtures/ts-modules.mjs";
import test, { before } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { MCP_VERSION, READ_TOOLS, WRITE_TOOLS } from "../src/mcp/protocol.mjs";

const { handleMcp, mcpServerInventory, applyAdminToolSwitch } = await import("../src/auth/mcp.ts");
const { createStudioRouter, STUDIO_API_V1 } = await import("../src/auth/studio-api/router.ts");
const { routes } = await import("../src/auth/studio-api/mcp-server.ts");
const ORIGIN = "https://login.example.test", ISSUER = ORIGIN + "/api/auth";
let privateKey, jwks;

before(async () => {
  const pair = await generateKeyPair("ES256"); privateKey = pair.privateKey;
  jwks = { keys: [{ ...await exportJWK(pair.publicKey), alg: "ES256", kid: "test-key", use: "sig" }] };
});

function setup(t, vars = {}) {
  const db = migratedDatabase(); t.after(() => db.close());
  const run = (sql, ...values) => db.prepare(sql).run(...values);
  const all = (sql, ...values) => db.prepare(sql).all(...values).map(r => ({ ...r }));
  run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES (\'admin\',\'Admin\',\'admin@example.test\',1,0,0,\'admin\')');
  run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES (\'person\',\'Person\',\'person@example.test\',1,0,0,\'user\')');
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','admin@example.test','admin','complete')");
  run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('pk','key','admin','cred',0,'singleDevice',0)");
  run("INSERT INTO twoFactor(id,secret,backupCodes,userId,verified) VALUES ('tf','secret','[]','admin',1)");

  for (const [id, actor] of [["session", "admin"], ["person-session", "person"]])
    run('INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?,?,0,0)', id, "token-" + id, actor, new Date(Date.now() + 3600_000).toISOString());
  run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('session','admin','passkey')");
  run('INSERT INTO "oauthClient"(id,clientId,name,redirectUris,disabled) VALUES (\'client-row\',\'client\',\'Agent\',\'["https://agent.example.test/cb"]\',0)');
  run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('dashboard','dashboard.example.test',1)");

  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN, NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_EMAILS: "admin@example.test",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true", NATHAN_MCP_WRITE_ENABLED: "false", ...vars };

  const sessions = { admin: { session: { id: "session" }, user: { id: "admin", email: "admin@example.test", emailVerified: true, role: "admin" } },
    person: { session: { id: "person-session" }, user: { id: "person", email: "person@example.test", emailVerified: true, role: "user" } } };

  const auth = { api: { getJwks: async () => jwks, getSession: async ({ headers }) => sessions[headers.get("Cookie")] ?? null } };

  const token = (scope = "nathan:read nathan:admin", sid = "session", path = "/mcp") => new SignJWT({ sub: "admin", client_id: "client", sid, scope })
    .setProtectedHeader({ alg: "ES256", kid: "test-key" }).setIssuer(ISSUER).setAudience(ORIGIN + path).setExpirationTime(Math.floor(Date.now() / 1000) + 300).sign(privateKey);
  /** The 2026-07-28 dialect. */

  const modern = async (method, params = {}) => {
    const headers = { "Content-Type": "application/json", Authorization: "Bearer " + await token(), "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": method,
      ...(method === "tools/call" && { "Mcp-Name": params.name }) };

    const body = { jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } };
    const response = await handleMcp(new Request(ORIGIN + "/mcp", { method: "POST", headers, body: JSON.stringify(body) }), env, auth);

    return { status: response.status, body: await response.json() };
  };

  /** Standard Streamable HTTP (2025-11-25), as T3 Code and the MCP SDK speak it. */
  const standard = async (method, params, scope, sid, path = "/mcp") => {
    const response = await handleMcp(new Request(ORIGIN + path, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 2, method, ...(params && { params }) }),
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: "Bearer " + await token(scope, sid, path), "MCP-Protocol-Version": "2025-11-25" } }), env, auth);

    return { status: response.status, body: await response.json() };
  };

  const names = async dialect => (await dialect("tools/list")).body.result.tools.map(tool => tool.name);
  const router = createStudioRouter(routes);

  const studio = async (body, session = "admin") => {
    const response = await router(new Request(ORIGIN + STUDIO_API_V1 + "/mcp/server/tools", { method: "POST", body: JSON.stringify(body),
      headers: { Cookie: session, Origin: ORIGIN, "Content-Type": "application/json" } }), env, auth);

    return { status: response.status, json: await response.json() };
  };

  const inventory = async () => (await (await router(new Request(ORIGIN + STUDIO_API_V1 + "/mcp/server", { headers: { Cookie: "admin" } }), env, auth)).json()).data;
  const audits = () => all("SELECT actor,action,target,outcome FROM nathan_security_audit ORDER BY rowid");

  return { db, run, all, env, auth, modern, standard, names, studio, inventory, audits };
}

const off = name => ({ op: "tool.off", name, confirm: "CONFIRM SWITCH OFF MCP TOOL " + name });
const restore = name => ({ op: "tool.restore", name, confirm: "CONFIRM RESTORE MCP TOOL " + name });

test("a tool switched off in Studio is neither listed nor callable, on both wire versions", async t => {
  const s = setup(t);

  for (const dialect of [s.modern, s.standard]) assert.ok((await s.names(dialect)).includes("nathan_users_list"));
  assert.equal((await s.modern("tools/call", { name: "nathan_users_list", arguments: {} })).body.result.isError, undefined);

  const switched = await s.studio(off("nathan_users_list"));
  assert.deepEqual([switched.status, switched.json.data], [200, { name: "nathan_users_list", switchedOff: true, deploymentAllows: true, note: "The tool is no longer listed and refuses calls" }]);

  for (const dialect of [s.modern, s.standard]) {
    const listed = await s.names(dialect);
    assert.equal(listed.includes("nathan_users_list"), false);
    assert.ok(listed.includes("nathan_status"), "other tools are untouched");
    const called = await dialect("tools/call", { name: "nathan_users_list", arguments: {} });
    assert.equal(called.body.result, undefined, "no result at all: the tool never ran");
    assert.deepEqual([called.body.error.code, called.body.error.message], [-32602, "Tool switched off in Identity Studio"]);
  }

  const tool = (await s.inventory()).tools.find(x => x.name === "nathan_users_list");
  assert.deepEqual([tool.available, tool.switchedOff, tool.unavailableReason], [false, true, "Switched off in Identity Studio"]);
  assert.deepEqual((await s.inventory()).toolSwitches.switchedOff, ["nathan_users_list"]);
  const oauth = await mcpServerInventory(s.env, { actor: "admin", clientId: "client", sessionId: "session", expiresAt: Math.floor(Date.now() / 1000) + 300, scopes: ["nathan:read"] });
  assert.equal(oauth.tools.find(x => x.name === "nathan_users_list").available, false, "the nathan://server inventory agrees");

  // Restoring returns it to what the deployment allows.
  assert.equal((await s.studio(restore("nathan_users_list"))).json.data.switchedOff, false);
  assert.ok((await s.names(s.standard)).includes("nathan_users_list"));
  assert.equal((await s.modern("tools/call", { name: "nathan_users_list", arguments: {} })).body.result.isError, undefined);
  assert.equal((await s.inventory()).tools.find(x => x.name === "nathan_users_list").available, true);
  assert.deepEqual(s.audits().filter(a => /^mcp_admin_tool/.test(a.action)), [
    { actor: "admin", action: "mcp_admin_tool_off", target: "nathan_users_list", outcome: "succeeded" },
    { actor: "admin", action: "mcp_admin_tool_restore", target: "nathan_users_list", outcome: "succeeded" }]);
});

test("the switch never makes a tool available that the deployment disables", async t => {
  const s = setup(t);
  const write = "nathan_app_set_enabled", args = { id: "dashboard", enabled: false, confirm: "CONFIRM DISABLE dashboard" };

  const unavailable = async () => {
    for (const dialect of [s.modern, s.standard]) {
      assert.equal((await s.names(dialect)).some(name => WRITE_TOOLS.some(tool => tool.name === name)), false, "no write tool is listed");
      const called = await dialect("tools/call", { name: write, arguments: args });
      assert.ok(called.body.error || called.body.result.isError === true, "a write tool cannot be called");
    }

    assert.equal(s.all("SELECT enabled FROM nathan_applications WHERE id='dashboard'")[0].enabled, 1, "nothing was written");
    const inventory = await s.inventory();
    assert.equal(inventory.tools.filter(x => WRITE_TOOLS.some(tool => tool.name === x.name)).some(x => x.available), false);
    assert.equal(inventory.tools.find(x => x.name === "nathan_approval_watch").available, false);

    return inventory;
  };

  const before = await unavailable();
  assert.deepEqual(before.toolSwitches.deployment, { writes: false, tasks: false, events: false });
  assert.equal(before.toolSwitches.settable, "off-only");

  // Whatever Studio says: restore, off then restore, and rows written by hand.
  const restored = await s.studio(restore(write));
  assert.deepEqual([restored.status, restored.json.data.deploymentAllows, restored.json.data.note], [200, false, "The deployment still disables this tool; Identity Studio cannot enable it"]);
  await unavailable();
  await s.studio(off(write)); await s.studio(restore(write));
  await s.studio(off("nathan_approval_watch")); await s.studio(restore("nathan_approval_watch"));
  await unavailable();
  assert.throws(() => s.run("INSERT INTO nathan_mcp_admin_tool_settings(name,off,updated_by) VALUES (?,0,'x')", write), /CHECK/, "storage has no way to say 'on'");
  assert.throws(() => s.run("INSERT INTO nathan_mcp_admin_tool_settings(name,off,updated_by) VALUES (?,2,'x')", write), /CHECK/);
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_admin_tool_settings")[0].n, 0);
  // The deployment's reason is the one reported, even while the Studio switch is also off.
  await s.studio(off(write));
  const both = (await s.inventory()).tools.find(x => x.name === write);
  assert.deepEqual([both.available, both.switchedOff, both.unavailableReason], [false, true, "Requires enabled MCP writes, nathan:admin and a live administrator session"]);

  for (const schema of [{ op: "tool.on", name: write, confirm: "x" }, { op: "tool.enable", name: write }, { op: "tool.off", name: write, off: false }])
    assert.equal((await s.studio(schema)).status, 400, JSON.stringify(schema));
});

test("with writes enabled by the deployment, the switch still turns a write tool off, and a refused call is audited", async t => {
  const s = setup(t, { NATHAN_MCP_WRITE_ENABLED: "true" });
  const write = "nathan_app_set_enabled", args = { id: "dashboard", enabled: false, confirm: "CONFIRM DISABLE dashboard" };
  assert.ok((await s.names(s.standard)).includes(write));
  await s.studio(off(write));
  assert.equal((await s.names(s.standard)).includes(write), false);
  assert.ok((await s.names(s.standard)).includes("nathan_client_set_disabled"), "other write tools stay");
  const refused = await s.standard("tools/call", { name: write, arguments: args });
  assert.equal(refused.body.error.message, "Tool switched off in Identity Studio");
  assert.equal(s.all("SELECT enabled FROM nathan_applications WHERE id='dashboard'")[0].enabled, 1);
  assert.deepEqual(s.audits().at(-1), { actor: "admin", action: "mcp_write", target: write, outcome: "refused_switched_off" });
  await s.studio(restore(write));
  const allowed = await s.standard("tools/call", { name: write, arguments: args });
  assert.equal(allowed.body.result.isError, undefined, JSON.stringify(allowed.body));
  assert.equal(s.all("SELECT enabled FROM nathan_applications WHERE id='dashboard'")[0].enabled, 0);
});

test("only an administrator with the exact confirmation changes a switch, and only for a tool that exists", async t => {
  const s = setup(t);

  for (const [body, status, message] of [
    [{ op: "tool.off", name: "nathan_users_list", confirm: "CONFIRM SWITCH OFF MCP TOOL nathan_status" }, 409, /Explicit confirmation required/],
    [{ op: "tool.off", name: "nathan_users_list", confirm: "CONFIRM RESTORE MCP TOOL nathan_users_list" }, 409, /Explicit confirmation required/],
    [{ op: "tool.off", name: "not_a_tool", confirm: "CONFIRM SWITCH OFF MCP TOOL not_a_tool" }, 409, /Unknown tool/],
    [{ op: "tool.restore", name: "not_a_tool", confirm: "CONFIRM RESTORE MCP TOOL not_a_tool" }, 409, /Unknown tool/],
    [{ op: "tool.off", name: "nathan_users_list" }, 400, /schema/], [{ op: "tool.off", name: "x".repeat(129), confirm: "x" }, 400, /schema/], [[], 400, /schema/]
  ]) {
    const r = await s.studio(body);
    assert.equal(r.status, status, JSON.stringify(body));
    assert.match(r.json.error.message, message);
  }

  assert.equal((await s.studio(off("nathan_users_list"), "person")).status, 403);
  assert.equal((await s.studio(off("nathan_users_list"), "nobody")).status, 401);

  const crossOrigin = await createStudioRouter(routes)(new Request(ORIGIN + STUDIO_API_V1 + "/mcp/server/tools", { method: "POST", body: JSON.stringify(off("nathan_users_list")),
    headers: { Cookie: "admin", Origin: "https://evil.example", "Content-Type": "application/json" } }), s.env, s.auth);

  assert.equal(crossOrigin.status, 403);
  assert.equal(s.all("SELECT count(*) AS n FROM nathan_mcp_admin_tool_settings")[0].n, 0);
  assert.ok((await s.names(s.standard)).includes("nathan_users_list"));
  assert.deepEqual(s.audits().filter(a => /^mcp[_.]/.test(a.action)).map(a => [a.action, a.target, a.outcome]), [
    ["mcp_admin_tool_off", "nathan_users_list", "rejected"], ["mcp_admin_tool_off", "nathan_users_list", "rejected"],
    ["mcp_admin_tool_off", "not_a_tool", "rejected"], ["mcp_admin_tool_restore", "not_a_tool", "rejected"],
    ["mcp.server.tools.apply", "studio_api_v1", "refused_schema"], ["mcp.server.tools.apply", "studio_api_v1", "refused_schema"], ["mcp.server.tools.apply", "studio_api_v1", "refused_schema"]]);
  await assert.rejects(applyAdminToolSwitch(s.env, { op: "tool.on", name: "nathan_status" }, "admin"), /Unknown admin MCP tool operation/);

  // Every tool the server implements can be switched off and comes back.
  for (const tool of [...READ_TOOLS, ...WRITE_TOOLS]) assert.equal((await s.studio(off(tool.name))).status, 200, tool.name);
  assert.deepEqual(await s.names(s.standard), [], "all read tools off: nothing is listed");
  assert.equal((await s.inventory()).tools.some(x => x.available), false);

  for (const tool of [...READ_TOOLS, ...WRITE_TOOLS]) assert.equal((await s.studio(restore(tool.name))).status, 200, tool.name);
  assert.equal((await s.names(s.standard)).length, READ_TOOLS.length);
});

test("a switch that cannot be read fails closed", async t => {
  const s = setup(t);
  s.db.exec("DROP TABLE nathan_mcp_admin_tool_settings");

  for (const dialect of [s.modern, s.standard]) {
    const listed = await dialect("tools/list");
    assert.equal(listed.body.result, undefined);
    assert.equal(listed.body.error.code, -32603);
    const called = await dialect("tools/call", { name: "nathan_users_list", arguments: {} });
    assert.equal(called.body.result, undefined);
    assert.equal(called.body.error.code, -32603);
  }
});

const preview = "nathan_mcp_catalog_preview", publish = "nathan_mcp_catalog_publish";

function catalogSetup(t, app = "dashboard", host = "dashboard.example.test", identifier = "https://" + host + "/mcp") {
  const s = setup(t, { NATHAN_MCP_WRITE_ENABLED: "true", BETTER_AUTH_SECRET: "local-test-only-approval-signing-material" });

  if (app !== "dashboard") s.run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES (?,?,1)", app, host);
  const read = { effect: "read", scopes: ["mcp:call"] };
  const input = { identifier, app, tools: { bob__list: read, cloudflare__get: read } };
  s.run("INSERT INTO nathan_rbac_permissions(app_id,key,description,source) VALUES (?,'mcp:call','Use tools','code')", app);
  s.run("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,?,'admin')", identifier, app);
  s.run("INSERT INTO nathan_mcp_resources(identifier,app_id,name,created_by,tool_enforcement) VALUES (?,?,?,'admin',1)", identifier, app, app);
  const call = async (name, args, scope) => (await s.standard("tools/call", { name, arguments: args }, scope)).body.result;
  const tools = () => s.all("SELECT name,effect,enabled,scopes FROM nathan_mcp_tools WHERE resource=? ORDER BY name", identifier);

  const review = async (proposal = input) => {
    const result = await call(preview, proposal);
    assert.ok(result?.structuredContent, JSON.stringify(result));
    const { review, confirm } = result.structuredContent;
    assert.ok(confirm.includes(identifier) && confirm.includes(review));

    return { ...proposal, review, confirm };
  };

  return { ...s, identifier, input, read, call, tools, review };
}

test("re-review M2: the catalog publishes on a server that excludes a permission from its MCP catalog", async t => {
  const s = catalogSetup(t);
  s.run("INSERT INTO nathan_rbac_permissions(app_id,key,description,source) VALUES ('dashboard','mcp:admin','Administer','code')");
  s.run("UPDATE nathan_mcp_resources SET excluded_scopes='[\"mcp:admin\"]' WHERE identifier=?", s.identifier);
  const args = await s.review();
  const applied = (await s.modern("tools/call", { name: publish, arguments: args })).body.result;
  assert.equal(applied.structuredContent?.applied, 2, JSON.stringify(applied));
  assert.deepEqual(s.tools().map(tool => tool.name), ["bob__list", "cloudflare__get"]);
  assert.ok((await s.call(preview, { ...s.input, tools: { bob__admin: { effect: "read", scopes: ["mcp:admin"] } } })).isError,
    "an excluded permission is not a scope a tool can require here");
});

test("admin MCP previews and confirms only the reviewed read tools for the same live catalog", async t => {
  const s = catalogSetup(t);
  assert.ok((await s.names(s.modern)).includes(preview));
  assert.ok((await s.names(s.standard)).includes(publish));
  const args = await s.review();
  assert.deepEqual(s.tools(), []);
  assert.ok((await s.call(publish, args, "nathan:read")).isError);
  s.env.NATHAN_MCP_WRITE_ENABLED = "false";
  assert.ok((await s.call(publish, args)).isError);
  s.env.NATHAN_MCP_WRITE_ENABLED = "true";

  for (const change of [{ confirm: "yes" }, { app: "another" }, { identifier: "https://another.example.test/mcp" },
    { tools: { bob__other: s.read } }, { prune: true }, { enable: true }, { removeScopes: true }]) {
    assert.ok((await s.call(publish, { ...args, ...change })).isError);
  }

  for (const tool of [{ scopes: ["mcp:call"] }, { ...s.read, scopes: [] }, { ...s.read, scopes: ["unknown"] },
    { ...s.read, effect: "write" }, { ...s.read, effect: "destructive" }, { ...s.read, enabled: true }]) {
    assert.ok((await s.call(preview, { ...s.input, tools: { bad: tool } })).isError);
  }

  assert.deepEqual(s.tools(), []);
  const applied = (await s.modern("tools/call", { name: publish, arguments: args })).body.result;
  assert.equal(applied.structuredContent?.applied, 2, JSON.stringify(applied));
  assert.deepEqual(s.tools(), ["bob__list", "cloudflare__get"].map(name => ({ name, effect: "read", enabled: 1, scopes: '["mcp:call"]' })));
  assert.ok(s.audits().some(row => row.action === "mcp_tools_sync" && row.actor === "admin" && row.outcome === "succeeded"));
  assert.ok((await s.call(publish, args)).isError);
  assert.equal((await s.call(preview, s.input)).structuredContent.additions.length, 0);
  s.run("UPDATE nathan_mcp_tools SET enabled=0 WHERE name='bob__list'");
  assert.ok((await s.call(preview, s.input)).isError);
  s.run("UPDATE nathan_mcp_tools SET enabled=1, effect='write' WHERE name='bob__list'");
  assert.ok((await s.call(preview, s.input)).isError);
  s.run("UPDATE nathan_mcp_tools SET effect='read', scopes='[]' WHERE name='bob__list'");
  assert.ok((await s.call(preview, s.input)).isError);
});

test("catalog approval is bound to one session, the publication switch and the current scopes", async t => {
  const s = catalogSetup(t);
  const args = await s.review();
  s.run("INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) SELECT 'other','other-token',userId,expiresAt,0,0 FROM session WHERE id='session'");
  s.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('other','admin','passkey')");
  const params = { name: publish, arguments: args };
  const other = await s.standard("tools/call", params, undefined, "other");
  assert.match(other.body.result.content[0].text, /Invalid review/);
  const otherEndpoint = await s.standard("tools/call", params, undefined, undefined, "/admin/mcp");
  assert.match(otherEndpoint.body.result.content[0].text, /Invalid review/);
  assert.equal((await s.studio(off(publish))).status, 200);
  assert.equal((await s.standard("tools/call", params)).body.error.message, "Tool switched off in Identity Studio");
  assert.deepEqual(s.tools(), []);
  assert.equal((await s.studio(restore(publish))).status, 200);
  assert.equal((await s.call(publish, args)).structuredContent.applied, 2);
  assert.equal((await s.call(publish, await s.review())).structuredContent.applied, 0);
  s.run("DELETE FROM nathan_rbac_permissions WHERE app_id='dashboard' AND key='mcp:call'");
  assert.ok((await s.call(preview, s.input)).isError);
});

test("an intervening catalog edit invalidates a review even during the atomic publish", async t => {
  const s = catalogSetup(t);
  const before = await s.review();
  s.run("INSERT INTO nathan_mcp_tools(resource,name,effect,enabled,created_by) VALUES (?,'paused','write',0,'admin')", s.identifier);
  assert.ok((await s.call(publish, before)).isError);
  const current = await s.review();
  const binding = s.env.DB, batch = binding.batch.bind(binding);
  binding.batch = async statements => {
    if (statements.some(stmt => stmt.sql.includes("INSERT INTO nathan_mcp_tools")))
      s.run("UPDATE nathan_mcp_tools SET title='Changed in Studio' WHERE name='paused'");

    return batch(statements);
  };

  assert.ok((await s.call(publish, current)).isError);
  assert.deepEqual(s.tools(), [{ name: "paused", effect: "write", enabled: 0, scopes: "[]" }]);
  assert.ok(s.audits().some(row => row.action === "mcp_tools_sync" && row.outcome === "failed"));
  binding.batch = batch;
  assert.equal((await s.call(publish, await s.review())).structuredContent.applied, 2);
  assert.deepEqual(s.tools().find(t => t.name === "paused"), { name: "paused", effect: "write", enabled: 0, scopes: "[]" });
  s.run("UPDATE nathan_mcp_resources SET tool_enforcement=0 WHERE identifier=?", s.identifier);
  assert.ok((await s.call(preview, s.input)).isError);
});

const portalHost = "gatekeeper.gmac.io", portalIdentifier = "https://" + portalHost + "/mcp";

const taskTools = ["bob__bob_create_work_item", "bob__bob_update_work_item", "bob__bob_add_comment",
  "kanbanger__create_task", "kanbanger__update_task", "kanbanger__add_comment"];

const taskWrite = { effect: "write", scopes: ["mcp:call"] };
const proposalFor = (s, names = taskTools) => ({ ...s.input, tools: Object.fromEntries(names.map(name => [name, taskWrite])) });

test("admin MCP adds only separately confirmed Portal writes, preserving reads and enforcing live state", async t => {
  const s = catalogSetup(t, "gatekeeper", portalHost);
  const reads = await s.review();
  assert.match(reads.confirm, /^CONFIRM PUBLISH MCP READS /);
  assert.equal((await s.call(publish, reads)).structuredContent.applied, 2);
  const before = s.tools();
  const proposal = proposalFor(s);
  const args = await s.review(proposal);
  assert.equal(args.confirm, "CONFIRM PUBLISH MCP WRITES " + portalIdentifier + " " + args.review);
  assert.ok((await s.call(publish, args, "nathan:read")).isError);
  assert.ok((await s.call(publish, { ...args, confirm: args.confirm.replace("WRITES", "READS") })).isError);
  assert.ok((await s.call(publish, { ...args, tools: proposalFor(s, [taskTools[0]]).tools })).isError);
  s.run("UPDATE nathan_mcp_tools SET title='Changed after preview' WHERE name='bob__list'");
  assert.ok((await s.call(publish, args)).isError);
  assert.deepEqual(s.tools(), before);
  const fresh = await s.review(proposal);
  const applied = (await s.modern("tools/call", { name: publish, arguments: fresh })).body.result;
  assert.equal(applied.structuredContent?.applied, 6, JSON.stringify(applied));
  assert.deepEqual(s.tools().filter(row => row.effect === "read"), before);
  assert.deepEqual(s.all("SELECT name,effect,provider,enabled,scopes FROM nathan_mcp_tools WHERE effect='write' ORDER BY name"),
    [...taskTools].sort().map(name => ({ name, effect: "write", provider: "app", enabled: 1, scopes: '["mcp:call"]' })));
  assert.deepEqual(s.audits().at(-1), { actor: "admin", action: "mcp_write", target: publish, outcome: "succeeded" });
  assert.ok((await s.call(publish, fresh)).isError);
  assert.equal((await s.call(preview, proposal)).structuredContent.unchanged, 6);
  s.run("UPDATE nathan_mcp_tools SET enabled=0 WHERE name=?", taskTools[0]);
  assert.ok((await s.call(preview, proposal)).isError);
  s.run("UPDATE nathan_mcp_tools SET enabled=1, effect='read' WHERE name=?", taskTools[0]);
  assert.ok((await s.call(preview, proposal)).isError);
  const subset = proposalFor(s, [taskTools[5]]);
  assert.equal((await s.call(preview, subset)).structuredContent.unchanged, 1);
  s.run("DELETE FROM nathan_rbac_permissions WHERE app_id='gatekeeper' AND key='mcp:call'");
  assert.ok((await s.call(preview, subset)).isError);
});

test("write publication requires the exact Portal resource, owning app, effect, gateway names and sole scope", async t => {
  for (const [app, host, id] of [["other", portalHost, portalIdentifier], ["gatekeeper", "another.example.test", portalIdentifier],
    ["gatekeeper", portalHost, portalIdentifier + "/"], ["gatekeeper", portalHost, "https://other.example.test/mcp"]]) {
    const other = catalogSetup(t, app, host, id);
    assert.ok((await other.call(preview, proposalFor(other))).isError);
    assert.deepEqual(other.tools(), []);
  }

  const s = catalogSetup(t, "gatekeeper", portalHost);
  s.run("INSERT INTO nathan_rbac_permissions(app_id,key,description,source) VALUES ('gatekeeper','other:write','Other','code')");
  const proposal = proposalFor(s, [taskTools[0]]);
  const rejected = async tools => assert.ok((await s.call(preview, { ...proposal, tools })).isError, JSON.stringify(tools));

  for (const name of ["create_task", "__create_task", "kanbanger__", "kanbanger___create_task", "kanbanger.create_task",
    "a".repeat(65) + "__create_task", "kanbanger__-create_task", "kan bang__create_task"]) await rejected({ ...proposal.tools, [name]: taskWrite });

  for (const change of [{ effect: undefined }, { scopes: [] }, { scopes: ["other:write"] },
    { scopes: ["mcp:call", "other:write"] }, { scopes: ["mcp:call", "mcp:call"] }, { provider: "app" },
    { provider: "nathan" }, { enabled: true }, { enabled: false }, { prune: true }])
    await rejected({ [taskTools[0]]: { ...taskWrite, ...change } });
  await rejected({ ...proposal.tools, ...s.input.tools });
  assert.deepEqual(s.tools(), []);
  assert.equal((await s.call(publish, await s.review(proposal))).structuredContent.applied, 1);
});

test("a stepped-up administrator publishes any reviewed Gatekeeper write without a code change", async t => {
  const s = catalogSetup(t, "gatekeeper", portalHost);
  const tools = { cloudflare__execute: { effect: "destructive", scopes: ["mcp:call"] }, "google_classroom.v2__post": taskWrite };
  const proposal = { ...s.input, tools };
  const args = await s.review(proposal);
  assert.equal(args.confirm, "CONFIRM PUBLISH MCP DESTRUCTIVE WRITES " + portalIdentifier + " " + args.review);
  assert.ok((await s.call(publish, { ...args, confirm: args.confirm.replace("DESTRUCTIVE ", "") })).isError);
  assert.equal((await s.call(publish, args)).structuredContent.applied, 2);
  assert.deepEqual(s.all("SELECT name,effect,provider,enabled,scopes FROM nathan_mcp_tools WHERE effect<>'read' ORDER BY name"), [
    { name: "cloudflare__execute", effect: "destructive", provider: "app", enabled: 1, scopes: '["mcp:call"]' },
    { name: "google_classroom.v2__post", effect: "write", provider: "app", enabled: 1, scopes: '["mcp:call"]' }
  ]);
  assert.ok(s.audits().some(row => row.action === "mcp_catalog_writes" && row.outcome === "published" &&
    row.target === portalIdentifier + " cloudflare__execute:destructive google_classroom.v2__post:write"));
  // Publishing again never widens an existing tool's effect.
  assert.ok((await s.call(preview, { ...s.input, tools: { cloudflare__execute: taskWrite } })).isError);
  assert.equal((await s.call(preview, proposal)).structuredContent.unchanged, 2);
});
