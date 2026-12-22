/**
 * Nathan's own admin MCP server in workerd: the per-tool switch set in Identity Studio (migration
 * 0055). The owner connects with the first-party nathan-mcp client and a real /mcp token.
 *
 * - A tool switched off in Studio is neither listed nor callable, and the inventory says why.
 * - The switch only subtracts. With NATHAN_MCP_WRITE_ENABLED=false a write tool stays unavailable
 *   whatever Studio stores; with it true, Studio can still switch a write tool off.
 */
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { authWorker, randomKey, enrollAdmin, studioPost } from "./helpers.mjs";
import { signedOAuthQuery } from "../../src/auth/oauth-query.mjs";

const HOST = "id.example.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const RESOURCE = ORIGIN + "/mcp";
const instances = [];

after(() => Promise.all(instances.map(mf => mf.dispose())));

/** A Nathan with the owner enrolled, a /mcp token for them, and helpers to speak MCP and Studio. */
async function nathan(vars) {
  const secret = randomKey() + randomKey();
  const mf = await authWorker(HOST, { BETTER_AUTH_SECRET: secret, ...vars });
  instances.push(mf);
  const db = await mf.getD1Database("DB");
  const admin = await enrollAdmin(db, secret);
  const fetchIt = (url, init = {}) => mf.dispatchFetch(url, { redirect: "manual", ...init });
  // The owner authorizes nathan-mcp: the consent screen is always shown for the admin MCP resource.
  const verifier = randomKey() + randomKey(), redirectUri = "http://127.0.0.1:41999/callback";

  const query = new URLSearchParams({ response_type: "code", client_id: "nathan-mcp", redirect_uri: redirectUri, scope: "openid nathan:admin",
    state: randomKey(), code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource: RESOURCE });

  let hop = await fetchIt(ISSUER + "/oauth2/authorize?" + query, { headers: { Cookie: admin.cookie } });
  const next = new URL(hop.headers.get("Location") ?? "", ORIGIN);

  if (hop.status === 302 && next.pathname === "/api/auth/oauth2/authorize") hop = await fetchIt(next.href, { headers: { Cookie: admin.cookie } });
  const consent = new URL(hop.headers.get("Location") ?? (await hop.json()).url, ORIGIN);
  await (await fetchIt(consent.href, { headers: { Cookie: admin.cookie } })).text();

  const accepted = await fetchIt(ISSUER + "/oauth2/consent", { method: "POST",
    headers: { Cookie: admin.cookie, Origin: ORIGIN, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ accept: true, oauth_query: signedOAuthQuery(consent.search) }) });

  assert.equal(accepted.status, 200, await accepted.clone().text());

  const exchanged = await fetchIt(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: new URL((await accepted.json()).url).searchParams.get("code"), redirect_uri: redirectUri,
      client_id: "nathan-mcp", code_verifier: verifier, resource: RESOURCE }).toString() });

  const token = (await exchanged.json()).access_token;
  assert.ok(token, "a /mcp access token for the owner");
  await db.prepare("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('dashboard','dashboard.example.test',1)").run();

  let id = 0;

  const mcp = async (method, params) => {
    const response = await fetchIt(RESOURCE, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, ...(params && { params }) }),
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: "Bearer " + token, "MCP-Protocol-Version": "2025-11-25" } });

    assert.equal(response.status, 200, method);

    return response.json();
  };

  const listed = async () => (await mcp("tools/list")).result.tools.map(tool => tool.name);
  const studio = body => studioPost({ fetch: fetchIt }, ORIGIN, "/studio/api/v1/mcp/server/tools", body, admin.cookie);
  const inventory = async () => (await (await fetchIt(ORIGIN + "/studio/api/v1/mcp/server", { headers: { Cookie: admin.cookie } })).json()).data;
  const appEnabled = async () => (await db.prepare("SELECT enabled FROM nathan_applications WHERE id='dashboard'").first()).enabled;

  return { db, mcp, listed, studio, inventory, appEnabled };
}

const off = name => ({ op: "tool.off", name, confirm: "CONFIRM SWITCH OFF MCP TOOL " + name });
const restore = name => ({ op: "tool.restore", name, confirm: "CONFIRM RESTORE MCP TOOL " + name });
const WRITE = "nathan_app_set_enabled";
const WRITE_ARGS = { id: "dashboard", enabled: false, confirm: "CONFIRM DISABLE dashboard" };

test("writes off in the deployment: a switched-off tool is neither listed nor callable, and no write tool becomes available", async () => {
  const n = await nathan({ NATHAN_MCP_WRITE_ENABLED: "false" });
  assert.ok((await n.listed()).includes("nathan_users_list"));
  assert.equal((await n.listed()).includes(WRITE), false, "the deployment disables writes");

  assert.equal((await n.studio({ op: "tool.off", name: "nathan_users_list", confirm: "CONFIRM SWITCH OFF MCP TOOL other" })).status, 409, "exact confirmation");
  const switched = await n.studio(off("nathan_users_list"));
  assert.equal(switched.status, 200, await switched.clone().text());
  assert.equal((await n.listed()).includes("nathan_users_list"), false, "not listed");
  const called = await n.mcp("tools/call", { name: "nathan_users_list", arguments: {} });
  assert.deepEqual([called.result, called.error.message], [undefined, "Tool switched off in Identity Studio"], "not callable");
  assert.equal((await n.mcp("tools/call", { name: "nathan_status", arguments: {} })).result.isError, undefined, "other tools still run");
  const inventory = await n.inventory();
  const tool = inventory.tools.find(x => x.name === "nathan_users_list");
  assert.deepEqual([tool.available, tool.switchedOff, tool.unavailableReason], [false, true, "Switched off in Identity Studio"]);
  assert.deepEqual(inventory.toolSwitches.switchedOff, ["nathan_users_list"]);
  assert.deepEqual(inventory.toolSwitches.deployment, { writes: false, tasks: false, events: false });

  // Whatever Studio stores, a write tool stays unavailable while the deployment has writes off.
  for (const body of [restore(WRITE), off(WRITE), restore(WRITE)]) assert.equal((await n.studio(body)).status, 200);
  assert.equal((await (await n.studio(restore(WRITE))).json()).data.deploymentAllows, false);
  assert.equal((await n.studio({ op: "tool.on", name: WRITE, confirm: "CONFIRM ENABLE MCP TOOL " + WRITE })).status, 400, "there is no operation that switches a tool on");
  assert.equal((await n.listed()).includes(WRITE), false);
  const write = await n.mcp("tools/call", { name: WRITE, arguments: WRITE_ARGS });
  assert.equal(write.result.isError, true);
  assert.match(write.result.content[0].text, /Write tools require explicit server enablement/);
  assert.equal(await n.appEnabled(), 1, "nothing was written");
  const after = await n.inventory();
  assert.equal(after.tools.find(x => x.name === WRITE).available, false);
  assert.equal(after.tools.find(x => x.name === "nathan_approval_watch").available, false, "nor the optional task tool");

  const restored = await n.studio(restore("nathan_users_list"));
  assert.equal(restored.status, 200);
  assert.ok((await n.listed()).includes("nathan_users_list"), "restored to what the deployment allows");
  const audits = (await n.db.prepare("SELECT action, target, outcome FROM nathan_security_audit WHERE action LIKE 'mcp_admin_tool%' AND target='nathan_users_list' ORDER BY rowid").all()).results;
  assert.deepEqual(audits.map(a => [a.action, a.outcome]), [["mcp_admin_tool_off", "rejected"], ["mcp_admin_tool_off", "succeeded"], ["mcp_admin_tool_restore", "succeeded"]]);
});

test("writes on in the deployment: Studio can still switch a write tool off", async () => {
  const n = await nathan({ NATHAN_MCP_WRITE_ENABLED: "true" });
  assert.ok((await n.listed()).includes(WRITE));
  assert.equal((await n.studio(off(WRITE))).status, 200);
  assert.equal((await n.listed()).includes(WRITE), false);
  const refused = await n.mcp("tools/call", { name: WRITE, arguments: WRITE_ARGS });
  assert.equal(refused.error.message, "Tool switched off in Identity Studio");
  assert.equal(await n.appEnabled(), 1, "the switched-off write tool wrote nothing");
  assert.equal((await n.studio(restore(WRITE))).status, 200);
  const allowed = await n.mcp("tools/call", { name: WRITE, arguments: WRITE_ARGS });
  assert.equal(allowed.result.isError, undefined, JSON.stringify(allowed));
  assert.equal(await n.appEnabled(), 0);
});
