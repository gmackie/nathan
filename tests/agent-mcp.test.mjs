/** Agent tools exercise both MCP transports against real DPoP proofs and the migrated schema. */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { calculateJwkThumbprint, CompactSign, exportJWK, generateKeyPair, SignJWT } from "jose";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { MCP_VERSION } from "../src/mcp/protocol.mjs";

const { handleMcp } = await import("../src/auth/mcp.ts");
const { handleAgentApi } = await import("../src/auth/agents/api.ts");
const { firstPartyMcpClientEnabled } = await import("../src/auth/first-party-mcp-client.ts");

const origin = "https://login.example.test";
const resource = origin + "/admin/mcp";
const now = () => Math.floor(Date.now() / 1000);
const uuid = () => crypto.randomUUID().replaceAll("-", "");

const plan = { summary: "Turn on Commons", steps: [
  { tool: "nathan_app_set_enabled", arguments: { id: "commons", enabled: true, confirm: "CONFIRM ENABLE commons" } }
] };

async function fixture(t) {
  const db = migratedDatabase();
  t.after(() => db.close());
  const env = { DB: d1(db), NATHAN_ISSUER: origin, NATHAN_AGENTS_ENABLED: "true", NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_SECURITY_PROFILE: "standard" };
  const run = (sql, ...args) => db.prepare(sql).run(...args);

  for (const id of ["owner", "other"]) {
    run('INSERT INTO user(id,name,email,emailVerified,role,createdAt,updatedAt) VALUES (?,?,?,1,?,0,0)', id, id, id + "@example.test", "admin");
    run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?,?)", id, id + "@example.test", "test");
  }

  run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('commons','commons.example.test',0)");
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const jwk = await exportJWK(publicKey);
  const agentId = "agt_" + uuid();
  run("INSERT INTO nathan_agents(id,name,host,jkt,public_jwk,state,owner_user_id,decided_by,decided_at) VALUES (?,?,?,?,?,'active','owner','owner',unixepoch())",
    agentId, "agent", "test", await calculateJwkThumbprint(jwk), JSON.stringify(jwk));

  const sign = (header, claims) => new CompactSign(new TextEncoder().encode(JSON.stringify({ iat: now(), jti: uuid(), ...claims })))
    .setProtectedHeader({ alg: "ES256", ...header }).sign(privateKey);

  const issue = async audience => {
    const assertion = await sign({ typ: "nathan-agent-token+jwt" }, { iss: agentId, sub: agentId, aud: origin + "/agents/token", resource: audience, exp: now() + 30 });

    return handleAgentApi(new Request(origin + "/agents/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ assertion }) }), env);
  };

  const issued = await (await issue(resource)).json();

  const proof = async (url = resource, token = issued.access_token) => {
    const ath = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))).toString("base64url");

    return sign({ typ: "dpop+jwt", jwk }, { htm: "POST", htu: url, ath });
  };

  const rpc = async (method, params = {}, { url = resource, token = issued.access_token, version = MCP_VERSION, headers = {}, auth = {} } = {}) => {
    const modern = version === MCP_VERSION;
    const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {} };

    const request = new Request(url, { method: "POST", headers: {
      "Content-Type": "application/json", "MCP-Protocol-Version": version, "Mcp-Method": method, ...(params.name && { "Mcp-Name": params.name }),
      Authorization: "DPoP " + token, DPoP: await proof(url, token), ...headers
    }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { ...params, ...(modern && { _meta: meta }) } }) });

    const response = await handleMcp(request, env, auth);

    return { status: response.status, body: response.body ? await response.json() : null };
  };

  const call = (name, args, options) => rpc("tools/call", { name, arguments: args }, options);

  return { env, run, db, issued, agentId, issue, proof, rpc, call };
}

test("agent tokens carry a single signed resource and stay bound to the current owner", async t => {
  const f = await fixture(t);
  assert.equal(f.issued.resource, resource);
  assert.equal(f.issued.principal_kind, "agent");
  assert.deepEqual(f.issued.act, { sub: "owner" });
  assert.equal((await f.issue("https://other.example.test/mcp")).status, 400);
  const alias = origin + "/mcp";
  assert.equal((await f.rpc("tools/list", {}, { url: alias })).status, 401);
  const token = (await (await f.issue(alias)).json()).access_token;
  assert.equal((await f.rpc("tools/list", {}, { url: alias, token })).status, 200);
  assert.equal((await f.rpc("tools/list", {}, { token })).status, 401);
  const rest = (await (await f.issue()).json()).access_token;
  assert.equal((await f.rpc("tools/list", {}, { token: rest })).status, 401);
  f.env.NATHAN_MCP_SITE_ENABLED = "true";
  assert.equal((await f.issue(alias)).status, 400);
  assert.equal((await f.rpc("tools/list", {}, { url: alias, token })).status, 404);
  f.run("UPDATE nathan_agents SET owner_user_id='other' WHERE id=?", f.agentId);
  assert.equal((await f.rpc("tools/list")).status, 401);
});

test("both MCP transports isolate agent tools from admin writes, approvals, member reads and resources", async t => {
  const f = await fixture(t);
  f.env.NATHAN_MCP_BY_ROLE_ENABLED = "true";
  const discover = await f.rpc("server/discover");
  assert.deepEqual(discover.body.result?.capabilities, { tools: {} });
  const standard = await f.rpc("initialize", { protocolVersion: "2025-11-25" }, { version: "2025-11-25" });
  assert.deepEqual(standard.body.result.capabilities, { tools: { listChanged: false } });

  for (const version of [MCP_VERSION, "2025-11-25"]) {
    const { body } = await f.rpc("tools/list", {}, { version });
    assert.deepEqual(body.result.tools.map(tool => tool.name).sort(), ["nathan_agent_status", "nathan_plan_resume", "nathan_plan_status", "nathan_plan_submit"]);
    const me = await f.call("nathan_agent_status", {}, { version });
    assert.equal(me.body.result.structuredContent.agentId, f.agentId);

    for (const name of ["nathan_users_list", "nathan_member_me", "nathan_plan_approve", "nathan_approval_review", "nathan_app_set_enabled"]) {
      const response = await f.call(name, plan.steps[0].arguments, { version });
      assert.equal(response.body.error?.code, -32602);
    }

    assert.equal((await f.rpc("resources/list", {}, { version })).body.error.code, -32601);
  }

  assert.equal(f.db.prepare("SELECT enabled FROM nathan_applications").get().enabled, 0);
});

test("MCP submissions validate the exact steps and confine status to the requesting agent", async t => {
  const f = await fixture(t);
  const submitted = await f.call("nathan_plan_submit", plan);
  assert.equal(submitted.status, 200);
  const pending = submitted.body.result.structuredContent;
  assert.equal(pending.state, "pending");
  assert.match(pending.approvalUrl, /^https:\/\/login\.example\.test\/approve\/plan\//);
  const status = await f.call("nathan_plan_status", { planId: pending.planId });
  assert.equal(status.body.result.structuredContent.state, "pending");
  assert.doesNotMatch(JSON.stringify(status.body), /approvalUrl|\/approve\/plan\/|nat_[\w-]{43}/);
  assert.equal(f.db.prepare("SELECT enabled FROM nathan_applications").get().enabled, 0);
  assert.equal((await f.call("nathan_plan_resume", { planId: pending.planId, deliveryId: "forged" })).body.error.code, -32602);
  assert.equal((await f.call("nathan_plan_resume", { planId: pending.planId })).body.result.isError, true);
  const invalid = structuredClone(plan);
  invalid.steps[0].arguments.confirm = "wrong";
  assert.equal((await f.call("nathan_plan_submit", invalid)).body.result.isError, true);
  assert.equal((await f.call("nathan_plan_submit", { ...plan, agentId: f.agentId })).body.error.code, -32602);
  f.env.NATHAN_MCP_WRITE_ENABLED = "false";
  assert.equal((await f.call("nathan_plan_submit", plan)).body.error.code, -32602);
  assert.equal((await f.rpc("tools/list")).body.result.tools.length, 2);
  f.run("INSERT INTO nathan_agents(id,name,host,jkt,public_jwk,state,owner_user_id,decided_by,decided_at) VALUES (?,?,?,?,?,'active','other','other',unixepoch())",
    "agt_" + uuid(), "other", "test", "a".repeat(43), "{}");
  f.run("UPDATE nathan_agent_plans SET agent_id=(SELECT id FROM nathan_agents WHERE name='other')");
  assert.equal((await f.call("nathan_plan_status", { planId: pending.planId })).body.result.isError, true);
});

test("MCP rejects missing or replayed DPoP, browser calls, suspended agents and disabled deployments", async t => {
  const f = await fixture(t);
  const request = headers => f.rpc("tools/list", {}, { headers });
  const DPoP = await f.proof();
  assert.equal((await request({ DPoP })).status, 200);
  assert.equal((await request({ DPoP })).status, 401);
  assert.equal((await request({ DPoP: "" })).status, 401);
  assert.equal((await request({ DPoP: await f.proof(origin + "/mcp") })).status, 401);
  assert.equal((await request({ Origin: origin })).status, 403);
  f.env.NATHAN_AGENTS_ENABLED = "false";
  assert.equal((await request({})).status, 401);
  f.env.NATHAN_AGENTS_ENABLED = "true";
  f.run("UPDATE nathan_agents SET state='suspended' WHERE id=?", f.agentId);
  assert.equal((await request({})).status, 401);
});

test("the optional cutover retires the first-party flow and bearer admin writes only", async t => {
  const f = await fixture(t);
  const pair = await generateKeyPair("ES256");
  const keys = [{ ...await exportJWK(pair.publicKey), alg: "ES256", kid: "test", use: "sig" }];
  const auth = { api: { getJwks: async () => ({ keys }) } };
  f.run("INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES ('s','t','owner',unixepoch()+3600,0,0)");
  f.run("INSERT INTO oauthClient(id,clientId,name,redirectUris,disabled) VALUES ('id','client','OAuth','[]',0)");

  const jwt = await new SignJWT({ sub: "owner", client_id: "client", sid: "s", scope: "nathan:read nathan:admin" })
    .setProtectedHeader({ alg: "ES256", kid: "test" }).setIssuer(origin + "/api/auth").setAudience(resource).setExpirationTime(now() + 300).sign(pair.privateKey);

  const options = { auth, headers: { Authorization: "Bearer " + jwt, DPoP: "" } };
  const names = async () => (await f.rpc("tools/list", {}, options)).body.result.tools.map(tool => tool.name);
  assert.ok((await names()).includes("nathan_app_set_enabled"));
  assert.ok(!(await names()).includes("nathan_plan_submit"));
  f.env.NATHAN_MCP_REQUIRE_AGENT_PLANS = "true";
  assert.equal(firstPartyMcpClientEnabled(f.env), false);
  assert.ok(!(await names()).includes("nathan_app_set_enabled"));
  assert.ok((await names()).includes("nathan_users_list"));
  const refused = await f.call("nathan_app_set_enabled", plan.steps[0].arguments, options);
  assert.ok(refused.body.error);
  assert.equal(f.db.prepare("SELECT enabled FROM nathan_applications").get().enabled, 0);
  assert.equal((await f.call("nathan_plan_submit", plan)).body.result.structuredContent.state, "pending");
});

test("an enrollment generation change while issuing a token or writing a plan invalidates the in-flight request", async t => {
  const f = await fixture(t);
  const batch = f.env.DB.batch.bind(f.env.DB);
  f.env.DB.batch = async statements => {
    if (statements.some(s => /INSERT INTO nathan_agent_(tokens|plans)/.test(s.sql))) {
      f.run("UPDATE nathan_agents SET state='suspended',suspended_by='owner',suspended_at=unixepoch() WHERE id=?", f.agentId);
      f.run("UPDATE nathan_agents SET state='active' WHERE id=?", f.agentId);
    }

    return batch(statements);
  };

  const submission = await f.call("nathan_plan_submit", plan);
  assert.equal(submission.body.result?.isError, true);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM nathan_agent_plans").get().n, 0);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM nathan_agent_approvals").get().n, 0);
  assert.equal((await f.issue(resource)).status, 401);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM nathan_agent_tokens").get().n, 0);
});
