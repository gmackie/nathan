/**
 * Agent principals and phone-approved plans (src/auth/agents/, docs/agents.md). Runs the real
 * handlers against every migration on node:sqlite, with a stand-in for Better Auth's session lookup.
 *
 * The load-bearing properties: an agent's own credentials never change anything; only an
 * administrator's fresh, unused passkey verification on their own session approves an enrollment
 * or a plan; one verification decides one approval; a plan runs only while every step's target
 * still matches what the approver saw; suspending an agent cuts it off at once.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { CompactSign, exportJWK, generateKeyPair, calculateJwkThumbprint } from "jose";
import { softwarePasskey } from "./runtime/passkey-authenticator.mjs";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { handleAgentApi } = await import("../src/auth/agents/api.ts");
const { handleAgentApproval } = await import("../src/auth/agents/approve.ts");
const { handleAgentsPage } = await import("../src/auth/agents/manage.ts");
const { planSteps } = await import("../src/auth/agents/plan-steps.ts");
const { handleMcp, checkToolInput } = await import("../src/auth/mcp.ts");

const ORIGIN = "https://id.example.test";
const ADMIN = "u-admin", ADMIN_EMAIL = "admin@example.test";
const OTHER = "u-other", OTHER_EMAIL = "other@example.test";
const GRAHAM = "u-graham", GRAHAM_EMAIL = "graham@example.test";
const now = () => Math.floor(Date.now() / 1000);
const jti = () => crypto.randomUUID().replaceAll("-", "");

function setup(flags = {}) {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);

  const devices = new Map();

  const admin = (id, email, session) => {
    const device = softwarePasskey();
    devices.set(session, { device, id });
    run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,\'admin\')', id, id, email);
    run("INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled) VALUES (?,?,?,1)", id, email, "test");
    run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (?,?,?,?,0,\'singleDevice\',0)', "pk-" + id, device.publicKey, id, device.credentialId);
    run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (?,?,?,unixepoch()+3600,unixepoch(),unixepoch())', session, "token-" + session, id);
  };

  admin(ADMIN, ADMIN_EMAIL, "s-admin");
  admin(OTHER, OTHER_EMAIL, "s-other");
  run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,0,0)', GRAHAM, "Graham", GRAHAM_EMAIL);
  run("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('commons','commons.example.test','[]',0)");
  run("INSERT INTO nathan_rbac_roles(app_id,\"key\",description,source) VALUES ('commons','owner','Owner','code')");

  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN, BETTER_AUTH_SECRET: "test-secret-test-secret-test-secret",
    NATHAN_AGENTS_ENABLED: "true", NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_SECURITY_PROFILE: "standard", ...flags };

  // Better Auth's getSession: the cookie names the session.
  const auth = { api: { getSession: async ({ headers }) => {
    const sid = /nathan-session=([\w-]+)/.exec(headers.get("Cookie") ?? "")?.[1];
    const row = sid && db.prepare('SELECT s.id, u.id AS uid, u.email, u.role FROM "session" s JOIN "user" u ON u.id=s.userId WHERE s.id=?').get(sid);

    return row ? { session: { id: row.id }, user: { id: row.uid, email: row.email, emailVerified: true, role: row.role } } : null;
  } } };

  /** A passkey verification on `session`, `ago` seconds in the past. */
  const passkey = (session, user, ago = 0) => run(
    "INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) VALUES (?,?,'passkey',unixepoch()-?) " +
    "ON CONFLICT(session_id) DO UPDATE SET verified_at=excluded.verified_at,method='passkey'", session, user, ago);

  const one = (sql, ...params) => db.prepare(sql).get(...params);

  const signed = (html, session, choice = "approve", origin = ORIGIN) => {
    const { id, device } = devices.get(session);
    const challenge = new RegExp('data-' + choice + '="([^"]+)"').exec(html)?.[1];

    assert.ok(challenge, "approval page supplies a challenge for " + choice);

    return { csrf: csrfOf(html), decision: choice, issued: /name="issued" value="([^"]+)"/.exec(html)[1],
      assertion: JSON.stringify(device.assert(challenge, origin, new URL(ORIGIN).hostname, id)) };
  };

  return { db, env, auth, run, one, passkey, signed, devices };
}

async function agentKey() {
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const jwk = await exportJWK(publicKey);

  return { jwk, privateKey, jkt: await calculateJwkThumbprint(jwk) };
}

const sign = (key, header, payload) => new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
  .setProtectedHeader({ alg: "ES256", ...header }).sign(key.privateKey);

function api(env, path, { method = "POST", body, headers = {} } = {}) {
  const all = new Headers(headers);

  if (body) all.set("Content-Type", "application/json");

  return handleAgentApi(new Request(ORIGIN + path, { method, headers: all, body: body ? JSON.stringify(body) : undefined }), env);
}

async function enroll(env, key, { name = "commons-thread", host = "gmacko-mini", aud = ORIGIN + "/agents/enroll", iat = now(), id = jti(), jwk = key.jwk } = {}) {
  const proof = await sign(key, { typ: "nathan-agent-enroll+jwt", jwk }, { aud, iat, jti: id, name, host });

  return api(env, "/agents/enroll", { body: { proof } });
}

async function accessToken(env, key, agentId) {
  const assertion = await sign(key, { typ: "nathan-agent-token+jwt" },
    { iss: agentId, sub: agentId, aud: ORIGIN + "/agents/token", iat: now(), exp: now() + 30, jti: jti() });

  return api(env, "/agents/token", { body: { assertion } });
}

async function dpopCall(env, key, token, path, { method = "GET", body, htu = ORIGIN + path, proofKey = key } = {}) {
  const ath = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))).toString("base64url");
  const proof = await sign(proofKey, { typ: "dpop+jwt", jwk: proofKey.jwk }, { htm: method, htu, iat: now(), jti: jti(), ath });

  return api(env, path, { method, body, headers: { Authorization: "DPoP " + token, DPoP: proof } });
}

const page = (env, auth, path, { session, method = "GET", form, origin = ORIGIN } = {}) => {
  const headers = new Headers(session ? { Cookie: "nathan-session=" + session } : {});

  if (method === "POST") { headers.set("Origin", origin); headers.set("Content-Type", "application/x-www-form-urlencoded"); }

  const request = new Request(ORIGIN + path, { method, headers, body: form ? new URLSearchParams(form).toString() : undefined });

  return new URL(request.url).pathname === "/agents" ? handleAgentsPage(request, env, auth) : handleAgentApproval(request, env, auth);
};

const csrfOf = html => /name="csrf" value="([^"]+)"/.exec(html)?.[1];
const pathOf = url => new URL(url).pathname;

/** Enrolls and approves an agent owned by ADMIN; returns its key, id and a fresh token. */
async function activeAgent(t) {
  const key = await agentKey();
  const enrolled = await (await enroll(t.env, key)).json();
  t.passkey("s-admin", ADMIN);
  const shown = await page(t.env, t.auth, pathOf(enrolled.approvalUrl), { session: "s-admin" });
  const details = await shown.text();
  await page(t.env, t.auth, pathOf(enrolled.approvalUrl), { session: "s-admin", method: "POST", form: t.signed(details, "s-admin") });
  const token = (await (await accessToken(t.env, key, enrolled.agentId)).json()).access_token;

  return { key, agentId: enrolled.agentId, token };
}

const COMMONS_PLAN = {
  summary: "Give Graham owner on commons and turn the app on",
  steps: [
    { tool: "nathan_role_grant", arguments: { app: "commons", role: "owner", principalType: "user", email: GRAHAM_EMAIL, confirm: "CONFIRM GRANT commons/owner " + GRAHAM_EMAIL } },
    { tool: "nathan_app_set_enabled", arguments: { id: "commons", enabled: true, confirm: "CONFIRM ENABLE commons" } }
  ]
};

test("the agent API is off unless enabled, and refuses browsers", async () => {
  const t = setup({ NATHAN_AGENTS_ENABLED: undefined });
  assert.equal((await enroll(t.env, await agentKey())).status, 404);
  const on = setup();
  const res = await handleAgentApi(new Request(ORIGIN + "/agents/enroll", { method: "POST", headers: { Origin: "https://evil.example", "Content-Type": "application/json" }, body: "{}" }), on.env);
  assert.equal(res.status, 403);
});

test("enrollment creates a pending agent that grants nothing, with a one-time approval link", async () => {
  const t = setup();
  const key = await agentKey();
  const res = await enroll(t.env, key);
  assert.equal(res.status, 202);
  const out = await res.json();
  assert.equal(out.state, "pending");
  assert.equal(out.keyThumbprint, key.jkt);
  assert.match(out.approvalUrl, /^https:\/\/id\.example\.test\/approve\/agent\/[A-Za-z0-9_-]{43}$/);
  assert.equal(t.one("SELECT state, owner_user_id FROM nathan_agents WHERE id=?", out.agentId).owner_user_id, null);
  // The token is stored only as its SHA-256.
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_approvals WHERE token_digest=?", out.approvalUrl.split("/").pop()).n, 0);
  // A pending agent gets no token.
  assert.equal((await accessToken(t.env, key, out.agentId)).status, 401);
  // Asking again replaces the link.
  const again = await (await enroll(t.env, key)).json();
  assert.equal(again.agentId, out.agentId);
  assert.notEqual(again.approvalUrl, out.approvalUrl);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_approvals WHERE agent_id=?", out.agentId).n, 1);
});

test("enrollment proofs must be fresh, single-use, public-key-only and for this issuer", async () => {
  const t = setup();
  const key = await agentKey();
  assert.equal((await enroll(t.env, key, { aud: "https://other.example/agents/enroll" })).status, 400);
  assert.equal((await enroll(t.env, key, { iat: now() - 600 })).status, 400);
  const id = jti();
  assert.equal((await enroll(t.env, key, { id })).status, 202);
  const replay = await enroll(t.env, key, { id });
  assert.equal(replay.status, 400);
  assert.match((await replay.json()).error, /already used/);
  const priv = await exportJWK((await generateKeyPair("ES256", { extractable: true })).privateKey);
  const leaked = await enroll(t.env, key, { jwk: priv });
  assert.equal(leaked.status, 400);
  assert.match((await leaked.json()).error, /private key/);
  // A proof signed by another key than the one in its header.
  const other = await agentKey();
  assert.equal((await enroll(t.env, key, { jwk: other.jwk })).status, 400);
});

test("only a fresh, unused passkey on an administrator's own session approves an enrollment", async () => {
  const t = setup();
  const key = await agentKey();
  const { approvalUrl, agentId } = await (await enroll(t.env, key)).json();
  const path = pathOf(approvalUrl);

  // No session: the step-up page, which shows nothing about the request.
  let res = await page(t.env, t.auth, path);
  assert.equal(res.status, 401);
  assert.doesNotMatch(await res.text(), /commons-thread|gmacko-mini/);
  // A stale administrator session may not view details.
  t.passkey("s-admin", ADMIN, 1200);
  res = await page(t.env, t.auth, path, { session: "s-admin" });
  assert.equal(res.status, 401);
  t.passkey("s-admin", ADMIN);
  res = await page(t.env, t.auth, path, { session: "s-admin" });
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /commons-thread/);
  assert.match(html, new RegExp(key.jkt.slice(0, 4)));
  const csrf = csrfOf(html);

  // Cross-site posts and a wrong CSRF token change nothing.
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form: { csrf, decision: "approve" }, origin: "https://evil.example" })).status, 403);
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form: { csrf: "x", decision: "approve" } })).status, 403);
  assert.equal(t.one("SELECT state FROM nathan_agents WHERE id=?", agentId).state, "pending");

  // A recent sign-in is not consent. Require a separate signed decision.
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form: { csrf, decision: "approve" } })).status, 403);
  const signed = t.signed(html, "s-admin");
  const decide = form => page(t.env, t.auth, path, { session: "s-admin", method: "POST", form });
  assert.equal((await decide({ ...signed, decision: "deny" })).status, 403);
  assert.equal((await decide(t.signed(html, "s-other"))).status, 403);
  assert.equal((await decide(t.signed(html, "s-admin", "approve", "https://other.example.test"))).status, 403);
  assert.equal((await decide({ ...signed, issued: "1" })).status, 403);
  assert.equal(t.one("SELECT state FROM nathan_agents WHERE id=?", agentId).state, "pending");
  const decisions = await Promise.all([decide(signed), decide(signed)]);
  assert.deepEqual(decisions.map(r => r.status).sort(), [200, 410]);
  res = decisions.find(r => r.status === 200);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions").n, 1);
  assert.equal(res.status, 200);
  const agent = t.one("SELECT state, owner_user_id, decided_by FROM nathan_agents WHERE id=?", agentId);
  assert.deepEqual({ ...agent }, { state: "active", owner_user_id: ADMIN, decided_by: ADMIN });
  assert.ok(t.one("SELECT 1 AS ok FROM nathan_security_audit WHERE action='agent_enroll' AND outcome='approved'"));
  // The link is spent.
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin" })).status, 410);

  // The session can view another request. The signed decision cannot be reused.
  const second = await (await enroll(t.env, await agentKey(), { name: "second" })).json();
  t.run("UPDATE nathan_agent_approvals SET created_at=created_at-5 WHERE agent_id=?", second.agentId);
  res = await page(t.env, t.auth, pathOf(second.approvalUrl), { session: "s-admin" });
  assert.equal(res.status, 200);
  const secondForm = t.signed(await res.text(), "s-admin");
  assert.equal((await page(t.env, t.auth, pathOf(second.approvalUrl), { session: "s-admin", method: "POST",
    form: { ...secondForm, assertion: signed.assertion } })).status, 403);
});

test("a non-administrator cannot approve", async () => {
  const t = setup();
  t.run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (?,?,?,unixepoch()+3600,unixepoch(),unixepoch())', "s-graham", "tg", GRAHAM);
  const { approvalUrl } = await (await enroll(t.env, await agentKey())).json();
  t.passkey("s-graham", GRAHAM);
  assert.equal((await page(t.env, t.auth, pathOf(approvalUrl), { session: "s-graham" })).status, 403);
});

test("tokens need the enrolled key, and every call needs a DPoP proof for that exact request", async () => {
  const t = setup();
  const { key, agentId, token } = await activeAgent(t);
  assert.match(token, /^nat_/);
  // Another key cannot get a token for this agent.
  const stranger = await agentKey();
  assert.equal((await accessToken(t.env, stranger, agentId)).status, 401);

  assert.equal((await dpopCall(t.env, key, token, "/agents/me")).status, 200);
  assert.equal((await api(t.env, "/agents/me", { method: "GET", headers: { Authorization: "DPoP " + token } })).status, 401);
  assert.equal((await dpopCall(t.env, key, token, "/agents/me", { htu: ORIGIN + "/agents/plans" })).status, 401);
  assert.equal((await dpopCall(t.env, key, token, "/agents/me", { proofKey: stranger })).status, 401);
  const me = await (await dpopCall(t.env, key, token, "/agents/me")).json();
  assert.equal(me.owner, ADMIN_EMAIL);

  // The owner losing administrator rights cuts the agent off.
  t.run("UPDATE nathan_admin_grants SET enabled=0 WHERE user_id=?", ADMIN);
  assert.equal((await dpopCall(t.env, key, token, "/agents/me")).status, 403);
  assert.equal((await accessToken(t.env, key, agentId)).status, 403);
});

test("plans accept only listed tools with exact confirm strings and distinct targets", async () => {
  const t = setup();
  const check = (tool, args) => checkToolInput(t.env, tool, args);
  await assert.rejects(planSteps(t.env, [{ tool: "nathan_client_rotate_secret", arguments: { clientId: "c", confirm: "CONFIRM ROTATE c" } }], check), /cannot be used in a plan/);
  await assert.rejects(planSteps(t.env, [{ tool: "nathan_app_set_enabled", arguments: { id: "commons", enabled: true, confirm: "CONFIRM DISABLE commons" } }], check), /confirm string/);
  await assert.rejects(planSteps(t.env, [{ tool: "nathan_app_set_enabled", arguments: { id: "commons", enabled: true, confirm: "CONFIRM ENABLE commons", extra: 1 } }], check), /schema/);
  await assert.rejects(planSteps(t.env, [COMMONS_PLAN.steps[1], { tool: "nathan_app_set_enabled", arguments: { id: "commons", enabled: false, confirm: "CONFIRM DISABLE commons" } }], check), /already changes/);
  await assert.rejects(planSteps(t.env, [{ tool: "nathan_client_register", arguments: { app: "t3", stage: "desktop", name: "T3", purpose: "admin-mcp",
    redirectUris: ["http://127.0.0.1/callback"], confirm: "CONFIRM REGISTER ADMIN MCP t3/desktop" } }], check), /Admin MCP clients/);
  await assert.rejects(planSteps(t.env, [], check), /1 to 10 steps/);
  const steps = await planSteps(t.env, COMMONS_PLAN.steps, check);
  assert.deepEqual(steps.map(s => s.tier), ["high", "low"]);
});

test("an approved plan runs in the approver's session and reports each step", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  let res = await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN });
  assert.equal(res.status, 202);
  const plan = await res.json();
  assert.equal(plan.tier, "high");
  assert.match(plan.approvalCode, /^[0-9A-F]{4}-[0-9A-F]{4}$/);
  // Submitting changed nothing.
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);

  const path = pathOf(plan.approvalUrl);
  // A signed-in administrator may inspect the plan. Execution needs a separate assertion.
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin" })).status, 200);
  t.passkey("s-other", OTHER);
  res = await page(t.env, t.auth, path, { session: "s-other" });
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, new RegExp(plan.approvalCode));
  assert.match(html, /Give graham@example\.test the role owner on application commons/);
  res = await page(t.env, t.auth, path, { session: "s-other", method: "POST", form: t.signed(html, "s-other", "approve") });
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Plan approved and run/);

  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 1);
  assert.ok(t.one("SELECT 1 AS ok FROM nathan_rbac_grants WHERE app_id='commons' AND role_key='owner' AND principal_id=?", GRAHAM));
  const status = await (await dpopCall(t.env, key, token, "/agents/plans/" + plan.planId)).json();
  assert.equal(status.state, "completed");
  assert.deepEqual(status.result.map(r => r.outcome), ["succeeded", "succeeded"]);
  assert.equal(t.one("SELECT decided_by FROM nathan_agent_plans WHERE id=?", plan.planId).decided_by, OTHER);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='mcp_write' AND outcome='succeeded_agent_plan' AND actor=?", OTHER).n, 2);
});

test("a plan whose target changed after it was made is void, and nothing runs", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  t.run("UPDATE nathan_applications SET hostname='elsewhere.example.test' WHERE id='commons'");
  t.passkey("s-other", OTHER);
  const res = await page(t.env, t.auth, pathOf(plan.approvalUrl), { session: "s-other" });
  assert.equal(res.status, 409);
  assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", plan.planId).state, "voided");
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_grants").n, 0);
});

test("the first failing step stops the plan; later steps never run", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);

  const body = { summary: "Grant a missing user, then enable", steps: [
    { tool: "nathan_role_grant", arguments: { app: "commons", role: "owner", principalType: "user", email: "nobody@example.test", confirm: "CONFIRM GRANT commons/owner nobody@example.test" } },
    COMMONS_PLAN.steps[1]
  ] };

  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body })).json();
  t.passkey("s-other", OTHER);
  const html = await (await page(t.env, t.auth, pathOf(plan.approvalUrl), { session: "s-other" })).text();
  await page(t.env, t.auth, pathOf(plan.approvalUrl), { session: "s-other", method: "POST", form: t.signed(html, "s-other", "approve") });
  const status = await (await dpopCall(t.env, key, token, "/agents/plans/" + plan.planId)).json();
  assert.equal(status.state, "failed");
  assert.deepEqual(status.result.map(r => r.outcome), ["failed"]);
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
});

test("denying a plan runs nothing; plans need MCP writes enabled", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  t.passkey("s-other", OTHER);
  const html = await (await page(t.env, t.auth, pathOf(plan.approvalUrl), { session: "s-other" })).text();
  await page(t.env, t.auth, pathOf(plan.approvalUrl), { session: "s-other", method: "POST", form: t.signed(html, "s-other", "deny") });
  assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", plan.planId).state, "denied");
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
  t.env.NATHAN_MCP_WRITE_ENABLED = "false";
  assert.equal((await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).status, 403);
});

test("suspending an agent revokes its tokens and voids its pending plans at once", async () => {
  const t = setup();
  const { key, token, agentId } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const list = await page(t.env, t.auth, "/agents", { session: "s-other" });
  assert.equal(list.status, 200);
  const csrf = csrfOf(await list.text());
  const res = await page(t.env, t.auth, "/agents", { session: "s-other", method: "POST", form: { csrf, action: "suspend", agent: agentId } });
  assert.match(await res.text(), /Suspended 1 agent/);
  assert.equal((await dpopCall(t.env, key, token, "/agents/me")).status, 401);
  assert.equal((await accessToken(t.env, key, agentId)).status, 401);
  assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", plan.planId).state, "voided");
  t.passkey("s-other", OTHER);
  assert.equal((await page(t.env, t.auth, pathOf(plan.approvalUrl), { session: "s-other" })).status, 410);
  // Restoring is a new enrollment of the same key, approved with a passkey.
  const again = await (await enroll(t.env, key)).json();
  assert.equal(again.agentId, agentId);
  assert.equal(t.one("SELECT state FROM nathan_agents WHERE id=?", agentId).state, "pending");
});

test("suspending by host label stops every agent on that host; pending strangers are denied", async () => {
  const t = setup();
  const a = await activeAgent(t);
  const stranger = await (await enroll(t.env, await agentKey(), { name: "stranger" })).json();
  const csrf = csrfOf(await (await page(t.env, t.auth, "/agents", { session: "s-other" })).text());
  const res = await page(t.env, t.auth, "/agents", { session: "s-other", method: "POST", form: { csrf, action: "suspend-host", host: "gmacko-mini" } });
  assert.match(await res.text(), /Suspended 2 agents/);
  assert.equal(t.one("SELECT state FROM nathan_agents WHERE id=?", a.agentId).state, "suspended");
  assert.equal(t.one("SELECT state FROM nathan_agents WHERE id=?", stranger.agentId).state, "denied");
});

test("an agent's own credentials cannot reach an approval", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const path = pathOf(plan.approvalUrl);
  const ath = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))).toString("base64url");
  const proof = await sign(key, { typ: "dpop+jwt", jwk: key.jwk }, { htm: "POST", htu: ORIGIN + path, iat: now(), jti: jti(), ath });

  const res = await handleAgentApproval(new Request(ORIGIN + path, { method: "POST",
    headers: { Authorization: "DPoP " + token, DPoP: proof, Origin: ORIGIN, "Content-Type": "application/x-www-form-urlencoded" },
    body: "decision=approve&csrf=x" }), t.env, t.auth);

  assert.equal(res.status, 403);
  assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", plan.planId).state, "pending");
});

test("the agent CLI enrolls, keeps its key private, and submits and waits for a plan", async () => {
  const { mkdtemp, stat, readdir, writeFile } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { enrollAgent, agentStatus, submitPlan, waitForPlan } = await import("../scripts/lib/agent-command.mjs");
  const t = setup();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-agent-"));
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const request = new Request(url, init);

    return new URL(request.url).pathname.startsWith("/agents/") ? handleAgentApi(request, t.env) : handleMcp(request, t.env, t.auth);
  };

  try {
    const enrolled = await enrollAgent({ origin: ORIGIN, name: "commons-thread", host: "gmacko-mini", keyDir });
    assert.equal(enrolled.state, "pending");
    const [file] = await readdir(keyDir);
    assert.equal((await stat(join(keyDir, file))).mode & 0o777, 0o600);
    assert.equal((await stat(keyDir)).mode & 0o777, 0o700);
    assert.doesNotMatch(JSON.stringify(enrolled), /"d"/);

    t.passkey("s-admin", ADMIN);
    const path = pathOf(enrolled.approvalUrl);
    const html = await (await page(t.env, t.auth, path, { session: "s-admin" })).text();
    assert.match(html, new RegExp(enrolled.keyThumbprint.split(" ")[0]));
    await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form: t.signed(html, "s-admin", "approve") });
    assert.equal((await agentStatus({ origin: ORIGIN, keyDir })).owner, ADMIN_EMAIL);

    const planFile = join(keyDir, "plan.json");
    await writeFile(planFile, JSON.stringify(COMMONS_PLAN));
    const submitted = await submitPlan({ origin: ORIGIN, file: planFile, keyDir });
    assert.equal(submitted.state, "pending");
    assert.equal(submitted.steps.length, 2);
    t.passkey("s-other", OTHER);
    const planHtml = await (await page(t.env, t.auth, pathOf(submitted.approvalUrl), { session: "s-other" })).text();
    await page(t.env, t.auth, pathOf(submitted.approvalUrl), { session: "s-other", method: "POST", form: t.signed(planHtml, "s-other", "approve") });
    const done = await waitForPlan({ origin: ORIGIN, plan: submitted.planId, keyDir });
    assert.equal(done.state, "completed");
    await assert.rejects(enrollAgent({ origin: "http://id.example.test", name: "x", host: "y", keyDir }), /https/);
  } finally { globalThis.fetch = realFetch; }
});

test("a changed plan cannot use the signed digest even when the targets are untouched", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const path = pathOf(plan.approvalUrl);
  const form = t.signed(await (await page(t.env, t.auth, path, { session: "s-admin" })).text(), "s-admin");

  t.run("UPDATE nathan_agent_plans SET summary='Rewritten' WHERE id=?", plan.planId);
  const result = await page(t.env, t.auth, path, { method: "POST", session: "s-admin", form });
  assert.equal(result.status, 409);
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_grants").n, 0);
});

test("adding a permission to a pending role grant voids the plan", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const path = pathOf(plan.approvalUrl);
  const form = t.signed(await (await page(t.env, t.auth, path, { session: "s-admin" })).text(), "s-admin");

  t.run("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('commons','new:access')");
  t.run("INSERT INTO nathan_rbac_role_permissions VALUES ('commons','owner','new:access')");
  const response = await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form });
  assert.equal(response.status, 409);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_grants").n, 0);
});

test("the app update is guarded even when the hostname changes after the fingerprint read", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const path = pathOf(plan.approvalUrl);
  const form = t.signed(await (await page(t.env, t.auth, path, { session: "s-admin" })).text(), "s-admin");
  const prepare = t.env.DB.prepare;

  t.env.DB.prepare = sql => {
    if (sql.startsWith("UPDATE nathan_applications SET enabled=")) {
      t.run("UPDATE nathan_applications SET hostname='moved.example.test' WHERE id='commons'");
    }

    return prepare(sql);
  };

  await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form });
  const status = await (await dpopCall(t.env, key, token, "/agents/plans/" + plan.planId)).json();
  assert.equal(status.result[0].outcome, "succeeded");
  assert.notEqual(status.state, "completed");
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
});

test("suspension rolls back when audit fails and does not allow an email session", async () => {
  const t = setup();
  const { key, token, agentId } = await activeAgent(t);

  t.run("CREATE TRIGGER block_audit BEFORE INSERT ON nathan_security_audit WHEN NEW.action='agent_suspend' BEGIN SELECT RAISE(ABORT,'audit failure'); END");
  const { suspendAgents } = await import("../src/auth/agents/manage.ts");
  await assert.rejects(suspendAgents(t.env, ADMIN, { agentId }), /audit failure/);
  assert.equal((await dpopCall(t.env, key, token, "/agents/me")).status, 200);
  t.run("UPDATE session SET expiresAt=0 WHERE id='s-admin'");
  assert.equal((await page(t.env, t.auth, "/agents", { session: "s-admin" })).status, 403);
});

test("the mobile approval service refuses agent tokens, a wrong audience, and the wrong client", async () => {
  const { handleMobile } = await import("../src/auth/agents/mobile.ts");
  const { SignJWT } = await import("jose");
  const t = setup({ NATHAN_GMACKO_REDIRECT_URI: "https://gmacko.example.test/callback" });
  const key = await agentKey();
  t.auth.api.getJwks = async () => ({ keys: [{ ...key.jwk, kid: "test", alg: "ES256" }] });
  const url = ORIGIN + "/agents/mobile";
  const get = authorization => handleMobile(new Request(url, { headers: { Authorization: authorization } }), t.env, t.auth);

  const token = async (aud, clientId) => new SignJWT({ client_id: clientId, principal_kind: "user", scope: "openid nathan:approvals", sid: "s-admin" })
    .setProtectedHeader({ alg: "ES256", kid: "test", typ: "at+jwt" }).setIssuer(ORIGIN + "/api/auth").setAudience(aud)
    .setSubject(ADMIN).setIssuedAt().setExpirationTime("5m").sign(key.privateKey);

  assert.equal((await get("DPoP nat_invalid")).status, 401);
  assert.equal((await get("Bearer " + await token(ORIGIN + "/mcp", "gmacko"))).status, 401);
  assert.equal((await get("Bearer " + await token(url, "nathan-mcp"))).status, 401);
});

test("Stable enrollment binds the approved identity and registry outage immediately denies use", async () => {
  let record;

  const t = setup({ STABLE_SERVICE_TOKEN: "fixture", STABLE: { fetch: async request => {
    assert.equal(request.headers.get("authorization"), "Bearer fixture");
    const command = new URL(request.url).pathname.split("/").pop();
    const input = await request.json();
    assert.equal(input.issuer, ORIGIN);

    if (command === "enroll") record = { ...input, state: "pending", generation: 1 };

    if (command === "activate") {
      assert.equal(input.expectedGeneration, 1);
      assert.match(input.approvalRef, /^[a-f0-9]{64}$/);
      record = { ...input, state: "active", generation: 2 };
    }

    if (command === "suspend") record = { ...record, state: "suspended", generation: 3 };

    return Response.json(record ?? {}, { status: record ? 200 : 404 });
  } } });

  const agent = await activeAgent(t);

  assert.equal(record.state, "active");
  assert.equal((await dpopCall(t.env, agent.key, agent.token, "/agents/me")).status, 200);
  record.generation++;
  assert.notEqual((await dpopCall(t.env, agent.key, agent.token, "/agents/me")).status, 200);
  record.generation--;
  const binding = t.env.STABLE;
  delete t.env.STABLE;
  assert.notEqual((await accessToken(t.env, agent.key, agent.agentId)).status, 200);
  t.env.STABLE = binding;
  const { suspendAgents } = await import("../src/auth/agents/manage.ts");
  await suspendAgents(t.env, ADMIN, { agentId: agent.agentId });
  assert.equal(record.state, "suspended");
});

test("configured OpenApproval cannot silently use a local decision when the service is absent", async () => {
  const t = setup({ NATHAN_PLAN_PROVIDER: "openapproval" });
  const { key, token } = await activeAgent(t);
  const res = await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN });
  assert.equal(res.status, 503);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_plans").n, 0);
});

async function approvalService(options = {}) {
  const keys = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const commands = [];
  let revision = 1;
  let votes = 0;
  let staged;

  const flags = {
    NATHAN_PLAN_PROVIDER: "openapproval", NATHAN_OPEN_APPROVAL_TENANT: "test-tenant",
    NATHAN_PLAN_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", keys.privateKey)).toString("base64"),
    NATHAN_PLAN_APPROVAL: { fetch: async req => {
      const bytes = new Uint8Array(await req.arrayBuffer());
      assert.ok(await crypto.subtle.verify("Ed25519", keys.publicKey, Buffer.from(req.headers.get("X-Nathan-Signature"), "base64url"), bytes));
      const { plan, command, audience, gateRevision, decision, receiptDigest, claimId, registrationDigest, readinessDigest } = JSON.parse(new TextDecoder().decode(bytes));
      assert.equal(audience, "openapproval.nathan-plans");
      assert.equal(req.url, "https://open-approval.internal/v1/nathan/plans/" + command);
      assert.equal(plan.issuer, ORIGIN);
      assert.equal(plan.tenantId, "test-tenant");
      assert.equal(plan.ownerId, ADMIN);
      assert.deepEqual(plan.adminIds, [ADMIN, OTHER]);
      commands.push(command);

      if (gateRevision !== undefined) assert.equal(gateRevision, revision++);

      if (command === "decide") {
        assert.equal(decision.requestDigest, plan.planDigest);
        assert.match(decision.evidenceDigest, /^[0-9a-f]{64}$/);
        assert.equal(decision.userVerified, true);
        options.onVote?.(decision);
        votes++;
      }

      const approved = votes >= (plan.tier === "critical" ? 2 : 1);

      const data = { plan, approvalId: "a1", gateRevision: revision, status: approved ? "approved" : "pending",
        executionState: "none", dispatchAllowed: false };

      if (command === "claim") Object.assign(data, { executionState: "claimed", dispatchAllowed: true, claimId: "c1",
        permitId: "permit1", permitExpiresAt: Date.now() + 25000, ...options.claim });

      if (command === "stage") {
        assert.equal(claimId, "c1");
        staged = { claimId, registrationDigest, executionState: "staged" };
      }

      if (command === "activate") {
        assert.equal(registrationDigest, staged.registrationDigest);
        assert.equal(staged.executionState, "staged");
        staged = { registrationDigest, readinessDigest, executionState: "claimed", claimId: "activation-claim" };
        Object.assign(data, { dispatchAllowed: true, permitId: "activation-permit", permitExpiresAt: Date.now() + 25000 });
      }

      if (staged) Object.assign(data, staged);

      if (command === "observe") {
        assert.equal(claimId, staged?.claimId ?? "c1");

        if (options.observerOffline) throw Error("Observer unavailable");

        if (staged) Object.assign(staged, { executionState: "observed", receiptDigest });
        assert.match(receiptDigest, /^[0-9a-f]{64}$/);
        Object.assign(data, { executionState: "observed", receiptDigest });
      }

      if (command === "void") data.status = "voided";

      return Response.json({ ok: true, data });
    } }
  };

  return { commands, flags };
}

async function review(t, path, session = "s-admin") {
  const html = await (await page(t.env, t.auth, path, { session })).text();

  return page(t.env, t.auth, path, { session, method: "POST", form: t.signed(html, session) });
}

test("OpenApproval requires a fresh matching claim and observes the committed receipts", async () => {
  for (const claim of [{}, { executionState: "observed" }, { dispatchAllowed: false }, { permitExpiresAt: 1 }]) {
    const { commands, flags } = await approvalService({ claim });
    const t = setup(flags);
    const { key, token } = await activeAgent(t);
    const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
    const response = await review(t, pathOf(out.approvalUrl));
    const valid = Object.keys(claim).length === 0;
    assert.equal(response.ok, valid);
    assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, Number(valid));
    assert.equal(commands.includes("observe"), valid);
    assert.deepEqual(commands.slice(0, 4), ["ensure", "status", "decide", "claim"]);
  }
});

test("OpenApproval gets a void on target drift before any decision", async () => {
  const { commands, flags } = await approvalService();
  const t = setup(flags);
  const { key, token } = await activeAgent(t);
  const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  t.run("UPDATE nathan_applications SET hostname='drift.example.test'");
  assert.equal((await page(t.env, t.auth, pathOf(out.approvalUrl), { session: "s-admin" })).status, 409);
  assert.deepEqual(commands, ["ensure", "status", "void"]);
});

test("a privileged role requires two different current passkey votes through OpenApproval", async () => {
  const { commands, flags } = await approvalService();
  const t = setup(flags);
  const { key, token } = await activeAgent(t);
  t.run("UPDATE nathan_rbac_roles SET privileged=1");
  t.passkey("s-other", OTHER);
  const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  assert.equal(out.tier, "critical");
  const path = pathOf(out.approvalUrl);
  assert.equal((await review(t, path)).status, 202);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_grants").n, 0);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions WHERE plan_id=?", out.planId).n, 1);
  assert.equal((await review(t, path, "s-other")).status, 200);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_grants").n, 1);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions WHERE plan_id=?", out.planId).n, 2);
  assert.equal(commands.filter(x => x === "claim").length, 1);
});

async function phoneClient(t, userId, session) {
  const { SignJWT } = await import("jose");
  const { guardMobileAuthorization } = await import("../src/auth/agents/mobile-client.ts");
  const { handleMobile } = await import("../src/auth/agents/mobile.ts");
  const redirect = ORIGIN + "/oidc/callback", url = ORIGIN + "/agents/mobile";
  t.env.NATHAN_GMACKO_REDIRECT_URI = redirect;
  t.run("INSERT INTO oauthResource(id,identifier,name,accessTokenTtl,allowedScopes,disabled,dpopBoundAccessTokensRequired) VALUES ('mobile',?,'gmacko',300,?,0,0)",
    url, JSON.stringify(["openid", "nathan:approvals"]));
  await guardMobileAuthorization(t.env, { client_id: "gmacko", redirect_uri: redirect, response_type: "code", resource: url,
    scope: "openid nathan:approvals", prompt: "consent", code_challenge_method: "S256", code_challenge: "a".repeat(43) });
  const issuer = await agentKey();
  t.auth.api.getJwks = async () => ({ keys: [{ ...issuer.jwk, kid: "mobile", alg: "ES256" }] });

  const bearer = await new SignJWT({ client_id: "gmacko", principal_kind: "user", scope: "openid nathan:approvals", sid: session })
    .setProtectedHeader({ alg: "ES256", kid: "mobile", typ: "at+jwt" }).setIssuer(ORIGIN + "/api/auth").setAudience(url)
    .setSubject(userId).setIssuedAt().setExpirationTime("5m").sign(issuer.privateKey);

  return (suffix = "", input) => handleMobile(new Request(url + suffix, {
    method: input ? "POST" : "GET", headers: { Authorization: "Bearer " + bearer, "Content-Type": "application/json" },
    body: input && JSON.stringify(input)
  }), t.env, t.auth);
}

test("the first critical vote shortens the quorum deadline without changing the signed plan", async context => {
  let vote;
  const { commands, flags } = await approvalService({ onVote: decision => { vote = decision; } });
  const t = setup(flags);
  const { key, token } = await activeAgent(t);
  t.run("UPDATE nathan_rbac_roles SET privileged=1");
  t.passkey("s-other", OTHER);
  const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const path = pathOf(out.approvalUrl);
  assert.equal((await review(t, path)).status, 202);
  const deadline = Math.floor(vote.verifiedAt / 1000) + 180;
  const poll = async () => (await dpopCall(t.env, key, token, "/agents/plans/" + out.planId)).json();
  assert.equal((await poll()).expiresAt, deadline);
  const plan = t.one("SELECT expires_at,approval_snapshot FROM nathan_agent_plans WHERE id=?", out.planId);
  assert.ok(deadline < out.expiresAt);
  assert.equal(plan.expires_at, out.expiresAt);
  assert.equal(JSON.parse(plan.approval_snapshot).expiresAt, out.expiresAt * 1000);

  const mobile = await phoneClient(t, OTHER, "s-other");
  const details = "/requests/" + out.planId;
  assert.equal((await (await mobile()).json()).requests[0].expiresAt, deadline);
  assert.equal((await (await mobile(details)).json()).request.expiresAt, deadline);
  const html = await (await page(t.env, t.auth, path, { session: "s-other" })).text();
  const form = t.signed(html, "s-other");

  // The original fifteen-minute plan and the second reviewer's token remain current.
  context.mock.method(Date, "now", () => deadline * 1000);
  t.db.function("unixepoch", () => deadline);
  assert.deepEqual((await (await mobile()).json()).requests, []);
  assert.equal((await mobile(details)).status, 410);
  assert.equal((await page(t.env, t.auth, path, { session: "s-other", method: "POST", form })).status, 410);
  assert.equal((await poll()).state, "expired");
  assert.deepEqual(commands, ["ensure", "status", "decide"]);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_grants").n, 0);
});

test("Steward covers one ordinary named operation and gets a fresh check at commit", async () => {
  const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const { jwtVerify } = await import("jose");

  for (const revoke of [true, false]) {
    const calls = [];

    const t = setup({
      NATHAN_STEWARD_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64"),
      NATHAN_STEWARD_TENANT: "example",
      STEWARD_GRANTS: { check: async ({ assertion, resource, action }) => {
        const { payload } = await jwtVerify(assertion, publicKey, { issuer: ORIGIN, audience: "steward.grants.v1" });
        assert.equal(resource, "app:commons");
        assert.equal(action, "app.enable");
        assert.equal(payload.resource, resource);
        assert.equal(payload.action, action);
        calls.push(payload.jti);

        if (revoke && calls.length > 1) return { allowed: false };

        return { allowed: true, resource, action, tenantId: "example", principalId: payload.sub, generation: payload.generation,
          issuer: ORIGIN, sessionId: payload.sid, grantId: "grant1", approvalRef: "approval1", validUntil: Date.now() + 20000 };
      } }
    });

    const { key, token } = await activeAgent(t);
    const body = { summary: "Activate commons", steps: [COMMONS_PLAN.steps[1]] };
    const response = await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body });
    const status = await response.json();
    assert.equal(status.state, revoke ? "stopped" : "completed");
    assert.equal(t.one("SELECT enabled FROM nathan_applications").enabled, revoke ? 0 : 1);
    assert.equal(new Set(calls).size, 2);
    assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions WHERE plan_id=?", status.planId).n, 0);
    const uncovered = await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN });
    assert.equal((await uncovered.json()).state, "pending");
    assert.equal(calls.length, 2);
  }
});

test("cutover signs and audits the exact emergency reason, then a different administrator reviews it with a passkey", async () => {
  const t = setup();
  const { approvalUrl, agentId } = await (await enroll(t.env, await agentKey())).json();
  const path = pathOf(approvalUrl);
  const show = (target, session = "s-admin") => page(t.env, t.auth, target, { session });
  const post = (target, form, session = "s-admin") => page(t.env, t.auth, target, { session, method: "POST", form });
  t.passkey("s-admin", ADMIN);
  const old = t.signed(await (await show(path)).text(), "s-admin");
  t.env.NATHAN_MCP_REQUIRE_AGENT_PLANS = "true";
  const reason = "Lost phone <incident 42>";
  const initial = await (await show(path)).text();

  assert.match(initial, /Emergency browser approval/);
  assert.doesNotMatch(initial, /data-choice="approve"/);
  assert.equal((await post(path, { ...old, reason })).status, 403, "an earlier signature did not bind the reason");
  const intent = { csrf: csrfOf(initial), decision: "preview", reason };

  for (const invalid of [" ", "No\nlines", "bad\u202eheading", "x".repeat(301)])
    assert.equal((await post(path, { ...intent, reason: invalid })).status, 400);

  assert.equal((await post(path, { ...intent, csrf: "incorrect" })).status, 403);
  const preview = await (await post(path, intent)).text();
  assert.match(preview, /Lost phone &lt;incident 42&gt;/);
  assert.doesNotMatch(preview, /Lost phone <incident/);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions").n, 0);
  const signature = t.signed(preview, "s-admin");
  assert.equal((await post(path, signature)).status, 400);
  assert.equal((await post(path, { ...signature, reason: "Other reason" })).status, 403);
  assert.equal(t.one("SELECT state FROM nathan_agents WHERE id=?", agentId).state, "pending");
  assert.equal((await post(path, { ...signature, reason })).status, 200);

  const decision = t.one("SELECT * FROM nathan_agent_decisions WHERE agent_id=?", agentId);
  assert.equal(decision.emergency_reason, reason);
  assert.equal(decision.emergency_reviewer, null);
  assert.equal(t.one("SELECT actor FROM nathan_security_audit WHERE action='agent_enroll' AND target LIKE ?", "% emergency=" + decision.challenge).actor, ADMIN);
  const followup = "/agents?review=" + decision.challenge;
  assert.equal((await show(followup)).status, 403, "no self-review");
  assert.match(await (await show("/agents")).text(), /Another administrator must review/);
  assert.equal((await show(followup, "s-other")).status, 401);

  t.env.NATHAN_MCP_REQUIRE_AGENT_PLANS = "false";
  t.passkey("s-other", OTHER);
  const queue = await (await show("/agents", "s-other")).text();
  assert.ok(queue.includes(followup), "a rollback does not erase outstanding reviews");
  const details = await (await show(followup, "s-other")).text();
  assert.match(details, /Lost phone &lt;incident 42&gt;/);
  const reviewProof = t.signed(details, "s-other");
  assert.equal((await post(followup, reviewProof)).status, 403);
  assert.equal((await post(followup, { ...reviewProof, csrf: "wrong" }, "s-other")).status, 403);
  assert.equal((await post(followup, { ...reviewProof, assertion: signature.assertion }, "s-other")).status, 403);

  assert.equal((await post(followup, reviewProof, "s-other")).status, 200);
  assert.equal((await post(followup, reviewProof, "s-other")).status, 410);
  const reviewed = t.one("SELECT * FROM nathan_agent_decisions WHERE agent_id=?", agentId);
  assert.equal(reviewed.emergency_reviewer, OTHER);
  assert.equal(reviewed.emergency_reason, reason);
  assert.equal(reviewed.assertion, decision.assertion);
  assert.ok(reviewed.emergency_reviewed_at && JSON.parse(reviewed.emergency_review_evidence).assertion);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='agent_emergency_review' AND actor=?", OTHER).n, 1);
  assert.doesNotMatch(await (await show("/agents", "s-other")).text(), /Emergency approvals awaiting review/);
});

test("a signed denial at cutover does not require emergency access or create a review", async () => {
  const t = setup({ NATHAN_MCP_REQUIRE_AGENT_PLANS: "true" });
  const { approvalUrl } = await (await enroll(t.env, await agentKey())).json();
  const path = pathOf(approvalUrl);
  t.passkey("s-admin", ADMIN);
  const html = await (await page(t.env, t.auth, path, { session: "s-admin" })).text();
  const denied = t.signed(html, "s-admin", "deny");
  const response = await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form: denied });

  assert.equal(response.status, 200);
  assert.equal(t.one("SELECT state FROM nathan_agents").state, "denied");
  assert.equal(t.one("SELECT emergency_reason FROM nathan_agent_decisions").emergency_reason, null);
});

test("emergency approval still waits for quorum and a follow-up is never a second vote", async () => {
  const { commands, flags } = await approvalService();
  const t = setup(flags);
  const { key, token } = await activeAgent(t);
  t.env.NATHAN_MCP_REQUIRE_AGENT_PLANS = "true";
  t.run("UPDATE nathan_rbac_roles SET privileged=1");
  t.passkey("s-other", OTHER);
  const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const path = pathOf(out.approvalUrl);

  async function vote(session, reason) {
    const csrf = csrfOf(await (await page(t.env, t.auth, path, { session })).text());
    const post = form => page(t.env, t.auth, path, { session, method: "POST", form });
    const preview = await (await post({ csrf, decision: "preview", reason })).text();

    return post({ ...t.signed(preview, session), reason });
  }

  assert.equal((await vote("s-admin", "Phone unavailable")).status, 202);
  const first = t.one("SELECT challenge FROM nathan_agent_decisions WHERE plan_id=?", out.planId);
  assert.equal((await review(t, "/agents?review=" + first.challenge, "s-other")).status, 200);
  assert.equal(commands.filter(c => c === "decide").length, 1);
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
  assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", out.planId).state, "pending");
  assert.equal((await vote("s-other", "Independent emergency check")).status, 200);
  assert.equal(commands.filter(c => c === "decide").length, 2);
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 1);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions WHERE emergency_reason IS NOT NULL").n, 2);
});

test("a passkey binds the initial Steward scope and suspension fences that generation", async () => {
  const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const { jwtVerify } = await import("jose");
  const initialGrant = { kind: "expiring", ttlDays: 3, permissions: [{ resource: "app:commons", action: "app.enable" }] };
  const calls = [];
  const { grantAuthority } = await import("../src/auth/agents/grant-authority.ts");
  const tenantId = "tenant1";
  const audience = "steward.grants.v1";
  let target;

  const verify = async assertion => {
    const { payload } = await jwtVerify(assertion, publicKey, { issuer: ORIGIN, audience: "steward.grants.v1" });
    assert.equal(payload.sub, ADMIN);
    calls.push(payload.operation);

    return payload;
  };

  const t = setup({
    NATHAN_STEWARD_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64"),
    NATHAN_STEWARD_TENANT: "tenant1", STEWARD_GRANTS: { check: async () => ({ allowed: false }) },
    STEWARD_ISSUER: {
      async issue({ assertion, approvalRef }) {
        const { grant, requestDigest, evidence } = await verify(assertion);
        const authority = grantAuthority(t.env);
        const intent = { operation: "issue", approvalRef, audience };
        const record = await authority.approval({ tenantId, approvalRef });
        assert.deepEqual(record.grant, grant);
        assert.equal(record.evidence, evidence);
        assert.equal(record.requestDigest, requestDigest);
        assert.equal(await authority.approval({ tenantId: "other", approvalRef }), null);
        assert.equal(await authority.manager({ tenantId, actorId: OTHER, intent }), null);
        assert.ok((await authority.manager({ tenantId, actorId: ADMIN, intent })).allowed);
        target = { subject: { tenantId, issuer: ORIGIN, principalId: grant.principalId, generation: grant.generation },
          operation: "issue", sessionId: null, approvalRef, permissions: grant.permissions };
        assert.equal((await authority.currentAccess(target)).ownerUserId, ADMIN);
        assert.equal(await authority.currentAccess({ ...target, permissions: [] }), null);
        const decision = t.one("SELECT * FROM nathan_agent_decisions WHERE token_digest=?", approvalRef);

        assert.equal(requestDigest, decision.request_digest);
        assert.deepEqual(JSON.parse(decision.initial_grant), initialGrant);
        assert.equal(grant.generation, 1);
        assert.deepEqual(grant.permissions, initialGrant.permissions);

        return { grantId: grant.grantId, approvalRef, expiresAt: decision.decided_at * 1000 + 3 * 86400000, reviewDueAt: null };
      },
      async suspend({ assertion, generation }) {
        const { principalId } = await verify(assertion);
        const intent = { operation: "suspend", issuer: ORIGIN, audience, principalId, generation };
        assert.ok((await grantAuthority(t.env).manager({ tenantId, actorId: ADMIN, intent })).allowed);
        assert.equal(await grantAuthority(t.env).manager({ tenantId, actorId: OTHER, intent }), null);
      }
    }
  });

  const key = await agentKey();

  const proof = await sign(key, { typ: "nathan-agent-enroll+jwt", jwk: key.jwk },
    { aud: ORIGIN + "/agents/enroll", iat: now(), jti: jti(), name: "worker", host: "lab", initialGrant });

  const out = await (await api(t.env, "/agents/enroll", { body: { proof } })).json();
  t.passkey("s-admin", ADMIN);
  const path = pathOf(out.approvalUrl);
  const html = await (await page(t.env, t.auth, path, { session: "s-admin" })).text();
  assert.match(html, /app:commons/);
  assert.match(html, /app.enable/);
  assert.deepEqual(calls, []);
  const form = t.signed(html, "s-admin");
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form })).status, 200);
  assert.equal(t.one("SELECT outcome FROM nathan_security_audit WHERE action='agent_initial_grant'").outcome, "issued");
  const authority = grantAuthority(t.env);
  assert.equal(await authority.currentAccess(target), null, "no repeated issuance after Steward receipt");
  const token = await (await accessToken(t.env, key, out.agentId)).json();
  const { sha256Hex } = await import("../src/auth/agents/proofs.ts");
  const check = { ...target, operation: "check", sessionId: await sha256Hex(token.access_token) };
  assert.equal((await authority.currentAccess(check)).decision, "allow");
  assert.equal(await authority.currentAccess({ ...check, sessionId: "0".repeat(64) }), null);
  assert.equal(await authority.currentAccess({ ...check, subject: { ...check.subject, generation: 2 } }), null);
  assert.equal(await authority.currentAccess({ ...check, permissions: [{ resource: "app:commons", action: "app.disable" }] }), null);
  t.run("UPDATE nathan_rbac_roles SET privileged=1 WHERE app_id='commons'");
  assert.equal(await authority.currentAccess(check), null);
  t.run("UPDATE nathan_rbac_roles SET privileged=0 WHERE app_id='commons'");
  const { suspendAgents } = await import("../src/auth/agents/manage.ts");
  await suspendAgents(t.env, ADMIN, { agentId: out.agentId });
  assert.deepEqual(calls, ["issue", "suspend"]);
  assert.equal(await authority.currentAccess(check), null);
  assert.equal(await authority.approval({ tenantId, approvalRef: target.approvalRef }), null);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_security_audit WHERE action='agent_grant_suspend'").n, 0);
});

test("email OTP and upstream sessions without local verification cannot manage agents", async () => {
  const t = setup();
  t.run("INSERT INTO nathan_email_otp_sessions(session_id,user_id) VALUES ('s-admin',?)", ADMIN);
  t.run("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES ('s-other',?,'nathan')", OTHER);
  assert.equal((await page(t.env, t.auth, "/agents", { session: "s-admin" })).status, 403);
  assert.equal((await page(t.env, t.auth, "/agents", { session: "s-other" })).status, 403);
});

test("an app owner can sign their own mobile change, with revocation checked again at commit", async () => {
  const { decideFromMobile } = await import("../src/auth/agents/approve.ts");
  const { optionsFor } = await import("../src/auth/agents/decision.ts");

  for (const revoke of [false, true]) {
    const t = setup();
    const { key, token } = await activeAgent(t);
    t.run("UPDATE user SET role='user' WHERE id=?", OTHER);
    t.run("DELETE FROM nathan_admin_grants WHERE user_id=?", OTHER);
    t.run("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('own','commons','owner','user',?,'seed')", OTHER);
    const body = { summary: "Enable commons", steps: [COMMONS_PLAN.steps[1]] };
    const submitted = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body })).json();

    const row = t.one("SELECT o.*,a.id,a.jkt,a.host,a.name,a.state,a.owner_user_id,p.digest FROM nathan_agent_approvals o " +
      "JOIN nathan_agents a ON a.id=o.agent_id JOIN nathan_agent_plans p ON o.plan_id=p.id WHERE p.id=?", submitted.planId);

    t.passkey("s-other", OTHER);

    const who = { native: true, userId: OTHER, email: OTHER_EMAIL, sessionId: "s-other",
      verifiedAt: t.one("SELECT verified_at FROM nathan_admin_assurance WHERE user_id=?", OTHER).verified_at };

    const options = await optionsFor(t.env, who, row.token_digest, row.digest);
    const assertion = t.devices.get("s-other").device.assert(options.approve, ORIGIN, new URL(ORIGIN).hostname, OTHER);
    const form = new URLSearchParams({ decision: "approve", assertion: JSON.stringify(assertion), issued: String(options.issued) });
    const prepare = t.env.DB.prepare;
    t.env.DB.prepare = sql => {
      if (revoke && sql.startsWith("UPDATE nathan_applications SET enabled=")) t.run("DELETE FROM nathan_rbac_grants WHERE id='own'");

      return prepare(sql);
    };

    const request = new Request(ORIGIN + "/agents/mobile/requests/" + row.plan_id, { method: "POST" });
    await decideFromMobile(request, t.env, t.auth, who, row, row, row.token_digest, form);
    assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, revoke ? 0 : 1);
  }
});

// Optional integration exercise. A standalone Nathan checkout never needs Steward installed.
if (process.env.NATHAN_TEST_STEWARD_ROOT) test("Nathan enrolls, executes and suspends against the Steward SQLite ledger", async context => {
  const { pathToFileURL } = await import("node:url");
  const { resolve } = await import("node:path");
  const { DatabaseSync } = await import("node:sqlite");
  const { createNathanBindings } = await import(pathToFileURL(resolve(process.env.NATHAN_TEST_STEWARD_ROOT, "src/nathan-grants.mjs")).href);
  const { grantAuthority } = await import("../src/auth/agents/grant-authority.ts");
  const { suspendAgents } = await import("../src/auth/agents/manage.ts");
  const db = new DatabaseSync(":memory:");
  context.after(() => db.close());
  const sql = { exec: (statement, ...params) => db.prepare(statement).all(...params) };
  const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);

  const t = setup({
    NATHAN_STEWARD_TENANT: "tenant1",
    NATHAN_STEWARD_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64")
  });

  const { issuer, grants } = createNathanBindings({ sql, env: {
    NATHAN_AUTHORITY: grantAuthority(t.env), NATHAN_ISSUER: ORIGIN, NATHAN_STEWARD_TENANT: "tenant1",
    NATHAN_STEWARD_PUBLIC_KEY: Buffer.from(await crypto.subtle.exportKey("raw", publicKey)).toString("base64")
  } });

  t.env.STEWARD_GRANTS = grants;
  t.env.STEWARD_ISSUER = issuer;
  const key = await agentKey();
  const initialGrant = { kind: "expiring", ttlDays: 7, permissions: [{ resource: "app:commons", action: "app.enable" }] };

  const proof = await sign(key, { typ: "nathan-agent-enroll+jwt", jwk: key.jwk },
    { aud: ORIGIN + "/agents/enroll", iat: now(), jti: jti(), name: "worker", host: "lab", initialGrant });

  const out = await (await api(t.env, "/agents/enroll", { body: { proof } })).json();
  t.passkey("s-admin", ADMIN);
  const path = pathOf(out.approvalUrl);
  const html = await (await page(t.env, t.auth, path, { session: "s-admin" })).text();
  const form = t.signed(html, "s-admin");
  assert.equal((await page(t.env, t.auth, path, { session: "s-admin", method: "POST", form })).status, 200);
  const token = (await (await accessToken(t.env, key, out.agentId)).json()).access_token;
  const body = { summary: "Activate commons", steps: [COMMONS_PLAN.steps[1]] };
  const response = await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body });
  assert.equal((await response.json()).state, "completed");
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 1);
  assert.equal(db.prepare("SELECT count(*) AS n FROM steward_assertions").get().n, 3);
  await suspendAgents(t.env, ADMIN, { agentId: out.agentId });
  assert.equal(db.prepare("SELECT principal FROM steward_suspensions").get().principal, out.agentId);
  assert.equal((await accessToken(t.env, key, out.agentId)).status, 401);
});

test("an agent plan retains a committed result and stops before the next step on an audit failure", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const plan = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  t.passkey("s-other", OTHER);
  const path = pathOf(plan.approvalUrl);
  const html = await (await page(t.env, t.auth, path, { session: "s-other" })).text();
  t.run("CREATE TRIGGER block_step_audit BEFORE INSERT ON nathan_security_audit " +
    "WHEN NEW.action='mcp_write' AND NEW.outcome='succeeded_agent_plan' BEGIN SELECT RAISE(ABORT,'audit failure'); END");
  await page(t.env, t.auth, path, { session: "s-other", method: "POST", form: t.signed(html, "s-other", "approve") });
  const status = await (await dpopCall(t.env, key, token, "/agents/plans/" + plan.planId)).json();
  assert.equal(status.state, "failed");
  assert.deepEqual(status.result.map(r => r.outcome), ["succeeded"]);
  assert.ok(status.result[0].result);
  assert.match(status.result[0].reason, /reconcil/i);
  assert.ok(t.one("SELECT 1 FROM nathan_rbac_grants WHERE app_id='commons' AND role_key='owner' AND principal_id=?", GRAHAM));
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
  const entry = t.one("SELECT target,outcome FROM nathan_security_audit WHERE action='mcp_write'");
  assert.equal(entry.outcome, "reconciliation_required");
  assert.ok(entry.target.includes(plan.planId));
});

function registryFixture() {
  let record;
  const commands = [];

  const t = setup({ STABLE_SERVICE_TOKEN: "test", STABLE: { fetch: async request => {
    const command = new URL(request.url).pathname.split("/").pop();
    const input = await request.json();
    commands.push(command);

    if (command === "enroll") record = { ...input, state: "pending", generation: 1 };

    if (command === "activate" || command === "suspend") {
      if (input.expectedGeneration !== record.generation) return new Response(null, { status: 409 });
      record = { ...record, ...input, generation: record.generation + 1, state: command === "activate" ? "active" : "suspended" };

      if (command === "activate" && t.loseActivation) throw Error("lost acknowledgement");
    }

    return Response.json(record ?? {}, { status: record ? 200 : 404 });
  } } });

  t.passkey("s-admin", ADMIN);

  const review = async key => {
    const { approvalUrl, agentId } = await (await enroll(t.env, key)).json();
    const path = pathOf(approvalUrl);
    const html = await (await page(t.env, t.auth, path, { session: "s-admin" })).text();
    const form = t.signed(html, "s-admin");

    return { agentId, post: () => page(t.env, t.auth, path, { session: "s-admin", method: "POST", form }) };
  };

  return Object.assign(t, { review, commands, record: () => record });
}

test("Stable enrollment and restoration never substitute a later registry generation into a signed decision", async () => {
  for (const restore of [false, true]) {
    const t = registryFixture();
    const key = await agentKey();

    if (restore) {
      const first = await t.review(key);
      await first.post();
      const { suspendAgents } = await import("../src/auth/agents/manage.ts");
      await suspendAgents(t.env, ADMIN, { agentId: first.agentId });
    }

    const review = await t.review(key);
    assert.ok(t.record(), "review is bound to an existing registry generation");
    t.record().generation++;
    t.record().state = "suspended";
    assert.ok((await review.post()).status >= 400);
    assert.equal(t.commands.filter(c => c === "activate").length, Number(restore));
    assert.notEqual((await accessToken(t.env, key, review.agentId)).status, 200);
  }
});

test("Stable activation waits for the local decision, evidence and audit to commit", async () => {
  const t = registryFixture();
  const review = await t.review(await agentKey());
  t.run("CREATE TRIGGER fail_decision BEFORE INSERT ON nathan_security_audit WHEN NEW.action='agent_enroll' AND NEW.outcome='approved' BEGIN SELECT RAISE(ABORT,'abort approval'); END");
  await assert.rejects(review.post(), /abort approval/);
  assert.equal(t.commands.includes("activate"), false);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions").n, 0);
  assert.equal(t.one("SELECT state FROM nathan_agents").state, "pending");
  t.run("DROP TRIGGER fail_decision");
  assert.equal((await review.post()).status, 200);
});

test("Stable activation reconciles a lost response against the durable decision and checks its reference on every use", async () => {
  const t = registryFixture();
  const key = await agentKey();
  const review = await t.review(key);
  t.loseActivation = true;
  assert.equal((await review.post()).status, 200);
  assert.equal(t.commands.filter(c => c === "activate").length, 1);
  assert.equal(t.record().approvalRef, t.one("SELECT token_digest FROM nathan_agent_decisions").token_digest);
  assert.equal((await accessToken(t.env, key, review.agentId)).status, 200);
  t.record().approvalRef = "different";
  assert.notEqual((await accessToken(t.env, key, review.agentId)).status, 200);
});

test("expired enrollment links free capacity and keep the original restoration owner and suspension", async () => {
  const t = setup();
  const { key, agentId } = await activeAgent(t);
  const { suspendAgents } = await import("../src/auth/agents/manage.ts");
  await suspendAgents(t.env, ADMIN, { agentId });
  await enroll(t.env, key);
  t.run("UPDATE nathan_agent_approvals SET expires_at=unixepoch()-1");

  for (let i = 0; i < 49; i++) {
    const id = "agt_" + jti();
    t.run("INSERT INTO nathan_agents(id,name,host,jkt,public_jwk,state) VALUES (?,'name','host',?,'{}','pending')", id, String(i).padStart(43, "0"));
    t.run("INSERT INTO nathan_agent_approvals(token_digest,kind,agent_id,created_at,expires_at) VALUES (?,'enroll',?,unixepoch()-610,unixepoch()-10)", String(i).padStart(64, "0"), id);
  }

  assert.equal((await enroll(t.env, await agentKey())).status, 202);
  const prior = t.one("SELECT state,owner_user_id,suspended_by FROM nathan_agents WHERE id=?", agentId);
  assert.equal(prior.state, "suspended");
  assert.equal(prior.owner_user_id, ADMIN);
  assert.equal(prior.suspended_by, ADMIN);
  assert.equal(t.one("SELECT count(*) AS n FROM nathan_agents WHERE state='pending'").n, 1);
});

test("Stable closes access on ambiguous activation, then reconciles only the interrupted decision before restoration", async () => {
  const t = registryFixture();
  const key = await agentKey();
  const first = await t.review(key);
  const service = t.env.STABLE.fetch;
  let offline = false;
  t.env.STABLE.fetch = async request => {
    if (offline) throw Error("registry outage");
    const response = await service(request);

    if (request.url.endsWith("/activate")) {
      offline = true;
      throw Error("lost acknowledgement");
    }

    return response;
  };

  assert.equal((await first.post()).status, 503);
  assert.equal(t.one("SELECT state FROM nathan_agents").state, "suspended");
  assert.equal(t.one("SELECT outcome FROM nathan_security_audit WHERE action='agent_registry_suspend'").outcome, "reconciliation_required");
  t.env.STABLE.fetch = service;
  assert.equal(t.record().state, "active");
  assert.notEqual((await accessToken(t.env, key, first.agentId)).status, 200);
  const next = await t.review(key);
  assert.equal(t.record().state, "suspended");
  assert.equal(t.record().generation, 3);
  assert.equal((await next.post()).status, 200);
  assert.equal(t.record().generation, 4);
  assert.equal((await accessToken(t.env, key, next.agentId)).status, 200);
});

test("a suspension racing a Stable restoration reconciles the late acknowledgement", async () => {
  const t = registryFixture();
  const key = await agentKey();
  const first = await t.review(key);
  assert.equal((await first.post()).status, 200);
  const { suspendAgents } = await import("../src/auth/agents/manage.ts");
  await suspendAgents(t.env, ADMIN, { agentId: first.agentId });
  const next = await t.review(key);
  const service = t.env.STABLE.fetch;
  t.env.STABLE.fetch = async request => {
    if (request.url.endsWith("/activate")) await suspendAgents(t.env, ADMIN, { agentId: next.agentId });

    return service(request);
  };

  assert.equal((await next.post()).status, 503);
  assert.equal(t.record().state, "suspended");
  assert.equal(t.record().generation, 5);
  assert.equal(t.one("SELECT state FROM nathan_agents").state, "suspended");
  assert.notEqual((await accessToken(t.env, key, next.agentId)).status, 200);
});

test("a committed receipt wins over a lost acknowledgement when the executor stops", async () => {
  const t = setup();
  const { key, token } = await activeAgent(t);
  const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
  const batch = t.env.DB.batch.bind(t.env.DB);
  const committed = { index: 0, outcome: "succeeded", result: { handoff: { id: "sealed-reference" } } };
  let lost = false;
  t.env.DB.batch = async statements => {
    if (lost || !statements.some(s => s.sql.includes("INSERT") && s.sql.includes("INTO nathan_rbac_grants"))) return batch(statements);
    lost = true;
    await batch([...statements, t.env.DB.prepare("UPDATE nathan_agent_plans SET result=? WHERE id=?").bind(JSON.stringify([committed]), out.planId)]);

    throw Error("lost commit acknowledgement");
  };

  await review(t, pathOf(out.approvalUrl));
  assert.ok(lost);
  const row = t.one("SELECT state,result FROM nathan_agent_plans WHERE id=?", out.planId);
  assert.equal(row.state, "failed");
  assert.deepEqual(JSON.parse(row.result)[0].result, committed.result);
  assert.equal(JSON.parse(row.result)[0].outcome, "succeeded");
  assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
});

test("a final plan audit outage cannot strand a claimed OpenApproval permit", async () => {
  for (const fail of [false, true]) {
    const { commands, flags } = await approvalService();
    const t = setup(flags);
    const { key, token } = await activeAgent(t);
    const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body: COMMONS_PLAN })).json();
    t.run("CREATE TRIGGER reject_finish BEFORE INSERT ON nathan_security_audit " +
      "WHEN NEW.action='agent_plan' AND NEW.outcome IN ('completed','failed') BEGIN SELECT RAISE(ABORT,'audit down'); END");

    if (fail) t.run("CREATE TRIGGER reject_enable BEFORE UPDATE OF enabled ON nathan_applications BEGIN SELECT RAISE(ABORT,'change rejected'); END");
    const response = await review(t, pathOf(out.approvalUrl));
    assert.equal(response.status, 503);
    assert.equal(commands.at(-1), fail ? "void" : "observe");
    assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", out.planId).state, fail ? "failed" : "completed");
    assert.ok(t.one("SELECT 1 FROM nathan_security_audit WHERE action='agent_plan' AND outcome='reconciliation_required'"));
  }
});

test("agent app enablement rolls back if either the change feed or the success audit fails", async () => {
  for (const source of ["nathan_rbac_changes", "nathan_security_audit"]) {
    const t = setup();
    const { key, token } = await activeAgent(t);
    const body = { ...COMMONS_PLAN, steps: [COMMONS_PLAN.steps[1]] };
    const out = await (await dpopCall(t.env, key, token, "/agents/plans", { method: "POST", body })).json();
    t.run("CREATE TRIGGER reject_event BEFORE INSERT ON " + source +
      (source === "nathan_security_audit" ? " WHEN NEW.action='application_enable'" : "") +
      " BEGIN SELECT RAISE(ABORT,'event unavailable'); END");
    await review(t, pathOf(out.approvalUrl));
    assert.equal(t.one("SELECT enabled FROM nathan_applications WHERE id='commons'").enabled, 0);
    assert.equal(t.one("SELECT count(*) AS n FROM nathan_rbac_changes WHERE kind='app.enabled'").n, 0);
    assert.equal(t.one("SELECT state FROM nathan_agent_plans WHERE id=?", out.planId).state, "failed");
  }
});

// NATH-93: the passkey authorizes a conditional activation, never a blank client ID.
async function onboardingFixture({ child = false, critical = false, vault = false } = {}) {
  const options = {};
  const { flags, commands } = critical ? await approvalService(options) : {};
  const t = setup(flags);

  t.passkey("s-other", OTHER);

  if (critical) t.run("UPDATE nathan_rbac_roles SET privileged=1");

  if (vault) {
    const sender = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    t.env.NATHAN_LLAVERO_SIGNING_KEY = JSON.stringify(await crypto.subtle.exportKey("jwk", sender.privateKey));
    t.env.NATHAN_LLAVERO_TENANT = "test-tenant";
    let deposited;

    t.env.LLAVERO_HANDOFFS = { fetch: async req => {
      if (req.url.endsWith("/deposit")) {
        deposited = await req.json();

        return Response.json({ receiptId: "rcp_approved" });
      }

      const { sealed, clientId, keyThumbprint } = deposited;
      t.onVaultPickup?.();

      return Response.json({ sealed, clientId, keyThumbprint });
    } };
  }

  const agent = await activeAgent(t);
  const recipient = await agentKey();
  const { kty, crv, x, y } = recipient.jwk;
  const issuer = ORIGIN + "/api/auth";
  const app = "commons", stage = "production";

  const target = {
    app, stage, issuer, destination: "gmackie/commons", releaseDigest: "b".repeat(64),
    ...(child && { childIssuer: "https://id.commons.example.test/api/auth" })
  };

  const redirectUris = [child ? target.childIssuer + "/callback/nathan" : "https://commons.example.test/__nathan/callback"];

  const registration = { app, stage, name: "Commons", clientType: "confidential", redirectUris, scopes: ["openid", "profile", "email"],
    requirePasskeyApproval: true, sealTo: { kty, crv, x, y }, confirm: "CONFIRM REGISTER commons/production" };

  const request = { summary: "Onboard Commons", steps: [
    { tool: "nathan_client_register", arguments: registration },
    ...COMMONS_PLAN.steps,
    { tool: "nathan_client_activate_registered", arguments: {
      ...target, requestId: jti(), confirm: "CONFIRM ACTIVATE REGISTERED commons/production"
    } }
  ] };

  t.env.NATHAN_ONBOARDING_TARGETS = JSON.stringify([{ ...target, ownerId: ADMIN, keyThumbprint: recipient.jkt,
    ...(child && { childOwnerId: ADMIN }) }]);
  t.env.NATHAN_ONBOARDING = { fetch: async req => {
    const input = await req.json();
    assert.equal(input.destination, target.destination);
    assert.equal(input.stage, stage);
    assert.equal(input.issuer, issuer);
    assert.equal(input.childIssuer, target.childIssuer);
    assert.equal(input.keyThumbprint, recipient.jkt);
    assert.equal(input.clientId, "onboard-client");
    assert.match(input.registrationDigest, /^[0-9a-f]{64}$/);

    if (!t.ready) return Response.json({ status: "pending" });

    return Response.json({ ...input, status: "ready", delivered: true, authorized: true, deployed: true,
      healthy: true, observedAt: Date.now(), deliveryId: "delivery-123", deploymentId: "deploy-123", ...t.override });
  } };
  t.auth.$context = Promise.resolve({ secret: t.env.BETTER_AUTH_SECRET, authCookies: { sessionToken: { name: "__Secure-nathan.session_token" } } });
  t.auth.api.adminCreateOAuthClient = async ({ body }) => {
    const id = "onboard-client";
    const secret = "sealed-" + crypto.randomUUID();
    const { hashClientSecret } = await import("../src/mcp/client-registration.mjs");
    t.run("INSERT INTO oauthClient(id,clientId,clientSecret,name,redirectUris,disabled,tokenEndpointAuthMethod,userId,createdAt,metadata,scopes,grantTypes,requirePKCE) VALUES (?,?,?,?,?,0,?,?,0,?,?,?,1)",
      id, id, await hashClientSecret(secret), body.client_name, JSON.stringify(body.redirect_uris), body.token_endpoint_auth_method, ADMIN,
      JSON.stringify(body.metadata), JSON.stringify(body.scope.split(" ")), JSON.stringify(body.grant_types));

    return { client_id: id, client_secret: secret };
  };

  const submit = () => dpopCall(t.env, agent.key, agent.token, "/agents/plans", { method: "POST", body: request });
  const response = await submit();
  const plan = await response.json();
  assert.equal(response.status, 202, JSON.stringify(plan));

  const decide = async () => {
    const path = pathOf(plan.approvalUrl);

    if (critical) assert.equal((await review(t, path, "s-other")).status, 202);
    else assert.equal((await page(t.env, t.auth, path, { session: "s-other" })).status, 403);
    const html = await (await page(t.env,t.auth,path,{session:"s-admin"})).text();
    assert.ok(html.includes(recipient.jkt) && html.includes(target.destination) && html.includes(target.releaseDigest));
    const post = { session: "s-admin", method: "POST", form: t.signed(html, "s-admin") };
    const result = await page(t.env,t.auth,path,post);
    assert.equal(result.status, 200, await result.text());
    assert.equal((await page(t.env,t.auth,path,post)).status, 410);
  };

  const status = async () => (await dpopCall(t.env,agent.key,agent.token,"/agents/plans/"+plan.planId)).json();
  const resume = async () => dpopCall(t.env,agent.key,agent.token,"/agents/plans/"+plan.planId+"/resume",{method:"POST",body:{}});

  const pickup = async () => {
    const { pickupHandoff } = await import("../src/auth/mcp-clients.ts");
    const handoff = (await status()).result[0].result.handoff.id;
    const r = await pickupHandoff(new Request(ORIGIN+"/mcp/handoff",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({handoff})}), t.env);
    assert.equal(r.status, 404);
    const claim = () => dpopCall(t.env, agent.key, agent.token, "/agents/handoff", { method: "POST", body: { handoff } });

    const check = async () => {
      const reply = await dpopCall(t.env, agent.key, agent.token, "/agents/handoff", { method: "POST", body: { handoff, checkOnly: true } });
      assert.deepEqual(await reply.json(), { clientId: "onboard-client", keyThumbprint: recipient.jkt,
        registration: app + "/" + stage, destination: target.destination, ...(child && { childIssuer: target.childIssuer }) });
    };

    await check();
    assert.equal((await claim()).status, 200);
    assert.equal((await claim()).status, 404);
    await check();
  };

  return { t, agent, request, submit, plan, decide, status, resume, pickup, commands, options };
}

test("one review stages a disabled registration, then resumes after operator timeout and agent token replacement", async () => {
  const { t, agent, request, submit, plan, decide, status, resume, pickup } = await onboardingFixture();
  const retry = await (await submit()).json();
  assert.equal(retry.planId,plan.planId);
  assert.equal(retry.approvalUrl,undefined);
  request.summary += " changed";
  assert.equal((await submit()).status,409);
  request.summary = plan.summary;
  await decide();
  assert.equal((await status()).state,"awaiting_readiness");
  assert.equal(t.one("SELECT disabled FROM oauthClient").disabled,1);
  assert.equal(t.one("SELECT enabled FROM nathan_applications").enabled,0);
  assert.throws(() => t.run("UPDATE oauthClient SET disabled=0"));
  assert.throws(() => t.run("UPDATE nathan_applications SET enabled=1"));
  assert.equal((await (await submit()).json()).planId,plan.planId);
  t.run("DELETE FROM session");
  t.run("UPDATE nathan_agent_tokens SET expires_at=0");
  assert.equal((await resume()).status,401);
  agent.token = (await (await accessToken(t.env,agent.key,agent.agentId)).json()).access_token;
  assert.equal((await (await resume()).json()).state,"awaiting_readiness");
  await pickup();
  assert.equal((await (await resume()).json()).state,"awaiting_readiness");
  t.ready=true;
  await Promise.all([resume(),resume()]);
  assert.equal((await status()).state,"completed");
  assert.equal((await (await resume()).json()).state,"completed");
  assert.equal(t.one("SELECT disabled FROM oauthClient").disabled,0);
  assert.equal(t.one("SELECT enabled FROM nathan_applications").enabled,1);
  assert.equal(t.one("SELECT count(*) n FROM nathan_agent_decisions WHERE plan_id=?",plan.planId).n,1);
  assert.equal(t.one("SELECT count(*) n FROM nathan_security_audit WHERE action='oauth_client_enable_approval'").n,1);
});

test("same-owner parent registration is bound to the child issuer and exact destination", async () => {
  const { t,decide,pickup,resume,status } = await onboardingFixture({child:true});
  await decide();
  await pickup();
  t.ready=true;
  assert.equal((await resume()).status,200);
  assert.equal((await status()).state,"completed");
});

test("a staged activation fails closed on revoked authority, drift, expiry or failed release evidence", async () => {
  for (const change of [
    t=>{ t.override={stage:"other"}; }, t=>{ t.override={authorized:false}; }, t=>{ t.override={delivered:false}; },
    t=>{ t.override={healthy:false}; }, t=>{ t.override={clientId:"other-client"}; }, t=>{ t.override={observedAt:0}; },
    t=>t.run("UPDATE oauthClient SET name='changed'"), t=>t.run("DELETE FROM nathan_rbac_grants"),
    t=>t.run("UPDATE nathan_applications SET hostname='other.example.test'"),
    t=>t.run("INSERT INTO nathan_app_admission(app_id,mode,domains,updated_by) VALUES ('commons','open','[]','admin')"),
    t=>t.run("INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order) " +
      "VALUES ('commons','kanbanger','workspaces','instance_admin','[]')"),
    t=>{
      t.run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('other','other.example.test',1)");
      t.run("INSERT INTO nathan_app_claim_profiles(app_id,claim_name,tenants_field,admin_role,tenant_role_order) " +
        "VALUES ('other','kanbanger','workspaces','instance_admin','[]')");
      t.run("INSERT INTO nathan_client_apps(client_id,app_id,kind,bound_by) SELECT clientId,'other','oidc','admin' FROM oauthClient");
    },
    t=>t.run("DELETE FROM passkey"), t=>t.run("UPDATE nathan_agent_plans SET expires_at=0"),
    t=>t.run("UPDATE nathan_agents SET state='suspended',suspended_at=unixepoch(),suspended_by='u-admin'")
  ]) {
    const { t,decide,pickup,resume } = await onboardingFixture();
    await decide();
    await pickup();
    t.ready=true;
    change(t);
    await resume();
    assert.equal(t.one("SELECT disabled FROM oauthClient").disabled,1,String(change));
    assert.equal(t.one("SELECT enabled FROM nathan_applications").enabled,0,String(change));
    assert.notEqual(t.one("SELECT state FROM nathan_agent_plans").state,"completed");
    t.db.close();
  }
});

test("a single authorized release dispatch survives an ambiguous reply and retry", async () => {
  const { t, decide, status, resume, pickup } = await onboardingFixture();
  await decide();
  let dispatches = 0;
  const observer = t.env.NATHAN_ONBOARDING.fetch;
  t.env.NATHAN_ONBOARDING.fetch = async req => {
    if (t.ready) return observer(req);
    const input = await req.json();

    if (req.url.endsWith("/readiness")) return Response.json({
      ...input, status: "deployable", delivered: true, authorized: true, readyToDeploy: true,
      deliveryId: "delivery-123", authorizationId: "release-authorization", observedAt: Date.now()
    });
    assert.equal(req.url, "https://onboarding.internal/v1/deploy");
    assert.equal(req.headers.get("Idempotency-Key"), input.registrationDigest);
    assert.equal(input.authorizationId, "release-authorization");
    assert.equal(input.deliveryId, "delivery-123");
    dispatches++;
    throw Error("response lost");
  };

  await resume();
  assert.equal(dispatches, 0);
  await pickup();
  await Promise.all([resume(), resume()]);
  await resume();
  assert.equal(dispatches, 1);
  assert.equal((await status()).state, "awaiting_readiness");
  t.ready = true;
  await resume();
  assert.equal((await status()).state, "completed");
  assert.equal(dispatches, 1);
});

test("failed delivery, wrong child ownership and stale authorization never dispatch a release", async () => {
  for (const change of ["delivered", "authorized", "readyToDeploy", "childOwnerId", "stale", "receipt"]) {
    const { t, decide, resume, pickup, status } = await onboardingFixture({ child: true });
    await decide();

    if (change !== "receipt") await pickup();
    else t.run("DELETE FROM nathan_mcp_secret_handoffs");
    let writes = 0;
    t.env.NATHAN_ONBOARDING.fetch = async request => {
      if (!request.url.endsWith("/readiness")) writes++;
      const input = await request.json();

      return Response.json({ ...input, status: "deployable", delivered: true, authorized: true, readyToDeploy: true,
        deliveryId: "delivery-123", authorizationId: "release-authorization", observedAt: Date.now(),
        ...(change === "stale" ? { observedAt: 0 } : change === "receipt" ? {} : { [change]: false }) });
    };

    await resume();
    assert.equal(writes, 0, change);
    assert.notEqual((await status()).state, "completed");
    assert.equal(t.one("SELECT disabled FROM oauthClient").disabled, 1);
    t.db.close();
  }
});

test("gmacko shows the whole conditional setup and accepts one native passkey before agent-only resume", async () => {
  const { t, plan, agent, pickup, resume, status } = await onboardingFixture({ child: true });
  const mobile = await phoneClient(t, ADMIN, "s-admin");
  const path = "/requests/" + plan.planId;
  const detail = await (await mobile(path)).json();
  const { request, options, digest } = detail;
  const descriptions = request.steps.map(step => step.description).join(" ");
  const [target] = JSON.parse(t.env.NATHAN_ONBOARDING_TARGETS);

  for (const expected of [target.issuer, target.childIssuer + "/callback/nathan", "owner", "openid profile email",
    "commons/production", target.keyThumbprint, target.destination, target.releaseDigest, "verified delivery"])
    assert.ok(descriptions.includes(expected), expected);

  const assertion = t.devices.get("s-admin").device.assert(options.approve, ORIGIN, options.rpId, ADMIN);
  const input = { decision: "approve", issued: options.issued, digest, assertion };
  const response = await mobile(path, input);
  assert.equal(response.status, 200);
  assert.equal((await mobile(path, input)).status, 410);
  assert.equal(t.one("SELECT channel FROM nathan_agent_decisions WHERE plan_id=?", plan.planId).channel, "native");
  assert.equal((await status()).state, "awaiting_readiness");
  t.run("DELETE FROM session");
  assert.equal((await mobile()).status, 401);
  await pickup();

  const attempt = await dpopCall(t.env, agent.key, agent.token, "/agents/plans/" + plan.planId + "/resume",
    { method: "POST", body: { delivered: true, authorized: true, healthy: true } });

  assert.equal(attempt.status, 400);
  const original = t.env.NATHAN_ONBOARDING.fetch;
  t.env.NATHAN_ONBOARDING.fetch = async () => { throw Error("connection reset"); };

  assert.equal((await resume()).status, 503);
  assert.equal((await status()).state, "awaiting_readiness");
  t.env.NATHAN_ONBOARDING.fetch = original;
  t.ready = true;
  await resume();
  assert.equal((await status()).state, "completed");
  assert.equal(t.one("SELECT count(*) n FROM nathan_agent_decisions WHERE plan_id=?", plan.planId).n, 1);
});

test("every setup commit checks the first administrator even when the owner casts the final vote", async () => {
  for (const table of ["nathan_agent_onboarding", "nathan_rbac_grants"]) {
    const { t, decide } = await onboardingFixture({ critical: true });
    const batch = t.env.DB.batch.bind(t.env.DB);
    let changed = false;

    t.env.DB.batch = async statements => {
      if (statements.some(s => s.sql.startsWith("INSERT INTO " + table + "("))) {
        t.run("DELETE FROM passkey WHERE userId=?", OTHER);
        changed = true;
      }

      return batch(statements);
    };

    await decide();
    assert.ok(changed);
    assert.equal(t.one("SELECT count(*) n FROM nathan_rbac_grants").n, 0);
    assert.equal(t.one("SELECT count(*) n FROM nathan_agent_onboarding").n, table === "nathan_agent_onboarding" ? 0 : 1);
    assert.equal(t.one("SELECT enabled FROM nathan_applications").enabled, 0);
    t.db.close();
  }
});

test("a revoked first voter or removed grant during Llavero pickup prevents returning the sealed envelope", async () => {
  for (const sql of ["DELETE FROM passkey WHERE userId='u-other'", "DELETE FROM nathan_rbac_grants"]) {
    const { t, agent, decide, status } = await onboardingFixture({ critical: true, vault: true });
    await decide();
    const plan = await status();
    assert.equal(plan.state, "awaiting_readiness");
    const handoff = plan.result[0].result.handoff.id;
    let contacted = false;

    t.onVaultPickup = () => {
      contacted = true;
      t.run(sql);
    };

    const response = await dpopCall(t.env, agent.key, agent.token, "/agents/handoff", { method: "POST", body: { handoff } });
    assert.ok(contacted);
    assert.equal(response.status, 404);
    assert.equal((await response.json()).sealed, undefined);
    assert.equal(t.one("SELECT picked_up_at FROM nathan_agent_onboarding").picked_up_at, null);
    t.db.close();
  }
});

test("lost activation observation reconciles the same claim and receipt with no second write or vote", async () => {
  const { t, decide, status, resume, pickup, commands, options } = await onboardingFixture({ critical: true, vault: true });
  await decide();
  await pickup();
  options.observerOffline = true;
  t.ready = true;
  await resume();
  assert.equal(t.one("SELECT observation_pending FROM nathan_agent_plans").observation_pending, 1);
  assert.notEqual((await status()).state, "completed");
  options.observerOffline = false;
  await resume();
  assert.equal((await status()).state, "completed");
  assert.equal(commands.filter(c => c === "observe").length, 2);
  assert.equal(commands.filter(c => c === "decide").length, 2);
  assert.equal(commands.filter(c => c === "activate").length, 1);
  assert.equal(t.one("SELECT count(*) n FROM nathan_security_audit WHERE action='application_enable'").n, 1);
});

test("same-owner child requires parent provider scopes, Basic authentication and matching ownership before review", async () => {
  const { t, request, submit } = await onboardingFixture({ child: true });
  const registration = request.steps[0].arguments;
  request.steps.at(-1).arguments.requestId = jti();
  registration.scopes = ["openid"];
  assert.equal((await submit()).status, 400);
  registration.scopes = ["openid", "email", "profile"];
  registration.tokenEndpointAuthMethod = "client_secret_post";
  assert.equal((await submit()).status, 400);
  registration.tokenEndpointAuthMethod = "client_secret_basic";
  const [pin] = JSON.parse(t.env.NATHAN_ONBOARDING_TARGETS);
  t.env.NATHAN_ONBOARDING_TARGETS = JSON.stringify([{ ...pin, childOwnerId: OTHER }]);
  assert.equal((await submit()).status, 400);
  assert.equal(t.one("SELECT count(*) n FROM nathan_agent_plans").n, 1);
});

test("duplicate passkey rows cannot replace a second voter lost after the setup claim", async () => {
  const { t, decide, commands } = await onboardingFixture({ critical: true });
  const service = t.env.NATHAN_PLAN_APPROVAL;
  t.env.NATHAN_PLAN_APPROVAL = { fetch: async request => {
    const response = await service.fetch(request);

    if (request.url.endsWith("/claim")) {
      t.run("DELETE FROM passkey WHERE userId=?", OTHER);
      t.run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) " +
        "SELECT 'duplicate',publicKey,userId,credentialID,counter,deviceType,backedUp FROM passkey WHERE userId=?", ADMIN);
    }

    return response;
  } };

  await decide();
  assert.ok(commands.includes("claim"));
  assert.equal(t.one("SELECT count(*) n FROM nathan_mcp_client_registrations").n, 0);
  assert.equal(t.one("SELECT count(*) n FROM nathan_rbac_grants").n, 0);
  assert.ok(!commands.includes("stage"));
  t.db.close();
});

test("direct resume expires staged plans with one reconciliation audit and no activation", async () => {
  const { t, decide, pickup, resume, plan } = await onboardingFixture();
  await decide();
  await pickup();
  t.ready = true;
  t.run("UPDATE nathan_agent_plans SET expires_at=0");

  for (let i = 0; i < 2; i++) assert.equal((await (await resume()).json()).state, "expired");
  assert.equal(t.one("SELECT count(*) n FROM nathan_security_audit WHERE target=? AND outcome='reconciliation_required'", plan.planId).n, 1);
  assert.equal(t.one("SELECT disabled FROM oauthClient").disabled, 1);
  assert.equal(t.one("SELECT enabled FROM nathan_applications").enabled, 0);
  t.db.close();
});

function interruptedReadback() {
  return new Response(new ReadableStream({
    start(controller) {
      controller.error(new DOMException("Read timed out", "TimeoutError"));
    }
  }), { status: 200 });
}

test("interrupted readiness bodies allow retry but malformed evidence permanently stops activation", async () => {
  for (const malformed of [false, true]) {
    const { t, decide, pickup, resume, status } = await onboardingFixture();
    await decide();
    await pickup();
    const observer = t.env.NATHAN_ONBOARDING.fetch;
    t.env.NATHAN_ONBOARDING.fetch = async () => malformed ? new Response("{") : interruptedReadback();
    assert.equal((await resume()).status, malformed ? 409 : 503);
    assert.equal((await status()).state, malformed ? "stopped" : "awaiting_readiness");
    assert.equal(t.one("SELECT disabled FROM oauthClient").disabled, 1);
    t.env.NATHAN_ONBOARDING.fetch = observer;
    t.ready = true;
    await resume();
    assert.equal((await status()).state, malformed ? "stopped" : "completed");
    assert.equal(t.one("SELECT count(*) AS n FROM nathan_agent_decisions WHERE plan_id IS NOT NULL").n, 1);
    t.db.close();
  }
});

test("expiry during release readback is reconciled on resume even when the service fails", async () => {
  for (const code of [403, 502, 503, 504, null, "interrupted-body"]) {
    const { t, decide, pickup, resume, plan } = await onboardingFixture({ critical: true });
    await decide();
    await pickup();
    t.env.NATHAN_ONBOARDING = { fetch: async () => {
      t.run("UPDATE nathan_agent_plans SET quorum_expires_at=0,expires_at=0");

      if (code === null) throw Error("request timed out");

      if (code === "interrupted-body") return interruptedReadback();

      return new Response(null, { status: code });
    } };

    const response = await resume();
    assert.equal((await response.json()).state, "expired", String(code));
    assert.equal(t.one("SELECT state FROM nathan_agent_plans").state, "expired");
    assert.equal(t.one("SELECT count(*) n FROM nathan_security_audit WHERE target=? AND outcome='permit_reconciliation_required'", plan.planId).n, 1);
    assert.equal(t.one("SELECT disabled FROM oauthClient").disabled, 1);
    t.db.close();
  }
});
