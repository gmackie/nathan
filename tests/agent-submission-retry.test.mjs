import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { calculateJwkThumbprint, exportJWK, generateKeyPair } from "jose";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { submitPlan, readPlan, planView } = await import("../src/auth/agents/api.ts");
const origin = "https://id.example.test";
const agent = { id: "agt_0123456789abcdef", owner_user_id: "owner", generation: 1, jkt: "z".repeat(43), name: "agent", host: "host" };

async function setup(t) {
  const db = migratedDatabase();
  t.after(() => db.close());
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  const one = (sql, ...args) => db.prepare(sql).get(...args);
  run("INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES ('owner','Owner','admin@example.test',1,0,0,'admin')");
  run("INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled) VALUES ('owner','admin@example.test','test',1)");
  run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('pk','public','owner','cred',0,'singleDevice',0)");
  run("INSERT INTO nathan_agents(id,owner_user_id,name,host,jkt,public_jwk,state,generation) VALUES (?,'owner','agent','host',?,'{}','active',1)", agent.id, agent.jkt);
  run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('commons','commons.example.test',0)");
  const keys = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const { publicKey } = await generateKeyPair("ES256");
  const sealTo = await exportJWK(publicKey);
  const keyThumbprint = await calculateJwkThumbprint(sealTo);
  const target = { app: "commons", stage: "production", issuer: origin + "/api/auth", destination: "gmackie/commons", releaseDigest: "b".repeat(64) };

  const input = { summary: "Onboard Commons", steps: [
    { tool: "nathan_client_register", arguments: { app: "commons", stage: "production", name: "Commons", clientType: "confidential",
      redirectUris: ["https://commons.example.test/__nathan/callback"], scopes: ["openid", "profile", "email"], requirePasskeyApproval: true,
      sealTo, confirm: "CONFIRM REGISTER commons/production" } },
    { tool: "nathan_app_set_enabled", arguments: { id: "commons", enabled: true, confirm: "CONFIRM ENABLE commons" } },
    { tool: "nathan_client_activate_registered", arguments: { ...target, requestId: "0123456789abcdef", confirm: "CONFIRM ACTIVATE REGISTERED commons/production" } }
  ] };

  const attempts = [];
  const now = Date.now;
  let offset = 0;
  t.mock.method(Date, "now", () => now() + offset);
  const advance = seconds => { offset += seconds * 1000; };

  const env = {
    DB: d1(db), NATHAN_ISSUER: origin, NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_SECURITY_PROFILE: "standard",
    NATHAN_AGENTS_ENABLED: "true", NATHAN_PLAN_PROVIDER: "openapproval", NATHAN_OPEN_APPROVAL_TENANT: "test",
    NATHAN_PLAN_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", keys.privateKey)).toString("base64"),
    NATHAN_ONBOARDING_TARGETS: JSON.stringify([{ ...target, ownerId: agent.owner_user_id, keyThumbprint }]),
    NATHAN_ONBOARDING: { fetch: () => assert.fail("submission cannot dispatch a release") },
    NATHAN_PLAN_APPROVAL: { fetch: async request => {
      const { command, plan } = await request.json();
      attempts.push({ command, plan });

      if (attempts.length === 1) throw Error("lost reply after ensure committed");

      return Response.json({ ok: true, data: { plan, approvalId: "gate", gateRevision: 1,
        status: "pending", executionState: "none", dispatchAllowed: false } });
    } }
  };

  const submit = (changes = {}) => submitPlan(env, { ...agent, ...changes }, input);

  return { run, one, submit, input, attempts, advance, env };
}

test("ensure retries retain the original subject and deadline across agent session replacement", async t => {
  const { submit, attempts, advance, one } = await setup(t);
  assert.equal((await submit({ sessionId: "first" })).status, 503);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_plans").n, 0);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_approvals").n, 0);
  advance(75);
  const response = await submit({ sessionId: "next" });
  assert.equal(response.status, 202);
  const result = await response.json();
  assert.equal(attempts.length, 2);
  assert.equal(attempts[0].command, "ensure");
  assert.deepEqual(attempts[1], attempts[0]);
  assert.equal(result.expiresAt * 1000, attempts[0].plan.expiresAt);
  assert.equal(result.planId, attempts[0].plan.requestId);
  assert.equal((await (await submit()).json()).approvalUrl, undefined);
  assert.equal(attempts.length, 2);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_approvals").n, 1);
  assert.equal(one("SELECT count(*) n FROM nathan_security_audit WHERE action='agent_plan' AND outcome='requested'").n, 1);
});

test("a lost ensure response cannot authorize changed inputs, identity, provider, target state or a new deadline", async t => {
  const { submit, attempts, advance, input, env, run } = await setup(t);
  assert.equal((await submit()).status, 503);
  input.summary = "Replacement";
  assert.equal((await submit()).status, 409);
  input.summary = "Onboard Commons";
  assert.equal((await submit({ generation: 2 })).status, 409);
  assert.equal((await submit({ jkt: "x".repeat(43) })).status, 409);
  const provider = { ...env };
  delete env.NATHAN_PLAN_PROVIDER;
  delete env.NATHAN_PLAN_SIGNING_KEY;
  delete env.NATHAN_PLAN_APPROVAL;
  assert.equal((await submit()).status, 409);
  Object.assign(env, provider);
  env.NATHAN_OPEN_APPROVAL_TENANT = "other";
  assert.equal((await submit()).status, 409);
  env.NATHAN_OPEN_APPROVAL_TENANT = "test";
  run("UPDATE nathan_applications SET updated_at=updated_at+1");
  assert.equal((await submit()).status, 409);
  run("UPDATE nathan_applications SET updated_at=updated_at-1");
  advance(901);
  assert.equal((await submit()).status, 409);
  assert.equal(attempts.length, 1);
});

test("expired running submissions preserve partial receipts and audit reconciliation only once", async t => {
  const { submit, env, one, run } = await setup(t);
  await submit();
  const { planId } = await (await submit()).json();
  const partial = [{ index: 0, outcome: "succeeded", result: { clientId: "disabled-client" } }];
  run("UPDATE nathan_agent_plans SET state='running',expires_at=0,result=?", JSON.stringify(partial));
  const read = async () => (await readPlan(env, agent, planId)).json();

  for (let i = 0; i < 2; i++) {
    const result = await read();
    assert.equal(result.state, "expired");
    assert.deepEqual(result.result, partial);
  }

  assert.equal(one("SELECT count(*) n FROM nathan_security_audit WHERE action='agent_plan' AND target=? AND outcome='permit_reconciliation_required'", planId).n, 1);
  run("UPDATE nathan_agent_plans SET state='running',submission_digest=NULL");
  assert.equal((await read()).state, "running");
});

test("completed onboarding remains resumable until the provider observes its activation", () => {
  const row = { id: "pln_0123456789abcdef", steps: "[]", state: "completed", result: "[]", digest: "d".repeat(64) };
  const completed = { ...row, submission_digest: "a".repeat(64), observation_pending: 1 };
  assert.equal(planView(completed).state, "awaiting_readiness");
  assert.equal(planView({ ...completed, observation_pending: 0 }).state, "completed");
  assert.equal(planView(row).state, "completed");
});

test("concurrent retries issue one inbox item and one recovery link on the same provider subject", async t => {
  const { submit, attempts, one } = await setup(t);
  assert.equal((await submit()).status, 503);
  const responses = await Promise.all([submit(), submit()]);
  assert.deepEqual(responses.map(r => r.status).sort(), [200, 202]);
  const views = await Promise.all(responses.map(r => r.json()));
  assert.equal(views.filter(r => r.approvalUrl).length, 1);
  assert.equal(views[0].planId, views[1].planId);

  for (const attempt of attempts) assert.deepEqual(attempt, attempts[0]);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_plans").n, 1);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_approvals").n, 1);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_submissions").n, 1);
});

test("a provider reply after the reserved deadline cannot create an approval", async t => {
  const { submit, one, env, advance } = await setup(t);
  assert.equal((await submit()).status, 503);
  const ensure = env.NATHAN_PLAN_APPROVAL.fetch;

  env.NATHAN_PLAN_APPROVAL.fetch = async request => {
    const response = await ensure(request);
    advance(901);

    return response;
  };

  assert.equal((await submit()).status, 409);
  assert.equal(one("SELECT count(*) n FROM nathan_agent_approvals").n, 0);
});

test("a failed reconciliation audit rolls back local expiry and can be retried", async t => {
  const { submit, one, env, run } = await setup(t);
  await submit();
  const { planId } = await (await submit()).json();
  run("UPDATE nathan_agent_plans SET state='running',approval_provider='local',expires_at=0,result='[{}]'");
  run("CREATE TRIGGER audit_unavailable BEFORE INSERT ON nathan_security_audit BEGIN SELECT RAISE(ABORT,'unavailable'); END");
  await assert.rejects(readPlan(env, agent, planId), /unavailable/);
  assert.equal(one("SELECT state FROM nathan_agent_plans").state, "running");
  run("DROP TRIGGER audit_unavailable");
  assert.equal((await (await readPlan(env, agent, planId)).json()).state, "expired");
  assert.equal(one("SELECT count(*) n FROM nathan_security_audit WHERE outcome='reconciliation_required'").n, 1);
});

test("expiry before any receipt audits interrupted running setup but skips unapproved plans", async t => {
  for (const state of ["pending", "running"]) {
    const { submit, env, one, run } = await setup(t);
    await submit();
    const { planId } = await (await submit()).json();
    run("UPDATE nathan_agent_plans SET state=?,expires_at=0,result=NULL", state);

    for (let i = 0; i < 2; i++) assert.equal((await (await readPlan(env, agent, planId)).json()).state, "expired");
    assert.equal(one("SELECT count(*) n FROM nathan_security_audit WHERE target=? AND outcome='permit_reconciliation_required'", planId).n,
      state === "running" ? 1 : 0);
  }
});
