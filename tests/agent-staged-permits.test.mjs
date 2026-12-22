import "./fixtures/ts-modules.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { openPlan, claimPlan, stagePlan, claimActivation, settlePlan, reconcileObservation, voidPermit } = await import("../src/auth/agents/permits.ts");
const digest = "a".repeat(64), registration = "b".repeat(64), readiness = "c".repeat(64);
const steps = [{ tool: "nathan_client_activate_registered", arguments: {}, tier: "high" }];
const agent = { id: "agt_0123456789abcdef", owner_user_id: "owner" };
const id = "pln_0123456789abcdef";

async function setup(t, { tier = "high", local = false, bridge } = {}) {
  const db = migratedDatabase();
  t.after(() => db.close());
  const run = (sql, ...args) => db.prepare(sql).run(...args);

  for (const person of ["owner", "second", "third"]) {
    const email = person + "@example.test";

    run("INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES (?,?,?,1,0,0,'admin')", person, person, email);
    run("INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled) VALUES (?,?,?,1)", person, email, "test");
    run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES (?,'public',?,?,0,'singleDevice',0)", person, person, "cred-" + person);
  }

  const keys = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const env = { DB: d1(db), NATHAN_ISSUER: "https://id.example.test", NATHAN_SECURITY_PROFILE: "standard" };
  const messages = [], overrides = {};
  let revision = 1, votes = 0, receipt;
  const gate = { approvalId: "a1", status: "pending", executionState: "none" };

  if (!local) Object.assign(env, {
    NATHAN_PLAN_PROVIDER: "openapproval", NATHAN_OPEN_APPROVAL_TENANT: "test",
    NATHAN_PLAN_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", keys.privateKey)).toString("base64"),
    NATHAN_PLAN_APPROVAL: { fetch: async request => {
      const bytes = new Uint8Array(await request.arrayBuffer());
      assert.ok(await crypto.subtle.verify("Ed25519", keys.publicKey, Buffer.from(request.headers.get("X-Nathan-Signature"), "base64url"), bytes));
      const input = JSON.parse(new TextDecoder().decode(bytes));
      const { command, plan, gateRevision, claimId } = input;
      assert.equal(request.url, "https://open-approval.internal/v1/nathan/plans/" + command);
      assert.equal(input.audience, "openapproval.nathan-plans");
      messages.push(input);

      if (gateRevision !== undefined) assert.equal(gateRevision, revision++);

      if (command === "decide" && ++votes === (tier === "critical" ? 2 : 1)) gate.status = "approved";

      if (command === "stage") {
        assert.equal(claimId, gate.claimId);
        assert.equal(input.registrationDigest, registration);
        Object.assign(gate, { registrationDigest: registration, executionState: "staged" });
      }

      if (command === "activate") {
        assert.equal(gate.executionState, "staged");
        assert.equal(claimId, gate.claimId);
        assert.equal(input.registrationDigest, registration);
        assert.equal(input.readinessDigest, readiness);
        gate.readinessDigest = readiness;
      }

      const dispatchAllowed = command === "claim" || command === "activate";

      if (dispatchAllowed) Object.assign(gate, { executionState: "claimed", claimId: command + "-id",
        permitId: command + "-permit", permitExpiresAt: Date.now() + 20000 });

      if (command === "observe") {
        assert.equal(claimId, "activate-id");
        receipt = input.receiptDigest;
        gate.executionState = "observed";
      }

      if (command === "void") {
        assert.equal(claimId, gate.claimId);
        gate.status = "voided";
      }

      return Response.json({ ok: true, data: { plan, ...gate, gateRevision: revision, dispatchAllowed, receiptDigest: receipt, ...overrides[command] } });
    } }
  });

  if (bridge) env.NATHAN_PLAN_APPROVAL = await bridge(keys.publicKey);

  const expires = Math.floor(Date.now() / 1000) + 900;

  const row = { id, digest, tier, expires_at: expires, claim_id: null,
    ...await openPlan(env, agent, id, digest, tier, expires, steps) };

  const vote = async (actor = "owner") => {
    run("INSERT INTO nathan_agent_decisions(token_digest,request_digest,plan_id,agent_id,user_id,decision,credential_id,challenge,assertion,channel,credential_key) " +
      "VALUES (?,?,?,?,?,'approve',?,?,'verified','native','public')", "d".repeat(64), digest, id, agent.id, actor, "cred-" + actor, "proof-" + actor);

    const claim = await claimPlan(env, row, agent, actor,
      { verifiedAt: Date.now(), requestDigest: digest, challenge: "proof-" + actor, choice: "approve" }, steps, async () => true);

    if (claim && claim !== "pending") row.claim_id = claim.claimId;

    return claim;
  };

  const activate = (record = row, who = agent, changes = steps, reg = registration, ready = readiness) =>
    claimActivation(env, record, who, changes, reg, ready);

  return { env, db, row, vote, activate, messages, overrides, gate, run };
}

test("the submission reservation sees the exact immutable subject before any ensure call", async t => {
  const { env, row, messages } = await setup(t);

  const reserve = async subject => {
    assert.equal(subject, row.approval_snapshot);
    assert.equal(messages.length, 1);
    throw Error("Conflict");
  };

  await assert.rejects(openPlan(env, agent, id, digest, row.tier, row.expires_at, steps, reserve), /Conflict/);
  assert.equal(messages.length, 1);
  const local = await setup(t, { local: true });
  const reservations = [];
  await openPlan(local.env, agent, id, digest, "high", row.expires_at, steps, async key => { reservations.push(key); });
  assert.deepEqual(reservations, [null]);
});

async function committedActivation(t) {
  const fixture = await setup(t);
  const { vote, env, activate, row } = fixture;
  await stagePlan(env, await vote(), registration);
  const permit = await activate();
  const saved = { ...row, claim_id: permit.claimId, registration_digest: registration, readiness_digest: readiness, result: "readback" };

  return { ...fixture, permit, saved };
}

test("a lost observation request retries only the original activation receipt and a lost reply needs just status", async t => {
  const { env, permit, saved, messages } = await committedActivation(t);
  const service = env.NATHAN_PLAN_APPROVAL;
  const start = messages.length;
  let drop = "before";

  env.NATHAN_PLAN_APPROVAL = { fetch: async request => {
    const observe = request.url.endsWith("/observe");

    if (observe && drop === "before") throw Error("Request lost");
    const response = await service.fetch(request);

    if (observe && drop === "after") throw Error("Reply lost");

    return response;
  } };

  await assert.rejects(settlePlan(env, permit, true, saved.result), /Request lost/);
  const retry = () => reconcileObservation(env, saved, agent, steps);
  drop = "after";
  await assert.rejects(retry(), /Reply lost/);
  await retry();
  await retry();
  const commands = messages.slice(start);
  assert.deepEqual(commands.map(m => m.command), ["status", "observe", "status", "status"]);
  const observed = commands[1];
  assert.equal(observed.claimId, permit.claimId);
  assert.equal(observed.approvalId, saved.approval_ref);
  assert.equal(observed.receiptDigest, Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(saved.result))).toString("hex"));
  await assert.rejects(reconcileObservation(env, { ...saved, result: "other" }, agent, steps));
  assert.equal(messages.at(-1).command, "status");
});

test("observation reconciliation rejects stale or substituted activation evidence without dispatch", async t => {
  const { env, saved, messages, overrides, row } = await committedActivation(t);
  const start = messages.length;
  const retry = (change = {}, who = agent, calls = steps) => reconcileObservation(env, { ...saved, ...change }, who, calls);

  for (const change of [{ approval_ref: null }, { id: "other" }, { tier: "low" }, { digest: readiness }, { expires_at: 1 },
    { claim_id: null }, { result: null }, { registration_digest: null }, { readiness_digest: null }]) await assert.rejects(retry(change));
  await assert.rejects(retry({}, { ...agent, owner_user_id: "third" }));
  await assert.rejects(retry({}, { ...agent, id: "other" }));
  await assert.rejects(retry({}, agent, []));
  assert.equal(messages.length, start);

  for (const fields of [{ claim_id: row.claim_id }, { registration_digest: digest }, { readiness_digest: digest }])
    await assert.rejects(retry(fields));

  for (const change of [{ approvalId: "other" }, { dispatchAllowed: true }, { status: "voided" }, { executionState: "staged" },
    { executionState: "uncertain" }, { executionState: "observed" }, { receiptDigest: digest }, { claimId: row.claim_id },
    { readinessDigest: undefined }, { registrationDigest: digest }, { plan: { ...messages[0].plan, onboarding: undefined } }]) {
    overrides.status = change;
    await assert.rejects(retry());
  }

  assert.ok(messages.slice(start).every(m => m.command === "status"));
  overrides.status = {};
  overrides.observe = { readinessDigest: digest };
  await assert.rejects(retry());
  assert.equal(messages.at(-1).command, "observe");
});

test("one owner passkey stages the signed registration, then a fresh single-use claim survives operator session expiry", async t => {
  const { env, db, messages, vote, activate, run } = await setup(t);
  run("INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES ('phone','test','owner',unixepoch()+300,unixepoch(),unixepoch())");
  assert.equal(messages[0].plan.onboarding, true);
  assert.deepEqual(messages[0].plan.eligibleApproverIds, ["owner"]);
  const claimed = await vote();
  const staged = await stagePlan(env, claimed, registration);
  assert.equal(staged.claimId, claimed.claimId);
  assert.equal(staged.gateRevision, claimed.gateRevision + 1);

  // The initial dispatch and the phone's five-minute login window have elapsed.
  run("DELETE FROM session WHERE id='phone'");
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM session").get().n, 0);
  const later = Date.now() + 301000;
  t.mock.method(Date, "now", () => later);
  const activation = await activate();
  assert.equal(activation.claimId, "activate-id");
  assert.ok(activation.expiresAt > later && activation.expiresAt <= later + 30000);
  await settlePlan(env, activation, true, "readback");
  await assert.rejects(activate());
  assert.deepEqual(messages.map(m => m.command), ["ensure", "status", "decide", "claim", "stage", "status", "activate", "observe", "status"]);
  assert.ok(messages.every(m => JSON.stringify(m.plan) === JSON.stringify(messages[0].plan)));
});

test("only a live onboarding claim can stage a registration and staged gates remain revocable", async t => {
  const { env, row, vote, overrides, messages, activate } = await setup(t);
  const claim = await vote();

  await assert.rejects(stagePlan(env, { ...claim, expiresAt: Date.now() - 1 }, registration));
  await assert.rejects(stagePlan(env, { ...claim, subject: { ...claim.subject, onboarding: undefined } }, registration));
  await assert.rejects(stagePlan(env, claim, "forged"));
  assert.equal(messages.some(m => m.command === "stage"), false);

  for (const fields of [{ claimId: "wrong" }, { registrationDigest: digest }, { dispatchAllowed: true }, { status: "voided" }]) {
    overrides.stage = fields;
    await assert.rejects(stagePlan(env, claim, registration));
    claim.gateRevision++;
  }

  overrides.stage = {};
  await stagePlan(env, claim, registration);
  await voidPermit(env, row, "owner");
  await assert.rejects(activate());
  assert.ok(!messages.some(m => m.command === "activate"));
});

test("activation refuses changed subject, wrong claim, missing passkey and mismatched readiness before dispatch", async t => {
  const { env, row, run, vote, overrides, activate, messages } = await setup(t);
  await stagePlan(env, await vote(), registration);

  for (const change of [{ digest: readiness }, { id: "other" }, { claim_id: "wrong" }, { tier: "low" }, { expires_at: 1 }, { approval_ref: null }])
    await assert.rejects(activate({ ...row, ...change }));
  await assert.rejects(activate(row, { ...agent, id: "another" }));
  await assert.rejects(activate(row, { ...agent, owner_user_id: "second" }));
  await assert.rejects(activate(row, agent, []));
  await assert.rejects(activate(row, agent, steps, registration, "not a digest"));
  await assert.rejects(activate(row, agent, steps, digest));

  for (const change of [{ dispatchAllowed: true }, { executionState: "observed" }, { status: "expired" }, { registrationDigest: digest }]) {
    overrides.status = change;
    await assert.rejects(activate());
  }

  overrides.status = {};
  run("DELETE FROM passkey WHERE userId='owner'");
  await assert.rejects(activate());
  assert.ok(!messages.some(m => m.command === "activate"));
});

test("a response cannot reuse the original permit or substitute a different readiness proof", async t => {
  const { env, vote, overrides, gate, activate } = await setup(t);
  await stagePlan(env, await vote(), registration);
  const staged = { ...gate };

  for (const change of [{ permitId: "claim-permit" }, { claimId: "claim-id" }, { registrationDigest: digest }, { readinessDigest: digest },
    { dispatchAllowed: false }, { status: "denied" }, { permitExpiresAt: 1 }, { permitExpiresAt: Date.now() + 60000 }]) {
    overrides.activate = change;
    Object.assign(gate, staged);
    delete gate.readinessDigest;
    await assert.rejects(activate());
  }
});

test("critical onboarding requires the owner and another current administrator", async t => {
  const first = await setup(t, { tier: "critical" });
  assert.equal(await first.vote("second"), "pending");
  await assert.rejects(first.vote("third"));
  assert.ok(!first.messages.some(m => m.command === "claim"));
  const accepted = await setup(t, { tier: "critical" });
  assert.equal(await accepted.vote(), "pending");
  await stagePlan(accepted.env, await accepted.vote("second"), registration);
  accepted.run("DELETE FROM passkey WHERE userId='second'");
  await assert.rejects(accepted.activate());
  assert.ok(!accepted.messages.some(m => m.command === "activate"));
  const valid = await setup(t, { tier: "critical" });
  assert.equal(await valid.vote("second"), "pending");
  await stagePlan(valid.env, await valid.vote(), registration);
  assert.equal((await valid.activate()).claimId, "activate-id");
});

test("local onboarding requires the original owner vote and cannot replace an external gate", async t => {
  const { activate, vote, env, row, run } = await setup(t, { local: true });
  await assert.rejects(activate());
  assert.equal(await vote(), null);
  assert.equal(await activate(), null);
  await assert.rejects(activate({ ...row, tier: "critical" }));
  await assert.rejects(activate({ ...row, claim_id: "external" }));
  await assert.rejects(activate({ ...row, approval_ref: "external" }));
  run("UPDATE nathan_admin_grants SET enabled=0 WHERE user_id='owner'");
  await assert.rejects(activate());
  env.NATHAN_PLAN_PROVIDER = "openapproval";
  await assert.rejects(activate());
  const outsider = await setup(t, { local: true });
  await assert.rejects(outsider.vote("second"));
});

// Optional standalone contract check against a prepared OPEN-7 checkout.
// Both ledgers are in memory. Only the signer and deployment observer are fixtures.
if (process.env.NATHAN_TEST_OPENAPPROVAL_ROOT) {
  test("the OpenApproval ledger accepts the signed onboarding sequence once after the original claim expires", async t => {
    const root = process.env.NATHAN_TEST_OPENAPPROVAL_ROOT;
    const { hashJson } = await import(root + "/packages/approval-gates/audit-proof.mjs");
    const { sqliteStorage } = await import(root + "/packages/approval-gates/tests/support.mjs");
    const { NathanPlans, handlePlanRequest } = await import(root + "/server/approval-gates/nathan-plans.mjs");
    const storage = sqliteStorage();
    t.after(() => storage.close());
    let clock = Date.now();
    t.mock.method(Date, "now", () => clock);

    const bridge = async publicKey => {
      const provider = {
        NATHAN_PLAN_ISSUER: "https://id.example.test", NATHAN_PLAN_TENANT: "test",
        NATHAN_PLAN_PUBLIC_KEY: (await crypto.subtle.exportKey("jwk", publicKey)).x,
        RECEIPT_SIGNER: { signAuthorization: async record => ({
          tenantId: "test", purpose: record.schema, subjectDigest: hashJson(record), signature: "test-only"
        }) },
        TARGET_OBSERVER: { verifyGateObservation: async ({ expected, envelope }) => ({
          ...expected, accepted: true, productionEvidence: true, appraisedAt: clock, validUntil: clock + 5000,
          targetMatches: true, observationId: "obs-1", observedAt: clock, result: envelope
        }) }
      };

      return { fetch: request => handlePlanRequest(request, provider, () => new NathanPlans(storage, provider, () => clock)) };
    };

    const { vote, activate, env, row } = await setup(t, { bridge });
    const initial = await vote();
    const staged = await stagePlan(env, initial, registration);
    assert.deepEqual(await stagePlan(env, initial, registration), staged);
    clock += 301000;
    const permit = await activate();
    assert.notEqual(permit.claimId, initial.claimId);
    await assert.rejects(activate());
    const saved = { ...row, claim_id: permit.claimId, registration_digest: registration, readiness_digest: readiness, result: "readback" };
    const commands = [];
    const service = env.NATHAN_PLAN_APPROVAL;
    env.NATHAN_PLAN_APPROVAL = { fetch: async request => {
      commands.push(new URL(request.url).pathname.split("/").at(-1));

      return service.fetch(request);
    } };
    // Historical reconciliation is allowed after expiry. No permit can be refreshed.
    clock += 901000;
    await reconcileObservation(env, saved, agent, steps);
    await reconcileObservation(env, saved, agent, steps);
    await assert.rejects(reconcileObservation(env, { ...saved, result: "other" }, agent, steps));
    assert.deepEqual(commands, ["status", "observe", "status", "status"]);
    await assert.rejects(activate());
  });
}

test("a replaced decision key blocks both setup and activation permits even with the same credential ID", async t => {
  const initial = await setup(t, { tier: "critical" });
  assert.equal(await initial.vote("second"), "pending");
  initial.run("UPDATE passkey SET publicKey='replacement' WHERE userId='second'");
  await assert.rejects(initial.vote(), /Insufficient onboarding votes/);
  assert.ok(!initial.messages.some(m => m.command === "claim"));

  const staged = await setup(t);
  await stagePlan(staged.env, await staged.vote(), registration);
  staged.run("UPDATE passkey SET publicKey='replacement' WHERE userId='owner'");
  await assert.rejects(staged.activate(), /Insufficient onboarding votes/);
  assert.ok(!staged.messages.some(m => m.command === "activate"));
});
