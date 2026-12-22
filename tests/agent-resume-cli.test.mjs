import "./fixtures/ts-modules.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { calculateJwkThumbprint, exportJWK, generateKeyPair } from "jose";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { agentCommand } from "../scripts/lib/agent-command.mjs";

const { verifyAssertion, verifyDpop, randomToken } = await import("../src/auth/agents/proofs.ts");
const origin = "https://id.example.test";
const resource = origin + "/admin/mcp";
const planId = "pln_0123456789abcdef";
const agentId = "agt_0123456789abcdef";

// Use real Nathan proof verification, including the replay ledger. No operator
// session or browser is available after the original signed decision.
async function fixture(t, respond) {
  const db = migratedDatabase();
  t.after(() => db.close());
  const env = { DB: d1(db) };
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-resume-"));
  t.after(() => rm(keyDir, { recursive: true, force: true }));
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const key = await exportJWK(publicKey);
  const jkt = await calculateJwkThumbprint(key);
  const state = { origin, agentId, privateJwk: await exportJWK(privateKey) };
  await writeFile(join(keyDir, "id.example.test.json"), JSON.stringify(state), { mode: 0o600 });
  const calls = [];
  let token;

  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(init.redirect, "error");
    assert.equal(init.method, "POST");
    assert.equal(init.headers.Cookie, undefined);
    const message = JSON.parse(init.body);

    if (url === origin + "/agents/token") {
      const assertion = await verifyAssertion(env, message.assertion, url, async id => id === agentId ? { key, generation: 1 } : null);
      assert.equal(assertion.resource, resource);
      token = randomToken("nat_");

      return Response.json({ principal_kind: "agent", sub: agentId, resource, token_type: "DPoP", access_token: token });
    }

    assert.equal(url, resource);
    assert.ok(token, "each call must obtain a fresh token");
    assert.equal(init.headers.Authorization, "DPoP " + token);
    await verifyDpop(env, init.headers.DPoP, init.method, url, token, jkt);
    token = null;
    assert.equal(message.method, "tools/call");
    assert.deepEqual(message.params.arguments, { planId });
    calls.push(message.params.name);
    const structuredContent = respond(message.params.name);

    return Response.json({ jsonrpc: "2.0", id: message.id, result: { structuredContent } });
  });

  const log = t.mock.method(console, "log", () => {});

  const run = async command => {
    await agentCommand([command, "--origin", origin, "--key-dir", keyDir, "--plan", planId]);

    return JSON.parse(log.mock.calls.at(-1).arguments[0]);
  };

  return { run, calls, log };
}

test("wait stops at readiness and resume uses the original plan with fresh device proofs", async t => {
  let state = "awaiting_readiness";

  const { run, calls } = await fixture(t, name => {
    if (name === "nathan_plan_resume") state = "completed";

    return { planId, state, result: [{ index: 0, outcome: "succeeded", result: { clientId: "client-1" } }] };
  });

  assert.equal((await run("wait")).state, "awaiting_readiness");
  assert.equal((await run("resume")).state, "completed");
  assert.equal((await run("resume")).state, "completed");
  assert.deepEqual(calls, ["nathan_plan_status", "nathan_plan_status", "nathan_plan_resume", "nathan_plan_status"]);
});

test("a lost activation reply is recovered by reading status without replaying the write or printing provider data", async t => {
  let state = "awaiting_readiness";

  const { run, calls, log } = await fixture(t, name => {
    if (name === "nathan_plan_resume") {
      state = "completed";
      throw Error("private-provider-input");
    }

    return { planId, state, approvalUrl: "private-approval-link", result: [{ result: { client_secret: "private-credential" } }] };
  });

  await assert.rejects(run("resume"), error => /status|resume/i.test(error.message) && !error.message.includes("private-"));
  assert.equal(log.mock.calls.length, 0);
  assert.equal((await run("resume")).state, "completed");
  assert.doesNotMatch(log.mock.calls[0].arguments[0], /private-/);
  assert.deepEqual(calls, ["nathan_plan_status", "nathan_plan_resume", "nathan_plan_status"]);
});

test("pending, revoked, expired and failing plans are read-only on resume", async t => {
  const states = ["pending", "running", "denied", "voided", "expired", "stopped", "failed"];
  let state;
  const { run, calls } = await fixture(t, () => ({ planId, state }));

  for (state of states) assert.equal((await run("resume")).state, state);
  assert.deepEqual(calls, states.map(() => "nathan_plan_status"));
});

test("resume refuses a different plan in either the status or the activation response", async t => {
  let mismatch;

  const { run, calls, log } = await fixture(t, name => ({
    planId: mismatch === name ? "pln_another0123456789" : planId, state: "awaiting_readiness"
  }));

  for (mismatch of ["nathan_plan_status", "nathan_plan_resume"]) await assert.rejects(run("resume"), /plan/i);
  assert.deepEqual(calls, ["nathan_plan_status", "nathan_plan_status", "nathan_plan_resume"]);
  assert.equal(log.mock.calls.length, 0);
});

test("resume only accepts the stored plan ID, never replacement plan arguments", async () => {
  const args = ["resume", "--origin", origin];
  await assert.rejects(agentCommand(args), /--plan/);
  await assert.rejects(agentCommand([...args, "--plan", "invalid"]), /--plan/);
  await assert.rejects(agentCommand([...args, "--plan", planId, "--file", "changed.json"]), /--file/);
});
