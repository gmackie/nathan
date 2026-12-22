import "./fixtures/ts-modules.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { agentCommand, enrollAgent } from "../scripts/lib/agent-command.mjs";

const { InitialGrant, validateInitialGrant } = await import("../src/auth/agents/initial-grants.ts");
const { verifyEnrollment } = await import("../src/auth/agents/proofs.ts");
const origin = "https://id.example.test";
const app = { resource: "app:commons", action: "app.enable" };
const client = { resource: "client:rp1", action: "client.disable" };
const request = { kind: "expiring", ttlDays: 7, permissions: [app, client] };

async function setup(t) {
  const db = migratedDatabase();
  t.after(() => db.close());
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  run("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('commons','commons.example.test','[]',0)");
  run("INSERT INTO oauthClient(id,clientId,name,requirePKCE,redirectUris,scopes,grantTypes,disabled) " +
    "VALUES ('rp','rp1','Commons',1,?, ?, ?,1)", JSON.stringify(["https://commons.example.test/sign-in"]),
    JSON.stringify(["openid"]), JSON.stringify(["authorization_code"]));
  run("INSERT INTO nathan_mcp_client_registrations(registration_key,client_id,claim_token,requested_by) VALUES ('commons/production','rp1','claim','admin')");
  const signing = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const noRpc = () => assert.fail("enrollment intake cannot issue or exercise a grant");

  const env = {
    DB: d1(db), NATHAN_ISSUER: origin, NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_AGENTS_ENABLED: "true",
    STEWARD_ISSUER: { issue: noRpc }, STEWARD_GRANTS: { check: noRpc }, NATHAN_STEWARD_TENANT: "test",
    NATHAN_STEWARD_SIGNING_KEY: Buffer.from(await crypto.subtle.exportKey("pkcs8", signing.privateKey)).toString("base64")
  };

  return { env, run };
}

test("initial scope is optional, explicit, expiring, and bounded by the Steward action allowlist", async () => {
  assert.equal(await validateInitialGrant({}, undefined), null);

  for (const ttlDays of [1, 30]) assert.ok(InitialGrant.safeParse({ ...request, ttlDays }).success);

  for (const permissions of [[], [app, app], Array.from({ length: 11 }, (_, i) => ({ ...app, resource: "app:app-" + i })),
    [{ ...app, action: "client.enable" }], [{ ...client, action: "client.delete" }], [{ ...app, resource: "app:*" }],
    [{ ...app, resource: "app:team-approvals" }], [{ ...client, resource: "client:nathan-mcp" }],
    [{ ...client, resource: "client:app-admin" }], [{ ...app, allowed: true }]]) {
    assert.equal(InitialGrant.safeParse({ ...request, permissions }).success, false);
  }

  for (const patch of [{ ttlDays: 0 }, { ttlDays: 31 }, { ttlDays: 2.5 }, { kind: "open-ended" },
    { kind: "session" }, { approvalRef: "mine" }, { generation: 4 }, { tenantId: "override" }])
    assert.equal(InitialGrant.safeParse({ ...request, ...patch }).success, false);
});

test("intake validates both service bindings, the signing key and live ordinary targets without issuing any grant", async t => {
  const { env, run } = await setup(t);
  assert.equal(await validateInitialGrant(env, request), JSON.stringify(request));

  for (const patch of [{ STEWARD_ISSUER: undefined }, { STEWARD_GRANTS: {} }, { NATHAN_STEWARD_SIGNING_KEY: "invalid" },
    { NATHAN_STEWARD_TENANT: "" }, { NATHAN_MCP_WRITE_ENABLED: "false" }, { NATHAN_ISSUER: "http://localhost" }])
    await assert.rejects(validateInitialGrant({ ...env, ...patch }, request), /unavailable/);
  await assert.rejects(validateInitialGrant(env, { ...request, permissions: [{ ...app, resource: "app:missing" }] }));
  run("UPDATE nathan_mcp_client_registrations SET studio_enable_required=1");
  await assert.rejects(validateInitialGrant(env, request));
  run("UPDATE nathan_mcp_client_registrations SET studio_enable_required=0");
  run("UPDATE oauthClient SET redirectUris=?", JSON.stringify(["https://other.example.test/sign-in"]));
  await assert.rejects(validateInitialGrant(env, request));
  run("INSERT INTO nathan_rbac_roles(app_id,key,description,source,privileged) VALUES ('commons','platform_admin','Platform','code',1)");
  await assert.rejects(validateInitialGrant(env, { ...request, permissions: [app] }));
});

test("CLI signs the exact grant with the enrolling key and refuses malformed input before sending", async t => {
  const { env } = await setup(t);
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-enrollment-"));
  t.after(() => rm(keyDir, { recursive: true, force: true }));
  const file = join(keyDir, "grant.json");
  await writeFile(file, JSON.stringify(request));
  const audience = origin + "/agents/enroll";
  const sent = [];

  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, audience);
    const { proof } = JSON.parse(init.body);
    const verified = await verifyEnrollment(env, proof, audience);
    sent.push({ verified, proof });

    return Response.json({ agentId: "agt_tested_device_key", state: "pending", keyThumbprint: verified.jkt });
  });
  const log = t.mock.method(console, "log", () => {});

  await agentCommand(["enroll", "--origin", origin, "--name", "app", "--host", "worker", "--key-dir", keyDir, "--initial-grant", file]);
  assert.deepEqual(sent[0].verified.initialGrant, request);
  assert.deepEqual(JSON.parse(log.mock.calls[0].arguments[0]).initialGrant, request);
  const [header, body, signature] = sent[0].proof.split(".");
  const changed = JSON.parse(Buffer.from(body, "base64url").toString());
  changed.initialGrant.ttlDays = 30;
  const tampered = [header, Buffer.from(JSON.stringify(changed)).toString("base64url"), signature].join(".");
  await assert.rejects(verifyEnrollment(env, tampered, audience), /signature/);
  await assert.rejects(enrollAgent({ origin, keyDir, name: "app", host: "worker", initialGrant: { ...request, ttlDays: 31 } }));
  assert.equal(sent.length, 1);
});

test("pending and decided enrollment grant scopes are immutable, while emergency review stays available", async t => {
  const { run } = await setup(t);
  const agent = "agt_0123456789abcdef";
  const digest = "a".repeat(64);
  const json = JSON.stringify(request);
  run("INSERT INTO nathan_agents(id,name,host,jkt,public_jwk,state) VALUES (?,'agent','host',?,'{}','pending')", agent, "t".repeat(43));
  run("INSERT INTO nathan_agent_approvals(token_digest,kind,agent_id,created_at,expires_at,initial_grant) " +
    "VALUES (?,'enroll',?,unixepoch(),unixepoch()+600,?)", digest, agent, json);
  assert.throws(() => run("UPDATE nathan_agent_approvals SET initial_grant=NULL"), /immutable/);
  run("INSERT INTO nathan_agent_decisions(token_digest,request_digest,agent_id,user_id,decision,credential_id,challenge,assertion,initial_grant) " +
    "VALUES (?,?,?,'human','approve','credential','test','{}',?)", digest, digest, agent, json);
  assert.throws(() => run("UPDATE nathan_agent_decisions SET initial_grant='{}'"), /immutable/);
  run("UPDATE nathan_agent_decisions SET emergency_reason='recovery'");
});
