/** First-party gmacko sign-in goes through the real OIDC provider in workerd. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createLocalJWKSet, jwtVerify } from "jose";
import { agentStatus, enrollAgent, submitPlan } from "../../scripts/lib/agent-command.mjs";
import { authWorker, bundle, enrollAdmin, nathanUserToken, randomKey } from "./helpers.mjs";
import { passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";

const host = "id.example.test";
const origin = "https://" + host;
const issuer = origin + "/api/auth";
const resource = origin + "/agents/mobile";
const redirectUri = origin + "/oidc/callback";
const scope = "openid nathan:approvals";

const authorize = (worker, overrides = {}) => {
  const query = new URLSearchParams({
    client_id: "gmacko", prompt: "consent", response_type: "code", redirect_uri: redirectUri, resource, scope,
    state: randomKey(), nonce: randomKey(), code_challenge_method: "S256",
    code_challenge: createHash("sha256").update(randomKey()).digest("base64url"), ...overrides
  });

  return worker.dispatchFetch(issuer + "/oauth2/authorize?" + query, { redirect: "manual" });
};

test("gmacko is absent from discovery and registration by default", async t => {
  const worker = await authWorker(host, { NATHAN_AGENTS_ENABLED: "true" });
  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  const metadata = await (await worker.dispatchFetch(issuer + "/.well-known/openid-configuration")).json();
  assert.ok(!metadata.scopes_supported.includes("nathan:approvals"));
  await authorize(worker);
  assert.equal(await db.prepare("SELECT id FROM oauthClient WHERE clientId='gmacko'").first(), null);
});

test("gmacko is a public code client restricted to the phone callback and approval API", async t => {
  const secret = randomKey() + randomKey();
  const pushes = [];

  const worker = await authWorker(host, {
    BETTER_AUTH_SECRET: secret, NATHAN_AGENTS_ENABLED: "true", NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_GMACKO_REDIRECT_URI: redirectUri
  }, {
    modules: [{ type: "ESModule", path: "tests/runtime/fixtures/gmacko-worker.mjs" }, { type: "ESModule", path: bundle("auth") }],
    serviceBindings: {
      TEST_PUSH: async request => {
        pushes.push(await request.json());

        return new Response(null, { status: 204 });
      }
    }
  });

  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  await enrollAdmin(db, secret);
  const device = softwarePasskey();
  await db.prepare("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='admin-1'").bind(device.publicKey, device.credentialId).run();
  const phone = await passkeySignIn(worker, origin, device, "admin-1");
  const metadata = await (await worker.dispatchFetch(issuer + "/.well-known/openid-configuration")).json();
  assert.ok(metadata.scopes_supported.includes("nathan:approvals"));

  for (const invalid of [
    { redirect_uri: redirectUri + "/" }, { resource: origin + "/mcp" }, { resource: "" }, { scope: scope + " nathan:admin" },
    { scope: "openid" }, { client_id: "other-client" }, { code_challenge_method: "plain" }, { code_challenge: "" }, { prompt: "none" }, { prompt: "" }
  ]) {
    const response = await authorize(worker, invalid);
    assert.equal(response.status, 400, "refuse " + Object.keys(invalid).join(","));
  }

  assert.equal(await db.prepare("SELECT id FROM oauthClient WHERE clientId='gmacko'").first(), null);

  const token = await nathanUserToken({ fetch: (url, init) => worker.dispatchFetch(url, init) }, {
    issuer, cookie: phone.cookie, clientId: "gmacko", redirectUri, scope, resource, prompt: "consent"
  });

  await db.prepare("UPDATE nathan_admin_assurance SET verified_at=unixepoch()-901 WHERE session_id=?").bind(phone.id).run();
  await assert.rejects(nathanUserToken({ fetch: (url, init) => worker.dispatchFetch(url, init) }, {
    issuer, cookie: phone.cookie, clientId: "gmacko", redirectUri, scope, resource, prompt: "consent"
  }), /did not issue an authorization code/);
  await db.prepare("UPDATE nathan_admin_assurance SET verified_at=unixepoch() WHERE session_id=?").bind(phone.id).run();

  const keys = createLocalJWKSet(await (await worker.dispatchFetch(metadata.jwks_uri)).json());
  const { payload, protectedHeader } = await jwtVerify(token, keys, { issuer, audience: resource, algorithms: ["EdDSA", "ES256", "RS256"] });
  assert.equal(protectedHeader.typ, "at+jwt");
  assert.equal(payload.client_id, "gmacko");
  assert.equal(payload.sub, "admin-1");
  assert.equal(payload.sid, phone.id);
  assert.equal(payload.principal_kind, "user");
  assert.deepEqual(payload.scope.split(" ").sort(), scope.split(" ").sort());
  assert.ok(payload.exp - payload.iat <= 300);
  assert.ok([payload.aud].flat().every(aud => aud === resource || aud === issuer + "/oauth2/userinfo"));

  const settings = await db.prepare("SELECT tokenEndpointAuthMethod,clientSecret IS NULL AS public,requirePKCE,skipConsent,redirectUris,grantTypes FROM oauthClient WHERE clientId='gmacko'").first();
  assert.deepEqual(settings, {
    tokenEndpointAuthMethod: "none", public: 1, requirePKCE: 1, skipConsent: 0, redirectUris: JSON.stringify([redirectUri]), grantTypes: '["authorization_code"]'
  });

  const bearer = { Authorization: "Bearer " + token };
  const read = (path = "", headers = bearer) => worker.dispatchFetch(resource + path, { headers });

  const send = (path, body) => worker.dispatchFetch(resource + path, {
    method: "POST", headers: { ...bearer, "Content-Type": "application/json" }, body: JSON.stringify(body)
  });

  assert.equal((await read("", {})).status, 401);
  assert.equal((await read("", { ...bearer, Cookie: phone.cookie })).status, 403);
  assert.equal((await read("", { ...bearer, Origin: origin })).status, 403);
  const initial = await read();
  assert.equal(initial.status, 200);
  assert.deepEqual(await initial.json(), { requests: [], agents: [] });

  const push = { token: "ExponentPushToken[" + randomKey() + "]", platform: "ios" };
  assert.equal((await send("/push", push)).status, 200);
  await db.prepare("INSERT INTO user(id,name,email,emailVerified,role,createdAt,updatedAt) " +
    "VALUES ('ordinary','Regular','regular@example.test',1,'user',datetime('now'),datetime('now'))").run();
  await db.prepare("INSERT INTO nathan_agent_push(token,platform,user_id) VALUES (?,'ios','ordinary')").bind(randomKey()).run();

  const keyDir = await mkdtemp(join(tmpdir(), "nathan-gmacko-"));
  t.after(() => rm(keyDir, { recursive: true, force: true }));
  const agent = { origin, keyDir, name: "test-agent", host: "test-host" };

  const localFetch = (url, init) => {
    assert.equal(new URL(url).origin, origin);

    return worker.dispatchFetch(url, init);
  };

  const proxy = t.mock.method(globalThis, "fetch", localFetch);
  t.after(() => proxy.mock.restore());

  const enrollment = await enrollAgent(agent);
  const { agentId } = enrollment;
  assert.deepEqual(pushes, [{ ...push, data: { id: agentId } }]);
  const inbox = await (await read()).json();
  assert.equal(inbox.requests.length, 1);
  assert.equal(inbox.requests[0].id, agentId);
  assert.equal(inbox.requests[0].jkt, enrollment.keyThumbprint.replaceAll(" ", ""));
  assert.equal(inbox.requests[0].kind, "enroll");
  assert.ok(!JSON.stringify(inbox).includes("token_digest"));

  async function approve(id, expectedState) {
    const path = "/requests/" + id;
    const fetched = await read(path);
    assert.equal(fetched.status, 200);
    const { request, digest, options } = await fetched.json();
    assert.equal(request.id, id);
    assert.equal(request.agentId, agentId);
    assert.ok(options.credentials.includes(device.credentialId));
    const assertion = device.assert(options.approve, origin, options.rpId, "admin-1");
    const body = { digest, assertion, issued: options.issued, decision: "approve" };

    assert.equal((await send(path, { ...body, digest: "different" })).status, 409);
    assert.equal((await send(path, { ...body, decision: "deny" })).status, 403);
    const accepted = await send(path, body);
    assert.equal(accepted.status, 200);
    assert.deepEqual(await accepted.json(), { decision: "approve", state: expectedState });
    assert.equal((await send(path, body)).status, 410);

    return request;
  }

  await approve(agentId, "active");
  assert.equal((await agentStatus(agent)).state, "active");
  const file = join(keyDir, "plan.json");
  await db.prepare("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('test-app','test-app.example.test',0)").run();
  const step = { tool: "nathan_app_set_enabled", arguments: { id: "test-app", enabled: true, confirm: "CONFIRM ENABLE test-app" } };
  await writeFile(file, JSON.stringify({ summary: "Enable the test application", steps: [step] }));
  const plan = await submitPlan({ ...agent, file });
  assert.deepEqual(pushes, [{ ...push, data: { id: agentId } }, { ...push, data: { id: plan.planId } }]);
  const reviewed = await approve(plan.planId, "completed");
  assert.equal(reviewed.steps[0].tool, step.tool);
  assert.deepEqual(reviewed.steps[0].arguments, step.arguments);
  assert.equal((await db.prepare("SELECT enabled FROM nathan_applications WHERE id='test-app'").first()).enabled, 1);

  const stopped = await send("/suspend", { agentId });
  assert.equal(stopped.status, 200);
  assert.deepEqual(await stopped.json(), { suspended: 1 });
  await assert.rejects(agentStatus(agent), /agent|assertion/i);
  const after = await (await read()).json();
  assert.deepEqual(after.requests, []);
  assert.equal(after.agents[0].state, "suspended");

  await db.prepare("UPDATE oauthResource SET customClaims=? WHERE identifier=?").bind('{"principal_kind":"agent"}', resource).run();
  assert.equal((await read()).status, 401, "a policy override invalidates even an existing bearer");
  assert.equal((await authorize(worker)).status, 400);
  await db.prepare("UPDATE oauthResource SET customClaims=NULL WHERE identifier=?").bind(resource).run();
  assert.equal((await read()).status, 200);

  await db.prepare("UPDATE oauthClient SET disabled=1 WHERE clientId='gmacko'").run();
  assert.equal((await read()).status, 401);
  assert.equal((await authorize(worker)).status, 400, "an administrator's disable sticks");
  await db.prepare("UPDATE oauthClient SET disabled=0,metadata=NULL WHERE clientId='gmacko'").run();
  assert.equal((await authorize(worker)).status, 400, "do not adopt a foreign client ID");
  assert.equal((await db.prepare("SELECT metadata FROM oauthClient WHERE clientId='gmacko'").first()).metadata, null);
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='first_party_client' AND target LIKE 'gmacko %'").first()).n, 1);
});
