/**
 * NATH-93. The agent CLI talks only to local workerd. The administrator signs in
 * with a software passkey and signs one plan after enrollment. The secret sink is
 * in memory. The resulting client must complete a real authorization code flow.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createLocalJWKSet, jwtVerify } from "jose";
import { passkeySignIn } from "./passkey-authenticator.mjs";
import { enrollAgentFixture } from "./agent-helpers.mjs";
import { pickupAgentCredential } from "../../scripts/lib/agent-command.mjs";
import { deliver, makeKey } from "../../scripts/lib/client-command.mjs";
import { signedOAuthQuery } from "../../src/auth/oauth-query.mjs";
import { authWorker, browserRedirect, enrollAdmin, randomKey } from "./helpers.mjs";

const host = "id.example.test";
const origin = "https://" + host;
const issuer = origin + "/api/auth";
const callback = "https://commons.example.test/__nathan/callback";
const scopes = ["openid", "profile", "email"];
const user = "admin-1";

function authorize(clientId) {
  const verifier = randomKey(), nonce = randomKey(), state = randomKey();
  const url = new URL(issuer + "/oauth2/authorize");
  url.search = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: callback, scope: scopes.join(" "), nonce, state,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256"
  }).toString();

  return { url, verifier, nonce, state };
}

async function checkSignIn(worker, cookie, clientId, secret) {
  const flow = authorize(clientId);
  const consent = await browserRedirect(worker, flow.url, cookie);
  assert.equal(consent.origin + consent.pathname, origin + "/consent");
  assert.equal(consent.searchParams.get("client_id"), clientId);
  const view = await worker.dispatchFetch(consent.href, { headers: { Cookie: cookie } });
  assert.equal(view.status, 200);

  const accept = await worker.dispatchFetch(issuer + "/oauth2/consent", {
    method: "POST", headers: { Cookie: cookie, Origin: origin, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ accept: true, oauth_query: signedOAuthQuery(consent.search) })
  });

  assert.equal(accept.status, 200);
  const redirect = new URL((await accept.json()).url);

  assert.equal(redirect.origin + redirect.pathname, callback);
  assert.equal(redirect.searchParams.get("state"), flow.state);
  assert.equal(redirect.searchParams.get("iss"), issuer);
  const code = redirect.searchParams.get("code");
  assert.ok(code);

  const exchange = await worker.dispatchFetch(issuer + "/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: "Basic " + Buffer.from(clientId + ":" + secret).toString("base64") },
    body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: callback, code_verifier: flow.verifier }).toString()
  });

  assert.equal(exchange.status, 200);
  const tokens = await exchange.json();
  assert.ok(!tokens.refresh_token);
  const jwks = await worker.dispatchFetch(issuer + "/jwks");
  const keys = createLocalJWKSet(await jwks.json());
  const { payload } = await jwtVerify(tokens.id_token, keys, { issuer, audience: clientId, algorithms: ["EdDSA", "ES256", "RS256"] });

  assert.equal(payload.nonce, flow.nonce);
  assert.equal(payload.sub, user);
}

test("one Commons approval survives session expiry and activates only after verified delivery and deployment", async t => {
  const seed = randomKey() + randomKey();
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-commons-"));
  t.after(() => rm(keyDir, { recursive: true, force: true }));
  const { sealTo, keyThumbprint } = await makeKey({ keyDir });
  const target = { app: "commons-ai", stage: "production", issuer, destination: "gmackie/commons-ai", releaseDigest: "b".repeat(64) };
  const pin = { ...target, ownerId: user, keyThumbprint };
  let release = "pending";
  const observations = [];
  const deployments = [];

  const worker = await authWorker(host, {
    BETTER_AUTH_SECRET: seed, NATHAN_MCP_WRITE_ENABLED: "true", NATHAN_AGENTS_ENABLED: "true",
    NATHAN_ONBOARDING_TARGETS: JSON.stringify([pin])
  }, {
    serviceBindings: {
      NATHAN_ONBOARDING: async request => {
        const input = await request.json();

        if (request.url === "https://onboarding.internal/v1/deploy") {
          deployments.push({ method: request.method, key: request.headers.get("Idempotency-Key"), input });

          return new Response(null, { status: 202 });
        }

        observations.push({ method: request.method, url: request.url, input });

        if (release === "pending") return Response.json({ status: "pending" });

        if (release === "deployable") return Response.json({ ...input, status: release, delivered: true, authorized: true,
          readyToDeploy: true, deliveryId: "delivery-123", authorizationId: "release-123", observedAt: Date.now() });

        return Response.json({ ...input, status: "ready", delivered: true, authorized: true, deployed: true, healthy: true,
          observedAt: Date.now(), deliveryId: "delivery-123", deploymentId: "deploy-123" });
      }
    }
  });

  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  const run = (sql, ...args) => db.prepare(sql).bind(...args).run();
  const one = (sql, ...args) => db.prepare(sql).bind(...args).first();

  await enrollAdmin(db, seed);
  await run("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('commons-ai','commons.example.test',0)");
  await run("INSERT INTO nathan_rbac_permissions(app_id,key,source) VALUES ('commons-ai','wiki:manage','code')");
  await run("INSERT INTO nathan_rbac_roles(app_id,key,source) VALUES ('commons-ai','owner','code')");
  await run("INSERT INTO nathan_rbac_role_permissions(app_id,role_key,permission_key) VALUES ('commons-ai','owner','wiki:manage')");

  const { phone, localFetch, submit, accept, status: readStatus, resume } = await enrollAgentFixture(t, worker, db, keyDir);

  const registration = {
    app: "commons-ai", stage: "production", name: "Commons", clientType: "confidential", redirectUris: [callback],
    scopes, sealTo, requirePasskeyApproval: true, confirm: "CONFIRM REGISTER commons-ai/production"
  };

  const steps = [
    { tool: "nathan_client_register", arguments: registration },
    { tool: "nathan_role_grant", arguments: { app: "commons-ai", role: "owner", principalType: "user", email: "admin@example.test",
      confirm: "CONFIRM GRANT commons-ai/owner admin@example.test" } },
    { tool: "nathan_app_set_enabled", arguments: { id: "commons-ai", enabled: true, confirm: "CONFIRM ENABLE commons-ai" } },
    { tool: "nathan_client_activate_registered", arguments: {
      ...target, requestId: crypto.randomUUID(), confirm: "CONFIRM ACTIVATE REGISTERED commons-ai/production"
    } }
  ];

  const provision = () => submit(steps, "Provision the Commons sign-in client");
  const plan = await provision();

  assert.equal(plan.state, "pending");
  assert.equal(await one("SELECT client_id FROM nathan_mcp_client_registrations"), null);
  assert.equal(await one("SELECT id FROM nathan_rbac_grants"), null);
  assert.equal((await one("SELECT enabled FROM nathan_applications WHERE id='commons-ai'")).enabled, 0);

  const receipt = await accept(plan, [issuer, "commons-ai/production", callback, ...scopes, "owner", "admin@example.test",
    target.destination, keyThumbprint, target.releaseDigest, "verified delivery", "independent release authorization", "healthy deployment"]);

  const status = await readStatus(plan);
  assert.equal(status.state, "awaiting_readiness");
  assert.deepEqual(status.result.map(r => r.outcome), ["succeeded", "succeeded"]);
  const { clientId, handoff } = status.result[0].result;
  assert.equal(handoff.keyThumbprint, keyThumbprint);
  const client = await one("SELECT disabled,tokenEndpointAuthMethod,requirePKCE,redirectUris,scopes,grantTypes FROM oauthClient WHERE clientId=?", clientId);
  assert.equal(client.disabled, 1);
  assert.equal(client.tokenEndpointAuthMethod, "client_secret_basic");
  assert.equal(client.requirePKCE, 1);
  assert.deepEqual(JSON.parse(client.redirectUris), [callback]);
  assert.deepEqual(JSON.parse(client.scopes).sort(), [...scopes].sort());
  assert.deepEqual(JSON.parse(client.grantTypes), ["authorization_code"]);
  assert.equal((await one("SELECT enabled FROM nathan_applications WHERE id='commons-ai'")).enabled, 0);
  assert.ok(await one("SELECT id FROM nathan_rbac_grants WHERE app_id='commons-ai' AND role_key='owner' AND principal_type='user' AND principal_id=?", user));
  const disabled = await browserRedirect(worker, authorize(clientId).url, phone.cookie);
  assert.equal(disabled.searchParams.get("error"), "client_disabled");

  await assert.rejects(submit([{ tool: "nathan_client_register", arguments: { ...registration, redirectUris: [callback + "/different"] } }], "Conflicting registration"), /existing|already|redirect/i);

  // Expire both operator sessions and every previously minted agent token.
  // The CLI must obtain fresh DPoP credentials without another passkey.
  await run("UPDATE session SET expiresAt=?", new Date(Date.now() - 60000).toISOString());
  await run("UPDATE nathan_agent_tokens SET expires_at=0");
  const expired = await worker.dispatchFetch(issuer + "/get-session", { headers: { Cookie: phone.cookie } });
  assert.equal(expired.status, 200);
  assert.ok(await expired.json() === null, "the approving user can no longer use their old session");
  assert.equal((await provision()).planId, plan.planId);
  assert.equal((await resume(plan)).state, "awaiting_readiness");
  assert.equal(observations.length, 0, "no readiness request before sealed pickup");

  const anonymous = await localFetch(origin + "/mcp/handoff", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ handoff: handoff.id })
  });

  assert.equal(anonymous.status, 404, "only the enrolled agent may pick up this handoff");
  const cwd = join(keyDir, "commons-ai");
  execFileSync("git", ["init", "-q", "--template=", cwd]);
  execFileSync("git", ["remote", "add", "forgejo", "https://git.forgegraf.com/" + target.destination + ".git"], { cwd });
  let secret;

  const delivered = await deliver({
    cwd, destination: target.destination, app: target.app, stage: target.stage, handoff: handoff.id, issuer,
    "key-thumbprint": keyThumbprint, "client-id": clientId, "key-dir": keyDir, "agent-dir": keyDir, apply: true
  }, { fetchImpl: localFetch, install: async entries => {
    assert.deepEqual(entries.map(([name]) => name), ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"]);
    assert.ok(entries[0][1] === issuer && entries[1][1] === clientId);
    secret = entries[2][1];
  } });

  assert.ok(secret);
  const replay = await pickupAgentCredential(origin, keyDir, handoff.id, localFetch);
  assert.equal(replay.status, 404, "a fresh signed request cannot pick up a spent handoff");
  assert.equal((await resume(plan)).state, "awaiting_readiness");
  assert.equal(observations.length, 1);
  assert.equal((await one("SELECT disabled FROM oauthClient WHERE clientId=?", clientId)).disabled, 1);
  assert.equal((await one("SELECT enabled FROM nathan_applications WHERE id='commons-ai'")).enabled, 0);

  assert.equal(deployments.length, 0);
  release = "deployable";
  assert.equal((await resume(plan)).state, "awaiting_readiness");
  assert.equal((await resume(plan)).state, "awaiting_readiness");
  assert.equal(deployments.length, 1, "a retry cannot dispatch an authorized deployment twice");
  assert.equal((await one("SELECT disabled FROM oauthClient WHERE clientId=?", clientId)).disabled, 1);
  assert.equal((await one("SELECT enabled FROM nathan_applications WHERE id='commons-ai'")).enabled, 0);

  release = "ready";
  await run("UPDATE nathan_agent_tokens SET expires_at=0");
  const result = await resume(plan);
  assert.equal(result.state, "completed");
  assert.equal(result.planId, plan.planId);
  assert.deepEqual(result.result.map(r => r.outcome), Array(4).fill("succeeded"));
  assert.deepEqual(result.result[3].result, { clientId, disabled: false, deliveryId: "delivery-123", deploymentId: "deploy-123" });
  assert.equal((await resume(plan)).state, "completed");
  assert.equal(observations.length, 4, "a retry must only read the completed plan");
  const row = await one("SELECT digest, registration_digest, agent_id, generation FROM nathan_agent_plans WHERE id=?", plan.planId);
  assert.match(row.registration_digest, /^[0-9a-f]{64}$/);
  assert.equal(new Set(observations.map(o => o.input.nonce)).size, observations.length);
  assert.equal(deployments[0].key, row.registration_digest);
  assert.equal(deployments[0].method, "POST");
  const { expiresAt, observedAt, ...dispatch } = deployments[0].input;
  assert.ok(expiresAt > observedAt && expiresAt <= observedAt + 30000);
  assert.deepEqual(dispatch, { ...observations[1].input, delivered: true, authorized: true, readyToDeploy: true,
    deliveryId: "delivery-123", authorizationId: "release-123" });

  for (const { method, url, input } of observations) {
    assert.equal(method, "POST");
    assert.equal(url, "https://onboarding.internal/v1/readiness");
    const { nonce, ...binding } = input;
    assert.ok(nonce);
    assert.deepEqual(binding, { ...pin, clientId, handoffId: handoff.id, planId: plan.planId, planDigest: row.digest,
      registrationDigest: row.registration_digest, agentId: row.agent_id, generation: row.generation });
  }

  assert.equal((await one("SELECT disabled FROM oauthClient WHERE clientId=?", clientId)).disabled, 0);
  assert.equal((await one("SELECT enabled FROM nathan_applications WHERE id='commons-ai'")).enabled, 1);
  assert.equal((await one("SELECT count(*) AS n FROM nathan_agent_decisions WHERE plan_id=?", plan.planId)).n, 1);

  // End-user sign-in and OIDC consent are independent of the provisioning decision.
  const endUser = await passkeySignIn(worker, origin, phone.key, user);
  assert.notEqual(endUser.id, phone.id);
  await checkSignIn(worker, endUser.cookie, clientId, secret);

  const audit = (await db.prepare("SELECT actor,action,target,outcome FROM nathan_security_audit").all()).results;
  const writes = audit.filter(row => row.action === "mcp_write" && row.outcome === "succeeded_agent_plan" && row.actor === user);
  assert.equal(writes.filter(row => row.target.includes(plan.planId)).length, 4);
  assert.equal(audit.filter(row => row.action === "agent_plan" && row.outcome === "deployment_requested").length, 1);
  assert.equal(audit.filter(row => row.action === "oauth_client_enable_approval").length, 1);
  assert.equal(audit.filter(row => row.action === "mcp_secret_handoff" && row.outcome === "picked_up").length, 1);
  assert.ok(!JSON.stringify([receipt, status, delivered, observations, deployments, result, audit]).includes(secret), "no plaintext in pages, agent receipts or audit");
});
