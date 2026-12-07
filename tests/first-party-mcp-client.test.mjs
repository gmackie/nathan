/** NATH-59: the first-party nathan-mcp client's seeding and the agent-callback page (node:sqlite D1). */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { ensureNathanMcpClient, nathanMcpClientShape, firstPartyMcpClientEnabled, NATHAN_MCP_CLIENT_ID } = await import("../src/auth/first-party-mcp-client.ts");
const { agentCallbackPage } = await import("../src/auth/agent-callback.ts");

function setup({ resource = true } = {}) {
  const db = migratedDatabase();
  if (resource) db.prepare('INSERT INTO "oauthResource"("id","identifier","name","createdAt","updatedAt") VALUES (?,?,?,?,?)').run("r1", "https://id.example.test/mcp", "MCP", "0", "0");
  const env = { DB: d1(db), NATHAN_ISSUER: "https://id.example.test" };
  const one = sql => ({ ...db.prepare(sql).get(NATHAN_MCP_CLIENT_ID) });
  const audit = () => db.prepare("SELECT outcome FROM nathan_security_audit WHERE action='first_party_client' ORDER BY rowid").all().map(r => r.outcome);
  return { db, env, one, audit };
}

test("the shape follows NATHAN_ISSUER", () => {
  assert.deepEqual(nathanMcpClientShape({ NATHAN_ISSUER: "https://id.example.test" }), {
    redirectUris: ["https://id.example.test/oauth/agent-callback", "http://localhost/callback", "http://127.0.0.1/callback"],
    resource: "https://id.example.test/mcp"
  });
});

test("created once as a public PKCE client with consent, linked to /mcp, audited", async () => {
  const t = setup();
  assert.equal(await ensureNathanMcpClient(t.env), "created");
  assert.equal(await ensureNathanMcpClient(t.env), "unchanged");
  const row = t.one('SELECT "clientSecret","tokenEndpointAuthMethod","requirePKCE","skipConsent","disabled","applicationType","scopes","grantTypes" FROM "oauthClient" WHERE "clientId"=?');
  assert.deepEqual(row, { clientSecret: null, tokenEndpointAuthMethod: "none", requirePKCE: 1, skipConsent: 0, disabled: 0, applicationType: "native",
    scopes: '["openid","nathan:read","nathan:admin","offline_access"]', grantTypes: '["authorization_code"]' });
  assert.equal(t.one('SELECT COUNT(*) AS n FROM "oauthClientResource" WHERE "clientId"=?').n, 1);
  assert.deepEqual(t.audit(), ["created"]);
});

test("concurrent first requests create one row", async () => {
  const t = setup();
  await Promise.allSettled([1, 2, 3].map(() => ensureNathanMcpClient(t.env)));
  assert.equal(t.one('SELECT COUNT(*) AS n FROM "oauthClient" WHERE "clientId"=?').n, 1);
  assert.equal(t.one('SELECT COUNT(*) AS n FROM "oauthClientResource" WHERE "clientId"=?').n, 1);
});

test("without the resource row yet, it creates the client and links it once the resource exists", async () => {
  const t = setup({ resource: false });
  assert.equal(await ensureNathanMcpClient(t.env), "created");
  assert.equal(await ensureNathanMcpClient(t.env), "unchanged", "no audit churn while the resource is missing");
  t.db.prepare('INSERT INTO "oauthResource"("id","identifier","name","createdAt","updatedAt") VALUES (?,?,?,?,?)').run("r1", "https://id.example.test/mcp", "MCP", "0", "0");
  assert.equal(await ensureNathanMcpClient(t.env), "linked");
  assert.deepEqual(t.audit(), ["created", "linked"]);
});

test("drift is put back, including a secret, skipped consent or extra redirect, but disabled stays", async () => {
  const t = setup();
  await ensureNathanMcpClient(t.env);
  t.db.prepare('UPDATE "oauthClient" SET "disabled"=1, "clientSecret"=\'x\', "skipConsent"=1, "redirectUris"=\'["https://evil.example/cb"]\', "scopes"=\'["openid"]\', ' +
    '"postLogoutRedirectUris"=\'["https://evil.example/out"]\', "backchannelLogoutUri"=\'https://evil.example/bc\', "uri"=\'https://evil.example\' WHERE "clientId"=?').run(NATHAN_MCP_CLIENT_ID);
  assert.equal(await ensureNathanMcpClient(t.env), "reconciled");
  const row = t.one('SELECT "disabled","clientSecret","skipConsent","redirectUris","scopes" FROM "oauthClient" WHERE "clientId"=?');
  assert.equal(row.disabled, 1);
  assert.equal(row.clientSecret, null);
  assert.equal(row.skipConsent, 0);
  assert.match(row.redirectUris, /agent-callback/);
  const extras = t.one('SELECT "postLogoutRedirectUris","backchannelLogoutUri","uri" FROM "oauthClient" WHERE "clientId"=?');
  assert.deepEqual(extras, { postLogoutRedirectUris: null, backchannelLogoutUri: null, uri: null });
  assert.deepEqual(t.audit(), ["created", "reconciled"]);
});

test("the agent-callback page echoes no query value and runs nothing", async () => {
  const evil = "<script>alert(1)</script>";
  const ok = agentCallbackPage(new Request("https://id.example.test/oauth/agent-callback?code=" + encodeURIComponent(evil) + "&state=s" + encodeURIComponent(evil)));
  assert.equal(ok.status, 200);
  const html = await ok.text();
  assert.ok(!html.includes(evil) && !html.includes("alert"));
  assert.match(ok.headers.get("Content-Security-Policy"), /default-src 'none'/);
  const denied = agentCallbackPage(new Request("https://id.example.test/oauth/agent-callback?error=" + encodeURIComponent(evil)));
  assert.equal(denied.status, 400);
  assert.ok(!(await denied.text()).includes("alert"));
  assert.equal(agentCallbackPage(new Request("https://id.example.test/oauth/agent-callback", { method: "POST" })).status, 405);
});

test("a nathan-mcp row an administrator created is never taken over", async () => {
  const t = setup();
  t.db.prepare('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","tokenEndpointAuthMethod") VALUES (?,?,?,?,0,?)')
    .run("own", NATHAN_MCP_CLIENT_ID, "Mine", '["https://mine.example/cb"]', "client_secret_basic");
  assert.equal(await ensureNathanMcpClient(t.env), "foreign");
  assert.equal(t.one('SELECT "redirectUris" FROM "oauthClient" WHERE "clientId"=?').redirectUris, '["https://mine.example/cb"]');
  assert.deepEqual(t.audit(), []);
});

test("NATHAN_MCP_FIRST_PARTY_CLIENT=false turns it off", () => {
  assert.equal(firstPartyMcpClientEnabled({}), true);
  assert.equal(firstPartyMcpClientEnabled({ NATHAN_MCP_FIRST_PARTY_CLIENT: "false" }), false);
});
