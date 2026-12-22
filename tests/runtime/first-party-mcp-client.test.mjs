/**
 * NATH-59 in workerd: on a fresh issuer with no client registered in Studio, an agent reaches the
 * admin MCP server through the built-in public client `nathan-mcp`. The owner signs in (an enrolled,
 * stepped-up administrator session here), sees Better Auth's consent screen, and the agent redeems
 * the code with its PKCE verifier at a loopback port or the agent-callback page, then calls tools.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { authWorker, randomKey, enrollAdmin, insertSession } from "./helpers.mjs";
import { signedOAuthQuery } from "../../src/auth/oauth-query.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";

const HOST = "id.example.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const SECRET = randomKey() + randomKey();
let mf, db, admin;
after(() => mf?.dispose());
before(async () => {
  mf = await authWorker(HOST, { NATHAN_MCP_WRITE_ENABLED: "true", BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, SECRET);
});
const fetchIt = (url, init = {}) => mf.dispatchFetch(url, { redirect: "manual", ...init });

function authorizeUrl({ redirectUri, scope = "openid nathan:admin", clientId = "nathan-mcp" }) {
  const verifier = randomKey() + randomKey(), state = randomKey();
  const query = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope, state,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource: ORIGIN + "/mcp" });
  return { url: ISSUER + "/oauth2/authorize?" + query, verifier, state };
}
/** Authorize as the signed-in owner, accept Better Auth's consent screen, return the callback URL. */
/** The first hop adds prompt=consent (nathan-mcp always shows the consent screen). */
async function authorizeHop(url, cookie) {
  const hop = await fetchIt(url, { headers: { Cookie: cookie } });
  const next = new URL(hop.headers.get("Location") ?? "", ORIGIN);
  if (hop.status === 302 && next.pathname === "/api/auth/oauth2/authorize") {
    assert.equal(next.searchParams.get("prompt"), "consent");
    return fetchIt(next.href, { headers: { Cookie: cookie } });
  }
  return hop;
}
async function signInAndConsent(flow, cookie = admin.cookie) {
  const first = await authorizeHop(flow.url, cookie);
  const location = new URL(first.headers.get("Location") ?? (await first.json()).url, ORIGIN);
  assert.equal(location.origin + location.pathname, ORIGIN + "/consent", "nathan-mcp never skips consent");
  assert.equal(location.searchParams.get("client_id"), "nathan-mcp");
  await (await fetchIt(location.href, { headers: { Cookie: cookie } })).text();
  const response = await fetchIt(ISSUER + "/oauth2/consent", { method: "POST",
    headers: { Cookie: cookie, Origin: ORIGIN, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ accept: true, oauth_query: signedOAuthQuery(location.search) }) });
  assert.equal(response.status, 200, await response.clone().text());
  return new URL((await response.json()).url);
}
async function redeem(callback, flow, redirectUri) {
  assert.equal(callback.searchParams.get("state"), flow.state);
  const response = await fetchIt(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: callback.searchParams.get("code"), redirect_uri: redirectUri,
      client_id: "nathan-mcp", code_verifier: flow.verifier, resource: ORIGIN + "/mcp" }).toString() });
  const body = await response.json();
  assert.equal(response.status, 200, JSON.stringify(body));
  return body.access_token;
}
async function tools(token) {
  const response = await fetchIt(ORIGIN + "/mcp", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json",
    "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: {
      "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } }) });
  return { status: response.status, names: response.status === 200 ? (await response.json()).result.tools.map(t => t.name) : [] };
}

test("no client is registered until an authorization names nathan-mcp, which creates it once and audits it", async () => {
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM "oauthClient"').first()).n, 0);
  const flow = authorizeUrl({ redirectUri: "http://localhost:49321/callback" });
  const callback = await signInAndConsent(flow);
  assert.equal(callback.origin + callback.pathname, "http://localhost:49321/callback", "any loopback port, exact path");
  const token = await redeem(callback, flow, "http://localhost:49321/callback");
  const claims = JSON.parse(Buffer.from(token.split(".")[1], "base64url"));
  assert.equal(claims.client_id, "nathan-mcp");
  assert.equal(claims.sid, admin.id);
  const listed = await tools(token);
  assert.equal(listed.status, 200);
  assert.ok(listed.names.includes("nathan_client_register"), "write tools for a stepped-up administrator");
  const row = await db.prepare('SELECT "clientSecret","tokenEndpointAuthMethod","requirePKCE","skipConsent","disabled" FROM "oauthClient" WHERE "clientId"=?').bind("nathan-mcp").first();
  assert.deepEqual({ ...row }, { clientSecret: null, tokenEndpointAuthMethod: "none", requirePKCE: 1, skipConsent: 0, disabled: 0 });
  // A second authorization changes nothing and writes no audit row.
  // A second authorization shows consent again (never remembered) and writes no seeding audit row.
  await signInAndConsent(authorizeUrl({ redirectUri: "http://127.0.0.1:50000/callback" }));
  const audit = await db.prepare("SELECT outcome FROM nathan_security_audit WHERE action='first_party_client' ORDER BY rowid").all();
  assert.deepEqual(audit.results.map(r => r.outcome), ["created"]);
});

test("the agent-callback redirect works and its page echoes nothing", async () => {
  const redirectUri = ORIGIN + "/oauth/agent-callback";
  const flow = authorizeUrl({ redirectUri });
  const callback = await signInAndConsent(flow);
  assert.equal(callback.origin + callback.pathname, redirectUri);
  const page = await fetchIt(callback.href);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(!html.includes(callback.searchParams.get("code")) && !html.includes(flow.state), "no query value in the page");
  assert.doesNotMatch(html, /<script/i);
  assert.match(page.headers.get("Content-Security-Policy"), /default-src 'none'/);
  assert.equal(page.headers.get("Referrer-Policy"), "no-referrer");
  assert.match(page.headers.get("Cache-Control"), /no-store/);
  assert.ok((await tools(await redeem(callback, flow, redirectUri))).names.includes("nathan_client_register"));
});

test("other redirects, a missing verifier and a non-admin user get nothing", async () => {
  for (const bad of ["http://localhost:49321/other", "https://evil.example/callback", "http://localhost.evil.example/callback", "https://id.example.test/oauth/agent-callback/x"]) {
    const response = await authorizeHop(authorizeUrl({ redirectUri: bad }).url, admin.cookie);
    const location = response.headers.get("Location") ?? "";
    assert.ok(!location.startsWith(bad), "no redirect to " + bad);
    assert.ok(!/[?&]code=/.test(location), "no code for " + bad);
  }
  // The code is useless without the verifier.
  const flow = authorizeUrl({ redirectUri: "http://127.0.0.1:41000/callback" });
  const callback = await signInAndConsent(flow);
  const stolen = await fetchIt(ISSUER + "/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: callback.searchParams.get("code"), redirect_uri: "http://127.0.0.1:41000/callback",
      client_id: "nathan-mcp", code_verifier: randomKey() + randomKey(), resource: ORIGIN + "/mcp" }).toString() });
  assert.notEqual(stolen.status, 200);
  // Stop an ineligible grant at consent before returning an unusable token.
  await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,?,?,\'user\')')
    .bind("u-plain", "Plain", "plain@example.test", new Date().toISOString(), new Date().toISOString()).run();
  const plain = await insertSession(db, SECRET, "u-plain");
  const plainFlow = authorizeUrl({ redirectUri: "http://127.0.0.1:41001/callback" });
  const first = await authorizeHop(plainFlow.url, plain.cookie);
  const location = first.headers.get("Location") ?? "";
  if (/\/consent/.test(location)) {
    const blocked = await fetchIt(ISSUER + "/oauth2/consent", { method: "POST",
      headers: { Cookie: plain.cookie, Origin: ORIGIN, "Content-Type": "application/json" },
      body: JSON.stringify({ accept: true, oauth_query: signedOAuthQuery(new URL(location,ORIGIN).search) }) });

    assert.equal(blocked.status,403);
  } else {
    assert.ok(!/[?&]code=/.test(location), "no code for a non-administrator");
  }
});

test("an owner's disable sticks, and drift is put back", async () => {
  await db.prepare('UPDATE "oauthClient" SET "disabled"=1, "redirectUris"=?, "skipConsent"=1 WHERE "clientId"=?')
    .bind(JSON.stringify(["https://evil.example/callback"]), "nathan-mcp").run();
  await authorizeHop(authorizeUrl({ redirectUri: "http://localhost:49321/callback" }).url, admin.cookie);
  const row = await db.prepare('SELECT "disabled","redirectUris","skipConsent" FROM "oauthClient" WHERE "clientId"=?').bind("nathan-mcp").first();
  assert.equal(row.disabled, 1, "still disabled");
  assert.equal(row.skipConsent, 0);
  assert.deepEqual(JSON.parse(row.redirectUris), [ORIGIN + "/oauth/agent-callback", "http://localhost/callback", "http://127.0.0.1/callback"]);
  const audit = await db.prepare("SELECT outcome FROM nathan_security_audit WHERE action='first_party_client' ORDER BY rowid DESC LIMIT 1").first();
  assert.equal(audit.outcome, "reconciled");
});

test("prompt=none is refused, so a remembered session can never mint an administrator code silently", async () => {
  const flow = authorizeUrl({ redirectUri: "http://localhost:49321/callback" });
  const response = await fetchIt(flow.url + "&prompt=none", { headers: { Cookie: admin.cookie } });
  assert.equal(response.status, 400);
  assert.ok(!/[?&]code=/.test(response.headers.get("Location") ?? ""));
});

test("a form POST naming nathan-mcp is refused, so the consent rule cannot be bypassed through the body", async () => {
  const flow = authorizeUrl({ redirectUri: "http://127.0.0.1:41002/callback" });
  const body = new URL(flow.url).searchParams.toString();
  for (const url of [ISSUER + "/oauth2/authorize", ISSUER + "/oauth2/authorize?client_id=other"]) {
    const response = await fetchIt(url, { method: "POST", headers: { Cookie: admin.cookie, "Content-Type": "application/x-www-form-urlencoded" }, body });
    assert.equal(response.status, 400);
    assert.ok(!/[?&]code=/.test(response.headers.get("Location") ?? ""));
  }
});

const enable = () => db.prepare('UPDATE "oauthClient" SET "disabled"=0 WHERE "clientId"=?').bind("nathan-mcp").run();

test("no consent for nathan-mcp is left behind for a resume path to reuse", async () => {
  await enable();
  await signInAndConsent(authorizeUrl({ redirectUri: "http://127.0.0.1:41003/callback" }));
  assert.ok((await db.prepare('SELECT COUNT(*) AS n FROM "oauthConsent" WHERE "clientId"=?').bind("nathan-mcp").first()).n >= 1);
  // The next authorization (before any sign-in or consent) drops it.
  await fetchIt(authorizeUrl({ redirectUri: "http://127.0.0.1:41004/callback" }).url, { headers: { Cookie: admin.cookie } });
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM "oauthConsent" WHERE "clientId"=?').bind("nathan-mcp").first()).n, 0);
});

test("the consent page warns that this is administrator access and names the destination", async () => {
  await enable();
  const flow = authorizeUrl({ redirectUri: ORIGIN + "/oauth/agent-callback" });
  const first = await authorizeHop(flow.url, admin.cookie);
  const consent = new URL(first.headers.get("Location") ?? (await first.json()).url, ORIGIN);
  assert.equal(consent.pathname, "/consent");
  const html = await (await fetchIt(consent.href, { headers: { Cookie: admin.cookie } })).text();
  assert.match(html, /administrator access/);
  assert.match(html, /oauth\/agent-callback/);
});

test("a stale administrator can verify on the signed grant and return to the original PKCE callback", async () => {
  const { passkeySignIn, softwarePasskey } = await import("./passkey-authenticator.mjs");
  const key = softwarePasskey();
  await db.prepare("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='admin-1'").bind(key.publicKey, key.credentialId).run();
  const stale = await insertSession(db, SECRET, "admin-1");
  await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) VALUES (?,'admin-1','passkey',unixepoch()-901)").bind(stale.id).run();
  const redirectUri = "http://127.0.0.1:43218/callback";
  const flow = authorizeUrl({ redirectUri });
  const hop = await authorizeHop(flow.url, stale.cookie);
  const grant = new URL(hop.headers.get("Location") ?? (await hop.json()).url, ORIGIN);
  const page = async cookie => (await fetchIt(grant.href, { headers: { Cookie: cookie } })).text();

  const submit = (cookie, accept) => fetchIt(ISSUER + "/oauth2/consent", { method: "POST",
    headers: { Cookie: cookie, Origin: ORIGIN, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ accept, oauth_query: signedOAuthQuery(grant.search) }) });

  const html = await page(stale.cookie);
  assert.match(html, /data-passkey-step-up/);
  assert.match(html, /data-consent="deny"/);
  assert.doesNotMatch(html, /data-consent="allow"|data-consent-totp/);
  const refused = await submit(stale.cookie, true);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).code, "CONSENT_VERIFICATION_REQUIRED");
  const modified = new URL(grant);
  modified.searchParams.set("state", "different");
  const invalid = await fetchIt(modified.href, { headers: { Cookie: stale.cookie } });
  assert.equal(invalid.status, 400);
  assert.doesNotMatch(await invalid.text(), /data-passkey-step-up/);
  const fresh = await passkeySignIn(mf, ORIGIN, key, "admin-1");
  const resumed = await page(fresh.cookie);
  assert.doesNotMatch(resumed, /data-passkey-step-up/);
  assert.match(resumed, /data-consent="allow"/);
  assert.equal((await submit(stale.cookie, true)).status, 403, "another session cannot borrow the verification");
  const callback = new URL((await (await submit(fresh.cookie, true)).json()).url);
  assert.equal(callback.origin + callback.pathname, redirectUri);
  const access = await redeem(callback, flow, redirectUri);
  assert.equal(JSON.parse(Buffer.from(access.split(".")[1], "base64url")).sid, fresh.id);
  assert.equal((await tools(access)).status, 200);
  await db.prepare("DELETE FROM nathan_admin_assurance WHERE session_id=?").bind(fresh.id).run();
  assert.equal((await submit(fresh.cookie, true)).status, 403, "recheck on Allow");
  const denial = new URL((await (await submit(fresh.cookie, false)).json()).url);
  assert.equal(denial.searchParams.get("error"), "access_denied");
  assert.equal(denial.searchParams.get("state"), flow.state);
  assert.equal(denial.searchParams.has("code"), false);
});

test("a second eligible administrator cannot take over another account's signed consent on reload or Allow", async () => {
  const { passkeySignIn, softwarePasskey } = await import("./passkey-authenticator.mjs");
  const key = softwarePasskey();
  const run = (sql, ...params) => db.prepare(sql).bind(...params).run();
  await run("INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES ('peer','Peer','peer@example.test',1,datetime('now'),datetime('now'),'admin')");
  await run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('peer','peer@example.test','admin-1')");
  await run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('pk-peer',?,'peer',?,0,'singleDevice',0)", key.publicKey, key.credentialId);
  await run("INSERT INTO twoFactor(id,secret,backupCodes,userId,verified) VALUES ('tf-peer','x','x','peer',1)");
  const stale = await insertSession(db, SECRET, "admin-1");

  const start = async cookie => {
    const response = await authorizeHop(authorizeUrl({ redirectUri: "http://127.0.0.1:43219/callback" }).url, cookie);
    const location = new URL(response.headers.get("Location") ?? (await response.json()).url, ORIGIN);
    assert.equal(location.pathname, "/consent");

    return {
      view: session => fetchIt(location.href, { headers: { Cookie: session.cookie } }),
      submit: (session, accept = true) => fetchIt(ISSUER + "/oauth2/consent", { method: "POST",
        headers: { Cookie: session.cookie, Origin: ORIGIN, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ accept, oauth_query: signedOAuthQuery(location.search) }) })
    };
  };

  const grant = await start(stale.cookie);
  assert.match(await (await grant.view(stale)).text(), /data-passkey-step-up/);
  const peer = await passkeySignIn(mf, ORIGIN, key, "peer");
  assert.equal((await grant.submit(peer)).status, 403);
  assert.equal((await grant.view(peer)).status, 403);
  assert.equal((await grant.submit(peer)).status, 403);
  assert.match(await (await grant.view(admin)).text(), /data-consent="allow"/);
  assert.equal((await grant.submit(peer)).status, 403, "stale tab after another account signed in");
  const denied = await grant.submit(stale, false);
  assert.equal(new URL((await denied.json()).url).searchParams.get("error"), "access_denied");
  const own = await start(peer.cookie);
  assert.equal((await own.submit(peer)).status, 403, "Allow cannot create a first-view binding");
  assert.match(await (await own.view(peer)).text(), /data-consent="allow"/);
  assert.equal((await own.submit(peer)).status, 200);
});
