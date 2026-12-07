/**
 * NATH-68 (owner decision 2026-12-07) in workerd: an agent's admin MCP token can ask to enable a
 * client only a person may enable, and gets a one-time link; an allowlisted administrator with a
 * fresh passkey verification approves it at /approve/oauth-client/<token>. Proves on the built
 * identity Worker that:
 * - the NATH-68 review B1 cycle (disable, redirect to an attacker, enable) still can't enable a client
 *   without a person, and neither can enabling an admin MCP client;
 * - the page shows nothing to a signed-out visitor, a non-administrator or an administrator without
 *   a fresh passkey, and only a real passkey sign-in (Better Auth's endpoints, the Worker's own
 *   evidence hook) opens it;
 * - each decision takes its own passkey tap made after the request (review S1): a verification from
 *   before the request, or one that already decided another approval, only gets the step-up;
 * - the approval is one-time, expires, and is void after a redirect change or any other client change;
 * - the page shows the asking MCP client, why a person is needed, the previous redirect URIs and the
 *   client's authentication, post-logout redirects and PKCE rule (review S3);
 * - POSTs need the same origin and the session-bound CSRF token;
 * - ordinary never-enabled sign-in clients still enable over MCP directly.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { authWorker, randomKey, enrollAdmin, insertSession, nathanUserToken, studioPost } from "./helpers.mjs";
import { passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";

const HOST = "id.example.test";
const ORIGIN = "https://" + HOST;
const ISSUER = ORIGIN + "/api/auth";
const AGENT_REDIRECT = "https://agent.example.test/callback";
const T3 = "http://127.0.0.1:3773/oauth/mcp-client/callback";
const APP = "https://app.example.test/api/auth/callback/nathan";
const SECRET = randomKey() + randomKey();

let mf, db, worker, admin, token, passkey, agentClient;
after(() => mf?.dispose());

before(async () => {
  mf = await authWorker(HOST, { NATHAN_MCP_WRITE_ENABLED: "true", BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
  admin = await enrollAdmin(db, SECRET);
  passkey = softwarePasskey();
  await db.prepare("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='admin-1'").bind(passkey.publicKey, passkey.credentialId).run();
  // The agent's MCP client, registered in Identity Studio as an administrator would.
  const created = await studioPost(worker, ORIGIN, "/studio/api/clients", { name: "Agent", kind: "mcp", publicClient: true, redirectUri: AGENT_REDIRECT }, admin.cookie);
  assert.equal(created.status, 200, await created.clone().text());
  agentClient = (await created.json()).client_id;
  await db.prepare('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId"=?').bind(agentClient).run();
  token = await nathanUserToken(worker, { issuer: ISSUER, cookie: admin.cookie, clientId: agentClient, redirectUri: AGENT_REDIRECT,
    scope: "openid nathan:read nathan:admin", resource: ORIGIN + "/mcp" });
});

let rpcId = 0;
async function call(name, args) {
  const response = await worker.fetch(ORIGIN + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method: "tools/call", params: { name, arguments: args,
      _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {} } } })
  });
  const text = await response.text();
  assert.equal(response.status, 200, text);
  const result = JSON.parse(text).result;
  return { isError: result.isError === true, text: result.content[0].text, value: result.isError ? null : JSON.parse(result.content[0].text) };
}
const enable = clientId => call("nathan_client_set_disabled", { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId });
const disabled = async clientId => (await db.prepare('SELECT "disabled" FROM "oauthClient" WHERE "clientId"=?').bind(clientId).first()).disabled;
const page = (url, cookie, init = {}) => worker.fetch(url, { ...init, headers: { ...(cookie ? { Cookie: cookie } : {}), ...init.headers } });
const csrfOf = html => /name="csrf" value="([^"]+)"/.exec(html)?.[1];
function post(url, cookie, fields, headers = {}) {
  return page(url, cookie, { method: "POST", body: new URLSearchParams(fields).toString(),
    headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded", ...headers } });
}
async function requestApproval(clientId) {
  const result = await enable(clientId);
  assert.ok(!result.isError, result.text);
  assert.equal(result.value.approvalRequired, true);
  assert.match(result.value.approvalUrl, new RegExp("^" + ORIGIN + "/approve/oauth-client/[A-Za-z0-9_-]{43}$"));
  assert.equal(await disabled(clientId), 1, "asking to enable never enables a Studio-only client");
  return result.value;
}

let adminMcpClient, signInClient;

test("an admin MCP client and the B1 cycle get an approval link, never an enabled client; ordinary onboarding enables directly", async () => {
  const registered = await call("nathan_client_register", { app: "t3", stage: "desktop", name: "T3 Code", purpose: "admin-mcp", redirectUris: [T3],
    confirm: "CONFIRM REGISTER ADMIN MCP t3/desktop" });
  assert.ok(!registered.isError, registered.text);
  adminMcpClient = registered.value.clientId;
  await requestApproval(adminMcpClient);

  // An ordinary public sign-in client, never enabled: MCP enables it directly, as before.
  const app = await call("nathan_client_register", { app: "app", stage: "staging", name: "App", clientType: "public", redirectUris: [APP],
    confirm: "CONFIRM REGISTER app/staging" });
  assert.ok(!app.isError, app.text);
  signInClient = app.value.clientId;
  const direct = await enable(signInClient);
  assert.ok(!direct.isError, direct.text);
  assert.equal(direct.value.disabled, false);
  assert.equal(direct.value.approvalRequired, undefined);
  assert.equal(await disabled(signInClient), 0);

  // B1: a stolen token disables the live client, points it at an attacker and enables it. The last
  // step only yields an approval link for a person.
  const off = await call("nathan_client_set_disabled", { clientId: signInClient, disabled: true, confirm: "CONFIRM DISABLE " + signInClient });
  assert.ok(!off.isError, off.text);
  const moved = await call("nathan_client_update_redirects", { clientId: signInClient, redirectUris: ["https://attacker.example/cb"], confirm: "CONFIRM REDIRECTS " + signInClient });
  assert.ok(!moved.isError, moved.text);
  await requestApproval(signInClient);

  const status = await call("nathan_client_approval_status", { clientId: signInClient });
  assert.ok(!status.isError, status.text);
  assert.equal(status.value.state, "pending");
  assert.ok(!status.text.includes("/approve/"), "the status tool never returns the link");

  // Review N3: an approval-only set_disabled is audited as a request, not as a successful write.
  const writes = (await db.prepare("SELECT outcome FROM nathan_security_audit WHERE action='mcp_write' AND target='nathan_client_set_disabled' ORDER BY rowid").all()).results.map(r => r.outcome);
  assert.deepEqual(writes, ["approval_requested", "succeeded", "succeeded", "approval_requested"]);
});

test("the approval page shows nothing without an administrator's fresh passkey, and only a passkey sign-in opens it", async () => {
  const { approvalUrl } = await requestApproval(adminMcpClient);

  const signedOut = await page(approvalUrl);
  assert.equal(signedOut.status, 401);
  const outHtml = await signedOut.text();
  assert.ok(!outHtml.includes(adminMcpClient) && !outHtml.includes(T3), "no request details before step-up");
  assert.match(outHtml, /data-passkey-step-up/);
  assert.match(signedOut.headers.get("Content-Security-Policy"), /script-src [^;]*'nonce-/);

  // An administrator session without a passkey verification: step-up only.
  const plain = await insertSession(db, SECRET, "admin-1");
  const unverified = await page(approvalUrl, plain.cookie);
  assert.equal(unverified.status, 401);
  assert.ok(!(await unverified.text()).includes(adminMcpClient));
  // ... and it cannot approve by posting either.
  const blind = await post(approvalUrl, plain.cookie, { decision: "approve", csrf: "x" });
  assert.equal(blind.status, 403);
  // A verification older than 15 minutes is not fresh.
  await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) VALUES (?,?,'passkey',unixepoch()-1000)").bind(plain.id, "admin-1").run();
  assert.equal((await page(approvalUrl, plain.cookie)).status, 401);

  // A signed-in account that is not an administrator, even with a passkey verification.
  const now = new Date().toISOString();
  await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,?,?)').bind("u-member", "Member", "member@example.test", now, now).run();
  const member = await insertSession(db, SECRET, "u-member");
  await db.prepare("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')").bind(member.id, "u-member").run();
  const notAdmin = await page(approvalUrl, member.cookie);
  assert.equal(notAdmin.status, 403);
  assert.ok(!(await notAdmin.text()).includes(adminMcpClient));
  assert.equal((await post(approvalUrl, member.cookie, { decision: "approve", csrf: "x" })).status, 403);

  // A real passkey sign-in records fresh evidence on a new session, which opens the page.
  const stepped = await passkeySignIn(mf, ORIGIN, passkey, "admin-1");
  const opened = await page(approvalUrl, stepped.cookie);
  assert.equal(opened.status, 200);
  const html = await opened.text();
  for (const shown of [adminMcpClient, T3, "nathan:admin", ORIGIN + "/mcp", "admin@example.test", "T3 Code",
    // Review S3: the asking MCP client, why a person must enable it, authentication and PKCE.
    agentClient, "It can get administrator MCP access", "Client authentication", ">none<", "PKCE: Required (public client)", "Post-logout redirect URIs"])
    assert.ok(html.includes(shown), shown);
  assert.ok(!html.includes("before the change over MCP"), "no previous redirects without a redirect change");
  assert.match(opened.headers.get("Content-Security-Policy"), /script-src 'none'/);
  assert.equal(await disabled(adminMcpClient), 1, "viewing changes nothing");
});

test("approve needs the same origin, the session's CSRF token and its own passkey tap, enables once, and the link can't be reused", async () => {
  const { approvalUrl } = await requestApproval(adminMcpClient);
  // The B1 client asks too, so two approvals are pending when the administrator taps once.
  const second = await requestApproval(signInClient);
  const stepped = await passkeySignIn(mf, ORIGIN, passkey, "admin-1");
  const secondPage = await page(second.approvalUrl, stepped.cookie);
  assert.equal(secondPage.status, 200);
  const secondHtml = await secondPage.text();
  // Review S3: the B1 client shows why it needs a person and the redirects of the live app.
  for (const shown of ["It was disabled over MCP while it was live", "Its redirect URIs were changed over MCP", "Redirect URIs before the change over MCP", APP, "https://attacker.example/cb"])
    assert.ok(secondHtml.includes(shown), shown);
  const secondCsrf = csrfOf(secondHtml);
  const csrf = csrfOf(await (await page(approvalUrl, stepped.cookie)).text());
  assert.ok(csrf);

  assert.equal((await post(approvalUrl, stepped.cookie, { decision: "approve", csrf }, { Origin: "https://evil.example" })).status, 403);
  assert.equal((await post(approvalUrl, stepped.cookie, { decision: "approve", csrf }, { "Sec-Fetch-Site": "cross-site" })).status, 403);
  assert.equal((await post(approvalUrl, stepped.cookie, { decision: "approve", csrf: csrf.slice(1) + "A" })).status, 403);
  // Another administrator session's token doesn't carry over.
  const other = await passkeySignIn(mf, ORIGIN, passkey, "admin-1");
  assert.equal((await post(approvalUrl, other.cookie, { decision: "approve", csrf })).status, 403);
  assert.equal(await disabled(adminMcpClient), 1);

  const before = await db.prepare('SELECT "updatedAt" FROM "oauthClient" WHERE "clientId"=?').bind(adminMcpClient).first();
  const approved = await post(approvalUrl, stepped.cookie, { decision: "approve", csrf });
  assert.equal(approved.status, 200, await approved.clone().text());
  assert.match(await approved.text(), /Client enabled/);
  assert.equal(approved.headers.get("Location"), null, "no redirect");
  assert.equal(await disabled(adminMcpClient), 0);
  // Review N4: stamped like Studio's enable.
  const stamped = await db.prepare('SELECT "updatedAt" FROM "oauthClient" WHERE "clientId"=?').bind(adminMcpClient).first();
  assert.notEqual(stamped.updatedAt, before.updatedAt);
  assert.ok(Math.abs(Date.parse(stamped.updatedAt) - Date.now()) < 60_000, stamped.updatedAt);
  const reg = await db.prepare("SELECT studio_enable_required FROM nathan_mcp_client_registrations WHERE client_id=?").bind(adminMcpClient).first();
  assert.equal(reg.studio_enable_required, 0);
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals").first()).n, 1, "only the B1 client's request is left");

  // Review S1: that tap decided one approval. The second, requested before it and shown with it,
  // now needs a new tap: the page shows only the step-up and the form changes nothing.
  const reused = await page(second.approvalUrl, stepped.cookie);
  assert.equal(reused.status, 401);
  assert.ok(!(await reused.text()).includes(signInClient));
  assert.equal((await post(second.approvalUrl, stepped.cookie, { decision: "approve", csrf: secondCsrf })).status, 403);
  assert.equal(await disabled(signInClient), 1);
  const again = await passkeySignIn(mf, ORIGIN, passkey, "admin-1");
  assert.equal((await page(second.approvalUrl, again.cookie)).status, 200, "a new tap opens it");

  // One-time: the same link and form do nothing more.
  assert.equal((await post(approvalUrl, stepped.cookie, { decision: "approve", csrf })).status, 410);
  assert.equal((await page(approvalUrl, stepped.cookie)).status, 410);

  const status = await call("nathan_client_approval_status", { clientId: adminMcpClient });
  assert.equal(status.value.state, "enabled");
  assert.equal(status.value.lastDecision.outcome, "approved");
  const audit = (await db.prepare("SELECT action, outcome, actor FROM nathan_security_audit WHERE action IN ('oauth_client_enable_approval','oauth_client_enable') AND target LIKE ? ORDER BY rowid").bind(adminMcpClient + "%").all()).results;
  assert.deepEqual(audit.filter(r => r.outcome !== "requested").map(r => r.action + ":" + r.outcome),
    ["oauth_client_enable:succeeded_passkey_approval", "oauth_client_enable_approval:approved"]);
  assert.ok(audit.some(r => r.outcome === "requested" && r.actor === "admin-1"));
  const allAudit = JSON.stringify((await db.prepare("SELECT * FROM nathan_security_audit").all()).results);
  assert.ok(!allAudit.includes(approvalUrl.split("/").pop()), "the approval token is never audited");
});

test("an expired approval, or one followed by a client change, fails closed; deny keeps the client disabled", async () => {
  const tap = () => passkeySignIn(mf, ORIGIN, passkey, "admin-1");
  let stepped = await tap();

  // Review S1: a verification made before the request doesn't open it.
  const early = await requestApproval(signInClient);
  await db.prepare("UPDATE nathan_oauth_client_approvals SET created_at=created_at+5 WHERE client_id=?").bind(signInClient).run();
  const earlyPage = await page(early.approvalUrl, stepped.cookie);
  assert.equal(earlyPage.status, 401);
  assert.ok(!(await earlyPage.text()).includes(signInClient));
  assert.equal((await post(early.approvalUrl, stepped.cookie, { decision: "approve", csrf: "x" })).status, 403);
  assert.equal(await disabled(signInClient), 1);

  const expiring = await requestApproval(signInClient);
  await db.prepare("UPDATE nathan_oauth_client_approvals SET created_at=created_at-700, expires_at=expires_at-700").run();
  assert.equal((await page(expiring.approvalUrl, stepped.cookie)).status, 410);
  assert.equal(await disabled(signInClient), 1);

  const changed = await requestApproval(signInClient);
  stepped = await tap();
  const csrf = csrfOf(await (await page(changed.approvalUrl, stepped.cookie)).text());
  const moved = await call("nathan_client_update_redirects", { clientId: signInClient, redirectUris: ["https://attacker2.example/cb"], confirm: "CONFIRM REDIRECTS " + signInClient });
  assert.ok(!moved.isError, moved.text);
  assert.equal((await post(changed.approvalUrl, stepped.cookie, { decision: "approve", csrf })).status, 410);
  assert.equal((await page(changed.approvalUrl, stepped.cookie)).status, 410);
  assert.equal(await disabled(signInClient), 1);

  // Review S2: so does a change to any other column, such as the name, the JWKS or back-channel logout URI.
  for (const column of ["name", "jwksUri", "backchannelLogoutUri"]) {
    const original = (await db.prepare('SELECT "' + column + '" AS v FROM "oauthClient" WHERE "clientId"=?').bind(signInClient).first()).v;
    const voided = await requestApproval(signInClient);
    await db.prepare('UPDATE "oauthClient" SET "' + column + '"=? WHERE "clientId"=?').bind("https://attacker.example/" + column, signInClient).run();
    assert.equal((await page(voided.approvalUrl, stepped.cookie)).status, 410, column);
    // Put it back: Better Auth refuses later updates of a public client with a JWKS URI.
    await db.prepare('UPDATE "oauthClient" SET "' + column + '"=? WHERE "clientId"=?').bind(original, signInClient).run();
  }

  // A changed client whose approval row survived (the fingerprint check behind the triggers).
  const stale = await requestApproval(signInClient);
  stepped = await tap();
  await db.prepare("UPDATE nathan_oauth_client_approvals SET fingerprint=? WHERE client_id=?").bind("0".repeat(64), signInClient).run();
  assert.equal((await page(stale.approvalUrl, stepped.cookie)).status, 409);
  assert.equal(await disabled(signInClient), 1);

  const denied = await requestApproval(signInClient);
  stepped = await tap();
  const denyCsrf = csrfOf(await (await page(denied.approvalUrl, stepped.cookie)).text());
  // Review N1: two concurrent denials decide it, and audit it, once.
  const responses = await Promise.all([1, 2].map(() => post(denied.approvalUrl, stepped.cookie, { decision: "deny", csrf: denyCsrf })));
  const statuses = responses.map(r => r.status).sort();
  // The loser finds the approval gone (410) or, if it read it first, the tap already used (403).
  assert.equal(statuses[0], 200, String(statuses));
  assert.ok([403, 410].includes(statuses[1]), String(statuses));
  assert.equal(await disabled(signInClient), 1);
  assert.equal((await call("nathan_client_approval_status", { clientId: signInClient })).value.lastDecision.outcome, "denied");
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM nathan_security_audit WHERE action='oauth_client_enable_approval' AND outcome='denied'").first()).n, 1);
  assert.equal((await page("https://" + HOST + "/approve/oauth-client/not-a-token", stepped.cookie)).status, 404);

  // Review N2: Identity Studio's disable settles a pending request too.
  await requestApproval(signInClient);
  const off = await studioPost(worker, ORIGIN, "/studio/api/clients/status", { clientId: signInClient, disabled: true }, admin.cookie);
  assert.equal(off.status, 200, await off.clone().text());
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals").first()).n, 0);

  // Identity Studio's enable still works and settles any pending request.
  await requestApproval(signInClient);
  const studio = await studioPost(worker, ORIGIN, "/studio/api/clients/status", { clientId: signInClient, disabled: false }, admin.cookie);
  assert.equal(studio.status, 200, await studio.clone().text());
  assert.equal(await disabled(signInClient), 0);
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM nathan_oauth_client_approvals").first()).n, 0);
});
