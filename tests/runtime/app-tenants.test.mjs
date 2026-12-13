import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import test from "node:test";
import { decodeJwt } from "jose";
import { authWorker, browserRedirect, enrollAdmin, insertSession, randomKey, studioPost } from "./helpers.mjs";

import { softwarePasskey, passkeySignIn } from "./passkey-authenticator.mjs";

const origin = "https://login.example.test";
const issuer = origin + "/api/auth";
const resource = origin + "/entitlements";

test("Kanbanger grants, invitations, passkey administration and refresh use current app-bound authority", async t => {
  const secret = randomKey() + randomKey();
  const mf = await authWorker("login.example.test", { BETTER_AUTH_SECRET: secret });
  t.after(() => mf.dispose());
  const db = await mf.getD1Database("DB");
  const admin = await enrollAdmin(db, secret);
  const owner = { id: "owner", email: "owner@example.test" };
  const guest = { id: "guest", email: "guest@example.test" };
  const other = { id: "other", email: "other@example.test" };
  for (const person of [owner, guest, other]) {
    await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,?,?,?)')
      .bind(person.id, person.id, person.email, person === guest ? 0 : 1, 0, 0).run();
  }
  const worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
  async function studio(path, data) {
    const response = await studioPost(worker, origin, "/studio/api/v1/" + path, data, admin.cookie);
    const result = await response.json();
    assert.equal(response.status, 200, path + " " + JSON.stringify(result.error ?? {}));
    return result.data;
  }
  const settings = data => studio("app-tenants", { app: "kanbanger", ...data });
  await db.prepare("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('kanbanger','tracker.example.test','[]',1)").run();
  await settings({ op: "kanbanger.configure", tenantCreation: "any_user", accountInvitations: true, confirm: "CONFIRM KANBANGER kanbanger" });
  for (const [id, role] of [[owner.id, "user"], ["admin-1", "instance_admin"]]) {
    await db.prepare("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES (?,'kanbanger',?,'user',?,'test')")
      .bind("grant-" + id, role, id).run();
  }
  const machine = await settings({ op: "machine.create", name: "Tracker machine", write: true, confirm: "CONFIRM MACHINE CLIENT Tracker machine" });
  const reader = await settings({ op: "machine.create", name: "Tracker reader", write: false, confirm: "CONFIRM MACHINE CLIENT Tracker reader" });
  const callback = "https://tracker.example.test/api/auth/oauth2/callback/nathan";
  const setup = await mf.dispatchFetch(origin + "/studio/api/v1/app-tenants?app=kanbanger", { headers: { Cookie: admin.cookie } });
  assert.equal(setup.status, 200);
  assert.deepEqual((await setup.json()).data.clients.map(client => client.kind), ["machine", "machine"]);
  const relyingParty = await studio("clients", { name: "Tracker", kind: "external", redirectUri: callback });
  const unbound = await studio("clients", { name: "Unbound", kind: "external", redirectUri: "https://other.example.test/callback" });
  await settings({ op: "client.app", clientId: relyingParty.client_id, confirm: "CONFIRM BIND CLIENT " + relyingParty.client_id + " TO kanbanger" });
  await db.prepare('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId" IN (?,?)').bind(relyingParty.client_id, unbound.client_id).run();
  const discovery = await (await mf.dispatchFetch(issuer + "/.well-known/openid-configuration")).json();
  assert.ok(discovery.claims_supported.includes("kanbanger"));
  function token(client, fields) {
    return mf.dispatchFetch(issuer + "/oauth2/token", { method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: "Basic " + Buffer.from(client.client_id + ":" + client.client_secret).toString("base64")
      }, body: new URLSearchParams(fields).toString()
    });
  }
  async function credentials(client, scope) {
    const response = await token(client, { grant_type: "client_credentials", scope, resource });
    assert.equal(response.status, 200);
    return (await response.json()).access_token;
  }
  const bearer = await credentials(machine, "nathan:entitlements.read nathan:tenants.write");
  const readerBearer = await credentials(reader, "nathan:entitlements.read");
  const send = (path, { method = "GET", body, signed, accessToken = bearer } = {}) =>
    mf.dispatchFetch(origin + "/apps/v1/" + path, { method, headers: {
      Authorization: "Bearer " + accessToken,
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(signed ? { "Nathan-Actor-Token": signed } : {})
    }, body: body && JSON.stringify(body) });
  const entitlements = email => send("entitlements?email=" + encodeURIComponent(email));
  assert.equal((await entitlements(other.email)).status, 404);
  const absent = await send("entitlements?email=" + encodeURIComponent(other.email), { accessToken: "x".repeat(64) });
  assert.equal(absent.status, 401);
  const create = { method: "POST", body: { actor: owner.id, key: "acme", name: "Acme" } };
  assert.equal((await send("tenants", { ...create, accessToken: readerBearer })).status, 403);
  assert.equal((await send("tenants", create)).status, 201);
  assert.equal((await send("tenants", create)).status, 409);
  assert.equal((await send("tenants/acme/members/" + owner.id, { method: "DELETE", body: { actor: owner.id } })).status, 409);
  assert.equal((await send("tenants/acme/members?actor=" + owner.id)).status, 200);
  assert.equal((await send("tenants/acme/members", { method: "PUT", body: { actor: other.id, email: guest.email, role: "guest" } })).status, 403);
  assert.equal((await send("tenants/acme/members", { method: "PUT", body: { actor: "admin-1", email: guest.email, role: "guest" } })).status, 403);
  const invitation = await send("tenants/acme/members", { method: "PUT", body: { actor: owner.id, email: guest.email, role: "guest" } });
  assert.equal(invitation.status, 202);
  assert.equal((await entitlements(guest.email)).status, 404);
  const revoked = "revoked@example.test";
  assert.equal((await send("tenants/acme/members", { method: "PUT", body: { actor: owner.id, email: revoked, role: "member" } })).status, 202);
  assert.equal((await send("tenants/acme/members/" + encodeURIComponent(revoked) + "?kind=email",
    { method: "DELETE", body: { actor: owner.id } })).status, 200);
  assert.ok(await db.prepare("SELECT revoked_at FROM nathan_invitations WHERE email=?").bind(revoked).first("revoked_at"));
  await db.prepare('UPDATE "user" SET emailVerified=1 WHERE id=?').bind(guest.id).run();
  const guestResult = await entitlements(guest.email);
  assert.equal(guestResult.status, 200);
  assert.equal(guestResult.headers.get("Cache-Control"), "no-store");
  const guestView = await guestResult.json();
  assert.equal(guestView.maxAgeSeconds, 60);
  assert.deepEqual(guestView.claim, { v: 1, admin: false, workspaces: { acme: "guest" } });
  await db.prepare("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('unrelated-app','other.example.test','[]',1)").run();
  await studio("app-tenants", { app: "unrelated-app", op: "kanbanger.configure", tenantCreation: "admins", accountInvitations: false,
    confirm: "CONFIRM KANBANGER unrelated-app" });
  const unrelated = await studio("app-tenants", { app: "unrelated-app", op: "machine.create", name: "Other machine", write: false,
    confirm: "CONFIRM MACHINE CLIENT Other machine" });
  const unrelatedBearer = await credentials(unrelated, "nathan:entitlements.read");
  assert.equal((await send("entitlements?subject=" + encodeURIComponent(guestView.subject), { accessToken: unrelatedBearer })).status, 404);

  async function oidc(client, cookie, scope = "openid email") {
    const verifier = randomKey();
    const url = new URL(discovery.authorization_endpoint);
    url.search = new URLSearchParams({
      client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: "code", scope, state: randomKey(), nonce: randomKey(),
      code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256"
    }).toString();
    const redirect = await browserRedirect(mf, url, cookie);
    const code = redirect.searchParams.get("code");
    assert.ok(code, redirect.href);
    const response = await token(client, { grant_type: "authorization_code", redirect_uri: client.redirect_uris[0], code_verifier: verifier, code });
    assert.equal(response.status, 200, await response.clone().text());
    return response.json();
  }
  const nonPasskeySession = await insertSession(db, secret, "admin-1");
  const withoutPasskey = await oidc(relyingParty, nonPasskeySession.cookie);
  assert.deepEqual(decodeJwt(withoutPasskey.id_token).kanbanger, { v: 1, admin: false, admin_step_up: true, workspaces: {} });
  const passkey = softwarePasskey();
  await db.prepare('UPDATE passkey SET publicKey=?,credentialID=? WHERE userId=?')
    .bind(passkey.publicKey, passkey.credentialId, "admin-1").run();
  const signedIn = await passkeySignIn(mf, origin, passkey, "admin-1");
  const login = await oidc(relyingParty, signedIn.cookie, "openid email offline_access");
  const claim = decodeJwt(login.id_token).kanbanger;
  assert.deepEqual(claim, { v: 1, admin: true, workspaces: {} });
  const schema = JSON.parse(readFileSync("docs/contracts/kanbanger-v1.schema.json", "utf8"));
  assert.ok(schema.required.every(field => Object.hasOwn(claim, field)));
  assert.equal(claim.v, schema.properties.v.const);
  assert.equal(typeof claim.admin, schema.properties.admin.type);
  const workspaces = Object.entries(guestView.claim.workspaces);
  assert.ok(workspaces.length <= schema.properties.workspaces.maxProperties);
  for (const [key, role] of workspaces) {
    assert.match(key, new RegExp(schema.properties.workspaces.propertyNames.pattern));
    assert.ok(schema.properties.workspaces.additionalProperties.enum.includes(role));
  }
  const userInfo = await mf.dispatchFetch(discovery.userinfo_endpoint, { headers: { Authorization: "Bearer " + login.access_token } });
  assert.equal(userInfo.status, 200);
  assert.deepEqual((await userInfo.json()).kanbanger, decodeJwt(login.id_token).kanbanger);
  const otherLogin = await oidc(unbound, admin.cookie);
  assert.equal(decodeJwt(otherLogin.id_token).kanbanger, undefined);
  const adminEntitlements = signed => send("entitlements?email=" + encodeURIComponent("admin@example.test"), { signed });
  assert.equal((await (await adminEntitlements()).json()).adminSessionActive, false);
  assert.equal((await (await adminEntitlements(login.id_token)).json()).adminSessionActive, true);
  const remove = { method: "DELETE", body: { actor: "admin-1" }, signed: login.id_token };
  assert.equal((await send("tenants/acme/members/" + guest.id, remove)).status, 200);
  assert.equal((await send("entitlements?subject=" + encodeURIComponent(guestView.subject))).status, 404);

  await db.prepare("DELETE FROM nathan_admin_assurance WHERE user_id='admin-1'").run();
  assert.equal((await (await adminEntitlements(login.id_token)).json()).adminSessionActive, false);
  assert.equal((await send("tenants/acme/members/" + guest.id, remove)).status, 403);
  const refreshed = await token(relyingParty, { grant_type: "refresh_token", refresh_token: login.refresh_token });
  assert.equal(refreshed.status, 200);
  const rotated = await refreshed.json();
  assert.equal(decodeJwt(rotated.id_token).kanbanger.admin, false);
  const replay = await token(relyingParty, { grant_type: "refresh_token", refresh_token: login.refresh_token });
  assert.equal(replay.status, 400);
  await db.prepare("DELETE FROM nathan_rbac_grants WHERE id='grant-admin-1'").run();
  const refresh = await token(relyingParty, { grant_type: "refresh_token", refresh_token: rotated.refresh_token });
  assert.equal(refresh.status, 400);
  assert.equal((await refresh.json()).error, "invalid_grant");
  assert.equal((await send("tenants/acme/members/" + guest.id, remove)).status, 403);
  await db.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(machine.client_id).run();
  assert.equal((await entitlements(owner.email)).status, 401);
});
