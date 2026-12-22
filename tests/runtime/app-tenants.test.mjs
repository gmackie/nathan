import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import test from "node:test";
import { decodeJwt } from "jose";
import { authWorker, browserRedirect, enrollAdmin, insertSession, randomKey, studioPost } from "./helpers.mjs";
import { openInvitation } from "../../src/auth/admission-policy.mjs";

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

  // Miniflare requires each dispatchFetch body to be consumed immediately: an unread body can be
  // lost once its pooled connection is reused or idles out ("Body is unusable"). This test often
  // holds two responses and compares them later, so read every body on arrival.
  const dispatch = async (url, init) => {
    const response = await mf.dispatchFetch(url, init);
    const body = response.body === null ? null : await response.arrayBuffer();

    return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
  };

  const worker = { fetch: dispatch };

  async function studio(path, data) {
    const response = await studioPost(worker, origin, "/studio/api/v1/" + path, data, admin.cookie);
    const result = await response.json();
    assert.equal(response.status, 200, path + " " + JSON.stringify(result.error ?? {}));

    return result.data;
  }

  const settings = data => studio("app-tenants", { app: "kanbanger", ...data });
  await db.prepare("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES ('kanbanger','tracker.example.test','[]',1)").run();

  // Account invitations issue instance-wide admissions, so they need admin-only workspace creation.
  const refusedCombination = await studioPost(worker, origin, "/studio/api/v1/app-tenants",
    { app: "kanbanger", op: "kanbanger.configure", tenantCreation: "any_user", accountInvitations: true, confirm: "CONFIRM KANBANGER kanbanger" }, admin.cookie);

  assert.equal(refusedCombination.status, 400);
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_app_claim_profiles WHERE app_id='kanbanger'").first("n"), 0);
  await settings({ op: "kanbanger.configure", tenantCreation: "any_user", accountInvitations: false, confirm: "CONFIRM KANBANGER kanbanger" });

  for (const [id, role] of [[owner.id, "user"], ["admin-1", "instance_admin"]]) {
    await db.prepare("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES (?,'kanbanger',?,'user',?,'test')")
      .bind("grant-" + id, role, id).run();
  }

  const machine = await settings({ op: "machine.create", name: "Tracker machine", write: true, confirm: "CONFIRM MACHINE CLIENT Tracker machine" });
  const reader = await settings({ op: "machine.create", name: "Tracker reader", write: false, confirm: "CONFIRM MACHINE CLIENT Tracker reader" });
  const callback = "https://tracker.example.test/api/auth/oauth2/callback/nathan";
  const setup = await dispatch(origin + "/studio/api/v1/app-tenants?app=kanbanger", { headers: { Cookie: admin.cookie } });
  assert.equal(setup.status, 200);
  assert.deepEqual((await setup.json()).data.clients.map(client => client.kind), ["machine", "machine"]);
  const relyingParty = await studio("clients", { name: "Tracker", kind: "external", redirectUri: callback });
  const unbound = await studio("clients", { name: "Unbound", kind: "external", redirectUri: "https://other.example.test/callback" });
  await settings({ op: "client.app", clientId: relyingParty.client_id, confirm: "CONFIRM BIND CLIENT " + relyingParty.client_id + " TO kanbanger" });
  await db.prepare('UPDATE "oauthClient" SET "skipConsent"=1 WHERE "clientId" IN (?,?)').bind(relyingParty.client_id, unbound.client_id).run();
  const discovery = await (await dispatch(issuer + "/.well-known/openid-configuration")).json();
  assert.ok(discovery.claims_supported.includes("kanbanger"));

  function token(client, fields) {
    return dispatch(issuer + "/oauth2/token", { method: "POST",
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
    dispatch(origin + "/apps/v1/" + path, { method, headers: {
      Authorization: "Bearer " + accessToken,
      ...(body && { "Content-Type": "application/json" }),
      ...(signed && { "Nathan-Actor-Token": signed })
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

  // M1: an existing, verified account that doesn't use the app is invited, not added, and the
  // answer is the same as for an email with no account at all; by subject it is the same 404 as an
  // unknown subject. Nothing is granted until that person signs in.
  const put = body => send("tenants/acme/members", { method: "PUT", body: { actor: owner.id, role: "member", ...body } });
  const unrelatedAccount = await put({ email: other.email });
  const noAccount = await put({ email: "nobody@example.test" });

  assert.equal(unrelatedAccount.status, 202);
  assert.equal(noAccount.status, 202);
  assert.deepEqual(await unrelatedAccount.json(), await noAccount.json());
  assert.equal((await put({ subject: issuer + "#" + other.id })).status, 404);
  assert.equal((await put({ subject: issuer + "#no-such-user" })).status, 404);
  assert.equal((await entitlements(other.email)).status, 404, "a lookup does not accept an unrelated person's invitation");
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_rbac_tenant_grants WHERE app_id='kanbanger' AND principal_id=?").bind(other.id).first("n"), 0);

  const members = await (await send("tenants/acme/members?actor=" + owner.id)).json();

  assert.ok(!members.members.some(member => member.sub === other.id), "a pending invitee is not a member");

  // Review MEDIUM 1: removing by address names only this workspace's own members. An existing,
  // verified account that isn't a member gets the same 404 as an address with no account, its
  // subject is never returned, and nothing is written that names it.
  const stranger = { id: "stranger", email: "stranger@example.test" };

  await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,0,0)').bind(stranger.id, stranger.id, stranger.email).run();

  const removeByEmail = address => send("tenants/acme/members/" + encodeURIComponent(address) + "?kind=email", { method: "DELETE", body: { actor: owner.id } });
  const strangerRemoval = await removeByEmail(stranger.email);
  const ghostRemoval = await removeByEmail("ghost@example.test");

  assert.equal(strangerRemoval.status, 404);
  assert.equal(ghostRemoval.status, 404);
  assert.deepEqual(await strangerRemoval.json(), await ghostRemoval.json());
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_rbac_changes WHERE principal_id=?").bind(stranger.id).first("n"), 0);

  // Cancelling a pending invitation answers the same for an unrelated account and an unknown address.
  const otherCancel = await removeByEmail(other.email);
  const nobodyCancel = await removeByEmail("nobody@example.test");

  assert.equal(otherCancel.status, 200);
  assert.deepEqual(await otherCancel.json(), await nobodyCancel.json());
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_rbac_changes WHERE principal_id=?").bind(other.id).first("n"), 0);

  // A policy can deny every account without a passkey, including people the app has never seen.
  await db.prepare("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) " +
    "VALUES ('owner-key','key',?,'owner-cred',0,'singleDevice',0)").bind(owner.id).run();
  await db.prepare("INSERT INTO nathan_app_admission(app_id,mode,domains,updated_by) VALUES ('kanbanger','open','[]','test')").run();

  await t.test("policy denial alone does not disclose an account or turn an invitation into a grant", async () => {
    const subject = issuer + "#" + stranger.id;
    const lookup = await entitlements(stranger.email);
    const unknown = await entitlements("ghost@example.test");

    assert.equal(lookup.status, 404);
    assert.deepEqual(await lookup.json(), await unknown.json());
    assert.equal((await send("entitlements?subject=" + encodeURIComponent(subject))).status, 404);
    assert.equal((await put({ subject })).status, 404);
    const invite = await put({ email: stranger.email });
    const ghost = await put({ email: "ghost@example.test" });

    assert.equal(invite.status, 202);
    assert.deepEqual(await invite.json(), await ghost.json());
    assert.equal((await entitlements(stranger.email)).status, 404);
    assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_rbac_tenant_grants WHERE principal_id=?").bind(stranger.id).first("n"), 0);
    assert.equal((await removeByEmail(stranger.email)).status, 200);
    assert.equal((await removeByEmail("ghost@example.test")).status, 200);

    // A real withdrawn provision still lets the app see the revoked membership.
    await db.prepare("INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email,desired_roles) " +
      "VALUES ('kanbanger','withdrawn','withdrawn',?,?,'[]')").bind(stranger.id, stranger.email).run();
    const withdrawn = await entitlements(stranger.email);

    assert.equal(withdrawn.status, 200);
    assert.equal((await withdrawn.json()).reason, "app_membership_revoked");
    await db.prepare("DELETE FROM nathan_app_provisions WHERE user_id=?").bind(stranger.id).run();
  });

  await t.test("PUT protects direct and group owners hidden by app admission", async () => {
    await db.prepare("INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('kanbanger','restricted','Restricted','test')").run();
    await db.prepare("INSERT INTO nathan_groups(id,name,created_by) VALUES ('owners','Owners','test')").run();
    await db.prepare("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES ('owners',?,'test')").bind(stranger.id).run();
    await db.prepare(`INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by) VALUES
      ('kanbanger','restricted','admin','user',?,'app','test'),
      ('kanbanger','restricted','owner','user',?,'app','test'),
      ('kanbanger','restricted','owner','group','owners','studio','test')`).bind(owner.id, other.id).run();
    const path = "tenants/restricted/members";
    const list = await (await send(path + "?actor=" + owner.id)).json();

    assert.deepEqual(list.members.map(member => member.sub), [owner.id]);
    const change = target => send(path, { method: "PUT", body: { actor: owner.id, role: "member", ...target } });
    const directOwner = await change({ email: other.email });
    const groupOwner = await change({ subject: issuer + "#" + stranger.id });

    assert.deepEqual([directOwner.status, groupOwner.status], [403, 403]);
    assert.equal(await db.prepare("SELECT role_key FROM nathan_rbac_tenant_grants WHERE tenant_key='restricted' AND principal_id=?")
      .bind(other.id).first("role_key"), "owner");
    assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_rbac_tenant_grants WHERE tenant_key='restricted' AND principal_id=?")
      .bind(stranger.id).first("n"), 0);

    await db.prepare("UPDATE nathan_rbac_tenant_grants SET role_key='owner' WHERE tenant_key='restricted' AND principal_id=?").bind(owner.id).run();
    assert.equal((await change({ email: owner.email })).status, 409, "inactive owners do not count as remaining owners");
  });

  await db.prepare("DELETE FROM nathan_app_tenants WHERE app_id='kanbanger' AND key='restricted'").run();
  await db.prepare("DELETE FROM nathan_groups WHERE id='owners'").run();
  await db.prepare("DELETE FROM nathan_app_admission WHERE app_id='kanbanger'").run();
  await db.prepare("DELETE FROM passkey WHERE id='owner-key'").run();

  // Someone who already uses the app is added directly, by email or subject.
  const colleague = { id: "colleague", email: "colleague@example.test" };

  await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,0,0)').bind(colleague.id, colleague.id, colleague.email).run();
  await db.prepare("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES ('grant-colleague','kanbanger','user','user',?,'test')")
    .bind(colleague.id).run();

  const direct = await put({ email: colleague.email });

  assert.equal(direct.status, 200);
  assert.equal((await direct.json()).sub, colleague.id);

  // Membership filtering checks each user's own provision, even when the viewer has full access.
  await db.prepare("INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email,desired_roles) " +
    "VALUES ('kanbanger','key','sub',?,?,'[]')").bind(colleague.id, colleague.email).run();
  const suspended = await (await send("tenants/acme/members?actor=" + owner.id)).json();

  assert.deepEqual(suspended.members.map(member => member.sub), [owner.id]);
  await db.prepare("DELETE FROM nathan_app_provisions WHERE user_id=?").bind(colleague.id).run();

  // A ban hides a verified member from the list, but their stored grant can still be revoked.
  await db.prepare('UPDATE "user" SET banned=1 WHERE id=?').bind(colleague.id).run();
  const duringBan = await (await send("tenants/acme/members?actor=" + owner.id)).json();

  assert.ok(!duringBan.members.some(member => member.sub === colleague.id));
  assert.equal((await removeByEmail(colleague.email)).status, 200);
  await db.prepare('UPDATE "user" SET banned=0 WHERE id=?').bind(colleague.id).run();
  const unbanned = await (await entitlements(colleague.email)).json();

  assert.deepEqual(unbanned.claim.workspaces, {});
  assert.equal((await removeByEmail(colleague.email)).status, 404);

  // M2: a stored profile from before the rule (any_user creation with account invitations) keeps
  // workspace invitations working but issues no instance admission, and audits the refusal.
  // Review LOW 1: an admission that profile issued earlier is unusable at once and is revoked by
  // the next refused issuance, even the one a pending invitation still references.
  const earlier = "legacy-earlier@example.test";

  await db.prepare("INSERT INTO nathan_invitations(id,email,created_by,expires_at,tenant_managed) VALUES ('legacy-admission',?,'test',unixepoch()+86400,1)").bind(earlier).run();
  await db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,admission_id,created_by) " +
    "VALUES ('kanbanger','acme',?,'member',unixepoch()+86400,'legacy-admission','test')").bind(earlier).run();
  await db.prepare("UPDATE nathan_app_claim_profiles SET account_invitations=1 WHERE app_id='kanbanger'").run();
  assert.equal(await openInvitation(db, earlier), null, "an admission no admins-only profile backs is not open");
  assert.equal((await put({ email: earlier })).status, 202, "re-sending the workspace invitation still works");
  assert.ok(await db.prepare("SELECT revoked_at FROM nathan_invitations WHERE id='legacy-admission'").first("revoked_at"), "the earlier admission is revoked");
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_admission_revoked' AND target LIKE 'kanbanger %'").first("n"), 1);
  assert.equal((await put({ email: "legacy@example.test" })).status, 202);
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_invitations WHERE email='legacy@example.test'").first("n"), 0);
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_invitation_admission' AND outcome='refused_any_user_profile'").first("n"), 2);
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_admission_revoked'").first("n"), 1, "nothing left to revoke the second time");
  // Repairing a legacy profile directly must not make a stale admission redeemable.
  const repairedEmail = "repair-profile@example.test";
  await db.prepare("INSERT INTO nathan_invitations(id,email,created_by,expires_at,tenant_managed) VALUES ('before-repair',?,'test',unixepoch()+600,1)")
    .bind(repairedEmail).run();
  await db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,admission_id,created_by) " +
    "VALUES ('kanbanger','acme',?,'member',unixepoch()+600,'before-repair','test')").bind(repairedEmail).run();
  await settings({ op: "kanbanger.configure", tenantCreation: "admins", accountInvitations: true, confirm: "CONFIRM KANBANGER kanbanger" });
  assert.equal(await openInvitation(db, repairedEmail), null);
  assert.ok(await db.prepare("SELECT revoked_at FROM nathan_invitations WHERE id='before-repair'").first("revoked_at"));
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_admission_revoked'").first("n"), 2);
  assert.equal((await put({ email: repairedEmail })).status, 202);
  assert.ok((await openInvitation(db, repairedEmail))?.id, "a fresh, authorized invitation can grant admission");
  assert.equal((await removeByEmail(repairedEmail)).status, 200);

  const revoked = "revoked@example.test";
  assert.equal((await send("tenants/acme/members", { method: "PUT", body: { actor: owner.id, email: revoked, role: "member" } })).status, 202);
  assert.ok(await db.prepare("SELECT id FROM nathan_invitations WHERE email=? AND tenant_managed=1").bind(revoked).first("id"), "admins-only creation issues the admission");
  assert.equal((await send("tenants/acme/members/" + encodeURIComponent(revoked) + "?kind=email",
    { method: "DELETE", body: { actor: owner.id } })).status, 200);
  assert.ok(await db.prepare("SELECT revoked_at FROM nathan_invitations WHERE email=?").bind(revoked).first("revoked_at"));
  await db.prepare('UPDATE "user" SET emailVerified=1 WHERE id=?').bind(guest.id).run();
  // The guest doesn't use the app yet, so a lookup doesn't accept for them; their own sign-in does.
  assert.equal((await entitlements(guest.email)).status, 404);
  await oidc(relyingParty, (await insertSession(db, secret, guest.id)).cookie);
  const guestResult = await entitlements(guest.email);
  assert.equal(guestResult.status, 200);
  assert.equal(guestResult.headers.get("Cache-Control"), "no-store");
  const guestView = await guestResult.json();
  assert.equal(guestView.maxAgeSeconds, 60);
  assert.deepEqual(guestView.claim, { v: 1, admin: false, workspaces: { acme: "guest" } });
  // The acceptance is recorded with the role actually stored.

  const accepted = await db.prepare("SELECT target FROM nathan_security_audit WHERE action='tenant_invitation_accepted' AND target LIKE ?")
    .bind("kanbanger:acme:" + guest.id + "%").first("target");

  assert.equal(accepted, "kanbanger:acme:" + guest.id + " role=guest");
  // An invitation for a tenant where the person already holds an app-source grant keeps the
  // existing role (ON CONFLICT DO NOTHING): the feed and audit say so instead of claiming the
  // invited role, and the invitation is consumed.
  await db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,created_by) VALUES ('kanbanger','acme',?,'member',unixepoch()+600,'test')")
    .bind(guest.email).run();
  assert.equal((await entitlements(guest.email)).status, 200);
  assert.equal(await db.prepare("SELECT role_key FROM nathan_rbac_tenant_grants WHERE app_id='kanbanger' AND tenant_key='acme' AND principal_id=? AND source='app'")
    .bind(guest.id).first("role_key"), "guest");

  const kept = await db.prepare("SELECT target FROM nathan_security_audit WHERE action='tenant_invitation_accepted' AND target LIKE ? ORDER BY rowid DESC LIMIT 1")
    .bind("kanbanger:acme:" + guest.id + "%").first("target");

  assert.equal(kept, "kanbanger:acme:" + guest.id + " role=guest kept_existing_role invited=member");

  const keptFeed = JSON.parse(await db.prepare("SELECT detail FROM nathan_rbac_changes WHERE kind='tenant_invitation.accepted' AND principal_id=? ORDER BY seq DESC LIMIT 1")
    .bind(guest.id).first("detail"));

  assert.deepEqual(keptFeed, { key: "acme", role: "guest", invitedRole: "member", keptExistingRole: true, capReached: false });
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_app_tenant_invitations WHERE app_id='kanbanger' AND email=?").bind(guest.email).first("n"), 0);

  // I1: an invitation for the role the person already holds grants nothing new, and says so.
  await db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,created_by) VALUES ('kanbanger','acme',?,'guest',unixepoch()+600,'test')")
    .bind(guest.email).run();
  assert.equal((await entitlements(guest.email)).status, 200);

  const sameRole = await db.prepare("SELECT target FROM nathan_security_audit WHERE action='tenant_invitation_accepted' AND target LIKE ? ORDER BY rowid DESC LIMIT 1")
    .bind("kanbanger:acme:" + guest.id + "%").first("target");

  assert.equal(sameRole, "kanbanger:acme:" + guest.id + " role=guest kept_existing_role invited=guest");

  const sameRoleFeed = JSON.parse(await db.prepare("SELECT detail FROM nathan_rbac_changes WHERE kind='tenant_invitation.accepted' AND principal_id=? ORDER BY seq DESC LIMIT 1")
    .bind(guest.id).first("detail"));

  assert.equal(sameRoleFeed.keptExistingRole, true, "an existing grant is reported even when the role matches");

  // A new workspace is blocked at the cap. An invitation to an existing workspace is still consumed.
  const capped = { id: "capped", email: "capped@example.test" };

  await db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt) VALUES (?,?,?,1,0,0)').bind(capped.id, capped.id, capped.email).run();

  const capStatements = [];

  for (let i = 0; i <= 200; i++) {
    const key = "cap-" + i;

    capStatements.push(db.prepare("INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES ('kanbanger',?,?, 'test')").bind(key, key));

    if (i > 0) capStatements.push(db.prepare("INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by) VALUES ('kanbanger',?,'member','user',?,'app','test')")
      .bind(key, capped.id));
  }

  await db.batch(capStatements);

  async function consumeDuplicate(key) {
    await db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,created_by) VALUES ('kanbanger',?,?,'guest',unixepoch()+600,'test')")
      .bind(key, capped.email).run();

    assert.equal((await entitlements(capped.email)).status, 200);
    assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_app_tenant_invitations WHERE tenant_key=? AND email=?").bind(key, capped.email).first("n"), 0, "consumed");
    assert.equal(await db.prepare("SELECT role_key FROM nathan_rbac_tenant_grants WHERE tenant_key=? AND principal_id=?").bind(key, capped.id).first("role_key"), "member");

    const detail = await db.prepare("SELECT detail FROM nathan_rbac_changes WHERE kind='tenant_invitation.accepted' AND principal_id=? ORDER BY seq DESC LIMIT 1")
      .bind(capped.id).first("detail");

    assert.deepEqual(JSON.parse(detail), { key, role: "member", invitedRole: "guest", keptExistingRole: true, capReached: true });
    assert.equal(await db.prepare("SELECT target FROM nathan_security_audit WHERE action='tenant_invitation_accepted' AND target LIKE ?").bind("kanbanger:" + key + ":%").first("target"),
      "kanbanger:" + key + ":" + capped.id + " role=member kept_existing_role invited=guest cap_reached");
  }

  // Exactly 200 memberships, with only the duplicate invitation.
  await consumeDuplicate("cap-2");
  // A pending 201st workspace stays unconsumed and produces no acceptance audit.
  await db.prepare("INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,created_by) VALUES ('kanbanger','cap-0',?,'guest',unixepoch()+600,'test')")
    .bind(capped.email).run();

  const auditBefore = await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_invitation_accepted' AND target LIKE 'kanbanger:cap-0:%'").first("n");

  await consumeDuplicate("cap-1");
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_rbac_tenant_grants WHERE tenant_key='cap-0' AND principal_id=?").bind(capped.id).first("n"), 0);
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_app_tenant_invitations WHERE tenant_key='cap-0' AND email=?").bind(capped.email).first("n"), 1, "not consumed at the cap");
  assert.equal(await db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='tenant_invitation_accepted' AND target LIKE 'kanbanger:cap-0:%'").first("n"), auditBefore);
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
  assert.equal(schema.properties.admin.type, "boolean");
  assert.ok(claim.admin === true || claim.admin === false, "admin is a boolean");
  const workspaces = Object.entries(guestView.claim.workspaces);
  assert.ok(workspaces.length <= schema.properties.workspaces.maxProperties);

  for (const [key, role] of workspaces) {
    assert.match(key, new RegExp(schema.properties.workspaces.propertyNames.pattern));
    assert.ok(schema.properties.workspaces.additionalProperties.enum.includes(role));
  }

  const userInfo = await dispatch(discovery.userinfo_endpoint, { headers: { Authorization: "Bearer " + login.access_token } });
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
