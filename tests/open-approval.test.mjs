/** Nathan-side trust, snapshot, transaction and retry tests. The remote binding is an explicit test double. */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { applyGroupOperation, groupDetail } = await import("../src/auth/groups/service.ts");
const { evaluateGroup } = await import("../src/auth/groups/engine.ts");
const { groupApprovalState, applyGroupApproval, ApprovalRefusal } = await import("../src/auth/open-approval.ts");
const { handleOwnerGroupsApi } = await import("../src/auth/groups/owner-api.ts");
const { createStudioRouter } = await import("../src/auth/studio-api/router.ts");
const { routes } = await import("../src/auth/studio-api/groups.ts");
const { approvalActionDigest, approvalSha256 } = await import("../src/shared/open-approval.ts");

const ORIGIN = "https://login.example.test", ISSUER = ORIGIN + "/api/auth", SECRET = "test-private-bridge-secret-32-bytes-minimum";
const seconds = () => Math.floor(Date.now() / 1000);
const clone = value => JSON.parse(JSON.stringify(value));

function remoteBinding() {
  const records = new Map(), calls = [];
  const behavior = { failAck: false, failCreateReply: false, failCreateBefore: false, mutateReply: null };
  const event = (request, type, actorId, reason) => {
    request.history.push({ id: request.history.length + 1, type, ...(actorId ? { actorId } : {}), at: seconds(), ...(reason ? { reason } : {}) });
    request.updatedAt = seconds();
  };
  const binding = { async fetch(input) {
    assert.equal(input.headers.get("Authorization"), "Bearer " + SECRET);
    const body = await input.json(), command = new URL(input.url).pathname.split("/").pop();
    assert.equal(body.version, 1); assert.equal(body.tenantId, "tenant"); assert.equal(body.issuer, ISSUER); assert.equal(body.groupId, "team");
    assert.equal("admin" in body, false); assert.equal("cookie" in body, false);
    calls.push({ command, body: clone(body) });
    let record = records.get(body.requestId);
    const failure = (message, status = 409) => Response.json({ ok: false, error: { code: status === 404 ? "not_found" : "conflict", message } }, { status });
    if (command === "create") {
      if (behavior.failCreateBefore) { behavior.failCreateBefore = false; throw Error("request never arrived"); }
      assert.equal(body.actionDigest, await approvalActionDigest("tenant", ISSUER, body.snapshot));
      if (!record) {
        record = { id: body.requestId, submissionId: body.submissionId, tenantId: "tenant", issuer: ISSUER, groupId: "team", revision: 1,
          state: "pending", actionDigest: body.actionDigest, snapshot: body.snapshot, requesterId: body.actor.userId,
          createdAt: seconds(), updatedAt: seconds(), expiresAt: body.expiresAt, history: [] };
        event(record, "created", body.actor.userId); records.set(record.id, record);
      }
      if (behavior.failCreateReply) { behavior.failCreateReply = false; throw Error("response lost after remote durable create"); }
    } else if (!record) return failure("Unknown request", 404);
    else if (command === "decide") {
      if (record.revision !== body.expectedRevision || record.state !== "pending") return failure("Request changed");
      assert.equal(body.actor.userId, record.snapshot.primaryOwnerId);
      assert.notEqual(body.actor.userId, record.requesterId);
      assert.equal(body.actor.assuranceProfile, "nathan-recent-passkey-v1"); assert.equal(body.actor.userVerification, "unknown");
      record.revision++; record.state = body.decision === "approve" ? "approved" : "rejected";
      record.decision = { decision: body.decision, actorId: body.actor.userId, at: seconds(), ...(body.reason ? { reason: body.reason } : {}),
        assurance: { method: "passkey", profile: "nathan-recent-passkey-v1", userVerification: "unknown", assuredAt: body.actor.assuredAt,
          sessionRef: await approvalSha256(ISSUER + "#" + body.actor.sessionId) } };
      event(record, record.state, body.actor.userId, body.reason);
    } else if (command === "cancel") {
      if (record.revision !== body.expectedRevision || !["pending", "approved"].includes(record.state)) return failure("Request changed");
      if (body.actor.userId !== record.requesterId && body.actor.userId !== body.currentPrimaryOwnerId) return failure("Not authorized");
      record.revision++; record.state = "cancelled"; event(record, "cancelled", body.actor.userId, body.reason);
    } else if (command === "claim-execution") {
      if (!record.permit) {
        if (record.revision !== body.expectedRevision || record.state !== "approved") return failure("Request changed");
        record.revision++; record.state = "executing";
        record.permit = { id: "permit-" + crypto.randomUUID(), requestId: record.id, requestRevision: record.revision, actionDigest: record.actionDigest,
          approverId: record.decision.actorId, approvedAt: record.decision.at, expiresAt: Math.min(record.expiresAt, seconds() + 120),
          tenantId: "tenant", issuer: ISSUER, groupId: "team", audience: "nathan.group.unfreeze" };
        event(record, "execution_claimed", body.actor.userId);
      }
    } else if (command === "record-result") {
      if (behavior.failAck) throw Error("remote acknowledgment unavailable");
      if (record.permit?.id !== body.permitId) return failure("Wrong permit");
      if (record.state !== body.result) {
        record.revision++; record.state = body.result;
        record.result = { result: body.result, at: seconds(), ...(body.receiptId ? { receiptId: body.receiptId } : {}), ...(body.reason ? { reason: body.reason } : {}) };
        event(record, body.result, undefined, body.reason);
      }
    } else if (command !== "read") return failure("Unknown command");
    let reply = { ok: true, data: { request: clone(record), ...(record.permit ? { permit: clone(record.permit) } : {}) } };
    if (behavior.mutateReply) reply = behavior.mutateReply(reply, command);
    return Response.json(reply);
  } };
  return { binding, behavior, calls, records };
}

async function setup() {
  const db = migratedDatabase(), run = (sql, ...values) => db.prepare(sql).run(...values), remote = remoteBinding();
  for (const id of ["admin", "requester", "owner", "replacement", "outsider", ...Array.from({ length: 20 }, (_, i) => "p" + i)]) {
    run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES (?,?,?,1,0,0,?)', id, "Name " + id, id + "@example.test", id === "admin" ? "admin" : "user");
    if (id.startsWith("p")) run("INSERT INTO nathan_user_profiles(user_id,department) VALUES (?,?)", id, Number(id.slice(1)) < 10 ? "A" : "B");
  }
  for (const id of ["admin", "requester", "owner", "replacement", "outsider"]) {
    run('INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?, ?,0,0)', "session-" + id, "secret-" + id, id, new Date(Date.now() + 3600_000).toISOString());
    run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES (?, 'key',?,?,0,'singleDevice',0)", "pk-" + id, id, "cred-" + id);
    run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')", "session-" + id, id);
  }
  const env = { DB: d1(db), NATHAN_ISSUER: ORIGIN, NATHAN_ADMIN_EMAILS: "admin@example.test", NATHAN_BOOTSTRAP_REQUIRED: "false",
    NATHAN_OPEN_APPROVAL_ENABLED: "true", NATHAN_OPEN_APPROVAL_TENANT: "tenant", NATHAN_OPEN_APPROVAL_GROUPS: '["team"]',
    NATHAN_OPEN_APPROVAL_SECRET: SECRET, OPEN_APPROVAL: remote.binding };
  const actor = id => ({ userId: id, admin: id === "admin", sessionId: "session-" + id });
  await applyGroupOperation(env, actor("admin"), { op: "group.create", id: "team", name: "Team", kind: "rule", owner: "owner@example.test",
    rule: { match: { attribute: "department", op: "eq", value: "A" } } });
  await applyGroupOperation(env, actor("admin"), { op: "owner.set", group: "team", email: "requester@example.test", role: "secondary" });
  run("UPDATE nathan_user_profiles SET department='A' WHERE user_id IN ('p10','p11','p12','p13','p14')");
  await evaluateGroup(env, "team");
  run("DELETE FROM nathan_group_eval_queue"); run("UPDATE nathan_group_eval_state SET dirty=0,generators_dirty=0");
  const state = id => groupApprovalState(env, actor(id), { id: "team" });
  const command = (id, action, request, extra = {}) => applyGroupApproval(env, actor(id), { group: "team", action,
    ...(request ? { requestId: request.id, revision: request.revision } : {}), ...extra });
  const submit = async () => {
    const group = await groupDetail(env, actor("requester"), "team");
    return command("requester", "submit", null, { fingerprint: group.held.fingerprint });
  };
  const approved = async () => { const pending = await submit(); return command("owner", "approve", pending.request); };
  const count = table => db.prepare("SELECT count(*) AS n FROM " + table).get().n;
  return { db, run, env, actor, remote, state, command, submit, approved, count };
}

test("approval and execution are separate; exact native acceptance, receipt and durable evaluator queue commit once", async () => {
  const t = await setup();
  assert.equal((await t.state("owner")).can.submit, false);
  assert.match((await t.state("owner")).message, /administrator or secondary owner/);
  const pending = await t.submit();
  assert.equal(pending.request.state, "pending");
  assert.deepEqual(pending.request.snapshot.adds, ["p10", "p11", "p12", "p13", "p14"]);
  assert.equal(pending.people.p14.name, "Name p14");
  assert.equal(pending.request.snapshot.primaryOwnerId, "owner");
  const approved = await t.command("owner", "approve", pending.request);
  assert.equal(approved.request.state, "approved");
  assert.equal(t.count("nathan_open_approval_receipts"), 0);
  assert.equal(t.db.prepare("SELECT state FROM nathan_groups WHERE id='team'").get().state, "frozen");
  const applied = await t.command("requester", "execute", approved.request);
  assert.equal(applied.request.state, "applied");
  assert.equal(applied.receipt.membershipVerified, false);
  assert.equal(t.count("nathan_open_approval_receipts"), 1);
  assert.equal(t.count("nathan_group_members"), 10, "native acceptance does not invent a membership readback");
  assert.equal(t.count("nathan_group_eval_queue"), 1, "accepted change is durably scheduled even if the opportunistic worker is lost");
  await evaluateGroup(t.env, "team");
  assert.equal(t.count("nathan_group_members"), 15);
  const retry = await t.command("requester", "execute", approved.request);
  assert.equal(retry.receipt.id, applied.receipt.id);
  assert.equal(t.count("nathan_open_approval_receipts"), 1);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='group_unfreeze' AND outcome='succeeded'").get().n, 1);
  assert.equal(t.count("nathan_group_operation_assertions"), 0);
});

test("requester and changed-subject separation is enforced from Nathan facts, not supplied actor claims", async () => {
  const t = await setup(), pending = await t.submit();
  await assert.rejects(t.command("requester", "approve", pending.request, { actor: { userId: "owner", admin: true }, assuredAt: seconds() }), /independent current primary/);
  await assert.rejects(t.command("outsider", "approve", pending.request), /Unknown group/);
  await assert.rejects(applyGroupOperation(t.env, t.actor("owner"), { op: "unfreeze", group: "team", fingerprint: pending.request.snapshot.fingerprint, confirm: "CONFIRM UNFREEZE team" }), /Open Approval is required/);
  const second = await setup();
  second.run("UPDATE nathan_group_owners SET role='secondary' WHERE user_id='owner'");
  second.run("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES ('team','p10','primary','test')");
  await assert.rejects(second.submit(), /primary owner is part of the held change/);
});

test("every workflow command requires a current non-email session and real recent passkey evidence", async () => {
  for (const mutation of [
    "DELETE FROM nathan_admin_assurance WHERE user_id='requester'",
    "UPDATE nathan_admin_assurance SET verified_at=unixepoch()-901 WHERE user_id='requester'",
    "UPDATE nathan_admin_assurance SET verified_at=unixepoch()+60 WHERE user_id='requester'",
    "INSERT INTO nathan_email_otp_sessions(session_id,user_id) VALUES ('session-requester','requester')",
    "UPDATE session SET expiresAt='2000-01-01T00:00:00.000Z' WHERE userId='requester'"
  ]) {
    const t = await setup(); t.run(mutation);
    await assert.rejects(t.submit(), error => error instanceof ApprovalRefusal && ["step_up_required", "not_admin"].includes(error.code));
    assert.equal(t.remote.calls.length, 0);
  }
  const admin = await setup(); admin.run("DELETE FROM nathan_admin_assurance WHERE user_id='admin'");
  const group = await groupDetail(admin.env, admin.actor("admin"), "team");
  await assert.rejects(admin.command("admin", "submit", null, { fingerprint: group.held.fingerprint }), /Verify your passkey/);
});

test("held changes and approving primary authority are revalidated before execution", async () => {
  const t = await setup(), approved = await t.approved();
  t.run("UPDATE nathan_user_profiles SET department='A' WHERE user_id='p15'");
  await evaluateGroup(t.env, "team");
  await assert.rejects(t.command("requester", "execute", approved.request), /held change has changed/);
  assert.equal(t.count("nathan_open_approval_receipts"), 0);
  assert.equal(t.db.prepare("SELECT state FROM nathan_groups WHERE id='team'").get().state, "frozen");
  const changedOwner = await setup(), approval = await changedOwner.approved();
  changedOwner.run("UPDATE nathan_group_owners SET role='secondary' WHERE user_id='owner'");
  changedOwner.run("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES ('team','replacement','primary','test')");
  await assert.rejects(changedOwner.command("requester", "execute", approval.request), /no longer authorized/);
  const cancelled = await changedOwner.command("replacement", "cancel", approval.request);
  assert.equal(cancelled.request.state, "cancelled", "the replacement primary can clean up a stale review without inheriting its approval");
});

test("late membership, reviewer verification and executor session changes abort receipt and native mutation together", async () => {
  for (const mutation of [
    "DELETE FROM nathan_group_members WHERE group_id='team' AND user_id='p0'",
    "UPDATE user SET emailVerified=0 WHERE id='owner'",
    "DELETE FROM session WHERE id='session-requester'"
  ]) {
    const t = await setup(), approved = await t.approved(), base = t.env.DB;
    let once = true;
    t.env.DB = { ...base, async batch(statements) {
      if (once && statements.some(statement => statement.sql.startsWith("INSERT INTO nathan_open_approval_receipts"))) { once = false; t.run(mutation); }
      return base.batch(statements);
    } };
    await assert.rejects(t.command("requester", "execute", approved.request), /did not confirm execution/);
    assert.equal(t.count("nathan_open_approval_receipts"), 0);
    assert.equal(t.db.prepare("SELECT state FROM nathan_groups WHERE id='team'").get().state, "frozen");
    assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='group_unfreeze' AND outcome='succeeded'").get().n, 0);
  }
});

test("lost acknowledgment reconciles the existing receipt after pending is gone and the permit expires", async () => {
  const t = await setup(), approved = await t.approved();
  t.remote.behavior.failAck = true;
  const accepted = await t.command("requester", "execute", approved.request);
  assert.ok(accepted.receipt);
  assert.match(accepted.message, /Retry acknowledgment/);
  await evaluateGroup(t.env, "team");
  assert.equal(t.count("nathan_group_pending"), 0);
  const record = t.remote.records.get(approved.request.id); record.permit.expiresAt = seconds() - 10;
  t.remote.behavior.failAck = false;
  const reconciled = await t.command("requester", "execute", approved.request);
  assert.equal(reconciled.request.state, "applied");
  assert.equal(reconciled.receipt.id, accepted.receipt.id);
  assert.equal(t.count("nathan_open_approval_receipts"), 1);
  assert.equal(t.count("nathan_group_members"), 15);
});

test("create response loss reuses the durable request instead of creating a second review", async () => {
  const t = await setup(); t.remote.behavior.failCreateReply = true;
  await assert.rejects(t.submit(), /unavailable/);
  assert.equal(t.count("nathan_open_approval_requests"), 1);
  const retry = await t.submit();
  assert.equal(retry.request.state, "pending");
  assert.equal(t.remote.records.size, 1);
  assert.equal(t.remote.calls.filter(call => call.command === "create").length, 1);
});

test("an uncertain execution with revoked reviewer authority can reconcile stale without applying or blocking future reviews", async () => {
  const t = await setup(), approved = await t.approved(), base = t.env.DB;
  let once = true;
  t.env.DB = { ...base, async batch(statements) {
    if (once && statements.some(statement => statement.sql.startsWith("INSERT INTO nathan_open_approval_receipts"))) {
      once = false; t.run("UPDATE user SET emailVerified=0 WHERE id='owner'");
    }
    return base.batch(statements);
  } };
  await assert.rejects(t.command("requester", "execute", approved.request), /did not confirm execution/);
  const uncertain = await t.state("requester");
  assert.equal(uncertain.request.state, "uncertain");
  assert.equal(uncertain.can.execute, true, "current authorized owners can reconcile an old permit even when its reviewer no longer qualifies");
  const closed = await t.command("requester", "execute", uncertain.request);
  assert.equal(closed.request.state, "stale");
  assert.equal(t.count("nathan_open_approval_receipts"), 0);
  assert.ok(t.db.prepare("SELECT closed_at FROM nathan_open_approval_requests WHERE request_id=?").get(closed.request.id).closed_at);
  t.run("UPDATE user SET emailVerified=1 WHERE id='owner'");
  const next = await t.submit();
  assert.notEqual(next.request.id, closed.request.id, "a fresh submission gets its own identity even when the exact delta recurs");
});

test("confirmed-absent expired preparation can be replaced by another authorized requester", async () => {
  const t = await setup(); t.remote.behavior.failCreateBefore = true;
  await assert.rejects(t.submit(), /unavailable/);
  const old = t.db.prepare("SELECT request_id FROM nathan_open_approval_requests").get().request_id;
  t.run("UPDATE nathan_open_approval_requests SET expires_at=unixepoch()-1 WHERE request_id=?", old);
  t.run("DELETE FROM nathan_group_owners WHERE user_id='requester'");
  const group = await groupDetail(t.env, t.actor("admin"), "team");
  const next = await t.command("admin", "submit", null, { fingerprint: group.held.fingerprint });
  assert.notEqual(next.request.id, old);
  assert.equal(t.count("nathan_open_approval_requests"), 2);
  assert.equal(t.db.prepare("SELECT closed_reason FROM nathan_open_approval_requests WHERE request_id=?").get(old).closed_reason, "unconfirmed_replaced");
});

test("requester can cancel an ownerless pending request", async () => {
  const t = await setup(), pending = await t.submit();
  t.run("DELETE FROM nathan_group_owners WHERE user_id='owner'");
  const cancelled = await t.command("requester", "cancel", pending.request);
  assert.equal(cancelled.request.state, "cancelled");
  assert.equal(t.remote.calls.at(-1).body.currentPrimaryOwnerId, null);
});

test("a remote permit for another tenant never reaches the native mutation", async () => {
  const t = await setup(), approved = await t.approved();
  t.remote.behavior.mutateReply = (reply, command) => {
    if (command === "claim-execution") { reply.data.request.permit.tenantId = "foreign"; reply.data.permit.tenantId = "foreign"; }
    return reply;
  };
  await assert.rejects(t.command("requester", "execute", approved.request), /permit is invalid/);
  assert.equal(t.count("nathan_open_approval_receipts"), 0);
  assert.equal(t.count("nathan_group_members"), 10);
});

test("browser owner and Studio routes retain same-origin/session boundaries and ignore caller assurance", async () => {
  const t = await setup(), group = await groupDetail(t.env, t.actor("requester"), "team");
  const body = { group: "team", action: "submit", fingerprint: group.held.fingerprint, actor: { userId: "owner" }, method: "passkey", assuredAt: seconds() };
  const ownerSession = { user: { id: "requester", email: "requester@example.test" }, session: { id: "session-requester" } };
  const ownerRequest = origin => new Request(ORIGIN + "/groups/api/open-approval", { method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  let request = ownerRequest("https://evil.example");
  assert.equal((await handleOwnerGroupsApi(request, t.env, new URL(request.url), ownerSession)).status, 403);
  request = ownerRequest(ORIGIN);
  assert.equal((await handleOwnerGroupsApi(request, t.env, new URL(request.url), null)).status, 401);
  const handle = createStudioRouter(routes);
  const auth = { api: { getSession: async () => ({ user: { id: "admin", email: "admin@example.test", emailVerified: true, role: "admin" }, session: { id: "session-admin" } }) } };
  t.run("DELETE FROM nathan_admin_assurance WHERE user_id='admin'");
  const response = await handle(new Request(ORIGIN + "/studio/api/v1/groups/open-approval", {
    method: "POST", headers: { Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify(body)
  }), t.env, auth);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, "step_up_required", "legacy admin-policy bypass cannot bypass this workflow's actual passkey proof");
});
