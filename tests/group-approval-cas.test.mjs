import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
const { applyGroupOperation, groupDetail, GroupRefusal } = await import("../src/auth/groups/service.ts");
const { evaluateGroup } = await import("../src/auth/groups/engine.ts");

async function frozen() {
  const db = migratedDatabase(), run = (sql, ...values) => db.prepare(sql).run(...values);
  for (const id of ["admin", "owner", ...Array.from({ length: 20 }, (_, i) => "p" + i)]) {
    run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role) VALUES (?,?,?,1,0,0,?)', id, id, id + "@example.test", id === "admin" ? "admin" : "user");
    if (id.startsWith("p")) run("INSERT INTO nathan_user_profiles(user_id,department) VALUES (?,?)", id, Number(id.slice(1)) < 10 ? "A" : "B");
  }
  const env = { DB: d1(db), NATHAN_ADMIN_EMAILS: "admin@example.test" };
  await applyGroupOperation(env, { userId: "admin", admin: true }, { op: "group.create", id: "team", name: "Team", kind: "rule", owner: "owner@example.test",
    rule: { match: { attribute: "department", op: "eq", value: "A" } } });
  run("UPDATE nathan_user_profiles SET department='A' WHERE user_id IN ('p10','p11','p12','p13','p14')");
  await evaluateGroup(env, "team");
  const reviewed = await groupDetail(env, { userId: "owner", admin: false }, "team");
  const command = { op: "unfreeze", group: "team", fingerprint: reviewed.held.fingerprint, confirm: "CONFIRM UNFREEZE team" };
  const members = () => db.prepare("SELECT user_id FROM nathan_group_members WHERE group_id='team' ORDER BY user_id").all().map(r => r.user_id);
  const successful = () => db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE action='group_unfreeze' AND outcome='succeeded'").get().n;
  return { db, run, env, command, members, successful };
}

function beforeApproval(t, interleave) {
  const base = t.env.DB;
  let once = true;
  return { ...t.env, DB: { ...base, async batch(statements) {
    if (once && statements.some(s => s.sql.includes("approved_adds_json=adds_json"))) { once = false; await interleave(); }
    return base.batch(statements);
  } } };
}

test("unfreeze aborts when a different sub-threshold change replaces the reviewed pending set during the transaction gap", async () => {
  const t = await frozen(), before = t.members();
  const env = beforeApproval(t, async () => {
    t.run("UPDATE nathan_user_profiles SET department='B' WHERE user_id IN ('p10','p11','p12','p13','p14')");
    t.run("UPDATE nathan_user_profiles SET department='A' WHERE user_id IN ('p15','p16','p17','p18')");
    await evaluateGroup(t.env, "team");
  });
  await assert.rejects(applyGroupOperation(env, { userId: "owner", admin: false }, t.command), GroupRefusal);
  assert.deepEqual(t.members(), before);
  assert.equal(t.db.prepare("SELECT state FROM nathan_groups WHERE id='team'").get().state, "frozen");
  assert.equal(t.successful(), 0);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_group_operation_assertions").get().n, 0);
});

test("unfreeze atomically rechecks primary ownership and account state", async () => {
  for (const mutation of [
    "UPDATE nathan_group_owners SET role='secondary' WHERE group_id='team' AND user_id='owner'",
    "UPDATE user SET banned=1 WHERE id='owner'"
  ]) {
    const t = await frozen(), before = t.members();
    const env = beforeApproval(t, async () => t.run(mutation));
    await assert.rejects(applyGroupOperation(env, { userId: "owner", admin: false }, t.command), GroupRefusal);
    assert.deepEqual(t.members(), before);
    assert.equal(t.successful(), 0);
  }
});

test("unfreeze refuses a deleted group instead of recording a successful zero-row mutation", async () => {
  const t = await frozen();
  const env = beforeApproval(t, async () => t.run("DELETE FROM nathan_groups WHERE id='team'"));
  await assert.rejects(applyGroupOperation(env, { userId: "owner", admin: false }, t.command), GroupRefusal);
  assert.equal(t.successful(), 0);
});

test("required Open Approval cannot be bypassed through native writes or incomplete configuration", async () => {
  const t = await frozen();
  for (const groups of ['["team"]', "invalid-json"]) {
    const env = { ...t.env, NATHAN_OPEN_APPROVAL_ENABLED: "true", NATHAN_OPEN_APPROVAL_GROUPS: groups };
    await assert.rejects(applyGroupOperation(env, { userId: "owner", admin: false }, t.command), /Open Approval is required/);
  }
  assert.equal(t.successful(), 0);
  const result = await applyGroupOperation(t.env, { userId: "owner", admin: false }, t.command);
  assert.equal(result.changed, true, "disabled integration retains native approval");
  assert.equal(t.members().length, 15);
});

test("an evaluator cannot adopt a newer sequence while retaining an older rule snapshot", async () => {
  const t = await frozen(), base = t.env.DB;
  let once = true, movedSequence;
  const wrap = statement => ({ ...statement,
    bind: (...values) => wrap(statement.bind(...values)),
    async first() {
      const row = await statement.first();
      if (once && statement.sql === "SELECT * FROM nathan_groups WHERE id=?") {
        once = false;
        t.run("UPDATE nathan_groups SET rule_version=rule_version+1,eval_seq=eval_seq+1 WHERE id='team'");
        movedSequence = t.db.prepare("SELECT eval_seq FROM nathan_groups WHERE id='team'").get().eval_seq;
      }
      return row;
    }
  });
  const result = await evaluateGroup({ ...t.env, DB: { ...base, prepare: sql => wrap(base.prepare(sql)) } }, "team");
  assert.equal(result.more, true);
  assert.equal(t.db.prepare("SELECT eval_seq FROM nathan_groups WHERE id='team'").get().eval_seq, movedSequence);
});
