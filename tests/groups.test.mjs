/**
 * NATH-62..64: dynamic group rules, evaluation, the 25% freeze, overrides, owners, attestation and
 * generators, against every migration on node:sqlite through the real service functions.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { validateRule, compileRule, describeRule, freezes, RuleError } from "../src/shared/group-rules.mjs";

const { applyGroupOperation, groupDetail, listGroups, previewRule, listGenerators, GroupRefusal } = await import("../src/auth/groups/service.ts");
const { runGroupWork, evaluateGroup } = await import("../src/auth/groups/engine.ts");

const ADMIN = { userId: "u-admin", admin: true };
const as = id => ({ userId: id, admin: false });

function setup(people = 20) {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const user = (id, extra = {}) => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role","banned") VALUES (?,?,?,1,0,0,?,?)',
    id, extra.name ?? id, id + "@example.test", extra.role ?? "user", extra.banned ? 1 : 0);
  user("u-admin", { role: "admin" });
  for (const id of ["boss", "alice", "bob", "carol", "owner1", "owner2"]) user(id);
  const profile = (id, values) => run("INSERT INTO nathan_user_profiles(user_id,manager_user_id,cost_center,department,level,level_rank,is_manager_flag) VALUES (?,?,?,?,?,?,?) " +
    "ON CONFLICT(user_id) DO UPDATE SET manager_user_id=excluded.manager_user_id, cost_center=excluded.cost_center, department=excluded.department, level=excluded.level, level_rank=excluded.level_rank",
    id, values.manager ?? null, values.cc ?? null, values.dept ?? null, values.level ?? null, values.rank ?? null, values.flag ?? null);
  // boss → alice → (e0..e{n-1}); bob reports to boss directly.
  profile("boss", { cc: "1000", dept: "Exec", level: "M5", rank: 9 });
  profile("alice", { manager: "boss", cc: "4100", dept: "Engineering", level: "M3", rank: 7 });
  profile("bob", { manager: "boss", cc: "4100", dept: "Engineering", level: "IC5", rank: 5 });
  for (let i = 0; i < people; i++) {
    user("e" + i);
    profile("e" + i, { manager: "alice", cc: i % 2 ? "4100" : "4200", dept: "Engineering", level: i < 5 ? "IC5" : "IC3", rank: i < 5 ? 5 : 3 });
  }
  const env = { DB: d1(db) };
  const members = group => db.prepare("SELECT user_id, reason FROM nathan_group_members WHERE group_id=? ORDER BY user_id").all(group).map(r => ({ ...r }));
  const state = group => ({ ...db.prepare("SELECT state, frozen_reason AS reason, populated FROM nathan_groups WHERE id=?").get(group) });
  const feed = kind => db.prepare("SELECT kind, detail FROM nathan_rbac_changes WHERE kind=? ORDER BY seq").all(kind).map(r => ({ ...r }));
  const audits = action => db.prepare("SELECT actor, action, target, outcome FROM nathan_security_audit WHERE action=? ORDER BY rowid").all(action).map(r => ({ ...r }));
  return { db, run, env, user, profile, members, state, feed, audits };
}
const op = (t, actor, body) => applyGroupOperation(t.env, actor, body);
const refused = async (promise, message) => {
  await assert.rejects(promise, error => error instanceof GroupRefusal && (message ? error.message === message : true), message);
};

test("rules validate, describe and compile to parameterized SQL", () => {
  const rule = validateRule({ all: [{ reportsTo: { user: "alice", depth: "all" } }, { level: { gte: "IC5" } },
    { match: { attribute: "costCenter", op: "in", value: ["4100", "4200", "4100"] } }, { not: { isManager: true } }] });
  assert.deepEqual(rule.all[2].match.value, ["4100", "4200"]);
  assert.equal(describeRule(rule, { alice: "Alice" }),
    "is in Alice's organization and level at least IC5 and cost center is one of 4100, 4200 and not is a manager");
  const compiled = compileRule(rule);
  assert.ok(!compiled.sql.includes("4100") && !compiled.sql.includes("alice"), "values are parameters");
  assert.deepEqual(compiled.params, ["alice", 32, "IC5", "4100", "4200"]);
  for (const bad of [{}, { match: { attribute: "salary", op: "eq", value: "1" } }, { match: { attribute: "title", op: "like", value: "%" } },
    { all: [] }, { reportsTo: { user: "x", depth: "some" } }, { isManager: "yes" }, { level: {} }, { match: { attribute: "title", op: "eq", value: "a\u0000" } },
    { all: [{ isManager: true }], any: [] }])
    assert.throws(() => validateRule(bad), RuleError, JSON.stringify(bad));
  assert.throws(() => validateRule({ all: [{ match: { attribute: "title", op: "in", value: Array.from({ length: 100 }, (_, i) => "t" + i) } }, { level: { gte: "a", lte: "b" } }] }),
    /at most 90 values/, "D1's bound-parameter limit is enforced when the rule is saved");
  let deep = { isManager: true };
  for (let i = 0; i < 9; i++) deep = { not: deep };
  assert.throws(() => validateRule(deep), /nest/);
});

test("the freeze rule: more than 25% and at least 5 people, never on first population", () => {
  assert.equal(freezes({ current: 100, adds: 26, removes: 0, populated: true }), true);
  assert.equal(freezes({ current: 100, adds: 25, removes: 0, populated: true }), false);
  assert.equal(freezes({ current: 8, adds: 2, removes: 2, populated: true }), false, "4 changes is under the floor of 5");
  assert.equal(freezes({ current: 8, adds: 3, removes: 2, populated: true }), true);
  assert.equal(freezes({ current: 0, adds: 500, removes: 0, populated: false }), false);
});

test("a rule group fills from profiles; whole-org and direct reports; blocked accounts never join", async () => {
  const t = setup(10);
  t.run('UPDATE "user" SET "banned"=1 WHERE "id"=?', "e9");
  await op(t, ADMIN, { op: "group.create", id: "alice-org", name: "Alice's org", kind: "rule", owner: "owner1@example.test",
    rule: { reportsTo: { user: "alice", depth: "all" } } });
  assert.deepEqual(t.members("alice-org").map(m => m.user_id), ["e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8"]);
  assert.equal(t.state("alice-org").populated, 1);
  await op(t, ADMIN, { op: "group.create", id: "boss-org", name: "Boss org", kind: "rule", rule: { reportsTo: { user: "boss", depth: "all" } } });
  assert.equal(t.members("boss-org").length, 11, "alice, bob and alice's 9 active reports");
  await op(t, ADMIN, { op: "group.create", id: "boss-direct", name: "Boss direct", kind: "rule", rule: { reportsTo: { user: "boss", depth: "direct" } } });
  assert.deepEqual(t.members("boss-direct").map(m => m.user_id), ["alice", "bob"]);
  await op(t, ADMIN, { op: "group.create", id: "managers", name: "Managers", kind: "rule", rule: { isManager: true } });
  assert.deepEqual(t.members("managers").map(m => m.user_id), ["alice", "boss"], "managers derive from direct reports");
  await op(t, ADMIN, { op: "group.create", id: "senior", name: "Senior ICs", kind: "rule",
    rule: { all: [{ level: { gte: "IC5" } }, { isManager: false }] } });
  t.run("INSERT INTO nathan_level_ladder(level,rank,updated_by) VALUES ('IC3',3,'t'),('IC5',5,'t'),('M3',7,'t'),('M5',9,'t')");
  await op(t, ADMIN, { op: "work.run" });
  await evaluateGroup(t.env, "senior");
  assert.deepEqual(t.members("senior").map(m => m.user_id), ["bob", "e0", "e1", "e2", "e3", "e4"]);
  // Feed rows carry the group, never attribute values.
  assert.ok(t.feed("member.added").every(r => !r.detail.includes("4100")));
});

test("a change of more than 25% (and at least 5) freezes and is held; the primary owner's approval applies it", async () => {
  const t = setup(20);
  await op(t, ADMIN, { op: "group.create", id: "cc4100", name: "Cost center 4100", kind: "rule", owner: "owner1@example.test",
    rule: { match: { attribute: "costCenter", op: "eq", value: "4100" } } });
  await op(t, ADMIN, { op: "owner.set", group: "cc4100", email: "owner2@example.test", role: "secondary" });
  const before = t.members("cc4100").length;
  assert.equal(before, 12, "alice, bob and 10 odd reports");
  // An HR sync moves every even report into 4100: +10 on 12 members is far over 25%.
  t.run("UPDATE nathan_user_profiles SET cost_center='4100' WHERE cost_center='4200'");
  const result = await evaluateGroup(t.env, "cc4100");
  assert.equal(result.frozen, true);
  assert.equal(t.members("cc4100").length, before, "nothing applied");
  assert.deepEqual(t.state("cc4100"), { state: "frozen", reason: "change", populated: 1 });
  let view = await groupDetail(t.env, as("owner2"), "cc4100");
  assert.deepEqual([view.held.adds, view.held.removes], [10, 0]);
  assert.equal(view.can.unfreeze, false, "a secondary owner cannot unfreeze");
  await refused(op(t, as("owner2"), { op: "unfreeze", group: "cc4100", confirm: "CONFIRM UNFREEZE cc4100", fingerprint: view.held.fingerprint }),
    "Only the group's primary owner or an administrator can do this");
  // A blocked member leaves even while frozen.
  t.run('UPDATE "user" SET "banned"=1 WHERE "id"=?', "e1");
  await evaluateGroup(t.env, "cc4100");
  assert.ok(!t.members("cc4100").some(m => m.user_id === "e1"), "deprovisioning is never held back");
  await refused(op(t, as("owner1"), { op: "unfreeze", group: "cc4100", confirm: "yes" }), "Explicit confirmation required");
  await refused(op(t, as("owner1"), { op: "unfreeze", group: "cc4100", confirm: "CONFIRM UNFREEZE cc4100", fingerprint: "stale" }),
    "The held change has changed since you reviewed it; review it again before approving");
  view = await groupDetail(t.env, as("owner1"), "cc4100");
  const done = await op(t, as("owner1"), { op: "unfreeze", group: "cc4100", confirm: "CONFIRM UNFREEZE cc4100", fingerprint: view.held.fingerprint });
  assert.equal(done.evaluation.added, 10);
  assert.equal(t.state("cc4100").state, "active");
  assert.equal(t.feed("group.frozen").length, 1);
  assert.equal(t.feed("group.unfrozen").length, 1);
  assert.ok(t.audits("group_unfreeze").some(a => a.actor === "owner1" && a.outcome === "succeeded"));
});

test("a frozen change that is corrected at the source lifts the freeze by itself", async () => {
  const t = setup(20);
  await op(t, ADMIN, { op: "group.create", id: "cc", name: "CC", kind: "rule", owner: "owner1@example.test", rule: { match: { attribute: "costCenter", op: "eq", value: "4200" } } });
  t.run("UPDATE nathan_user_profiles SET cost_center='9999' WHERE cost_center='4200'");
  assert.equal((await evaluateGroup(t.env, "cc")).frozen, true);
  t.run("UPDATE nathan_user_profiles SET cost_center='4200' WHERE cost_center='9999'");
  await evaluateGroup(t.env, "cc");
  assert.equal(t.state("cc").state, "active");
  assert.deepEqual(t.feed("group.unfrozen").map(r => JSON.parse(r.detail).cause), ["resolved"]);
});

test("overrides: temporary and permanent include and exclude; owners never add themselves", async () => {
  const t = setup(6);
  await op(t, ADMIN, { op: "group.create", id: "eng", name: "Eng", kind: "rule", owner: "owner1@example.test",
    rule: { match: { attribute: "department", op: "eq", value: "engineering" } } });
  await op(t, as("owner1"), { op: "owner.set", group: "eng", email: "owner2@example.test", role: "secondary" });
  assert.ok(t.members("eng").some(m => m.user_id === "e0"), "matching ignores case");
  await op(t, as("owner2"), { op: "override.set", group: "eng", email: "e0@example.test", effect: "exclude", reason: "On leave" });
  assert.ok(!t.members("eng").some(m => m.user_id === "e0"));
  const soon = new Date(Date.now() + 3600_000).toISOString();
  await op(t, as("owner2"), { op: "override.set", group: "eng", email: "carol@example.test", effect: "include", expiresAt: soon });
  assert.deepEqual(t.members("eng").find(m => m.user_id === "carol"), { user_id: "carol", reason: "override" });
  await refused(op(t, as("owner2"), { op: "override.set", group: "eng", email: "owner2@example.test", effect: "include" }),
    "Ask another owner or an administrator to change overrides for you");
  await op(t, as("owner1"), { op: "override.set", group: "eng", email: "owner2@example.test", effect: "include" });
  assert.ok(t.members("eng").some(m => m.user_id === "owner2"), "another owner may include them");
  await refused(op(t, as("owner2"), { op: "override.set", group: "eng", email: "bob@example.test", effect: "include", expiresAt: "2001-01-01" }),
    "A temporary override ends between one minute and a year from now");
  // Expiry: the temporary include ends and the member leaves.
  t.run("UPDATE nathan_group_overrides SET expires_at=unixepoch()-1 WHERE user_id='carol'");
  await runGroupWork(t.env, { force: true });
  assert.ok(!t.members("eng").some(m => m.user_id === "carol"));
  assert.equal(t.audits("group_override_expire").length, 1);
  // Direct member edits are refused on rule groups, through this service and Roles and access alike.
  await refused(op(t, as("owner1"), { op: "member.add", group: "eng", email: "carol@example.test" }),
    "Members of a rule group come from its rule; use an include or exclude override");
});

test("owners: only the primary manages owners, transfers with confirmation, deletes; others cannot see the group", async () => {
  const t = setup(2);
  await op(t, ADMIN, { op: "group.create", id: "team", name: "Team", kind: "static", owner: "owner1@example.test" });
  await op(t, as("owner1"), { op: "owner.set", group: "team", email: "owner2@example.test", role: "secondary" });
  await refused(op(t, as("owner2"), { op: "owner.set", group: "team", email: "carol@example.test", role: "secondary" }),
    "Only the group's primary owner or an administrator can do this");
  await refused(groupDetail(t.env, as("carol"), "team"), "Unknown group");
  assert.deepEqual((await listGroups(t.env, as("carol"))).groups, []);
  assert.deepEqual((await listGroups(t.env, as("owner2"))).groups.map(g => [g.id, g.myRole]), [["team", "secondary"]]);
  await op(t, as("owner2"), { op: "member.add", group: "team", email: "carol@example.test" });
  await refused(op(t, as("owner2"), { op: "member.add", group: "team", email: "owner2@example.test" }), "Ask another owner or an administrator to add you");
  await refused(op(t, as("owner1"), { op: "owner.set", group: "team", email: "owner2@example.test", role: "primary", confirm: "yes" }), "Explicit confirmation required");
  await op(t, as("owner1"), { op: "owner.set", group: "team", email: "owner2@example.test", role: "primary", confirm: "CONFIRM TRANSFER team TO owner2@example.test" });
  const view = await groupDetail(t.env, as("owner2"), "team");
  assert.deepEqual(view.owners.map(o => [o.id, o.role]), [["owner2", "primary"], ["owner1", "secondary"]]);
  await refused(op(t, as("owner1"), { op: "group.delete", group: "team", confirm: "CONFIRM DELETE GROUP team" }),
    "Only the group's primary owner or an administrator can do this");
  await op(t, as("owner2"), { op: "group.delete", group: "team", confirm: "CONFIRM DELETE GROUP team" });
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_groups WHERE id='team'").get().n, 0);
  assert.ok(t.audits("group_owner_set").length >= 2);
  assert.ok(t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit WHERE outcome='rejected' AND action LIKE 'group_%'").get().n >= 3, "refusals are audited");
});

test("attestation: overdue groups freeze; the primary owner's attestation records a snapshot and unfreezes", async () => {
  const t = setup(3);
  await op(t, ADMIN, { op: "group.create", id: "reviewed", name: "Reviewed", kind: "rule", owner: "owner1@example.test", rule: { reportsTo: { user: "alice", depth: "direct" } } });
  t.run("UPDATE nathan_groups SET created_at=unixepoch()-100*86400 WHERE id='reviewed'");
  assert.equal((await listGroups(t.env, ADMIN)).groups.find(g => g.id === "reviewed").attestation.status, "due");
  t.run("UPDATE nathan_groups SET created_at=unixepoch()-121*86400 WHERE id='reviewed'");
  await runGroupWork(t.env, { force: true });
  assert.deepEqual(t.state("reviewed"), { state: "frozen", reason: "attestation", populated: 1 });
  await refused(op(t, as("owner1"), { op: "unfreeze", group: "reviewed", confirm: "CONFIRM UNFREEZE reviewed" }),
    "This group is frozen for a missed attestation; attest to unfreeze it");
  await op(t, as("owner1"), { op: "attest", group: "reviewed", note: "Checked with HR" });
  assert.equal(t.state("reviewed").state, "active");
  const view = await groupDetail(t.env, as("owner1"), "reviewed");
  assert.equal(view.attestation.status, "ok");
  assert.equal(view.attestation.history[0].members, 3);
  assert.equal(view.attestation.history[0].attestedBy, "owner1@example.test");
});

test("generators: one group per value or manager, owners set, values that vanish orphan their group", async () => {
  const t = setup(6);
  await op(t, ADMIN, { op: "generator.upsert", id: "cc", name: "Cost center", kind: "attribute", attribute: "costCenter", owner: "owner1@example.test" });
  await op(t, ADMIN, { op: "generator.upsert", id: "reports", name: "Reports of", kind: "manager", scope: "direct", owner: "owner1@example.test",
    filter: { match: { attribute: "department", op: "eq", value: "Engineering" } } });
  await runGroupWork(t.env, { force: true, statements: 2000 });
  await runGroupWork(t.env, { force: true, statements: 2000 });
  const generated = t.db.prepare("SELECT id, name, generator_id FROM nathan_groups WHERE kind='generated' ORDER BY name").all().map(r => ({ ...r }));
  assert.deepEqual(generated.map(g => g.name), ["Cost center: 1000", "Cost center: 4100", "Cost center: 4200", "Reports of: alice", "Reports of: boss"]);
  const aliceReports = generated.find(g => g.name === "Reports of: alice");
  assert.equal(t.members(aliceReports.id).length, 6);
  const owners = t.db.prepare("SELECT user_id, role FROM nathan_group_owners WHERE group_id=? ORDER BY role").all(aliceReports.id).map(r => ({ ...r }));
  assert.deepEqual(owners, [{ user_id: "owner1", role: "primary" }, { user_id: "alice", role: "secondary" }]);
  // The manager may now manage their own team group (secondary owner) but not unfreeze it.
  assert.equal((await groupDetail(t.env, as("alice"), aliceReports.id)).myRole, "secondary");
  // 1000 disappears: its group stays, orphaned, and empties through normal evaluation.
  t.run("UPDATE nathan_user_profiles SET cost_center='4100' WHERE cost_center='1000'");
  t.run("UPDATE nathan_group_eval_state SET generators_dirty=1, dirty=1");
  await runGroupWork(t.env, { force: true, statements: 2000 });
  const orphan = t.db.prepare("SELECT id, orphaned FROM nathan_groups WHERE name='Cost center: 1000'").get();
  assert.equal(orphan.orphaned, 1);
  assert.equal(t.members(orphan.id).length, 0);
  const list = await listGenerators(t.env);
  assert.deepEqual(list.generators.map(g => [g.id, g.groups, g.orphaned]), [["cc", 3, 1], ["reports", 2, 0]]);
  await refused(op(t, as("owner1"), { op: "generator.upsert", id: "x1", name: "X", kind: "attribute", attribute: "level" }), "Only administrators manage generators");
  await refused(op(t, ADMIN, { op: "rule.set", group: aliceReports.id, rule: { isManager: true } }), "A generated group's rule comes from its generator; change the generator");
});

test("previews show the effect of a rule without changing anything", async () => {
  const t = setup(20);
  await op(t, ADMIN, { op: "group.create", id: "p", name: "P", kind: "rule", owner: "owner1@example.test", rule: { match: { attribute: "costCenter", op: "eq", value: "4100" } } });
  const before = t.members("p").length;
  const preview = await previewRule(t.env, as("owner1"), { group: "p", rule: { match: { attribute: "department", op: "eq", value: "Engineering" } } });
  assert.equal(preview.adds, 10);
  assert.equal(preview.wouldFreeze, true);
  assert.deepEqual(preview.sampleAdds, [], "owners do not see who outside the group would join");
  assert.equal((await previewRule(t.env, ADMIN, { group: "p", rule: { match: { attribute: "department", op: "eq", value: "Engineering" } } })).sampleAdds.length, 10);
  assert.equal(t.audits("group_preview").length, 1, "owner previews are audited");
  assert.equal(preview.ruleText, "department is Engineering");
  assert.equal(t.members("p").length, before);
  await refused(previewRule(t.env, as("owner1"), { rule: { isManager: true } }), "Only administrators preview rules outside a group");
});

test("rules name managers by email; MCP group tools have exact confirmations", async () => {
  const t = setup(3);
  await op(t, ADMIN, { op: "group.create", id: "by-email", name: "By email", kind: "rule", rule: { reportsTo: { email: "ALICE@example.test", depth: "direct" } } });
  assert.deepEqual(JSON.parse(t.db.prepare("SELECT rule_json FROM nathan_groups WHERE id='by-email'").get().rule_json), { reportsTo: { user: "alice", depth: "direct" } });
  assert.equal(t.members("by-email").length, 3);
  await refused(op(t, ADMIN, { op: "rule.set", group: "by-email", rule: { reportsTo: { email: "nobody@example.test", depth: "all" } } }), "No Nathan user has that email");
  const { READ_TOOLS, WRITE_TOOLS, requiredConfirm, isWriteTool } = await import("../src/mcp/protocol.mjs");
  for (const name of ["nathan_groups_list", "nathan_group_get", "nathan_group_preview", "nathan_group_generators_list"])
    assert.ok(READ_TOOLS.some(t => t.name === name && t.annotations.readOnlyHint), name);
  for (const name of ["nathan_group_create", "nathan_group_set_rule", "nathan_group_member", "nathan_group_override", "nathan_group_owner",
    "nathan_group_unfreeze", "nathan_group_attest", "nathan_group_generator", "nathan_group_delete"]) assert.ok(isWriteTool(name), name);
  assert.equal(requiredConfirm("nathan_group_owner", { group: "g", email: "A@B.test", role: "primary" }), "CONFIRM TRANSFER g TO a@b.test");
  assert.equal(requiredConfirm("nathan_group_owner", { group: "g", email: "a@b.test", role: "none" }), "CONFIRM REMOVE OWNER g a@b.test");
  assert.equal(requiredConfirm("nathan_group_unfreeze", { group: "g" }), "CONFIRM UNFREEZE g");
  assert.equal(requiredConfirm("nathan_group_member", { group: "g", email: "a@b.test", action: "add" }), "CONFIRM MEMBER add g a@b.test");
  assert.equal(requiredConfirm("nathan_group_override", { group: "g", email: "a@b.test", effect: "exclude" }), "CONFIRM OVERRIDE EXCLUDE g a@b.test");
  assert.equal(new Set([...READ_TOOLS, ...WRITE_TOOLS].map(t => t.name)).size, READ_TOOLS.length + WRITE_TOOLS.length);
});

test("review findings: owners never admit themselves through overrides or rule edits", async () => {
  const t = setup(20);
  await op(t, ADMIN, { op: "group.create", id: "eng", name: "Eng", kind: "rule", owner: "owner1@example.test",
    rule: { match: { attribute: "department", op: "eq", value: "Engineering" } } });
  await op(t, as("owner1"), { op: "owner.set", group: "eng", email: "owner2@example.test", role: "secondary" });
  await op(t, as("owner1"), { op: "override.set", group: "eng", email: "owner2@example.test", effect: "exclude" });
  const soon = new Date(Date.now() + 120_000).toISOString();
  await refused(op(t, as("owner2"), { op: "override.set", group: "eng", email: "owner2@example.test", effect: "exclude", expiresAt: soon }),
    "Ask another owner or an administrator to change overrides for you");
  await refused(op(t, as("owner2"), { op: "override.remove", group: "eng", email: "owner2@example.test" }),
    "Ask another owner or an administrator to change overrides for you");
  await op(t, as("owner1"), { op: "override.remove", group: "eng", email: "owner2@example.test" });
  t.profile("owner2", { cc: "4100", dept: "Sales" });
  await refused(op(t, as("owner2"), { op: "rule.set", group: "eng", rule: { any: [{ match: { attribute: "department", op: "eq", value: "Engineering" } },
    { match: { attribute: "department", op: "eq", value: "Sales" } }] } }), "This rule would add you to the group; ask another owner or an administrator");
  // Another owner may make the same change.
  await op(t, as("owner1"), { op: "rule.set", group: "eng", rule: { any: [{ match: { attribute: "department", op: "eq", value: "Engineering" } },
    { match: { attribute: "department", op: "eq", value: "Sales" } }] } });
  assert.ok(t.members("eng").some(m => m.user_id === "owner2"));
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_group_rule_history WHERE group_id='eng'").get().n, 2, "rule history is kept");
});

test("review findings: an approval covers only the reviewed change; anything else freezes again", async () => {
  const t = setup(20);
  await op(t, ADMIN, { op: "group.create", id: "cc", name: "CC", kind: "rule", owner: "owner1@example.test", rule: { match: { attribute: "costCenter", op: "eq", value: "4100" } } });
  t.run("UPDATE nathan_user_profiles SET cost_center='4100' WHERE user_id IN ('e0','e2','e4','e6','e8')");
  await evaluateGroup(t.env, "cc");
  let view = await groupDetail(t.env, as("owner1"), "cc");
  assert.equal(view.held.adds, 5);
  const fingerprint = view.held.fingerprint;
  // The change grows after review: approving the old fingerprint is refused.
  t.run("UPDATE nathan_user_profiles SET cost_center='4100' WHERE user_id IN ('e10','e12')");
  await evaluateGroup(t.env, "cc");
  await refused(op(t, as("owner1"), { op: "unfreeze", group: "cc", confirm: "CONFIRM UNFREEZE cc", fingerprint }),
    "The held change has changed since you reviewed it; review it again before approving");
  view = await groupDetail(t.env, as("owner1"), "cc");
  await op(t, as("owner1"), { op: "unfreeze", group: "cc", confirm: "CONFIRM UNFREEZE cc", fingerprint: view.held.fingerprint });
  assert.equal(t.members("cc").length, 19);
  // A further large change after the approval is held again.
  t.run("UPDATE nathan_user_profiles SET cost_center='4100' WHERE user_id IN ('e14','e16','e18','boss')");
  t.run("UPDATE nathan_user_profiles SET cost_center='9' WHERE user_id IN ('e1','e3')");
  await evaluateGroup(t.env, "cc");
  assert.equal(t.state("cc").state, "frozen");
  // Blocked members leave even when the rule cannot be evaluated.
  t.run("UPDATE nathan_groups SET rule_json='{\"bad\":true}' WHERE id='cc'");
  t.run('UPDATE "user" SET "banned"=1 WHERE "id"=?', "e5");
  await runGroupWork(t.env, { force: true });
  assert.ok(!t.members("cc").some(m => m.user_id === "e5"));
});
