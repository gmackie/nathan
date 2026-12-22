/**
 * Member MCP tools in workerd against real D1 (src/auth/member-mcp-tools.ts).
 *
 * The tools have no route yet, so a test-only Worker (fixtures/member-tools-worker.ts) runs them. It
 * shares one D1 database with the built identity Worker, so every expectation is checked against
 * what Nathan's own pages do for the same person: /people/api/* for the directory, and /groups/api/*
 * for group owners, with real Better Auth sessions and the page's own passkey step-up. Each pair of
 * identical groups (…-page, …-tool) takes the same change, one through the page and one through a tool.
 *
 * This file builds its own bundle (fixtures/build-member-tools.mjs); the identity Worker's bundle
 * comes from `npm run test:runtime`, as for every runtime test.
 */
import { isText } from "../../src/shared/security.mjs";
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { COMPAT, authFixtureModules, enrollAdmin, insertSession, migrate, randomKey, start, studioPost } from "./helpers.mjs";
import { replaceSourceValues } from "../../src/shared/directory-profile.mjs";
import { MEMBER_TOOLS } from "../../src/mcp/member-tools.mjs";

const HOST = "login.example.test", ORIGIN = "https://" + HOST;
const SECRET = randomKey() + randomKey();
const OPEN_APPROVAL = { NATHAN_OPEN_APPROVAL_ENABLED: "true", NATHAN_OPEN_APPROVAL_GROUPS: JSON.stringify(["oa-page", "oa-tool", "oa-rule-page", "oa-rule-tool"]) };
let mf, db, tools, admin;
const sessions = {};

after(() => mf?.dispose());

const sql = (statement, ...params) => db.prepare(statement).bind(...params).run();
const rows = async (statement, ...params) => (await db.prepare(statement).bind(...params).all()).results;
const post = async (path, body) => (await tools.fetch("https://tools.invalid" + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })).json();

/** One tool call. `caller` is a user id, or `{ userId, sessionId }`. */
const call = (caller, name, args) => post("/call", { caller: isText(caller) ? { userId: caller } : caller, name, args });

const ok = async promise => {
  const result = await promise; assert.equal(result.ok, true, JSON.stringify(result));

  return result.data;
};

const refused = async (promise, code, message) => {
  const result = await promise;
  assert.deepEqual([result.ok, result.code], [false, code], JSON.stringify(result));

  if (message !== undefined) assert.equal(result.message, message);
  assert.equal("data" in result, false);
};

/** The real page APIs on the built identity Worker, as the person's browser calls them. */
const page = (id, path, body) => mf.dispatchFetch(ORIGIN + path, body === undefined ? { headers: { Cookie: sessions[id].cookie } } : {
  method: "POST", body: JSON.stringify(body), headers: { Cookie: sessions[id].cookie, Origin: ORIGIN, "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin" } });

const pageJson = async (id, path, body) => {
  const response = await page(id, path, body);

  return { status: response.status, ...(await response.json()) };
};

const passkey = id => sql("INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) VALUES (?,?,'passkey',unixepoch()) " +
  "ON CONFLICT(session_id) DO UPDATE SET verified_at=unixepoch()", sessions[id].id, id);

const members = async group => (await rows("SELECT user_id FROM nathan_group_members WHERE group_id=? ORDER BY user_id", group)).map(r => r.user_id);
const overrides = async group => (await rows("SELECT user_id, effect FROM nathan_group_overrides WHERE group_id=? ORDER BY user_id", group)).map(r => [r.user_id, r.effect]);
const groupState = async group => (await rows("SELECT state, frozen_reason AS reason FROM nathan_groups WHERE id=?", group))[0];

/** The group service's audit rows about one group by one person, without the group's own id. */
const serviceAudit = async (group, actor) => (await rows("SELECT action, target, outcome FROM nathan_security_audit WHERE actor=? AND action LIKE 'group_%' AND (target=? OR target LIKE ?) ORDER BY rowid",
  actor, group, group + ":%")).map(r => [r.action, r.target.replace(group, "<group>"), r.outcome]);

const seed = async (actor, op) => { const result = await post("/seed/group", { actor, op }); assert.ok(result.group || result.owner, JSON.stringify(result)); };
const ADD = (group, email, extra = {}) => ({ group, email, confirm: "CONFIRM ADD MEMBER " + group + " " + email, ...extra });
const REMOVE = (group, email, extra = {}) => ({ group, email, confirm: "CONFIRM REMOVE MEMBER " + group + " " + email, ...extra });

const settings = async values => {
  const response = await studioPost({ fetch: (input, init) => mf.dispatchFetch(input, init) }, ORIGIN, "/studio/api/v1/people/settings", { enabled: true, population: "directory",
    visible: ["pronouns", "location", "timezone", "bio", "skills"], birthdays: true, anniversaries: true, newHireDays: 30, ...values, confirm: "CONFIRM PEOPLE SETTINGS" }, admin.cookie);

  assert.equal(response.status, 200, await response.clone().text());
};

before(async () => {
  const built = spawnSync(process.execPath, ["tests/runtime/fixtures/build-member-tools.mjs"], { stdio: "pipe", encoding: "utf8" });
  assert.equal(built.status, 0, "building the member tools fixture failed:\n" + built.stdout + built.stderr);

  const bindings = {
    NATHAN_ISSUER: ORIGIN, NATHAN_ADMIN_EMAILS: "admin@example.test", NATHAN_SECURITY_PROFILE: "business", NATHAN_BOOTSTRAP_REQUIRED: "true",
    NATHAN_INSTALL_ACTIVE: "true", NATHAN_MCP_WRITE_ENABLED: "false", NATHAN_REALM_APEX: "", ENABLE_PASSWORD: "false", ENTERPRISE_SSO: "false",
    NATHAN_ADMIN_STEPUP_REQUIRED: "true", BETTER_AUTH_SECRET: SECRET, NATHAN_CONFIG_KEY: randomKey(), ...OPEN_APPROVAL
  };

  // Two Workers, one database: the identity Worker as built, and the tools.
  mf = await start({ workers: [
    { name: "auth", modules: authFixtureModules(), ...COMPAT, d1Databases: { DB: "member-tools-db" },
      durableObjects: { SCIM_DIRECTORY: { className: "NathanScimDirectory", useSQLite: true } }, bindings },
    { name: "tools", modules: true, ...COMPAT, scriptPath: ".nathan/build-member-tools/member-tools-worker.js", d1Databases: { DB: "member-tools-db" },
      bindings: { NATHAN_ISSUER: ORIGIN, NATHAN_ADMIN_EMAILS: "admin@example.test", ...OPEN_APPROVAL } }
  ] });
  db = await mf.getD1Database("DB", "auth");

  for (const file of readdirSync("migrations").filter(f => f.endsWith(".sql")).sort()) await migrate(db, "migrations/" + file);
  tools = await mf.getWorker("tools");
  admin = await enrollAdmin(db, SECRET);
  sessions["admin-1"] = admin;

  // ceo ← vp ← eng1, eng2, eng3; outsider has no HR data; ten agents alternate between two cost centers.
  const now = new Date().toISOString();

  const user = id => db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,?,?,\'user\')')
    .bind(id, id[0].toUpperCase() + id.slice(1), id + "@example.test", now, now);

  const hr = (id, attributes) => replaceSourceValues({ userId: id, sourceKind: "studio", sourceId: "studio", attributes, actor: "test" }).map(s => db.prepare(s.sql).bind(...s.params));
  const agents = Array.from({ length: 10 }, (_, i) => "s" + i);
  await db.batch(["ceo", "vp", "eng1", "eng2", "eng3", "outsider", "leaver", ...agents].map(user));
  await db.batch([
    ...hr("ceo", { title: "CEO", department: "Exec" }),
    ...hr("vp", { title: "VP Engineering", department: "Engineering", manager: "ceo", costCenter: "4100", employeeNumber: "E-0042" }),
    ...["eng1", "eng2", "eng3", "leaver"].flatMap(id => hr(id, { title: "Engineer", department: "Engineering", manager: "vp", costCenter: "4100", employeeNumber: "E-" + id }))
  ]);

  for (const [i, id] of agents.entries()) await db.batch(hr(id, { title: "Agent", department: "Support", manager: "ceo", costCenter: i % 2 ? "5100" : "5200" }));
  await sql("INSERT INTO nathan_people_profiles(user_id,phone,location,bio,skills_json) VALUES ('eng1','+1 555 0100','Berlin','Builds things','[\"TypeScript\"]')");

  for (const id of ["ceo", "vp", "eng1", "eng2", "eng3", "outsider", "leaver"]) sessions[id] = await insertSession(db, SECRET, id);

  // Pairs of identical groups, created by the real service: vp is primary owner, eng1 secondary, eng2 a member.
  for (const group of ["team-page", "team-tool", "frozen-page", "frozen-tool", "oa-page", "oa-tool", "ceo-only"]) {
    await seed("admin-1", { op: "group.create", id: group, name: "Group " + group, description: "Fixture", kind: "static", owner: group === "ceo-only" ? "ceo@example.test" : "vp@example.test" });

    if (group !== "ceo-only") await seed("admin-1", { op: "owner.set", group, email: "eng1@example.test", role: "secondary" });
    await seed("admin-1", { op: "member.add", group, email: "eng2@example.test" });
  }

  for (const group of ["rule-page", "rule-tool", "oa-rule-page", "oa-rule-tool"])
    await seed("admin-1", { op: "group.create", id: group, name: "Group " + group, kind: "rule", owner: "vp@example.test", rule: { match: { attribute: "costCenter", op: "eq", value: "5100" } } });
  await sql("UPDATE nathan_groups SET state='frozen', frozen_reason='attestation', frozen_at=unixepoch() WHERE id IN ('frozen-page','frozen-tool')");
});

test("the fixture Worker serves the definitions the module exports", async () => {
  const served = await (await tools.fetch("https://tools.invalid/tools")).json();
  assert.deepEqual(served, JSON.parse(JSON.stringify(MEMBER_TOOLS)));

  // The identity Worker itself gained no route for them.
  for (const path of ["/member-mcp", "/mcp/member", "/call", "/tools"]) assert.notEqual((await mf.dispatchFetch(ORIGIN + path, { method: "POST", body: "{}" })).status, 200, path);
});

test("people reads show a member what /people shows them, and never a hidden field", async () => {
  const found = await ok(call("eng2", "nathan_directory_search", { q: "engineer", limit: 48 }));
  const onPage = await pageJson("eng2", "/people/api/search?q=engineer");
  assert.deepEqual(found.people.map(p => p.id), onPage.data.people.map(p => p.id));
  assert.deepEqual(found.people.map(p => p.id).sort(), ["eng1", "eng2", "eng3", "leaver", "vp"]);

  for (const [i, card] of onPage.data.people.entries()) { const { photo, ...shown } = card; assert.deepEqual(found.people[i], shown); }

  const profile = await ok(call("eng2", "nathan_directory_person", { id: "eng1" }));
  const profilePage = (await pageJson("eng2", "/people/api/person?id=eng1")).data;
  assert.deepEqual([profilePage.email, profilePage.phone], [null, null], "the page hides them by default");
  assert.deepEqual([profile.person.location, profile.bio, profile.skills, profile.chain.map(c => c.id)], ["Berlin", "Builds things", ["TypeScript"], ["vp", "ceo"]]);

  const outputs = [found, profile, await ok(call("eng2", "nathan_directory_person", { id: "vp" })),
    await ok(call("eng2", "nathan_directory_org_chart", {})), await ok(call("eng2", "nathan_directory_org_chart", { id: "vp", limit: 2 }))];

  for (const output of outputs) {
    const text = JSON.stringify(output);

    for (const hidden of ["@example.test", "+1 555 0100", "4100", "E-0042", "E-eng1", "\"email\"", "\"phone\"", "\"costCenter\"", "\"employeeNumber\"", "\"photo\""])
      assert.ok(!text.includes(hidden), hidden + " must not appear");
  }

  assert.deepEqual([outputs[4].people.length, outputs[4].total, outputs[4].hasMore, outputs[4].focus.id], [2, 4, true, "vp"]);
  assert.equal((await ok(call("eng2", "nathan_directory_search", { q: "eng1@example" }))).total, 0, "a hidden field is not searchable");

  // An administrator changes what members see, in Studio; the next call follows it.
  await settings({ visible: ["email"] });

  try {
    const shown = await ok(call("eng2", "nathan_directory_person", { id: "eng1" }));
    assert.equal(shown.email, "eng1@example.test");

    for (const key of ["phone", "bio", "skills"]) assert.equal(key in shown, false, key);
    assert.equal("location" in shown.person, false);
    await refused(call("eng2", "nathan_directory_search", { location: "Berlin" }), "invalid_arguments");
  } finally { await settings({}); }
});

test("directory off, a caller outside it, and an administrator: the tools give no more than the member view", async () => {
  // Outside the population: nothing, although the account is signed in and active.
  for (const [name, args] of [["nathan_directory_search", {}], ["nathan_directory_person", { id: "vp" }], ["nathan_directory_org_chart", {}]])
    await refused(call("outsider", name, args), "not_member");
  assert.equal((await pageJson("outsider", "/people/api/search")).error.code, "not_member");
  // The administrator is not in the directory. The page lets a current administrator look; the tools do not.
  assert.equal((await pageJson("admin-1", "/people/api/search")).status, 200);

  for (const [name, args] of [["nathan_directory_search", {}], ["nathan_directory_person", { id: "vp" }], ["nathan_directory_org_chart", {}]])
    await refused(call({ userId: "admin-1", sessionId: admin.id }, name, args), "not_member");
  // Nor any group they do not own, with a fresh passkey verification on a live administrator session.
  assert.deepEqual((await ok(call("admin-1", "nathan_my_groups", {}))).groups, []);
  await refused(call("admin-1", "nathan_my_group", { group: "team-tool" }), "not_found", "Unknown group");
  await refused(call({ userId: "admin-1", sessionId: admin.id }, "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "not_found", "Unknown group");
  assert.deepEqual(await members("team-tool"), ["eng2"]);

  await settings({ enabled: false });

  try {
    assert.equal((await pageJson("eng2", "/people/api/search")).error.code, "people_disabled");

    for (const caller of ["eng2", "vp", "admin-1", "outsider"]) for (const [name, args] of [["nathan_directory_search", {}], ["nathan_directory_person", { id: "vp" }], ["nathan_directory_org_chart", {}]])
      await refused(call(caller, name, args), "people_disabled", "The people directory is turned off for this organization, so the people tools are unavailable");
    // eng2 belongs to the seven static groups; group reads do not depend on the directory.
    assert.equal((await ok(call("eng2", "nathan_my_groups", {}))).total, 7);
  } finally { await settings({}); }
});

test("group reads: an owner's view matches /groups, a member sees only their own membership", async () => {
  const mine = await ok(call("vp", "nathan_my_groups", { limit: 100 }));
  const listed = (await pageJson("vp", "/groups/api/list")).data.groups;
  assert.deepEqual(mine.groups.filter(g => g.ownerRole).map(g => g.id).sort(), listed.map(g => g.id).sort());
  assert.ok(mine.groups.every(g => g.ownerRole === "primary" && g.member === false));
  const owner = await ok(call("vp", "nathan_my_group", { group: "rule-tool", limit: 3 }));
  const detail = (await pageJson("vp", "/groups/api/detail?id=rule-tool")).data;
  assert.deepEqual(owner.members.items.map(m => [m.id, m.email, m.reason]), detail.members.items.slice(0, 3).map(m => [m.id, m.email, m.reason]));
  assert.deepEqual([owner.members.total, owner.members.hasMore, owner.group.ruleText, owner.can.via], [5, true, detail.group.ruleText, "override"]);
  assert.equal(detail.members.items[0].costCenter, "5100", "the page shows an owner the cost center");
  const { ruleText, ...group } = owner.group;
  assert.equal(ruleText, "cost center is 5100");
  assert.ok(!JSON.stringify({ ...owner, group }).includes("5100"), "only the rule's own words carry it");

  for (const key of ["title", "department", "costCenter", "level"]) assert.equal(key in owner.members.items[0], false, key);

  const asMember = await ok(call("eng2", "nathan_my_group", { group: "team-tool" }));
  assert.deepEqual(Object.keys(asMember), ["group", "relationship", "can"]);
  assert.deepEqual(asMember.group, { id: "team-tool", name: "Group team-tool", description: "Fixture", kind: "static" });
  assert.ok(!JSON.stringify(asMember).includes("@"));
  assert.equal((await pageJson("eng2", "/groups/api/detail?id=team-tool")).status, 404, "the page shows a non-owner nothing");

  for (const group of ["ceo-only", "rule-tool", "missing"]) await refused(call("eng3", "nathan_my_group", { group }), "not_found", "Unknown group");
  await refused(call("vp", "nathan_my_group", { group: "ceo-only" }), "not_found", "Unknown group");
});

test("the passkey requirement is the page's: no recent verification, no change", async () => {
  // eng1 owns both groups and has a live session, but has not confirmed with a passkey.
  const onPage = await pageJson("eng1", "/groups/api/apply", { op: "member.add", group: "team-page", email: "eng3@example.test" });
  assert.deepEqual([onPage.status, onPage.error.code], [403, "step_up_required"]);
  await refused(call({ userId: "eng1", sessionId: sessions.eng1.id }, "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "step_up_required");
  await refused(call("eng1", "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "step_up_required");
  assert.deepEqual(await post("/passkey", { userId: "eng1" }), { verified: false, verifiedAt: null, expiresAt: null });
  // Someone else's verification, an old one and one on an expired session do not help.
  await passkey("vp");
  await sql("INSERT INTO nathan_admin_assurance(session_id,user_id,method,verified_at) VALUES (?,?,'passkey',unixepoch()-901)", sessions.eng1.id, "eng1");
  await refused(call("eng1", "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "step_up_required");
  const dead = await insertSession(db, SECRET, "eng1");
  await sql('UPDATE "session" SET "expiresAt"=? WHERE "id"=?', new Date(Date.now() - 60_000).toISOString(), dead.id);
  await sql("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES (?,?,'passkey')", dead.id, "eng1");
  await refused(call("eng1", "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "step_up_required");
  assert.deepEqual([await members("team-page"), await members("team-tool")], [["eng2"], ["eng2"]]);

  // "Confirm it's you" is a passkey sign-in: Nathan issues a new session and records the evidence on it.
  // The old authorization cannot use the new session's proof.
  const token = sessions.eng1, confirmed = await insertSession(db, SECRET, "eng1");
  sessions.eng1 = confirmed;
  await sql("DELETE FROM nathan_admin_assurance WHERE session_id=?", token.id);
  await passkey("eng1");
  assert.equal((await post("/passkey", { userId: "eng1" })).verified, true);
  assert.equal((await post("/passkey", { userId: "eng1", sessionId: confirmed.id })).verified, true);

  for (const sessionId of [token.id, dead.id]) assert.equal((await post("/passkey", { userId: "eng1", sessionId })).verified, false);
  assert.equal((await pageJson("eng1", "/groups/api/apply", { op: "member.add", group: "team-page", email: "eng3@example.test" })).status, 200);
  await refused(call({ userId: "eng1", sessionId: dead.id }, "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "account_unavailable");
  await refused(call("eng1", "nathan_my_group_add_member", { group: "team-tool", email: "eng3@example.test", confirm: "CONFIRM MEMBER add team-tool eng3@example.test" }), "confirmation_required");
  await refused(call({ userId: "eng1", sessionId: token.id }, "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test")), "step_up_required");
  assert.deepEqual(await ok(call({ userId: "eng1", sessionId: confirmed.id }, "nathan_my_group_add_member", ADD("team-tool", "eng3@example.test"))),
    { group: "team-tool", action: "add", via: "member", changed: true, held: false, message: "Added to the group." });
  assert.deepEqual([await members("team-page"), await members("team-tool")], [["eng2", "eng3"], ["eng2", "eng3"]]);
  assert.deepEqual(await serviceAudit("team-tool", "eng1"), await serviceAudit("team-page", "eng1"), "the group service audited both alike");
  assert.deepEqual(await serviceAudit("team-tool", "eng1"), [["group_member_add", "<group>:eng3", "succeeded"]]);
  const mine = await rows("SELECT actor, target, outcome FROM nathan_security_audit WHERE action='member_mcp_write' ORDER BY rowid");
  assert.deepEqual(mine.at(-1), { actor: "eng1", target: "nathan_my_group_add_member:team-tool", outcome: "succeeded" });
  assert.ok(mine.filter(a => a.actor === "eng1" && a.outcome === "rejected").length >= 5);
});

test("a member who is not an owner cannot add or remove, and an owner cannot touch a group they do not own", async () => {
  for (const id of ["eng2", "eng1", "vp"]) await passkey(id);
  // eng2 belongs to both groups and has just confirmed with a passkey.
  const onPage = await pageJson("eng2", "/groups/api/apply", { op: "member.add", group: "team-page", email: "leaver@example.test" });
  assert.deepEqual([onPage.status, onPage.error.message], [404, "Unknown group"]);
  await refused(call({ userId: "eng2", sessionId: sessions.eng2.id }, "nathan_my_group_add_member", ADD("team-tool", "leaver@example.test")), "not_found", "Unknown group");
  await refused(call({ userId: "eng2", sessionId: sessions.eng2.id }, "nathan_my_group_remove_member", REMOVE("team-tool", "eng3@example.test")), "not_found", "Unknown group");
  await refused(call("eng2", "nathan_my_group_add_member", ADD("rule-tool", "leaver@example.test")), "not_found", "Unknown group");
  assert.deepEqual(await serviceAudit("team-tool", "eng2"), [["group_member_add", "<group>", "rejected"], ["group_member_remove", "<group>", "rejected"]]);
  assert.deepEqual((await serviceAudit("team-page", "eng2")), [["group_member_add", "<group>", "rejected"]]);

  // vp and eng1 own team-*; neither owns ceo-only.
  for (const owner of ["vp", "eng1"]) {
    await refused(call(owner, "nathan_my_group_add_member", ADD("ceo-only", "eng3@example.test")), "not_found", "Unknown group");
    await refused(call(owner, "nathan_my_group_remove_member", REMOVE("ceo-only", "eng2@example.test")), "not_found", "Unknown group");
  }

  // The service's own rules reach the caller in its words.
  await refused(call("eng1", "nathan_my_group_add_member", ADD("team-tool", "eng1@example.test")), "forbidden", "Ask another owner or an administrator to add you");
  assert.deepEqual([await members("team-tool"), await members("ceo-only"), await members("rule-tool")], [["eng2", "eng3"], ["eng2"], ["s1", "s3", "s5", "s7", "s9"]]);
});

test("frozen groups and groups that require Open Approval behave as on the owner page", async () => {
  for (const id of ["eng1", "vp"]) await passkey(id);

  const same = async (id, body, name, args) => {
    const onPage = await pageJson(id, "/groups/api/apply", body);
    const viaTool = await call({ userId: id, sessionId: sessions[id].id }, name, args);
    assert.equal(viaTool.ok, onPage.ok, JSON.stringify([onPage, viaTool]));

    if (!onPage.ok) assert.equal(viaTool.message, onPage.error.message);

    return viaTool;
  };

  // A static group frozen for a missed attestation takes no additions; removals still work.
  let result = await same("eng1", { op: "member.add", group: "frozen-page", email: "eng3@example.test" }, "nathan_my_group_add_member", ADD("frozen-tool", "eng3@example.test"));
  assert.deepEqual([result.code, result.message], ["operation_rejected", "The group is frozen; its primary owner must review it first"]);
  result = await same("eng1", { op: "member.remove", group: "frozen-page", email: "eng2@example.test" }, "nathan_my_group_remove_member", REMOVE("frozen-tool", "eng2@example.test"));
  assert.equal(result.data.changed, true);
  assert.deepEqual([await members("frozen-tool"), await members("frozen-page"), (await groupState("frozen-tool")).state], [[], [], "frozen"]);

  // Open Approval is required for oa-*: a static group's members change as on the page.
  result = await same("eng1", { op: "member.add", group: "oa-page", email: "eng3@example.test" }, "nathan_my_group_add_member", ADD("oa-tool", "eng3@example.test"));
  assert.equal(result.data.changed, true);
  assert.deepEqual(await members("oa-tool"), await members("oa-page"));
  assert.equal((await ok(call("vp", "nathan_my_group", { group: "oa-tool" }))).openApprovalRequired, true);
  assert.equal((await ok(call("vp", "nathan_my_group", { group: "team-tool" }))).openApprovalRequired, false);

  // A directory change moves every 5200 agent to 5100: each rule group freezes with five additions held.
  await sql("UPDATE nathan_user_profiles SET cost_center='5100' WHERE cost_center='5200'");

  for (const group of ["rule-page", "rule-tool", "oa-rule-page", "oa-rule-tool"]) assert.equal((await post("/seed/evaluate", { group })).frozen, true, group);

  for (const [onPageGroup, toolGroup, review] of [["rule-page", "rule-tool", "on the /groups page"], ["oa-rule-page", "oa-rule-tool", "through Open Approval"]]) {
    result = await same("vp", { op: "override.set", group: onPageGroup, email: "outsider@example.test", effect: "include" }, "nathan_my_group_add_member", ADD(toolGroup, "outsider@example.test"));
    assert.deepEqual([result.data.via, result.data.changed, result.data.held], ["override", true, true]);
    assert.ok(result.data.message.includes(review), result.data.message);
    result = await same("vp", { op: "override.set", group: onPageGroup, email: "s1@example.test", effect: "exclude" }, "nathan_my_group_remove_member", REMOVE(toolGroup, "s1@example.test"));
    assert.equal(result.data.held, true);

    for (const group of [onPageGroup, toolGroup]) {
      assert.deepEqual(await groupState(group), { state: "frozen", reason: "change" }, group);
      assert.deepEqual(await members(group), ["s1", "s3", "s5", "s7", "s9"], "nothing was applied to " + group);
      assert.deepEqual(await overrides(group), [["outsider", "include"], ["s1", "exclude"]]);
    }

    assert.deepEqual(await serviceAudit(toolGroup, "vp"), await serviceAudit(onPageGroup, "vp"));
    assert.deepEqual((await ok(call("vp", "nathan_my_group", { group: toolGroup }))).held, { adds: 6, removes: 1 });
  }

  // The held change can only be approved in a browser; for oa-* only through Open Approval.
  const unfreeze = await pageJson("vp", "/groups/api/apply", { op: "unfreeze", group: "oa-rule-page", confirm: "CONFIRM UNFREEZE oa-rule-page", fingerprint: "x" });
  assert.equal(unfreeze.error.message, "Open Approval is required for this group. Apply its approved request through the Open Approval workflow.");
  assert.ok(MEMBER_TOOLS.every(tool => !/unfreeze|approve|attest/.test(tool.name)));
});

test("a blocked or deprovisioned caller gets nothing; arguments are validated first", async () => {
  await passkey("vp");

  for (const [name, args] of [["nathan_my_groups", { limit: 0 }], ["nathan_my_group", { group: "Team" }], ["nathan_my_group", { group: "team-tool", admin: true }],
    ["nathan_directory_search", { q: "a\u0000b" }], ["nathan_directory_search", { offset: 4801 }], ["nathan_directory_person", {}],
    ["nathan_my_group_add_member", { group: "team-tool", email: "eng3@example.test" }], ["nathan_my_group_add_member", { ...ADD("team-tool", "leaver@example.test"), actor: "admin-1" }],
    ["nathan_my_group_remove_member", ADD("team-tool", "not an email")]])
    await refused(call("vp", name, args), "invalid_arguments", "Tool arguments do not match its advertised schema");
  await refused(call("vp", "nathan_group_member", { group: "team-tool", email: "leaver@example.test", action: "add", confirm: "x" }), "unknown_tool");

  // leaver is in the directory, belongs to a group and owns one, with a confirmed live session.
  await seed("admin-1", { op: "member.add", group: "team-tool", email: "leaver@example.test" });
  await seed("admin-1", { op: "owner.set", group: "ceo-only", email: "leaver@example.test", role: "secondary" });
  await passkey("leaver");
  const caller = { userId: "leaver", sessionId: sessions.leaver.id };
  assert.equal((await ok(call(caller, "nathan_my_groups", {}))).total, 2);
  assert.equal((await ok(call(caller, "nathan_directory_search", { q: "leaver" }))).total, 1);

  const everything = [["nathan_directory_search", {}], ["nathan_directory_person", { id: "leaver" }], ["nathan_directory_org_chart", {}], ["nathan_my_groups", {}],
    ["nathan_my_group", { group: "ceo-only" }], ["nathan_my_group_add_member", ADD("ceo-only", "eng3@example.test")], ["nathan_my_group_remove_member", REMOVE("ceo-only", "eng2@example.test")]];

  assert.deepEqual(everything.map(e => e[0]), MEMBER_TOOLS.map(tool => tool.name));
  // Deprovisioned by the directory (SCIM), not yet blocked.
  await sql("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('okta','example.test','test')");
  await sql("INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_id,user_name,link_state,active) VALUES ('okta','00000000-0000-0000-0000-000000000001','x1','leaver','leaver','deprovisioned',0)");

  for (const [name, args] of everything) for (const who of [caller, "leaver"])
    await refused(call(who, name, args), "account_unavailable", "This account cannot use Nathan's member tools");
  // Blocked.
  await sql("DELETE FROM nathan_scim_users WHERE user_id='leaver'");
  assert.equal((await ok(call("leaver", "nathan_my_groups", {}))).total, 2);
  await sql('UPDATE "user" SET "banned"=1 WHERE "id"=\'leaver\'');

  for (const [name, args] of everything) for (const who of [caller, "leaver"])
    await refused(call(who, name, args), "account_unavailable", "This account cannot use Nathan's member tools");

  for (const who of ["nobody", "", null, 7]) await refused(call({ userId: who }, "nathan_my_groups", {}), "account_unavailable");
  assert.deepEqual(await members("ceo-only"), ["eng2"]);
  assert.equal((await rows("SELECT count(*) AS n FROM nathan_security_audit WHERE actor='leaver'"))[0].n, 0, "a refused account reaches no service and writes no audit row");
});
