/** People projections run against every real migration; no browser seeds or identity mutation. */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { listPeople, peoplePerson, peopleOrg, PeopleDirectoryRefusal } = await import("../src/auth/people-directory.ts");
const { routes } = await import("../src/auth/studio-api/directory.ts");
const { createStudioRouter } = await import("../src/auth/studio-api/router.ts");
const { peopleDirectoryQuery, peoplePersonQuery, peopleOrgQuery } = await import("../src/auth/studio-api/schemas.ts");
const { managementEmail } = await import("../src/auth/env.ts");
const { isAdminPrincipal } = await import("../src/auth/admin-service.ts");
const { userBanned } = await import("../src/shared/token-claims.mjs");

function setup() {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const user = (id, name = id, extra = {}) => {
    run('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role,banned,banExpires,image) VALUES (?,?,?,?,0,0,?,?,?,?)',
      id, name, extra.email ?? id + "@example.test", extra.emailVerified ?? 1, extra.role ?? "user",
      extra.banned ?? 0, extra.banExpires ?? null, "https://remote.example.test/private-photo");
  };
  const profile = (id, extra = {}) => run(`INSERT INTO nathan_user_profiles
    (user_id,manager_user_id,title,department,division,organization,cost_center,employee_number,employee_type,level,is_manager_flag)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`, id, extra.manager ?? null, extra.title ?? null, extra.department ?? null,
    extra.division ?? null, extra.organization ?? null, extra.costCenter ?? null, "hidden-employee-number",
    extra.employeeType ?? null, extra.level ?? null, extra.isManager ?? null);
  const env = { DB: d1(db), NATHAN_ISSUER: "https://login.example.test", NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_EMAILS: "admin@example.test",
    NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true" };
  return { db, run, user, profile, env };
}

const personKeys = ["id", "name", "email", "emailVerified", "state", "administrator", "owner", "title", "department", "division",
  "organization", "costCenter", "employeeType", "level", "isManager", "directReports", "manager"].sort();
const ids = result => result.people.map(person => person.id);

test("People pages cover the complete directory with stable ordering, totals and an explicit allowlist", async () => {
  const t = setup();
  for (let i = 49; i >= 0; i--) t.user("p" + String(i).padStart(2, "0"), "Person " + String(i).padStart(2, "0"));
  const first = await listPeople(t.env);
  assert.equal(first.total, 50);
  assert.equal(first.limit, 24);
  assert.equal(first.offset, 0);
  assert.equal(first.hasMore, true);
  assert.equal(first.people.length, 24);
  const second = await listPeople(t.env, { offset: "24" });
  const last = await listPeople(t.env, { offset: "48" });
  assert.equal(last.hasMore, false);
  assert.deepEqual([...ids(first), ...ids(second), ...ids(last)], Array.from({ length: 50 }, (_, i) => "p" + String(i).padStart(2, "0")));
  for (const person of first.people) {
    assert.deepEqual(Object.keys(person).sort(), personKeys);
    assert.equal(person.title, null);
    assert.equal(person.manager, null);
    assert.equal(person.state, "active");
    assert.equal(person.emailVerified, true);
  }
  const beyond = await listPeople(t.env, { offset: "999999", limit: "100" });
  assert.deepEqual(beyond.people, []);
  assert.equal(beyond.total, 50);
  assert.equal(beyond.hasMore, false);
});

test("directory search is literal, filters compose, and facets are global rather than page-local", async () => {
  const t = setup();
  t.user("alice", "Alice Adams"); t.profile("alice", { title: "Staff Engineer", department: "Engineering", employeeType: "Employee", division: "Platform" });
  t.user("bob", "Bob Brown"); t.profile("bob", { title: "Accountant", department: "Finance", employeeType: "Contractor", organization: "Example Corp" });
  t.user("carol", "Carol Clark"); t.profile("carol", { department: "Engineering", employeeType: "Contractor" });
  const selected = await listPeople(t.env, { q: " engINeer ", department: "Engineering", employeeType: "Employee", limit: "1" });
  assert.deepEqual(ids(selected), ["alice"]);
  assert.equal(selected.total, 1);
  assert.deepEqual(selected.departments, ["Engineering", "Finance"]);
  assert.deepEqual(selected.employeeTypes, ["Contractor", "Employee"]);
  assert.equal(selected.departmentsMore, false);
  assert.deepEqual(ids(await listPeople(t.env, { q: "PLATFORM" })), ["alice"]);
  assert.deepEqual(ids(await listPeople(t.env, { q: "example corp" })), ["bob"]);
  assert.deepEqual(ids(await listPeople(t.env, { q: "BOB@" })), ["bob"]);
  for (const q of ["%", "_", "' OR 1=1 --"]) assert.deepEqual(ids(await listPeople(t.env, { q })), [], q);
  assert.equal((await listPeople(t.env, { department: "missing" })).total, 0);
});

test("global facets stay bounded and report truncation without truncating directory totals", async () => {
  const t = setup();
  for (let i = 0; i < 202; i++) {
    const suffix = String(i).padStart(3, "0");
    t.user("p" + suffix);
    t.profile("p" + suffix, { department: "Department " + suffix, employeeType: "Type " + suffix });
  }
  const result = await listPeople(t.env, { q: "p201", limit: "1" });
  assert.equal(result.total, 1);
  assert.equal(result.departments.length, 200);
  assert.equal(result.employeeTypes.length, 200);
  assert.equal(result.departmentsMore, true);
  assert.equal(result.employeeTypesMore, true);
});

test("state filters and totals honor expiring bans and source deprovisioning with override semantics", async () => {
  const t = setup(), now = Date.now();
  const fixtures = [
    ["active", 0, null], ["permanent", 1, null], ["future-seconds", 1, Math.floor(now / 1000) + 3600],
    ["future-millis", 1, now + 3_600_000], ["future-iso", 1, new Date(now + 3_600_000).toISOString()],
    ["past-seconds", 1, Math.floor(now / 1000) - 3600], ["past-millis", 1, now - 3_600_000],
    ["past-iso", 1, new Date(now - 3_600_000).toISOString()], ["malformed", 1, "not-a-date"], ["empty", 1, ""]
  ];
  for (const [id, banned, banExpires] of fixtures) t.user(id, id, { banned, banExpires });
  t.user("departed", "Departed", { banned: 1 }); t.user("restored", "Restored");
  t.run("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('acme','example.test','test')");
  for (const id of ["departed", "restored"]) t.run(`INSERT INTO nathan_scim_users
    (connection_id,scim_id,external_id,user_name,active,user_id,link_state,override_cause)
    VALUES ('acme',?,?,?,0,?,'deprovisioned',?)`, id, id, id + "@example.test", id, id === "restored" ? "deactivated" : null);
  const expectedBlocked = fixtures.filter(([, banned, banExpires]) => userBanned({ banned, banExpires }, now)).map(([id]) => id).sort();
  const blocked = await listPeople(t.env, { state: "blocked" });
  assert.deepEqual(ids(blocked).sort(), expectedBlocked);
  assert.equal(blocked.total, expectedBlocked.length);
  assert.ok(blocked.people.every(p => p.state === "blocked"));
  const deprovisioned = await listPeople(t.env, { state: "deprovisioned" });
  assert.deepEqual(ids(deprovisioned), ["departed"]);
  assert.equal(deprovisioned.people[0].state, "deprovisioned", "deprovisioning takes precedence over a ban badge");
  const active = await listPeople(t.env, { state: "active" });
  assert.ok(ids(active).includes("restored"));
  assert.equal(active.total + blocked.total + deprovisioned.total, fixtures.length + 2);
});

test("administrator badges require an active verified grant or eligible bootstrap owner", async () => {
  const t = setup();
  for (const id of ["admin", "granted", "role-only", "unverified", "blocked"])
    t.user(id, id, { role: "admin", emailVerified: id === "unverified" ? 0 : 1, banned: id === "blocked" ? 1 : 0 });
  t.run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','admin@example.test','admin','complete')");
  for (const id of ["granted", "unverified", "blocked"]) t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES (?,?, 'admin')", id, id + "@example.test");
  const result = await listPeople(t.env);
  assert.deepEqual(result.people.filter(p => p.administrator).map(p => p.id), ["admin", "granted"]);
  assert.equal(result.people.find(p => p.id === "admin").owner, true);
  t.run("UPDATE nathan_bootstrap_status SET state='identity_verified'");
  t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('admin','admin@example.test','admin')");
  assert.equal((await peoplePerson(t.env, { id: "admin" })).person.administrator, false, "incomplete owner does not bypass bootstrap through a grant");
});

test("directory administrator badges describe the listed account on the management host", async () => {
  const t = setup();
  t.user("admin", "Administrator", { role: "admin" });
  t.user("granted", "Another administrator", { role: "admin" });
  t.run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','admin@example.test','admin','complete')");
  t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('granted','granted@example.test','admin')");
  t.env[managementEmail] = "admin@example.test";
  const person = (await peoplePerson(t.env, { id: "granted" })).person;
  assert.equal(person.administrator, true);
  assert.equal(await isAdminPrincipal({ ...person, role: "admin" }, t.env), false, "the request's Access assertion still binds the caller");
});

test("administrator projection follows the existing principal decision across bootstrap and manual allowlists", async () => {
  const t = setup();
  for (const id of ["admin", "legacy", "granted"]) t.user(id, id, { role: "admin" });
  t.run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','admin@example.test','admin','complete')");
  t.run("INSERT INTO nathan_admin_grants(user_id,email,granted_by) VALUES ('granted','granted@example.test','admin')");
  for (const required of ["true", "false"]) {
    t.env.NATHAN_BOOTSTRAP_REQUIRED = required;
    for (const allowlist of ["", "admin@example.test", "legacy@example.test", "admin@example.test,legacy@example.test"]) {
      t.env.NATHAN_ADMIN_EMAILS = allowlist;
      for (const state of ["pending", "identity_verified", "complete"]) {
        t.run("UPDATE nathan_bootstrap_status SET state=?", state);
        const result = await listPeople(t.env);
        for (const person of result.people) {
          const expected = await isAdminPrincipal({ ...person, role: "admin" }, t.env);
          assert.equal(person.administrator, expected, JSON.stringify({ required, allowlist, state, id: person.id }));
        }
      }
    }
  }
});

test("profiles include existing metadata, ownership without membership and bounded report lists", async () => {
  const t = setup();
  t.user("manager", "Manager");
  for (let i = 0; i < 25; i++) {
    const id = "report" + String(i).padStart(2, "0");
    t.user(id); t.profile(id, { manager: "manager", title: "Engineer", department: "Engineering" });
  }
  t.run("INSERT INTO nathan_groups(id,name,source,kind,created_by) VALUES ('a','Member only','scim','static','test'),('b','Owner only','studio','rule','test'),('c','Both','legacy','static','test'),('d','Unrelated','studio','static','test')");
  for (const id of ["a", "c"]) t.run("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES (?,'manager','test')", id);
  t.run("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES ('b','manager','primary','test'),('c','manager','secondary','test')");
  const result = await peoplePerson(t.env, { id: "manager" });
  assert.equal(result.person.directReports, 25);
  assert.equal(result.person.isManager, true, "a manager need not have a profile row of their own");
  assert.equal(result.reports.length, 24);
  assert.equal(result.reportsMore, true);
  assert.deepEqual(result.reports[0].manager, { id: "manager", name: "Manager", email: "manager@example.test" });
  assert.deepEqual(result.groups.map(g => [g.id, g.member, g.ownerRole]), [["c", true, "secondary"], ["a", true, null], ["b", false, "primary"]]);
  assert.equal(result.groupsMore, false);
  assert.deepEqual(result.directory.user, { id: "manager", email: "manager@example.test" });
  assert.equal(result.directory.profile, null);
  t.profile("manager", { isManager: 0 });
  assert.equal((await peoplePerson(t.env, { id: "manager" })).person.isManager, false, "an explicit flag wins over derived manager status");
  for (let i = 0; i < 100; i++) {
    const id = "extra" + i;
    t.run("INSERT INTO nathan_groups(id,name,created_by) VALUES (?,?,'test')", id, id);
    t.run("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES (?,'manager','test')", id);
  }
  const capped = await peoplePerson(t.env, { id: "manager" });
  assert.equal(capped.groups.length, 100);
  assert.equal(capped.groupsMore, true);
});

test("organization browsing returns only a bounded branch, with roots and manager metadata", async () => {
  const t = setup();
  t.user("root", "A Root"); t.user("unassigned", "B Unassigned"); t.user("lead", "C Lead"); t.profile("lead", { manager: "root" });
  for (let i = 0; i < 25; i++) { const id = "r" + String(i).padStart(2, "0"); t.user(id); t.profile(id, { manager: "lead" }); }
  const roots = await peopleOrg(t.env, { limit: "1" });
  assert.equal(roots.roots, true);
  assert.equal(roots.total, 2);
  assert.equal(roots.hasMore, true);
  assert.equal(roots.focus, null);
  assert.equal(roots.manager, null);
  assert.deepEqual(ids(roots), ["root"]);
  const branch = await peopleOrg(t.env, { id: "lead", offset: "24", limit: "24" });
  assert.equal(branch.roots, false);
  assert.equal(branch.focus.id, "lead");
  assert.equal(branch.manager.id, "root");
  assert.equal(branch.manager.directReports, 1);
  assert.equal(branch.total, 25);
  assert.equal(branch.hasMore, false);
  assert.deepEqual(ids(branch), ["r24"]);
  assert.deepEqual(Object.keys(branch.manager).sort(), personKeys);
  t.profile("root", { manager: "lead" });
  const cycle = await peopleOrg(t.env, { id: "root" });
  assert.equal(cycle.manager.id, "lead");
  assert.deepEqual(ids(cycle), ["lead"], "cycles do not cause recursive traversal");
});

test("query schemas and services reject malformed bounds, filters and identifiers", async () => {
  const t = setup();
  for (const input of [{ limit: "0" }, { limit: "101" }, { limit: "-1" }, { limit: "1.5" }, { limit: 24 }, { offset: "1000000" },
    { offset: "-1" }, { offset: "NaN" }, { q: "x".repeat(255) }, { department: "x".repeat(129) }, { employeeType: "x".repeat(129) }, { state: "all" }, { state: "" }]) {
    assert.equal(peopleDirectoryQuery.safeParse(input).success, false, JSON.stringify(input));
    await assert.rejects(listPeople(t.env, input), PeopleDirectoryRefusal);
  }
  for (const input of [{ id: "" }, { id: "x".repeat(257) }, { id: 1 }]) {
    assert.equal(peoplePersonQuery.safeParse(input).success, false);
    assert.equal(peopleOrgQuery.safeParse(input).success, false);
    await assert.rejects(peoplePerson(t.env, input), PeopleDirectoryRefusal);
    await assert.rejects(peopleOrg(t.env, input), PeopleDirectoryRefusal);
  }
  await assert.rejects(peoplePerson(t.env, { id: "missing" }), error => error.reason === "not_found");
  await assert.rejects(peopleOrg(t.env, { id: "missing" }), error => error.reason === "not_found");
});

function adminContext(t) {
  t.user("admin", "Admin", { role: "admin" }); t.user("group-owner", "Group Owner");
  t.run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf','admin@example.test','admin','complete')");
  t.run("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES ('pk','key','admin','cred',0,'singleDevice',0)");
  t.run("INSERT INTO twoFactor(id,secret,backupCodes,userId,verified) VALUES ('tf','not-returned','[]','admin',1)");
  for (const [id, userId] of [["admin", "admin"], ["nostep", "admin"], ["owner", "group-owner"]])
    t.run('INSERT INTO session(id,token,userId,expiresAt,createdAt,updatedAt) VALUES (?,?,?,unixepoch()+3600,unixepoch(),unixepoch())', id, "secret-" + id, userId);
  t.run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('admin','admin','passkey')");
  t.run("INSERT INTO nathan_groups(id,name,created_by) VALUES ('owned','Owned group','test')");
  t.run("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES ('owned','group-owner','primary','test')");
  const sessions = Object.fromEntries(["admin", "nostep", "owner"].map(id => [id, {
    session: { id }, user: { id: id === "owner" ? "group-owner" : "admin", name: "Person", email: id === "owner" ? "group-owner@example.test" : "admin@example.test",
      role: id === "owner" ? "user" : "admin", emailVerified: true }
  }]));
  const auth = { api: { getSession: async ({ headers }) => sessions[headers.get("Cookie")] ?? null } };
  const handle = createStudioRouter(routes);
  const call = async (path, session) => {
    const response = await handle(new Request(t.env.NATHAN_ISSUER + "/studio/api/v1" + path, { headers: session ? { Cookie: session } : {} }), t.env, auth);
    return { status: response.status, body: await response.json(), headers: response.headers };
  };
  return { call, sessions };
}

test("every People endpoint retains verified-admin, current-session and step-up guards before validation", async () => {
  const t = setup(), { call, sessions } = adminContext(t);
  const auditBefore = t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit").get().n;
  const paths = ["/directory/people", "/directory/person?id=group-owner", "/directory/org?id=group-owner"];
  for (const path of paths) {
    assert.equal((await call(path)).body.error.code, "unauthenticated");
    assert.equal((await call(path, "owner")).body.error.code, "not_admin", "group ownership never grants the full directory");
    assert.equal((await call(path, "nostep")).body.error.code, "step_up_required");
    const allowed = await call(path, "admin");
    assert.equal(allowed.status, 200, JSON.stringify(allowed.body));
    assert.equal(allowed.body.ok, true);
    assert.equal(allowed.headers.get("Cache-Control"), "no-store");
  }
  assert.equal((await call("/directory/person?id=missing", "owner")).status, 403, "unknown identities are not revealed to group owners");
  assert.equal((await call("/directory/person?id=missing", "admin")).status, 404);
  assert.equal((await call("/directory/people?limit=10000", "admin")).status, 400);
  assert.equal((await call("/directory/people?limit=10000", "owner")).status, 403);
  assert.equal(t.db.prepare("SELECT count(*) AS n FROM nathan_security_audit").get().n, auditBefore, "directory reads do not mutate the audit log");
  sessions.admin.user.emailVerified = false;
  assert.equal((await call(paths[0], "admin")).body.error.code, "not_admin");
  sessions.admin.user.emailVerified = true;
  t.run("INSERT INTO nathan_email_otp_sessions(session_id,user_id) VALUES ('admin','admin')");
  assert.equal((await call(paths[0], "admin")).body.error.code, "not_admin");
  t.run("DELETE FROM nathan_email_otp_sessions WHERE session_id='admin'");
  t.run("DELETE FROM session WHERE id='admin'");
  assert.equal((await call(paths[0], "admin")).body.error.code, "not_admin");
});
