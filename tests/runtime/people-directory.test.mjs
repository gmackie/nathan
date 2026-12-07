/** People directory routes in the built Worker with real Better Auth sessions and D1 migrations. */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { authWorker, randomKey, enrollAdmin, insertSession } from "./helpers.mjs";

const HOST = "login.example.test", ORIGIN = "https://" + HOST;
const SECRET = randomKey() + randomKey();
let mf, db, admin, owner, unstepped;
after(() => mf?.dispose());

const get = (path, cookie) => mf.dispatchFetch(ORIGIN + "/studio/api/v1" + path, { headers: cookie ? { Cookie: cookie } : {} });
const read = async path => {
  const response = await get(path, admin.cookie);
  const json = await response.json();
  assert.equal(response.status, 200, JSON.stringify(json));
  assert.equal(json.ok, true);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  return json.data;
};

before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, SECRET);
  const now = new Date().toISOString();
  const users = Array.from({ length: 27 }, (_, i) => {
    const id = "person-" + String(i).padStart(2, "0");
    return db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role,image) VALUES (?,?,?,1,?,?,\'user\',?)')
      .bind(id, "Person " + String(i).padStart(2, "0"), id + "@example.test", now, now, "https://remote.example.test/photo");
  });
  await db.batch(users);
  await db.batch(Array.from({ length: 27 }, (_, i) => db.prepare(`INSERT INTO nathan_user_profiles
    (user_id,manager_user_id,title,department,employee_type,employee_number)
    VALUES (?,?,?,?,?,?)`).bind("person-" + String(i).padStart(2, "0"), i === 0 ? "admin-1" : "person-00",
      i === 0 ? "Engineering Manager" : "Engineer", i === 26 ? "Finance" : "Engineering", i === 26 ? "Contractor" : "Employee", "private-employee-number")));
  await db.prepare("INSERT INTO nathan_groups(id,name,source,kind,created_by) VALUES ('engineering','Engineering','studio','static','test'),('source-team','Source Team','scim','static','test')").run();
  await db.prepare("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES ('engineering','person-00','primary','test')").run();
  await db.prepare("INSERT INTO nathan_group_members(group_id,user_id,added_by) VALUES ('source-team','person-00','test')").run();
  owner = await insertSession(db, SECRET, "person-00");
  unstepped = await insertSession(db, SECRET, "admin-1");
});

test("People routes reject anonymous, owner-only and unstepped sessions before exposing directory data", async () => {
  for (const path of ["/directory/people", "/directory/person?id=person-00", "/directory/org?id=person-00"]) {
    for (const [cookie, status, code] of [[undefined, 401, "unauthenticated"], [owner.cookie, 403, "not_admin"], [unstepped.cookie, 403, "step_up_required"]]) {
      const response = await get(path, cookie), json = await response.json();
      assert.equal(response.status, status, path);
      assert.equal(json.error.code, code, path);
      assert.equal(json.ok, false);
      assert.equal("data" in json, false);
    }
  }
  const unknown = await get("/directory/person?id=absent", owner.cookie);
  assert.equal(unknown.status, 403, "a group owner cannot probe account existence");
});

test("authorized People lists paginate and filter real identities with global facets and safe fields", async () => {
  const page1 = await read("/directory/people?q=person&limit=24");
  assert.equal(page1.total, 27);
  assert.equal(page1.people.length, 24);
  assert.equal(page1.hasMore, true);
  const page2 = await read("/directory/people?q=person&offset=24&limit=24");
  assert.deepEqual(page2.people.map(p => p.id), ["person-24", "person-25", "person-26"]);
  assert.equal(page2.total, 27);
  assert.equal(page2.hasMore, false);
  const filtered = await read("/directory/people?department=Engineering&employeeType=Employee&limit=1");
  assert.equal(filtered.total, 26);
  assert.deepEqual(filtered.departments, ["Engineering", "Finance"]);
  assert.deepEqual(filtered.employeeTypes, ["Contractor", "Employee"]);
  for (const person of page1.people) {
    for (const forbidden of ["image", "role", "banned", "banExpires", "employeeNumber", "adminGrant", "password", "token", "values"])
      assert.equal(forbidden in person, false, forbidden);
  }
  const invalid = await get("/directory/people?limit=101", admin.cookie);
  assert.equal(invalid.status, 400);
  assert.equal((await invalid.json()).error.code, "validation_failed");
});

test("authorized profiles and organization branches preserve membership and resolved manager authority", async () => {
  const profile = await read("/directory/person?id=person-00");
  assert.equal(profile.person.id, "person-00");
  assert.equal(profile.person.title, "Engineering Manager");
  assert.equal(profile.person.directReports, 26);
  assert.equal(profile.person.manager.id, "admin-1");
  assert.equal(profile.reports.length, 24);
  assert.equal(profile.reportsMore, true);
  assert.deepEqual(profile.groups.map(group => [group.id, group.member, group.ownerRole]), [
    ["engineering", false, "primary"], ["source-team", true, null]
  ]);
  assert.equal(profile.directory.profile.employeeNumber, "private-employee-number", "existing administrator provenance is confined to the detailed envelope");
  const roots = await read("/directory/org");
  assert.equal(roots.roots, true);
  assert.equal(roots.total, 1);
  assert.deepEqual(roots.people.map(p => p.id), ["admin-1"]);
  const branch = await read("/directory/org?id=person-00&offset=24&limit=24");
  assert.equal(branch.focus.id, "person-00");
  assert.equal(branch.manager.id, "admin-1");
  assert.equal(branch.manager.administrator, true);
  assert.equal(branch.roots, false);
  assert.equal(branch.total, 26);
  assert.equal(branch.hasMore, false);
  assert.deepEqual(branch.people.map(p => p.id), ["person-25", "person-26"]);
  const missing = await get("/directory/person?id=missing", admin.cookie);
  assert.equal(missing.status, 404);
  assert.equal((await missing.json()).error.code, "not_found");
  assert.equal((await db.prepare("SELECT count(*) AS n FROM nathan_group_members").first()).n, 1, "profile reads do not turn ownership into membership");
});
