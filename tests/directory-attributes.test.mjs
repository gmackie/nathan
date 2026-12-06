/** NATH-61: directory attributes from SCIM (enterprise + Nathan extensions) and the resolved D1 profile. */
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { identityMigrationNames } from "../scripts/lib/identity-migrations.mjs";
import {
  ENTERPRISE_URN, NATHAN_URN, scimUserAttributes, patchScimAttribute, scimAttributeMembers, attributeValue, AttributeError, sameAttributes
} from "../src/shared/directory-attributes.mjs";
import { replaceSourceValues, clearSourceValues, refreshReportsOf, refreshLevelRanks, profileQueries } from "../src/shared/directory-profile.mjs";
import { applyUserPatch, sameUser, ScimError } from "../src/auth/scim/patch.mjs";
import { validateScimUser, SCIM_PATCH } from "../src/auth/scim/validation.mjs";

const entra = JSON.parse(readFileSync("tests/fixtures/scim/entra.json", "utf8"));
const MANAGER = "26118915-6090-4610-87e4-49d8ca9f808d";
const CORE = "urn:ietf:params:scim:schemas:core:2.0:User";
const patch = (...Operations) => ({ schemas: [SCIM_PATCH], Operations });
const base = { schemas: [CORE, ENTERPRISE_URN, NATHAN_URN], userName: "alice@acme.example", externalId: "ext-alice" };

test("full SCIM users carry enterprise, core and Nathan attributes; absent ones are cleared", () => {
  const user = validateScimUser({
    ...base, title: "Staff Engineer", userType: "Employee",
    [ENTERPRISE_URN]: { costCenter: "4100", department: "Engineering", employeeNumber: 1042, manager: { value: MANAGER.toUpperCase(), displayName: "Bob" } },
    [NATHAN_URN]: { level: "IC5", isManager: "False" }
  });
  assert.deepEqual(user.attributes, { manager: MANAGER, costCenter: "4100", department: "Engineering", employeeNumber: "1042",
    title: "Staff Engineer", employeeType: "Employee", level: "IC5", isManager: "false" });
  assert.deepEqual(validateScimUser(base).attributes, {});
  assert.deepEqual(validateScimUser(base).attributeRejections, []);
  // Entra's create fixture sends the enterprise extension with a department.
  assert.deepEqual(validateScimUser(entra.createUser).attributes, { department: "Engineering" });
  // Schema URNs and sub-attribute names are case-insensitive.
  assert.equal(scimUserAttributes({ [ENTERPRISE_URN.toLowerCase()]: { COSTCENTER: "9" } }).attributes.costCenter, "9");
});

test("invalid attribute values never fail the request: they are dropped and their keys reported; blanks clear", () => {
  for (const [bad, key] of [
    [{ [ENTERPRISE_URN]: { costCenter: "x".repeat(129) } }, "costCenter"],
    [{ [ENTERPRISE_URN]: { department: "a\nb" } }, "department"],
    // Okta often maps manager to a login or employee id, not this connection's SCIM id.
    [{ [ENTERPRISE_URN]: { manager: { value: "bob@acme.example" } } }, "manager"],
    [{ [NATHAN_URN]: { isManager: "yes" } }, "isManager"],
    [{ title: ["a"] }, "title"]
  ]) {
    const user = validateScimUser({ ...base, [ENTERPRISE_URN]: { division: "Ops" }, ...bad });
    assert.deepEqual(user.attributeRejections, [key], JSON.stringify(bad));
    assert.equal(user.attributes[key], undefined);
  }
  assert.deepEqual(validateScimUser({ ...base, [ENTERPRISE_URN]: "Engineering" }).attributeRejections,
    ["costCenter", "department", "division", "employeeNumber", "manager", "organization"]);
  assert.deepEqual(scimUserAttributes({ title: "  ", [ENTERPRISE_URN]: { costCenter: "", manager: { value: null } } }), { attributes: {}, rejected: [] });
  assert.throws(() => attributeValue("salary", "1"), AttributeError);
});

test("a deactivation applies even when the same PATCH or PUT carries an invalid attribute", () => {
  const current = { ...validateScimUser(base), emails: [], attributes: { title: "Engineer" } };
  const next = applyUserPatch(current, patch(
    { op: "Replace", path: "active", value: "False" },
    { op: "Add", path: ENTERPRISE_URN + ":manager", value: "not-a-scim-id" },
    { op: "Replace", path: "title", value: "a\u0000b" }));
  assert.equal(next.active, false);
  assert.deepEqual(next.attributes, { title: "Engineer" }, "invalid values leave attributes unchanged");
  assert.deepEqual(next.attributeRejections, ["manager", "title"]);
  const put = validateScimUser({ ...base, active: false, [ENTERPRISE_URN]: { manager: { value: "bob" } } });
  assert.equal(put.active, false);
});

test("PATCH sets, merges and removes attributes, including Entra's bare manager string", () => {
  const current = { ...validateScimUser(base), emails: [] };
  let next = applyUserPatch(current, patch({ op: "Add", path: ENTERPRISE_URN + ":manager", value: MANAGER }));
  assert.equal(next.attributes.manager, MANAGER);
  next = applyUserPatch(next, patch(
    { op: "Replace", path: ENTERPRISE_URN + ":costCenter", value: "4100" },
    { op: "replace", path: "title", value: "Engineer" },
    { op: "add", path: NATHAN_URN + ":level", value: "IC4" },
    { op: "add", path: ENTERPRISE_URN + ":manager.value", value: MANAGER }));
  assert.deepEqual(next.attributes, { manager: MANAGER, costCenter: "4100", title: "Engineer", level: "IC4" });
  // Okta: pathless replace carrying the whole extension object merges the sub-attributes it names.
  next = applyUserPatch(next, patch({ op: "replace", value: { [ENTERPRISE_URN]: { department: "R&D" }, userType: "Contractor" } }));
  assert.deepEqual(next.attributes, { manager: MANAGER, costCenter: "4100", department: "R&D", title: "Engineer", employeeType: "Contractor", level: "IC4" });
  next = applyUserPatch(next, patch({ op: "remove", path: ENTERPRISE_URN + ":manager" }, { op: "remove", path: NATHAN_URN }));
  assert.deepEqual(next.attributes, { costCenter: "4100", department: "R&D", title: "Engineer", employeeType: "Contractor" });
  next = applyUserPatch(next, patch({ op: "remove", path: ENTERPRISE_URN }));
  assert.deepEqual(next.attributes, { title: "Engineer", employeeType: "Contractor" });
  // Unknown enterprise sub-attributes stay accepted and ignored.
  assert.deepEqual(applyUserPatch(next, patch({ op: "add", path: ENTERPRISE_URN + ":manager.displayName", value: "Bob" })).attributes, next.attributes);
  const rejected = applyUserPatch(next, patch({ op: "add", path: NATHAN_URN + ":isManager", value: "maybe" }));
  assert.deepEqual(rejected.attributes, next.attributes);
  assert.deepEqual(rejected.attributeRejections, ["isManager"]);
});

test("an attribute change is a change (replay of the same value is not)", () => {
  const a = { ...validateScimUser(base), attributes: { costCenter: "1" } };
  assert.equal(sameUser(a, { ...a, attributes: { costCenter: "1" } }), true);
  assert.equal(sameUser(a, { ...a, attributes: { costCenter: "2" } }), false);
  assert.equal(sameAttributes({ level: "a", title: "b" }, { title: "b", level: "a" }), true);
});

test("stored attributes are returned in SCIM form", () => {
  const out = scimAttributeMembers({ manager: MANAGER, costCenter: "4100", title: "Eng", employeeType: "Employee", level: "IC5", isManager: "true" });
  assert.deepEqual(out.schemas, [ENTERPRISE_URN, NATHAN_URN]);
  assert.deepEqual(out.members, { title: "Eng", userType: "Employee", [ENTERPRISE_URN]: { costCenter: "4100", manager: { value: MANAGER } },
    [NATHAN_URN]: { level: "IC5", isManager: true } });
  assert.deepEqual(scimUserAttributes({ ...out.members }).attributes, { manager: MANAGER, costCenter: "4100", title: "Eng", employeeType: "Employee", level: "IC5", isManager: "true" });
  assert.equal(patchScimAttribute({}, "add", "emails", []), false);
});

// ---- D1 profile -------------------------------------------------------------------------------

const migrations = await identityMigrationNames("migrations");
function database() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");
  for (const file of migrations) db.exec(readFileSync("migrations/" + file, "utf8"));
  db.exec("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('acme','acme.example','t'),('hr2','acme.example','t')");
  for (const id of ["alice", "bob", "carol"])
    db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,1,0,0)').run(id, id, id + "@acme.example");
  return db;
}
const run = (db, statements) => { for (const s of statements) db.prepare(s.sql).run(...s.params); };
const profile = (db, userId) => { const [p] = profileQueries(userId); const row = db.prepare(p.sql).get(...p.params); return row ? { ...row } : null; };
const linkScim = (db, connection, scimId, userId) => db.prepare(
  "INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_name,active,user_id,link_state) VALUES (?,?,?,?,1,?,'linked')"
).run(connection, scimId, "ext-" + scimId, userId + "@acme.example", userId);
const BOB_SCIM = "00000000-0000-4000-8000-00000000000b";

test("profiles resolve per key: Studio wins, then source priority; a pending manager resolves when linked", () => {
  const db = database();
  run(db, replaceSourceValues({ userId: "alice", sourceKind: "scim", sourceId: "acme", actor: "scim:acme",
    attributes: { manager: BOB_SCIM, costCenter: "4100", level: "IC5", isManager: "false" } }));
  let p = profile(db, "alice");
  assert.equal(p.manager_user_id, null, "Bob is not linked yet");
  assert.equal(p.cost_center, "4100");
  assert.equal(p.level_rank, null, "no ladder yet");
  assert.equal(p.is_manager_flag, 0);

  linkScim(db, "acme", BOB_SCIM, "bob");
  run(db, refreshReportsOf("scim", "acme", BOB_SCIM));
  p = profile(db, "alice");
  assert.equal(p.manager_user_id, "bob");
  assert.equal(p.manager_email, "bob@acme.example");
  assert.equal(profile(db, "bob"), null, "Bob has no values, so no profile");

  // A second source with a better priority wins over the first; Studio wins over both.
  run(db, replaceSourceValues({ userId: "alice", sourceKind: "scim", sourceId: "hr2", actor: "scim:hr2", attributes: { costCenter: "5000" } }));
  assert.equal(profile(db, "alice").cost_center, "4100", "equal priority: stable order by source id (acme < hr2)");
  db.exec("INSERT INTO nathan_attribute_sources(source_kind,source_id,priority,updated_by) VALUES ('scim','hr2',10,'t')");
  run(db, replaceSourceValues({ userId: "alice", sourceKind: "scim", sourceId: "hr2", actor: "scim:hr2", attributes: { costCenter: "5000" } }));
  assert.equal(profile(db, "alice").cost_center, "5000");
  run(db, replaceSourceValues({ userId: "alice", sourceKind: "studio", sourceId: "studio", actor: "admin", attributes: { costCenter: "6000", manager: "carol" } }));
  p = profile(db, "alice");
  assert.equal(p.cost_center, "6000");
  assert.equal(p.manager_user_id, "carol");
  run(db, clearSourceValues("alice", "studio", "studio"));
  assert.equal(profile(db, "alice").cost_center, "5000");
  assert.equal(profile(db, "alice").manager_user_id, "bob");
});

test("levels rank through the ladder; a user is never their own manager; deletes cascade", () => {
  const db = database();
  run(db, replaceSourceValues({ userId: "alice", sourceKind: "studio", sourceId: "studio", actor: "a", attributes: { level: "ic5", manager: "alice" } }));
  assert.equal(profile(db, "alice").manager_user_id, null);
  db.exec("INSERT INTO nathan_level_ladder(level,rank,updated_by) VALUES ('IC4',4,'a'),('IC5',5,'a')");
  run(db, [refreshLevelRanks()]);
  assert.equal(profile(db, "alice").level_rank, 5, "ladder matching ignores case");
  run(db, replaceSourceValues({ userId: "carol", sourceKind: "studio", sourceId: "studio", actor: "a", attributes: { manager: "alice" } }));
  assert.equal(profile(db, "alice").reports, 1);
  db.exec("DELETE FROM \"user\" WHERE id='alice'");
  assert.equal(profile(db, "carol").manager_user_id, null, "manager deleted: set null");
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_user_attribute_values WHERE user_id='alice'").get().n, 0);
});

test("a source that loses its link no longer resolves the manager", () => {
  const db = database();
  linkScim(db, "acme", BOB_SCIM, "bob");
  run(db, replaceSourceValues({ userId: "alice", sourceKind: "scim", sourceId: "acme", actor: "s", attributes: { manager: BOB_SCIM } }));
  assert.equal(profile(db, "alice").manager_user_id, "bob");
  db.exec("UPDATE nathan_scim_users SET user_id=NULL, link_state='unlinked' WHERE scim_id='" + BOB_SCIM + "'");
  run(db, refreshReportsOf("scim", "acme", BOB_SCIM));
  assert.equal(profile(db, "alice").manager_user_id, null);
  db.exec("UPDATE nathan_scim_users SET user_id='bob', link_state='linked' WHERE scim_id='" + BOB_SCIM + "'");
  run(db, refreshReportsOf("scim", "acme", BOB_SCIM));
  assert.equal(profile(db, "alice").manager_user_id, "bob");
  // A deactivated or deprovisioned directory manager is nobody's manager.
  db.exec("UPDATE nathan_scim_users SET active=0, link_state='deprovisioned' WHERE scim_id='" + BOB_SCIM + "'");
  run(db, refreshReportsOf("scim", "acme", BOB_SCIM));
  assert.equal(profile(db, "alice").manager_user_id, null, "a deactivated directory manager does not resolve");
  db.exec("UPDATE nathan_scim_users SET active=1, link_state='linked', deleted=1 WHERE scim_id='" + BOB_SCIM + "'");
  run(db, refreshReportsOf("scim", "acme", BOB_SCIM));
  assert.equal(profile(db, "alice").manager_user_id, null, "a deleted directory manager does not resolve");
});
