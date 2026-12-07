/**
 * NATH-67: the people directory. Pure helpers, then the real service and /people/api/* handler
 * against every migration on node:sqlite: membership gate, field visibility, search, chart,
 * celebrations, self edits, photos and Studio settings.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";
import { attributeValue, scimUserAttributes, scimAttributeMembers, NATHAN_URN } from "../src/shared/directory-attributes.mjs";
import { refreshProfile, replaceSourceValues } from "../src/shared/directory-profile.mjs";
import { profileInput, statusInput, timeOffInput, photoType, upcomingMonthDays, requestToday, visibleFields, likePattern,
  addDays, PeopleInputError, DEFAULT_VISIBLE } from "../src/shared/people.mjs";
import { contentSecurityPolicy } from "../src/ui/headers.ts";

const service = await import("../src/auth/people/service.ts");
const { handlePeopleApi } = await import("../src/auth/people/api.ts");
const ISSUER = "https://id.example.test";
const TODAY = new Date().toISOString().slice(0, 10);

const JPEG = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, ...Array(60).fill(7)]);
const PNG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...Array(60).fill(1)]);
const WEBP = Uint8Array.from([..."RIFF"].map(c => c.charCodeAt(0)).concat([0, 0, 0, 0], [..."WEBP"].map(c => c.charCodeAt(0)), Array(60).fill(2)));
const SVG = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');

test("startDate is an HR attribute: validated dates, from the Nathan SCIM extension, round-tripped", () => {
  assert.equal(attributeValue("startDate", "2021-03-04"), "2021-03-04");
  assert.equal(attributeValue("startDate", "2021-03-04T09:00:00Z"), "2021-03-04");
  assert.equal(attributeValue("startDate", ""), null);
  for (const bad of ["2021-02-30", "21-03-04", "yesterday", "1850-01-01"]) assert.throws(() => attributeValue("startDate", bad), bad);
  const parsed = scimUserAttributes({ [NATHAN_URN]: { startDate: "2020-01-15", level: "IC3" } });
  assert.deepEqual(parsed, { attributes: { level: "IC3", startDate: "2020-01-15" }, rejected: [] });
  assert.deepEqual(scimUserAttributes({ [NATHAN_URN]: { startDate: "soon" } }).rejected, ["startDate"]);
  assert.equal(scimAttributeMembers({ startDate: "2020-01-15" }).members[NATHAN_URN].startDate, "2020-01-15");
});

test("member input is validated and normalized", () => {
  const p = profileInput({ pronouns: " they/them ", phone: "+1 (555) 010-0000", skills: ["Go", "go", " Rust ", ""], bio: "Hi\r\nthere", birthday: "02-29", timezone: "America/New_York" });
  assert.deepEqual(p, { pronouns: "they/them", phone: "+1 (555) 010-0000", location: null, timezone: "America/New_York", bio: "Hi\nthere", skills: ["Go", "Rust"], birthday: "02-29" });
  for (const bad of [{ phone: "call me" }, { birthday: "13-01" }, { birthday: "02-30" }, { bio: "x".repeat(601) }, { skills: Array(21).fill("a").map((a, i) => a + i) },
    { location: "a\nb" }, { timezone: "../../etc" }, { pronouns: 5 }])
    assert.throws(() => profileInput(bad), PeopleInputError, JSON.stringify(bad));
  const now = 1_800_000_000;
  assert.deepEqual(statusInput({ emoji: "🏠", text: "Home", until: now + 60 }, now), { emoji: "🏠", text: "Home", until: now + 60 });
  assert.equal(statusInput({}, now), null);
  assert.throws(() => statusInput({ text: "x", until: now - 1 }, now), PeopleInputError);
  assert.throws(() => statusInput({ emoji: "<b>" }, now), PeopleInputError);
  assert.deepEqual(timeOffInput({ kind: "vacation", startsOn: "2030-01-01", endsOn: "2030-01-05" }, "2029-12-01"), { kind: "vacation", startsOn: "2030-01-01", endsOn: "2030-01-05" });
  for (const bad of [{ kind: "sick", startsOn: "2030-01-01", endsOn: "2030-01-01" }, { kind: "out", startsOn: "2030-01-05", endsOn: "2030-01-01" },
    { kind: "out", startsOn: "2030-01-01", endsOn: "2030-06-01" }, { kind: "out", startsOn: "2029-01-01", endsOn: "2029-01-02" }])
    assert.throws(() => timeOffInput(bad, "2029-12-01"), PeopleInputError, JSON.stringify(bad));
});

test("photos are only JPEG, PNG or WebP by magic bytes", () => {
  assert.equal(photoType(JPEG), "image/jpeg");
  assert.equal(photoType(PNG), "image/png");
  assert.equal(photoType(WEBP), "image/webp");
  assert.equal(photoType(SVG), null);
  assert.equal(photoType(JPEG.slice(0, 8)), null);
});

test("calendar windows, request dates, field lists and LIKE escaping", () => {
  const w = upcomingMonthDays("2027-02-27", 3);
  assert.deepEqual([...w.entries()], [["02-27", 0], ["02-28", 1], ["02-29", 1], ["03-01", 2]]);
  assert.deepEqual([...upcomingMonthDays("2028-12-31", 2).keys()], ["12-31", "01-01"]);
  const now = Date.parse("2030-06-15T23:30:00Z");
  assert.equal(requestToday("2030-06-16", now), "2030-06-16");
  assert.equal(requestToday("2030-06-20", now), "2030-06-15");
  assert.equal(requestToday("junk", now), "2030-06-15");
  assert.deepEqual([...visibleFields('["email","salary","bio"]')], ["email", "bio"]);
  assert.deepEqual([...visibleFields("not json")], DEFAULT_VISIBLE);
  assert.equal(likePattern("50%_a\\b"), "%50\\%\\_a\\\\b%");
});

test("only the people pages allow same-origin images", () => {
  const nonce = "A".repeat(22) + "==";
  assert.match(contentSecurityPolicy({ nonce, scripts: true }), /img-src 'none'/);
  assert.match(contentSecurityPolicy({ nonce, scripts: true, images: true }), /img-src 'self' blob:/);
});

// ---- Service against D1 ---------------------------------------------------------------------------

function setup() {
  const db = migratedDatabase();
  const run = (sql, ...params) => db.prepare(sql).run(...params);
  const user = (id, extra = {}) => run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role","banned") VALUES (?,?,?,1,0,0,?,?)',
    id, extra.name ?? id[0].toUpperCase() + id.slice(1), id + "@example.test", extra.role ?? "user", extra.banned ? 1 : 0);
  const hr = (id, values) => {
    for (const s of replaceSourceValues({ userId: id, sourceKind: "studio", sourceId: "studio", attributes: values, actor: "test" })) run(s.sql, ...s.params);
  };
  // ceo ← vp ← (eng1, eng2); outsider has an account but no HR data; banned is blocked; gone is deprovisioned.
  for (const id of ["ceo", "vp", "eng1", "eng2", "outsider", "banned", "gone", "admin"]) user(id, { banned: id === "banned", role: id === "admin" ? "admin" : "user" });
  hr("ceo", { title: "CEO", department: "Exec", startDate: "2015-01-10" });
  hr("vp", { title: "VP Engineering", department: "Engineering", manager: "ceo", costCenter: "4100", level: "M4", startDate: "2019-" + TODAY.slice(5) });
  hr("eng1", { title: "Engineer", department: "Engineering", manager: "vp", costCenter: "4100", startDate: addDays(TODAY, -3) });
  hr("eng2", { title: "Engineer", department: "Engineering", manager: "vp", startDate: addDays(TODAY, 5) });
  hr("banned", { title: "Engineer", department: "Engineering", manager: "vp" });
  hr("gone", { title: "Engineer", department: "Engineering", manager: "vp" });
  run("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('okta','example.test','test')");
  run("INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_id,user_name,link_state,active) VALUES ('okta','00000000-0000-0000-0000-000000000001','x1','gone','gone','deprovisioned',0)");
  const env = { DB: d1(db), NATHAN_ISSUER: ISSUER };
  const audits = action => db.prepare("SELECT actor, action, target, outcome FROM nathan_security_audit WHERE action=? ORDER BY rowid").all(action).map(r => ({ ...r }));
  return { db, run, env, user, hr, audits };
}
const as = id => ({ userId: id, admin: false });
const refused = (promise, code) => assert.rejects(promise, e => e instanceof service.PeopleRefusal && e.code === code, code);

test("migration 0047 keeps start dates on profiles and the settings row", () => {
  const t = setup();
  assert.equal(t.db.prepare("SELECT start_date FROM nathan_user_profiles WHERE user_id='ceo'").get().start_date, "2015-01-10");
  const s = t.db.prepare("SELECT enabled, population, visible_json FROM nathan_people_settings").get();
  assert.equal(s.enabled, 1);
  assert.equal(s.population, "directory");
  assert.ok(!JSON.parse(s.visible_json).includes("email"), "email hidden by default");
  assert.throws(() => t.run("INSERT INTO nathan_people_photos(user_id,content_type,bytes,etag) VALUES ('ceo','image/svg+xml',?, 'x')", SVG));
});

test("only members (and administrators) can look, and they see only members", async () => {
  const t = setup();
  await refused(service.searchPeople(t.env, as("outsider"), { today: TODAY }), "not_member");
  await refused(service.searchPeople(t.env, as("gone"), { today: TODAY }), "not_member");
  const found = await service.searchPeople(t.env, as("eng1"), { today: TODAY });
  assert.deepEqual(found.people.map(p => p.id).sort(), ["ceo", "eng1", "eng2", "vp"]);
  assert.equal(found.total, 4);
  const admin = await service.searchPeople(t.env, { userId: "admin", admin: true }, { today: TODAY });
  assert.equal(admin.total, 4, "administrators see the same directory");
  await refused(service.personProfile(t.env, as("eng1"), "outsider", TODAY), "not_found");
  await refused(service.personProfile(t.env, as("eng1"), "banned", TODAY), "not_found");
  // Widening to every active account brings in the outsider, never the blocked or deprovisioned.
  await service.setPeopleSettings(t.env, { enabled: true, population: "everyone", visible: [], birthdays: true, anniversaries: true, newHireDays: 30, confirm: "CONFIRM PEOPLE SETTINGS" }, "admin");
  const everyone = await service.searchPeople(t.env, as("outsider"), { today: TODAY });
  assert.deepEqual(everyone.people.map(p => p.id).sort(), ["admin", "ceo", "eng1", "eng2", "outsider", "vp"]);
  await service.setPeopleSettings(t.env, { enabled: false, population: "directory", visible: [], birthdays: true, anniversaries: true, newHireDays: 30, confirm: "CONFIRM PEOPLE SETTINGS" }, "admin");
  await refused(service.searchPeople(t.env, as("eng1"), { today: TODAY }), "people_disabled");
  await assert.rejects(service.setPeopleSettings(t.env, { enabled: true, population: "directory", visible: ["salary"], birthdays: true, anniversaries: true, newHireDays: 30, confirm: "CONFIRM PEOPLE SETTINGS" }, "admin"));
  assert.ok(t.audits("people_settings_set").some(a => a.outcome === "rejected"));
});

test("hidden fields never reach the JSON; members edit only their own fields", async () => {
  const t = setup();
  await service.applyPeopleOperation(t.env, as("eng1"), { op: "profile.set", profile: { phone: "+1 555 0100", location: "Berlin", bio: "Builds things", skills: ["TypeScript"], birthday: "04-21" } }, TODAY);
  let view = await service.personProfile(t.env, as("eng2"), "eng1", TODAY);
  assert.equal(view.email, null, "email hidden by default");
  assert.equal(view.phone, null, "phone hidden by default");
  assert.equal(view.person.location, "Berlin");
  assert.deepEqual(view.skills, ["TypeScript"]);
  assert.equal(view.birthday, "04-21");
  assert.ok(!JSON.stringify(view).includes("eng1@example.test"));
  assert.ok(!view.details.some(d => d.field === "costCenter"), "cost center hidden by default");
  assert.deepEqual(view.chain.map(c => c.id), ["vp", "ceo"]);
  await service.setPeopleSettings(t.env, { enabled: true, population: "directory", visible: ["email", "phone", "costCenter"], birthdays: false, anniversaries: true, newHireDays: 30, confirm: "CONFIRM PEOPLE SETTINGS" }, "admin");
  view = await service.personProfile(t.env, as("eng2"), "eng1", TODAY);
  assert.equal(view.email, "eng1@example.test");
  assert.equal(view.phone, "+1 555 0100");
  assert.equal(view.person.location, undefined, "location now hidden");
  assert.equal(view.bio, null);
  assert.equal(view.birthday, null, "birthdays off");
  assert.deepEqual(view.details, [{ field: "costCenter", label: "Cost center", value: "4100" }]);
  // Search does not match on hidden fields.
  assert.equal((await service.searchPeople(t.env, as("eng2"), { search: "berlin", today: TODAY })).total, 0);
  assert.equal((await service.searchPeople(t.env, as("eng2"), { search: "eng1@", today: TODAY })).total, 1);
  // Non-members cannot write; the write lands only on the caller's own row.
  await refused(service.applyPeopleOperation(t.env, as("outsider"), { op: "profile.set", profile: {} }, TODAY), "not_member");
  await refused(service.applyPeopleOperation(t.env, as("eng1"), { op: "profile.set", profile: { phone: "nope" } }, TODAY), "validation_failed");
  assert.deepEqual(t.audits("people_profile_set"), [{ actor: "eng1", action: "people_profile_set", target: "eng1", outcome: "succeeded" }]);
});

test("search, filters and the org chart", async () => {
  const t = setup();
  await service.applyPeopleOperation(t.env, as("eng2"), { op: "profile.set", profile: { skills: ["Rust"], location: "Remote" } }, TODAY);
  assert.deepEqual((await service.searchPeople(t.env, as("eng1"), { search: "rust", today: TODAY })).people.map(p => p.id), ["eng2"]);
  assert.deepEqual((await service.searchPeople(t.env, as("eng1"), { search: "100%", today: TODAY })).people, []);
  assert.equal((await service.searchPeople(t.env, as("eng1"), { department: "engineering", today: TODAY })).total, 3);
  assert.deepEqual((await service.searchPeople(t.env, as("eng1"), { location: "remote", today: TODAY })).people.map(p => p.id), ["eng2"]);
  const facets = await service.peopleFacets(t.env, as("eng1"));
  assert.deepEqual(facets.departments.map(d => ({ ...d })), [{ value: "Engineering", n: 3 }, { value: "Exec", n: 1 }], "banned and deprovisioned are not counted");
  const top = await service.orgChart(t.env, as("eng1"), null, TODAY);
  assert.deepEqual(top.root.map(r => [r.id, r.reports]), [["ceo", 1]]);
  const vp = await service.orgChart(t.env, as("eng1"), "vp", TODAY);
  assert.deepEqual(vp.chain.map(c => c.id), ["ceo"]);
  assert.deepEqual(vp.reports.map(r => r.id), ["eng1", "eng2"], "banned and deprovisioned reports are left out");
});

test("status, time off, who's out and celebrations", async () => {
  const t = setup();
  const op = (id, body) => service.applyPeopleOperation(t.env, as(id), body, TODAY);
  await op("eng1", { op: "status.set", status: { emoji: "🏠", text: "Working from home" } });
  await op("eng1", { op: "timeoff.add", timeOff: { kind: "vacation", startsOn: TODAY, endsOn: addDays(TODAY, 2) } });
  const { id } = await op("eng2", { op: "timeoff.add", timeOff: { kind: "remote", startsOn: addDays(TODAY, 3), endsOn: addDays(TODAY, 3) } });
  await op("ceo", { op: "profile.set", profile: { birthday: addDays(TODAY, 1).slice(5) } });
  const today = await service.peopleToday(t.env, as("vp"), TODAY);
  assert.deepEqual(today.outToday.map(o => [o.person.id, o.kind]), [["eng1", "vacation"]]);
  assert.deepEqual(today.outSoon.map(o => [o.person.id, o.kind]), [["eng2", "remote"]]);
  assert.deepEqual(today.birthdays.map(b => [b.person.id, b.inDays]), [["ceo", 1]]);
  assert.deepEqual(today.anniversaries.map(a => [a.person.id, a.years, a.inDays]), [["vp", Number(TODAY.slice(0, 4)) - 2019, 0]]);
  assert.deepEqual(today.newHires.map(h => [h.person.id, h.startsIn]).sort(), [["eng1", -3], ["eng2", 5]]);
  const card = (await service.searchPeople(t.env, as("vp"), { search: "eng1", today: TODAY })).people[0];
  assert.equal(card.status.text, "Working from home");
  assert.equal(card.out.kind, "vacation");
  // Someone else's time off cannot be removed; one's own can.
  await refused(op("eng1", { op: "timeoff.remove", id }), "not_found");
  await op("eng2", { op: "timeoff.remove", id });
  // An expired status is not shown.
  t.run("UPDATE nathan_people_profiles SET status_until=unixepoch()-5 WHERE user_id='eng1'");
  assert.equal((await service.searchPeople(t.env, as("vp"), { search: "eng1", today: TODAY })).people[0].status, null);
});

// ---- HTTP handler -----------------------------------------------------------------------------------

const session = id => ({ user: { id, email: id + "@example.test" }, session: { id: "s-" + id } });
const req = (path, init = {}) => new Request(ISSUER + path, init);
const call = (t, id, path, init, admin = false) => handlePeopleApi(req(path, init), t.env, new URL(ISSUER + path), id ? session(id) : null, admin);

test("the API: sign-in, members only, same-origin writes and photos", async () => {
  const t = setup();
  assert.equal((await call(t, null, "/people/api/search")).status, 401);
  assert.equal((await call(t, "banned", "/people/api/search")).status, 403);
  const outsider = await call(t, "outsider", "/people/api/search");
  assert.equal(outsider.status, 403);
  assert.equal((await outsider.json()).error.code, "not_member");
  const ok = await call(t, "eng1", "/people/api/search?q=eng");
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("Cache-Control"), "no-store");
  // Writes: same-origin JSON only.
  const json = (body, origin = ISSUER) => ({ method: "POST", headers: { "Content-Type": "application/json", Origin: origin }, body: JSON.stringify(body) });
  assert.equal((await call(t, "eng1", "/people/api/apply", json({ op: "status.set", status: { text: "Hi" } }, "https://evil.test"))).status, 403);
  assert.equal((await call(t, "eng1", "/people/api/apply", { method: "POST", headers: { "Content-Type": "text/plain", Origin: ISSUER }, body: "{}" })).status, 415);
  assert.equal((await call(t, "eng1", "/people/api/apply", json({ op: "status.set", status: { text: "Hi" } }))).status, 200);
  assert.equal((await call(t, "eng1", "/people/api/apply", json({ op: "nope" }))).status, 400);
  // Photos: type must match the bytes; SVG and oversize are refused; served only to members.
  const photo = (bytes, type) => ({ method: "POST", headers: { "Content-Type": type, Origin: ISSUER }, body: bytes });
  assert.equal((await call(t, "eng1", "/people/api/photo", photo(SVG, "image/svg+xml"))).status, 415);
  assert.equal((await call(t, "eng1", "/people/api/photo", photo(PNG, "image/jpeg"))).status, 415);
  assert.equal((await call(t, "eng1", "/people/api/photo", photo(new Uint8Array(98305).fill(0xff), "image/jpeg"))).status, 413);
  assert.equal((await call(t, "outsider", "/people/api/photo", photo(JPEG, "image/jpeg"))).status, 403);
  const saved = await call(t, "eng1", "/people/api/photo", photo(JPEG, "image/jpeg"));
  assert.equal(saved.status, 200);
  const etag = (await saved.json()).data.photo;
  const served = await call(t, "eng2", "/people/api/photo?id=eng1&v=" + etag);
  assert.equal(served.status, 200);
  assert.equal(served.headers.get("Content-Type"), "image/jpeg");
  assert.equal(served.headers.get("X-Content-Type-Options"), "nosniff");
  assert.match(served.headers.get("Content-Security-Policy"), /sandbox/);
  assert.match(served.headers.get("Cache-Control"), /^private/);
  assert.deepEqual(new Uint8Array(await served.arrayBuffer()), JPEG);
  assert.equal((await call(t, "outsider", "/people/api/photo?id=eng1")).status, 403);
  // The card now carries the photo etag.
  const card = (await (await call(t, "eng2", "/people/api/person?id=eng1")).json()).data.person;
  assert.equal(card.photo, etag);
});

test("review fixes: an email used as a name stays hidden; 'everyone' needs a verified address; paging is bounded", async () => {
  const t = setup();
  t.run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role","banned") VALUES (?,?,?,1,0,0,\'user\',0)', "scimmed", "Scimmed@Example.test", "scimmed@example.test");
  t.hr("scimmed", { title: "Engineer", department: "Engineering", manager: "vp" });
  const card = async () => (await service.searchPeople(t.env, as("eng1"), { department: "engineering", today: TODAY })).people.find(p => p.id === "scimmed");
  assert.equal((await card()).name, "Unnamed member");
  assert.equal((await service.personProfile(t.env, as("eng1"), "scimmed", TODAY)).person.name, "Unnamed member");
  assert.equal((await service.searchPeople(t.env, as("eng1"), { search: "example.test", today: TODAY })).total, 0, "the email-name is not searchable");
  await service.setPeopleSettings(t.env, { enabled: true, population: "directory", visible: ["email"], birthdays: true, anniversaries: true, newHireDays: 30, confirm: "CONFIRM PEOPLE SETTINGS" }, "admin");
  assert.equal((await card()).name, "Scimmed@Example.test", "shown once email is visible");
  t.run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role","banned") VALUES (\'unverified\',\'Ada\',\'ada@example.test\',0,0,0,\'user\',0)');
  await service.setPeopleSettings(t.env, { enabled: true, population: "everyone", visible: [], birthdays: true, anniversaries: true, newHireDays: 30, confirm: "CONFIRM PEOPLE SETTINGS" }, "admin");
  await refused(service.searchPeople(t.env, as("unverified"), { today: TODAY }), "not_member");
  assert.ok(!(await service.searchPeople(t.env, as("eng1"), { today: TODAY })).people.some(p => p.id === "unverified"));
  assert.equal((await service.searchPeople(t.env, as("eng1"), { offset: 99000, today: TODAY })).offset, 0);
});
