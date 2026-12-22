import test from "node:test";
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

await mkdir(".nathan/test-ui", { recursive: true });
const outfile = ".nathan/test-ui/people-directory-ui.mjs";
await build({ entryPoints: ["tests/fixtures/people-directory-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" } });
const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());

const person = (fields = {}) => ({
  id: "u-one", name: "Morgan Rivera", email: "morgan@example.test", emailVerified: true, state: "active",
  administrator: false, owner: false, title: "Support engineer", department: "Customer engineering", division: null,
  organization: "Example", costCenter: null, employeeType: "Employee", level: null, isManager: false, directReports: 0,
  manager: null, ...fields
});
const profile = (fields = {}) => ({
  person: person(), groups: [], groupsMore: false, reports: [], reportsMore: false,
  directory: { user: { id: "u-one", email: "morgan@example.test" }, catalog: [], profile: null, values: [] }, ...fields
});

test("directory views escape untrusted identity fields and remain CSP-safe without image resources", () => {
  const hostile = person({ id: "opaque/id?name=\"<x>", name: "<img src=x onerror=alert(1)>", title: "<script>alert(1)</script>",
    email: "a\"<svg/onload=alert(1)>@example.test" });
  for (const html of [ui.renderCard(hostile), ui.renderProfile(profile({ person: hostile })), ui.renderPeopleTable([hostile], hostile.id)]) {
    assert.doesNotMatch(html, /<(?:img|script)\b/i);
    ui.rewriteTags(html, tag => {
      for (const attribute of tag.attributes) assert.doesNotMatch(attribute.name, /^style$|^on[a-z]+$/i);
    });
    assert.match(html, /&lt;img/);
    assert.ok(html.includes(ui.personHref(hostile.id)) || html.includes(ui.organizationHref(hostile.id)));
  }
  assert.equal(ui.personHref("a/b?#%"), "#/people/a%2Fb%3F%23%25");
  assert.equal(ui.organizationHref("a/b?#%"), "#/org/a%2Fb%3F%23%25");
  assert.equal(ui.groupHref("a/b?#%"), "#/groups/a%2Fb%3F%23%25");
});

test("profiles distinguish ownership from membership and link the bounded relationship projections", () => {
  const manager = person({ id: "manager/id", name: "Sam Manager" });
  const report = person({ id: "report/id", name: "Alex Report" });
  const html = ui.renderProfile(profile({
    person: person({ manager, directReports: 30, isManager: true }), reports: [report], reportsMore: true, groupsMore: true,
    groups: [{ id: "group/id", name: "Incident response", kind: "static", source: "studio", member: false, ownerRole: "secondary" }],
    directory: { user: { id: "u-one", email: "morgan@example.test" }, catalog: [], profile: null,
      values: [{ key: "employeeNumber", source: "scim", value: "raw-source-private-value", updatedBy: "system", updatedAt: 1 }] }
  }));
  assert.ok(html.includes(ui.personHref(manager.id)));
  assert.ok(html.includes(ui.personHref(report.id)));
  assert.ok(html.includes(ui.groupHref("group/id")));
  assert.match(html, /Secondary owner/);
  assert.doesNotMatch(html, />Member</);
  assert.match(html, /View all 30 direct reports/);
  assert.match(html, /first 100 group relationships/);
  assert.match(html, /Directory sources: scim/);
  assert.doesNotMatch(html, /raw-source-private-value/, "the summary must not accidentally render all raw source values");
  assert.doesNotMatch(html, /<form\b|<input\b|<textarea\b/, "the profile summary is read-only");
});

test("a person's Account and Activity tabs have their own bookmarkable Studio links", () => {
  const html = ui.renderPersonDetail("team/member", "account");
  assert.match(html, /href="#\/people\/directory\/team%2Fmember\/profile"/);
  assert.match(html, /href="#\/people\/directory\/team%2Fmember\/account"/);
  assert.match(html, /href="#\/people\/directory\/team%2Fmember\/activity"/);
  assert.match(html, /role="tabpanel" aria-label="Account"/);
  assert.doesNotMatch(ui.renderProfile(profile()), /\/studio\/users\?/);
});

test("the audit log renders filters for actor, action, target, outcome and time, and audited export controls", () => {
  const html = ui.renderAudit();

  for (const label of ["Actor", "Action", "Target prefix", "Outcome", "From (UTC)", "To (UTC)", "Export CSV", "Export JSON"])
    assert.ok(html.includes(label), label);
  assert.doesNotMatch(html, /\sstyle=/i);
});

test("organization renders the manager and focused branch without inventing a reporting root", () => {
  const focus = person({ id: "focus", name: "Focus Person", directReports: 1 });
  const manager = person({ id: "manager", name: "Manager Person", directReports: 1 });
  const report = person({ id: "report", name: "Report Person" });
  const html = ui.renderOrganization({ focus, manager, people: [report], total: 1, offset: 0, limit: 24, hasMore: false, roots: false });
  for (const p of [focus, manager, report]) assert.match(html, new RegExp(p.name));
  assert.ok(html.includes(ui.organizationHref(manager.id)));
  assert.ok(html.includes(ui.organizationHref(report.id)));
  assert.ok(html.includes(ui.personHref(focus.id)));
  assert.doesNotMatch(html, /No manager recorded/);
  assert.doesNotMatch(html, /\sstyle=/i);
  const empty = ui.renderOrganization({ focus: null, manager: null, people: [], total: 0, offset: 0, limit: 24, hasMore: false, roots: true });
  assert.match(empty, /No reporting roots found/);
  assert.match(empty, /Find a person above/);
});

test("pagination handles a directory shrinking past the current page without an impossible range", () => {
  const html = ui.renderPagination({ offset: 48, limit: 24, total: 9, hasMore: false });
  assert.match(html, /No results on this page/);
  assert.match(html, /First page/);
  assert.doesNotMatch(html, /49–9/);
  const empty = ui.renderPagination({ offset: 0, limit: 24, total: 0, hasMore: false });
  assert.match(empty, /0 results/);
  assert.equal((empty.match(/disabled=""/g) || []).length, 2);
});
