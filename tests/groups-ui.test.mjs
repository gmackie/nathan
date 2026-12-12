/**
 * NATH-65: group management UI. The owners' /groups page renders under renderPage's CSP with one
 * island; the rule builder round-trips the rules src/shared/group-rules.mjs accepts; every group
 * confirmation sends the exact phrase src/auth/groups/service.ts checks; the owners' client calls
 * only /groups/api/*; and the Worker serves /groups to signed-in accounts only.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

assert.ok(existsSync("src/ui/generated/ui-manifest.json"), "run `node scripts/build-ui.mjs` first (npm test does)");
await mkdir(".nathan/test-ui", { recursive: true });
const outfile = ".nathan/test-ui/groups-ui.mjs";
await build({
  entryPoints: ["tests/fixtures/groups-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" }
});
const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());
const tags = html => {
  const out = [];
  ui.rewriteTags(html, tag => { out.push({ name: tag.name, attrs: Object.fromEntries(tag.attributes.map(a => [a.name, a.value])) }); });
  return out;
};

test("the owners' /groups page renders under renderPage: one island, CSP-safe, the email escaped", async () => {
  const hostile = "o\"<script>alert(1)</script>@example.com";
  const response = ui.groupsPage(hostile);
  const html = await response.text();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-security-policy"), /default-src 'none'; connect-src 'self'; img-src 'none'/);
  assert.equal(response.headers.get("referrer-policy"), "same-origin");
  assert.doesNotMatch(html, /\sstyle=/i, "no style= attribute anywhere");
  assert.doesNotMatch(html, /\son[a-z]+=/i, "no inline event handlers");
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /<title>Your groups · Nathan<\/title>/);
  const islands = tags(html).filter(t => t.attrs["data-nathan-island"]);
  assert.deepEqual(islands.map(t => t.attrs["data-nathan-island"]), ["groups"]);
  assert.deepEqual(JSON.parse(islands[0].attrs["data-props"]), { email: hostile });
});

test("Studio has a Groups page under People, and the review links handed out before still open their group", () => {
  const people = ui.STUDIO_AREAS.find(a => a.id === "people");
  assert.ok(people.pages.some(p => p.id === "groups" && p.label === "Groups" && p.record), "Groups has a page per group");
  const group = { area: "people", page: "groups", id: "core-team", tab: null };
  assert.deepEqual(ui.studioRoute("#/people/groups/core-team"), group);
  assert.deepEqual(ui.studioRoute("#/groups/core-team"), group, "the old group link is an alias");
  // approvalRecordLink (src/ui/pages/groups/routes.ts) is what the MCP tools and notifications return.
  const link = new URL(ui.approvalRecordLink(true, "core-team", "nhc_" + "a".repeat(64)), "https://id.example.com");
  assert.equal(link.pathname, "/studio");
  assert.deepEqual(ui.studioRoute(link.hash), group, "a review link opens the same group");
  assert.equal(link.searchParams.get("approvalGroup"), "core-team", "and still names the approval in the query, which the shell keeps");
  assert.equal(ui.canonicalHash(group), "#/people/groups/core-team");
  assert.equal(ui.studioRoute("#/groups/%2e%2e"), null);
});

test("People group cards bound rendered results and preserve the owner's role", () => {
  const groups = Array.from({ length: 25 }, (_, i) => ({ id: "group-" + i, name: "Group " + String(i).padStart(2, "0"),
    kind: "static", source: "nathan", state: "active", members: i, grants: 0, primaryOwner: "owner@example.test",
    myRole: "secondary", attestation: { status: "ok" } }));
  const data = { groups, summary: { total: 25, frozen: 0, attestationDue: 0, withoutOwner: 0, orphaned: 0 } };
  const html = ui.renderGroupCards(data, false);
  assert.match(html, /nathan-workspace-group-grid/);
  assert.match(html, /Group 00/);
  assert.doesNotMatch(html, /Group 24/);
  assert.match(html.replaceAll("<!-- -->", ""), /1–24 of 25/);
  assert.match(html, /Secondary owner/);
  assert.doesNotMatch(html, /owner@example\.test/, "owner mode shows the authorized viewer role, not an admin-only owner column");
});

test("owner group bookmarks stay scoped and reject malformed IDs", () => {
  assert.equal(ui.groupIdFromHash("#/groups/core-team"), "core-team");
  for (const hash of ["#/people/u1", "#/groups", "#/groups/..", "#/groups/%", "#/groups/%00", "#/groups/x/y"])
    assert.equal(ui.groupIdFromHash(hash), null, hash);
});

test("every group confirmation sends the exact phrase the service requires and states its consequence", () => {
  const c = ui.confirmations.groups;
  const phrases = [
    [c.unfreeze("cc4100", 10, 2), "CONFIRM UNFREEZE cc4100"],
    [c.transfer("team", "Owner2@Example.test"), "CONFIRM TRANSFER team TO owner2@example.test"],
    [c.removeOwner("team", "Bob@Example.test"), "CONFIRM REMOVE OWNER team bob@example.test"],
    [c.delete("team", 2), "CONFIRM DELETE GROUP team"],
    [c.deleteGenerator("cc", 3), "CONFIRM DELETE GENERATOR cc"]
  ];
  for (const [conf, phrase] of phrases) {
    assert.equal(conf.phrase, phrase);
    assert.ok(conf.title && conf.question, phrase);
  }
  assert.match(c.unfreeze("x", 10, 2).question, /add 10 people and remove 2 people/);
  assert.match(c.delete("x", 2).question, /2 grants: everyone who gets access only through this group loses it/);
  assert.doesNotMatch(c.delete("x", 0).question, /grants/);
  for (const conf of [c.removeOwner("a", "b@c.d"), c.delete("a", 0), c.deleteGenerator("a", 1)]) assert.equal(conf.destructive, true, conf.title);
  assert.equal(c.attest("x", 5).phrase, undefined, "attestation is a plain confirmation");
  assert.match(c.convert("x").question, /more than 25%/);
});

test("the rule builder writes rules the server accepts and reads stored rules back", () => {
  const model = ui.emptyModel();
  model.conditions = [
    ui.condition("reportsTo", { email: "alice@example.com", depth: "all" }),
    ui.condition("level", { gte: "IC5" }),
    ui.condition("match", { attribute: "costCenter", op: "in", value: "4100, 4200 ," }),
    ui.condition("isManager", { manager: "true", negate: true }),
    ui.condition("group", { combinator: "any", children: [
      ui.condition("match", { attribute: "department", op: "eq", value: " Engineering " }),
      ui.condition("match", { attribute: "title", op: "exists" })] })
  ];
  const rule = ui.toRule(model);
  assert.deepEqual(rule, { all: [
    { reportsTo: { email: "alice@example.com", depth: "all" } },
    { level: { gte: "IC5" } },
    { match: { attribute: "costCenter", op: "in", value: ["4100", "4200"] } },
    { not: { isManager: true } },
    { any: [{ match: { attribute: "department", op: "eq", value: "Engineering" } }, { match: { attribute: "title", op: "exists" } }] }
  ] });
  // Stored rules carry user ids in reportsTo; the detail payload's ruleRefs gives their emails.
  const stored = JSON.parse(JSON.stringify(rule).replace('"email":"alice@example.com"', '"user":"u-alice"'));
  assert.doesNotThrow(() => ui.validateRule(stored));
  const back = ui.fromRule(stored, { "u-alice": "alice@example.com" });
  assert.equal(back.conditions[0].email, "alice@example.com");
  assert.deepEqual(ui.toRule(back), rule, "a stored rule round-trips through the builder");
  // A single predicate opens as a one-condition list; a rule deeper than the builder opens as JSON.
  assert.equal(ui.fromRule({ isManager: false }).conditions[0].manager, "false");
  const deep = { all: [{ any: [{ all: [{ isManager: true }] }] }] };
  assert.equal(ui.fromRule(deep), null);
  assert.equal(ui.draftFrom(deep).mode, "json");
  assert.deepEqual(ui.draftRule(ui.draftFrom(deep)), deep);
  // Missing values say what to fix.
  const bad = ui.emptyModel();
  bad.conditions = [ui.condition("match", { attribute: "costCenter", op: "eq", value: " " })];
  assert.throws(() => ui.toRule(bad), /Cost center: give a value/);
  bad.conditions = [ui.condition("level")];
  assert.throws(() => ui.toRule(bad), /Level range/);
});

test("the owners' page calls only /groups/api/* and never logs, stores or injects HTML", () => {
  const dir = "src/ui/pages/groups";
  const files = readdirSync(dir).map(f => join(dir, f)).concat("src/ui/islands/groups.tsx");
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    assert.doesNotMatch(text, /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write/, file);
    assert.doesNotMatch(text, /console\.|localStorage|sessionStorage|indexedDB/, file);
    assert.doesNotMatch(text, /["'`]\/studio\/api\//, file + " must not call Studio's API");
  }
  const fetches = files.filter(f => /\bfetch\(/.test(readFileSync(f, "utf8"))).map(f => f.replaceAll("\\", "/"));
  assert.deepEqual(fetches, ["src/ui/pages/groups/owner-client.ts"]);
  const client = readFileSync("src/ui/pages/groups/owner-client.ts", "utf8");
  assert.match(client, /export const OWNER_API = "\/groups\/api";/);
  assert.match(client, /credentials: "same-origin"/);
  assert.match(client, /error\.code === "step_up_required" && await stepUp\(\)\) return post/, "a step-up is retried once, after the person confirms");
});

test("the Worker serves /groups to signed-in accounts only, next to the owners' API", () => {
  const worker = readFileSync("src/auth/worker.ts", "utf8");
  const route = /if \(url\.pathname === "\/groups" && request\.method === "GET"\) \{([\s\S]*?)\n  \}/.exec(worker)?.[1];
  assert.ok(route, "/groups route");
  assert.match(route, /withoutReviewSession\(env, await auth\.api\.getSession\(\{ headers: request\.headers \}\)\)/);
  assert.match(route, /if \(!session\?\.user\?\.id\) return Response\.redirect\(issuer\.origin \+ "\/sign-in", 302\);/);
  assert.match(route, /return groupsPage\(session\.user\.email\);/);
  assert.match(readFileSync("src/ui/pages/security/SecurityPage.tsx", "utf8"), /<Link href="\/groups">Groups you own<\/Link>/);
});
