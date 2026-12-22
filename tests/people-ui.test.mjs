/**
 * NATH-67: people directory UI. The /people pages render under renderPage's CSP with one island and
 * are the only pages allowing same-origin images; the client calls only /people/api/*; the Studio
 * confirmation sends the phrase the service checks; and the Worker serves /people to signed-in accounts.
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
const outfile = ".nathan/test-ui/people-ui.mjs";
await build({
  entryPoints: ["tests/fixtures/people-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" }
});
const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());
const tags = html => {
  const out = [];
  ui.rewriteTags(html, tag => { out.push({ name: tag.name, attrs: Object.fromEntries(tag.attributes.map(a => [a.name, a.value])) }); });
  return out;
};

test("every /people view renders under renderPage with one island and same-origin images only", async () => {
  for (const [props, title] of [[{ view: "directory" }, "People"], [{ view: "chart", personId: "x\"<y" }, "Org chart"],
    [{ view: "person", personId: "abc" }, "Profile"], [{ view: "me" }, "Your profile"]]) {
    const response = ui.peoplePage(props);
    const html = await response.text();
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-security-policy"), /default-src 'none'; connect-src 'self'; img-src 'self' blob:;/);
    assert.match(response.headers.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.doesNotMatch(html, /\sstyle=/i, "no style= attribute anywhere");
    assert.doesNotMatch(html, /\son[a-z]+=/i, "no inline event handlers");
    assert.doesNotMatch(html, /<y/);
    assert.match(html, new RegExp("<title>" + title + " · Nathan</title>"));
    const islands = tags(html).filter(t => t.attrs["data-nathan-island"]);
    assert.deepEqual(islands.map(t => t.attrs["data-nathan-island"]), ["people"]);
    assert.deepEqual(JSON.parse(islands[0].attrs["data-props"]), { view: props.view, personId: props.personId ?? null });
  }
});

test("Studio keeps the administrator directory and employee settings with the service's confirmation", () => {
  // The administrator's directory is People › Directory; what members see is set in Settings › Employee directory.
  const people = ui.STUDIO_AREAS.find(a => a.id === "people");
  assert.ok(people.pages.some(p => p.id === "directory" && p.label === "Directory"));
  const settings = ui.STUDIO_AREAS.find(a => a.id === "settings");
  assert.ok(settings.pages.some(p => p.id === "employee-directory" && p.label === "Employee directory"));

  for (const area of ui.STUDIO_AREAS) {
    const ids = area.pages.map(p => p.id);
    assert.equal(new Set(ids).size, ids.length, area.id + " has no ambiguous page IDs");
  }

  // The two old links stay distinct: #/people is the directory, #/people-directory its member settings.
  assert.deepEqual(ui.studioRoute("#/people"), { area: "people", page: "directory", id: null, tab: null });
  assert.deepEqual(ui.studioRoute("#/people-directory"), { area: "settings", page: "employee-directory", id: null, tab: null });
  const c = ui.confirmations.peopleDirectory.settings(true, "everyone", ["email"]);
  assert.equal(c.phrase, "CONFIRM PEOPLE SETTINGS");
  assert.equal(c.destructive, true, "widening to everyone or showing email is flagged");
  assert.match(c.question, /EVERY active account/);
  assert.equal(ui.confirmations.peopleDirectory.settings(true, "directory", ["bio"]).destructive, false);
});

test("member directory and administrator People layouts do not share surface-specific selectors", () => {
  const classes = file => new Set([...readFileSync(file, "utf8").matchAll(/\.(nathan-(?:people|person|org)-[a-z0-9-]+)/g)].map(m => m[1]));
  const member = classes("src/ui/layout.css");
  const workspace = classes("src/ui/people.css");
  assert.deepEqual([...workspace].filter(name => member.has(name)), [], "shared global selectors would cross-style both directory surfaces");
});

test("client helpers: dates, initials, tenure, photo URLs", () => {
  assert.equal(ui.initials("Ada  Lovelace"), "AL");
  assert.equal(ui.initials("Cher"), "C");
  assert.equal(ui.initials("  "), "?");
  assert.equal(ui.tenure("2020-03-15", "2026-03-14"), "5 years");
  assert.equal(ui.tenure("2026-01-10", "2026-03-14"), "2 months");
  assert.equal(ui.tenure("2026-03-01", "2026-03-14"), "Joined this month");
  assert.equal(ui.tenure("2027-01-01", "2026-03-14"), null);
  assert.equal(ui.photoUrl("a b", "e1"), "/people/api/photo?id=a+b&v=e1");
  assert.match(ui.localToday(new Date(2030, 0, 5)), /^2030-01-05$/);
});

test("the people pages call only /people/api/* and never log, store or inject HTML", () => {
  const dir = "src/ui/pages/people";
  const files = readdirSync(dir).map(f => join(dir, f)).concat("src/ui/islands/people.tsx");
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    assert.doesNotMatch(text, /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write/, file);
    assert.doesNotMatch(text, /console\.|localStorage|sessionStorage|indexedDB/, file);
    assert.doesNotMatch(text, /["'`]\/studio\/api\//, file + " must not call Studio's API");
  }
  const fetches = files.filter(f => /\bfetch\(/.test(readFileSync(f, "utf8"))).map(f => f.replaceAll("\\", "/"));
  assert.deepEqual(fetches, ["src/ui/pages/people/people-client.ts"]);
  const client = readFileSync("src/ui/pages/people/people-client.ts", "utf8");
  assert.match(client, /export const PEOPLE_API = "\/people\/api";/);
  assert.match(client, /credentials: "same-origin"/);
});

test("the Worker serves /people to signed-in accounts only, with the API checking membership", () => {
  const worker = readFileSync("src/auth/worker.ts", "utf8");
  const route = /if \(\(url\.pathname === "\/people" \|\| url\.pathname\.startsWith\("\/people\/"\)\) && request\.method === "GET"\) \{([\s\S]*?)\n  \}/.exec(worker)?.[1];
  assert.ok(route, "/people route");
  assert.match(route, /withoutReviewSession\(env, await auth\.api\.getSession\(\{ headers: request\.headers \}\)\)/);
  assert.match(route, /if \(!session\?\.user\?\.id\) return Response\.redirect\(issuer\.origin \+ "\/sign-in", 302\);/);
  assert.ok(worker.indexOf('url.pathname.startsWith("/people/api/")') < worker.indexOf('url.pathname.startsWith("/people/")) && request.method'),
    "the API is matched before the pages");
  assert.match(readFileSync("src/ui/pages/security/SecurityPage.tsx", "utf8"), /<Link href="\/people">People<\/Link>/);
});
