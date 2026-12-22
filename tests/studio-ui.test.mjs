/**
 * NATH-39: Identity Studio as a Kumo SPA. The shell is server-rendered with renderPage (CSP-safe:
 * no style=, nonce'd styles and scripts, SRI on every module) and hosts one island; the SPA talks
 * only to /studio/api/v1; every confirmation phrase is exact; one-time secrets are never logged
 * or stored. `npm test` runs scripts/build-ui.mjs beforehand.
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
const outfile = ".nathan/test-ui/studio-ui.mjs";
await build({
  entryPoints: ["tests/fixtures/studio-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" }
});
const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());

const tags = html => {
  const out = [];
  ui.rewriteTags(html, tag => { out.push({ name: tag.name, attrs: Object.fromEntries(tag.attributes.map(a => [a.name, a.value])) }); });
  return out;
};
const nonceOf = response => /'nonce-([^']+)'/.exec(response.headers.get("content-security-policy"))[1];

function studioSources() {
  const files = [];
  const walk = dir => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p); else if (/\.(ts|tsx)$/.test(e.name)) files.push(p);
    }
  };
  walk("src/ui/pages/studio");
  files.push("src/ui/islands/studio.tsx");
  return files.map(f => ({ file: f, text: readFileSync(f, "utf8") }));
}

// ---- The shell under renderPage ------------------------------------------------------------------

test("the Studio shell renders under renderPage: one island with SRI, nonce'd scripts and styles, no style=", async () => {
  const response = ui.studioPage("admin@example.com", "https://id.example.com");
  const html = await response.text();
  const nonce = nonceOf(response);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-security-policy"),
    "default-src 'none'; connect-src 'self'; img-src 'none'; style-src 'self' 'nonce-" + nonce + "'; script-src 'self' 'nonce-" + nonce + "'; " +
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
  assert.equal(response.headers.get("referrer-policy"), "same-origin", "same-origin keeps the Origin header the API checks on writes");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.doesNotMatch(html, /\sstyle=/i, "no style= attribute anywhere");
  assert.doesNotMatch(html, /\son[a-z]+=/i, "no inline event handlers");
  assert.match(html, /<title>People &amp; identity · Nathan<\/title>/);

  const all = tags(html);
  const scripts = all.filter(t => t.name === "script");
  for (const s of scripts) assert.equal(s.attrs.nonce, nonce, "every script carries the page nonce");
  const modules = scripts.filter(s => s.attrs.type === "module");
  const island = ui.UI_MANIFEST.islands.studio;
  assert.ok(island, "the studio island is in the built manifest");
  assert.deepEqual(modules.map(m => [m.attrs.src, m.attrs.integrity]), [[island.src, island.integrity]], "exactly one island module, pinned with SRI");
  const inline = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)].filter(m => m[2]);
  assert.equal(inline.length, 1, "the only inline script is the import map");
  assert.match(inline[0][1], /type="importmap"/);
  const map = JSON.parse(inline[0][2]);
  for (const asset of [island, ...island.imports]) assert.equal(map.integrity[asset.src], asset.integrity, "import map pins " + asset.src);
  const preloads = all.filter(t => t.name === "link" && t.attrs.rel === "modulepreload");
  assert.deepEqual(preloads.map(p => [p.attrs.href, p.attrs.integrity]).sort(), island.imports.map(a => [a.src, a.integrity]).sort());
  const styles = all.filter(t => t.name === "style");
  assert.ok(styles.length <= 1 && styles.every(s => s.attrs.nonce === nonce));
  const css = all.find(t => t.name === "link" && t.attrs.rel === "stylesheet");
  assert.deepEqual([css.attrs.href, css.attrs.integrity], [ui.UI_MANIFEST.css.src, ui.UI_MANIFEST.css.integrity]);

  // Only display data enters the island.
  const container = all.filter(t => t.attrs["data-nathan-island"] === "studio");
  assert.equal(container.length, 1);
  assert.deepEqual(JSON.parse(container[0].attrs["data-props"]), { email: "admin@example.com", issuerOrigin: "https://id.example.com" });
  // Server-rendered navigation: the seven areas, in order, each a real link. Studio opens on Home.
  const sidebar = all.filter(t => t.name === "a" && t.attrs["data-sidebar"] === "menu-button").map(t => t.attrs.href);
  assert.deepEqual(sidebar, ["#/home", "#/people", "#/applications", "#/mcp", "#/sign-in", "#/activity", "#/settings"]);
  assert.deepEqual(ui.STUDIO_AREAS.map(a => a.label), ["Home", "People", "Applications", "MCP", "Sign-in", "Activity", "Settings"]);
  assert.equal(all.filter(t => t.attrs["aria-current"] === "page" && t.attrs.href === "#/home").length >= 1, true, "Home is the landing page");

  for (const heading of ["Needs attention", "Start here", "Your administrator setup"]) assert.ok(html.includes(heading), heading);

  for (const start of ui.START_HERE) {
    assert.ok(all.some(t => t.name === "a" && t.attrs.href === start.href), "start-here link " + start.href);
    assert.ok(ui.studioRoute(start.href), start.label + " goes to a real page");
  }

  assert.match(html, /<noscript>.*Turn on JavaScript to use Identity Studio\./);
  assert.match(html, /Nathan/);
  assert.match(html, /People &amp; identity/);
});

test("the fleet pages exist only on instances with that role", () => {
  const settings = ui.STUDIO_AREAS.find(a => a.id === "settings");
  const pages = flags => ui.visiblePages(settings, { fleet: false, fleetChild: false, ...flags }).map(p => p.id);
  assert.ok(!pages({}).includes("fleet") && !pages({}).includes("parent"), "ordinary Studio");
  assert.ok(pages({ fleet: true }).includes("fleet") && !pages({ fleet: true }).includes("parent"), "parent Studio");
  assert.ok(pages({ fleetChild: true }).includes("parent") && !pages({ fleetChild: true }).includes("fleet"), "child Studio");
  const titles = flags => ui.pageItems(ui.STUDIO_AREAS, { fleet: false, fleetChild: false, ...flags }).map(i => i.title);
  assert.ok(!titles({}).includes("Fleet enrollment") && titles({ fleet: true }).includes("Fleet enrollment"), "the palette follows");
});

test("member surfaces use the public issuer when Studio is on a separate management host", async () => {
  const managementOrigin = "https://admin.example.com";
  const issuerOrigin = "https://id.example.com";
  // The account menu at the foot of the sidebar holds these links (a menu's items are not in the server HTML).
  const hrefs = ui.accountLinks(issuerOrigin).map(link => link.href);
  for (const path of ["/people", "/groups"]) {
    const href = hrefs.find(value => value === issuerOrigin + path);
    assert.ok(href, "public member surface: " + path);
    assert.equal(new URL(href, managementOrigin).origin, issuerOrigin);
    assert.ok(!hrefs.includes(path), "does not navigate to the management-only host");
  }

  assert.ok(hrefs.includes("#/people/directory"), "account administration opens in the Studio directory");
  assert.deepEqual(hrefs.filter(href => href.startsWith("/")), ["/security", "/sign-in"]);
  const html = await ui.studioPage("admin@example.com", issuerOrigin).text();
  assert.ok(tags(html).some(t => t.name === "button" && t.attrs["aria-label"] === "Account menu, signed in as admin@example.com"));
});

test("the administrator's email is escaped in the markup and in the island props", async () => {
  const hostile = "a\"<script>alert(1)</script>@example.com";
  const html = await ui.studioPage(hostile, "https://id.example.com").text();
  assert.doesNotMatch(html, /<script>alert/);
  const container = tags(html).find(t => t.attrs["data-nathan-island"] === "studio");
  assert.deepEqual(JSON.parse(container.attrs["data-props"]), { email: hostile, issuerOrigin: "https://id.example.com" });
});

test("ClassCheck discloses customer access changes before confirming an administrator grant", () => {
  const email = "staff@example.test";
  assert.match(ui.confirmations.admins.grant(email, true).question, /ClassCheck customer sign-in will stop/);
  assert.doesNotMatch(ui.confirmations.admins.grant(email).question, /ClassCheck/);
});

// ---- Routing: #/area/page/id/tab, with every older hash as an alias ---------------------------------

const route = (area, page, id = null, tab = null) => ({ area, page, id, tab });

/**
 * Every hash Studio answered to before the seven areas, and where it lives now. One block per
 * area: a change that rebuilds an area edits its own block. Removing an entry breaks bookmarks,
 * documentation and the links Nathan's MCP tools return.
 */
const LEGACY = {
  people: [
    ["#/people", route("people", "directory")],
    ["#/users", route("people", "directory")],
    ["#/org", route("people", "organization")],
    ["#/groups", route("people", "groups")],
    ["#/admission", route("people", "invitations")]
  ],
  applications: [
    ["#/applications", route("applications", "protected")],
    ["#/roles", route("applications", "access")],
    ["#/tokens", route("applications", "tokens")],
    ["#/saml-idp", route("applications", "saml")]
  ],
  mcp: [
    ["#/mcp", route("mcp", "servers")],
    ["#/mcp-server", route("mcp", "servers", "nathan")],
    ["#/mcp-server/tasks", route("mcp", "servers", "nathan", "tasks")]
  ],
  "sign-in": [
    ["#/providers", route("sign-in", "methods")],
    ["#/sso", route("sign-in", "oidc")],
    ["#/saml", route("sign-in", "oidc")],
    ["#/scim", route("sign-in", "scim")],
    ["#/sources", route("sign-in", "scim", "@sources")],
    ["#/domains", route("sign-in", "domains")]
  ],
  activity: [
    ["#/audit", route("activity", "audit")]
  ],
  settings: [
    ["#/admins", route("settings", "administrators")],
    ["#/overview", route("settings", "instance")],
    ["#/directory-settings", route("settings", "directory")],
    ["#/people-directory", route("settings", "employee-directory")],
    ["#/fleet", route("settings", "fleet")],
    ["#/parent-link", route("settings", "parent")]
  ]
};

test("every hash Studio used before the seven areas still opens its page", () => {
  for (const [area, aliases] of Object.entries(LEGACY)) for (const [hash, expected] of aliases) {
    assert.deepEqual(ui.studioRoute(hash), expected, hash);
    assert.equal(expected.area, area, hash + " is listed under its area");
    assert.deepEqual(ui.studioRoute(hash + "/"), expected, hash + " with a trailing slash");
    assert.deepEqual(ui.studioRoute(ui.canonicalHash(expected)), expected, hash + " has a canonical address that resolves to itself");
  }

  // Each area declares the aliases it took over, and every one of them is covered above.
  for (const area of ui.STUDIO_AREAS) for (const alias of area.legacy ?? [])
    assert.ok((LEGACY[area.id] ?? []).some(([hash]) => hash === "#/" + alias.hash), area.id + " alias #/" + alias.hash + " is tested");
});

test("routes resolve only to declared pages, and anything else changes nothing", () => {
  assert.deepEqual(ui.studioRoute("#/"), route("home", "start"));
  assert.deepEqual(ui.studioRoute("#/home"), route("home", "start"));
  assert.equal(ui.canonicalHash(route("home", "start")), "#/home", "an area with one page is just #/area");

  for (const area of ui.STUDIO_AREAS) {
    assert.deepEqual(ui.studioRoute("#/" + area.id), route(area.id, area.pages[0].id), area.id + " opens its first page");

    for (const page of area.pages) assert.deepEqual(ui.studioRoute("#/" + area.id + "/" + page.id), route(area.id, page.id));
  }

  for (const hash of ["#/nope", "#adm-mode", "#/../../x", "#/people/directory/x/y/z", "#/settings/instance/some-id", "#/activity/audit/x",
    "#/People", "#/people//x", "#/people?x=1", "#/mcp/servers/nathan/Tools", "#/mcp/servers/nathan/../x"])
    assert.equal(ui.studioRoute(hash), null, hash);
  assert.doesNotThrow(() => ui.assertRoutes(ui.STUDIO_AREAS));
  const twice = [{ id: "a", pages: [{ id: "x" }], legacy: [{ hash: "old", page: "x" }] }, { id: "b", pages: [{ id: "y" }], legacy: [{ hash: "old", page: "y" }] }];
  assert.throws(() => ui.assertRoutes(twice), /Ambiguous legacy hash old/, "two areas cannot claim one old hash");
  assert.throws(() => ui.assertRoutes([{ id: "a", pages: [{ id: "x" }], legacy: [{ hash: "old", page: "x", slot: "id" }] }]), /needs a record route/);
});

test("record IDs are opaque: encoded once in a link and decoded once from it, including an MCP server's https endpoint", () => {
  assert.deepEqual(ui.studioRoute("#/people/directory/a%2Fb%40example.test"), route("people", "directory", "a/b@example.test"));
  assert.deepEqual(ui.studioRoute("#/users/a%2Fb%40example.test"), route("people", "directory", "a/b@example.test"), "the oldest person link");
  assert.deepEqual(ui.studioRoute("#/people/u-alice"), route("people", "directory", "u-alice"), "#/people/<id> from before the areas");
  assert.deepEqual(ui.studioRoute("#/org/u-alice"), route("people", "organization", "u-alice"));
  assert.deepEqual(ui.studioRoute("#/groups/core-team"), route("people", "groups", "core-team"));
  assert.deepEqual(ui.studioRoute("#/applications/protected/billing/access"), route("applications", "protected", "billing", "access"));
  assert.deepEqual(ui.studioRoute("#/applications/clients/client-1/redirects"), route("applications", "clients", "client-1", "redirects"));
  assert.deepEqual(ui.studioRoute("#/applications/saml/grafana/certificates"), route("applications", "saml", "grafana", "certificates"));
  assert.deepEqual(ui.studioRoute("#/sign-in/methods/nathan"), route("sign-in", "methods", "nathan"));
  assert.deepEqual(ui.studioRoute("#/sign-in/oidc/acme-saml/certificates"), route("sign-in", "oidc", "acme-saml", "certificates"));
  assert.deepEqual(ui.studioRoute("#/sign-in/scim/workforce/reviews"), route("sign-in", "scim", "workforce", "reviews"));
  assert.deepEqual(ui.studioRoute("#/sign-in/domains"), route("sign-in", "domains"));
  const server = "https://notes.example.com/mcp?x=1#y%20z";
  const href = ui.routeHref({ area: "mcp", page: "servers", id: server, tab: "scopes" });
  assert.equal(href, "#/mcp/servers/" + encodeURIComponent(server) + "/scopes");
  assert.equal(href.split("/").length, 5, "the encoded ID is one segment");
  assert.deepEqual(ui.studioRoute(href), route("mcp", "servers", server, "scopes"));
  assert.deepEqual(ui.studioRoute(ui.routeHref({ area: "mcp", page: "servers", id: server })), route("mcp", "servers", server));
  // An ID that contains an encoded slash stays what it was: one decode, never two.
  const tricky = "a%2Fb";
  assert.deepEqual(ui.studioRoute(ui.routeHref({ area: "people", page: "directory", id: tricky })), route("people", "directory", tricky));

  for (const hash of ["#/people/directory/%", "#/people/directory/%00x", "#/people/directory/..", "#/people/directory/%2e%2e", "#/people/%",
    "#/scim/secret", "#/people/a/b", "#/nope/id", "#/mcp/servers/" + "x".repeat(513)])
    assert.equal(ui.studioRoute(hash), null, hash);
  assert.equal(ui.STUDIO_AREAS[1].id, "people");
  assert.deepEqual(ui.STUDIO_AREAS[1].pages.map(p => p.id), ["directory", "organization", "groups", "invitations"]);
});

// ---- Home and the command palette ------------------------------------------------------------------

test("every page of every area can be reached by name from the command palette", () => {
  const items = ui.pageItems(ui.STUDIO_AREAS, { fleet: true, fleetChild: true });

  for (const area of ui.STUDIO_AREAS) for (const page of area.pages) {
    const item = items.find(i => i.href === ui.canonicalHash(route(area.id, page.id)) || i.href === "#/" + area.id + "/" + page.id);
    assert.ok(item, area.id + "/" + page.id + " is in the palette");
    assert.equal(item.title, page.label);
    assert.ok(ui.matchesQuery(item.words, page.label), "found by its own name: " + page.label);
    assert.ok(ui.studioRoute(item.href), item.href + " opens a page");
  }

  assert.equal(new Set(items.map(i => i.id)).size, items.length);
  // Old panel names still find their page.
  const find = query => items.filter(i => ui.matchesQuery(i.words, query)).map(i => i.href);
  assert.ok(find("mcp workspace").includes("#/mcp/servers/nathan"));
  assert.ok(find("admission").includes("#/people/invitations"));
  assert.ok(find("overview").includes("#/settings/instance"));
  assert.ok(find("applications").includes("#/applications/protected"));
  assert.deepEqual(find("zzzz"), []);
  // Records: people, groups, applications, OIDC clients and MCP servers, each found the way its own area says.
  const finders = ui.recordFinders(ui.STUDIO_AREAS, { fleet: false, fleetChild: false });
  assert.deepEqual(finders.map(f => [f.key, f.label, f.remote]), [
    ["people/directory", "People", true], ["people/groups", "Groups", true],
    ["applications/protected", "Applications", true], ["applications/clients", "OIDC clients", true],
    ["mcp/servers", "MCP servers", true], ["sign-in/methods", "Social providers", false],
    ["sign-in/oidc", "Enterprise connections", false], ["sign-in/scim", "SCIM directories", false]
  ]);
});

test("Home lists what needs attention from reads Studio already makes, and nothing when all is well", () => {
  assert.deepEqual(ui.attentionItems({}), []);
  assert.deepEqual(ui.attentionItems({ bootstrap: { configured: true, state: "complete", ready: true },
    groups: { summary: { total: 4, frozen: 0, attestationDue: 0, withoutOwner: 0, orphaned: 0 } },
    providers: { providers: [{ id: "github", name: "GitHub", unavailable: null }] }, saml: { connections: [{ providerId: "okta", warnings: [] }] },
    samlIdp: { serviceProviders: [], warnings: ["No active signing key: generate one before enabling service providers."] } }), [],
  "an unused SAML IdP has nothing to warn about");

  const items = ui.attentionItems({
    bootstrap: { configured: true, state: "complete", ready: false },
    groups: { summary: { frozen: 2, attestationDue: 1, withoutOwner: 0, orphaned: 3 } },
    providers: { providers: [{ id: "github", name: "GitHub", unavailable: { reason: "decrypt_failed" } }, { id: "google", name: "Google" }] },
    saml: { connections: [{ providerId: "acme-okta", warnings: ["Signing certificate ab:cd… expires on 2026-12-20; add the IdP's next certificate before then."] }] },
    samlIdp: { serviceProviders: [{}], warnings: ["The active signing certificate expires in 12 days: generate the next key now."] },
    admissionNotice: "This installation now requires an invitation."
  });

  assert.deepEqual(items.map(i => i.key), ["setup", "admission", "groups-frozen", "groups-attestation", "groups-orphaned", "provider-github", "saml-acme-okta-0", "saml-idp-0"]);
  assert.equal(items.find(i => i.key === "groups-frozen").title, "2 groups are frozen");
  assert.equal(items.find(i => i.key === "groups-attestation").title, "1 group is due for attestation");
  assert.match(items.find(i => i.key === "provider-github").title, /GitHub sign-in is unavailable/);
  assert.doesNotMatch(JSON.stringify(items), /decrypt_failed/, "the internal reason code is not shown");

  for (const item of items) {
    assert.ok(item.title && item.detail && item.action, item.key);
    assert.ok(item.href.startsWith("/security") || ui.studioRoute(item.href), item.key + " links to a real page");
  }
});

test("administrators list the installer's first administrator, who has no revoke action, then every grant", () => {
  const rows = ui.adminRows({ owner: { id: "u1", email: "owner@example.com", state: "complete" },
    grants: [{ id: "u2", email: "a@example.com", enabled: true, grantedBy: "u1", createdAt: 1767225600 }, { id: "u3", email: "b@example.com", enabled: false }] });

  assert.deepEqual(rows.map(r => [r.id, r.owner, r.enabled, r.state]), [["u1", true, true, "complete"], ["u2", false, true, "Enabled"], ["u3", false, false, "Revoked"]]);
  assert.deepEqual(ui.adminRows({ owner: null, grants: [] }), []);
  const page = readFileSync("src/ui/pages/studio/areas/settings/Administrators.tsx", "utf8");
  assert.doesNotMatch(page, /TextField|label="User ID"/, "no form asks for a typed user ID");
  assert.match(page, /!r\.owner && r\.enabled && \{ label: "Revoke administrator and sessions", destructive: true/);
  assert.match(page, /apiPost\("\/admins\/revoke", \{ id: row\.id, confirm \}\)/);
  assert.match(page, /confirm: confirmations\.admins\.revoke\(row\.id\)/);
  assert.match(page, /apiPost<any>\("\/admins\/grant", \{ email, confirm: confirmation\.phrase \}\)/);
});

// ---- The SPA's API use and secret handling -------------------------------------------------------

test("the SPA calls only the typed API v1 and never logs, stores or injects HTML", () => {
  assert.equal(ui.STUDIO_API, "/studio/api/v1");
  for (const { file, text } of studioSources()) {
    assert.doesNotMatch(text, /["'`]\/studio\/api\/(?!v1)/, file + " must not call legacy /studio/api/* routes");
    assert.doesNotMatch(text, /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write/, file + ": React text only");
    assert.doesNotMatch(text, /console\.|localStorage|sessionStorage|indexedDB/, file + ": secrets are never logged or stored");
    assert.doesNotMatch(text, /\beval\(|new Function/, file);
  }
  // Every fetch goes through api.ts, except the provider test sign-in, which starts Better Auth's social flow as before.
  const fetches = studioSources().filter(s => /\bfetch\(/.test(s.text)).map(s => s.file.replaceAll("\\", "/")).sort();
  assert.deepEqual(fetches, ["src/ui/pages/studio/api.ts", "src/ui/pages/studio/panels/Providers.tsx"]);
  const providers = readFileSync("src/ui/pages/studio/panels/Providers.tsx", "utf8");
  assert.match(providers, /fetch\("\/api\/auth\/sign-in\/social", \{ method: "POST", credentials: "same-origin"/);
  const api = readFileSync("src/ui/pages/studio/api.ts", "utf8");
  assert.match(api, /credentials: "same-origin"/);
  assert.match(api, /"Content-Type": "application\/json"/);
});

test("no Studio page prints an API response as JSON; a result is a toast, labelled facts, or the one-time secret view", () => {
  for (const { file, text } of studioSources()) {
    if (file.replaceAll("\\", "/").endsWith("kit/base.tsx")) continue;

    // JSON Schemas and advertised protocol capabilities are JSON documents; they are the only JSON views left.
    for (const [, value] of text.matchAll(/<JsonView value=\{([^}]*(?:\{[^}]*\}[^}]*)*)\}/g))
      assert.match(value, /Schema|annotations|capabilities/, file + " prints " + value + " as JSON");
  }

  const base = readFileSync("src/ui/pages/studio/kit/base.tsx", "utf8");
  const view = /export function OutcomeView[\s\S]*?\n\}/.exec(base)[0];
  assert.doesNotMatch(view, /JsonView/, "a successful change is never printed as JSON");
  assert.match(view, /outcome\.secret \? <SecretOnce value=\{outcome\.data\}/, "a one-time secret keeps its dedicated view");
  assert.match(base, /carriesSecret\(result\);/, "and gets it whatever the caller said");
  assert.match(/export function SecretOnce[\s\S]*?\n\}/.exec(base)[0], /data-nathan-secret/);
  assert.deepEqual(ui.toFacts({ client_id: "abc", redirectUris: ["https://a/cb", "https://b/cb"], disabled: false, nested: { dnsTxt: "v=1" }, empty: "", none: null }),
    [{ label: "Client ID", value: "abc" }, { label: "Redirect URIs", value: "https://a/cb, https://b/cb" }, { label: "Disabled", value: "No" },
      { label: "Nested · DNS TXT", value: "v=1" }]);
  assert.deepEqual(ui.toFacts([{ id: "a" }, { id: "b" }]), [{ label: "Item 1 · ID", value: "a" }, { label: "Item 2 · ID", value: "b" }]);
  assert.equal(ui.factLabel("accessTokenTtl"), "Access token TTL");
});

test("results carrying a one-time secret are recognised so they are shown once", () => {
  assert.equal(ui.carriesSecret({ client_id: "x", client_secret: "s" }), true);
  assert.equal(ui.carriesSecret({ id: "acme", bearerToken: "t" }), true);
  assert.equal(ui.carriesSecret({ results: [{ hostname: "a", client: { client_secret: "s" } }] }), true);
  assert.equal(ui.carriesSecret({ id: "x", note: "ok" }), false);
  assert.equal(ui.carriesSecret({ client_secret: "" }), false);
  assert.equal(ui.carriesSecret(null), false);
});

test("timestamps render as UTC", () => {
  assert.equal(ui.when(0 + 1767225600), "2026-01-01 00:00 UTC");
  assert.equal(ui.when("2026-01-01 12:30:00"), "2026-01-01 12:30 UTC");
  assert.equal(ui.when(null), "—");
});

// ---- Exact confirmations -------------------------------------------------------------------------

test("client confirmations distinguish grant revocation from secret rotation", () => {
  const impact = { consents: 3, refreshTokens: 2, accessTokens: 1, people: 3, pendingHandoffs: 1,
    confirm: { redirects: "CONFIRM REDIRECTS c1", rotate: "CONFIRM ROTATE c1", delete: "CONFIRM DELETE c1" },
    note: "Issued JWTs stay usable until they expire." };

  for (const op of ["redirects", "delete"]) {
    const confirmation = ui.confirmations.clients.impact(op, "c1", impact);
    assert.equal(confirmation.phrase, impact.confirm[op]);
    assert.equal(confirmation.typed, true);
    assert.match(confirmation.question, /3 consents, 2 refresh tokens and 1 stored access token/);
    assert.match(confirmation.question, /Issued JWTs stay usable/);
  }

  const rotation = ui.confirmations.clients.impact("rotate", "c1", impact);
  assert.equal(rotation.phrase, impact.confirm.rotate);
  assert.match(rotation.question, /Consents and tokens are kept/);
});

test("every Studio confirmation sends the exact phrase its service requires", () => {
  const c = ui.confirmations;
  const phrases = [
    [c.admins.grant("a@example.com"), "CONFIRM GRANT ADMIN a@example.com"],
    [c.admins.revoke("u1"), "CONFIRM REVOKE ADMIN u1"],
    [c.policy.tighten("recent-passkey"), "CONFIRM REQUIRE recent-passkey"],
    [c.apps.status("ops", true), "CONFIRM ENABLE ops"],
    [c.apps.status("ops", false), "CONFIRM DISABLE ops"],
    [c.realm.batch(), "REGISTER DOMAIN CLIENTS"],
    [c.providers.status("github", "GitHub", false), "CONFIRM DISABLE github"],
    [c.rbac.anySignedIn("billing"), "CONFIRM ANY SIGNED IN billing"],
    [c.rbac.roleDelete("billing", "editor"), "CONFIRM DELETE ROLE billing/editor"],
    [c.rbac.groupDelete("finance"), "CONFIRM DELETE GROUP finance"],
    [c.rbac.directoryClient("PIP"), "CONFIRM DIRECTORY CLIENT PIP"],
    [c.tokens.audienceRemove("https://gk.example/api"), "CONFIRM REMOVE AUDIENCE https://gk.example/api"],
    [c.tokens.clientKind("c1", "agent"), "CONFIRM MARK AGENT c1"],
    [c.tokens.clientKind("c1", "auto"), "CONFIRM CLASSIFY BY GRANT c1"],
    [c.tokens.machine("Jobs", "https://a"), "CONFIRM MACHINE CLIENT Jobs"],
    [c.mcp.disable("https://n/mcp"), "CONFIRM DISABLE MCP https://n/mcp"],
    [c.mcp.enable("https://n/mcp"), "CONFIRM ENABLE MCP https://n/mcp"],
    [c.mcp.remove("https://n/mcp"), "CONFIRM REMOVE MCP https://n/mcp"],
    [c.mcp.revoke("g1"), "CONFIRM REVOKE g1"],
    [c.admission.mode("self-service"), "CONFIRM ADMISSION self-service"],
    [c.admission.reissue("p@example.com"), "CONFIRM REISSUE INVITATION p@example.com"],
    [c.admission.revoke("i1"), "CONFIRM REVOKE INVITATION i1"],
    [c.scim.manage("acme", "enable"), "CONFIRM ENABLE acme"],
    [c.scim.manage("acme", "disable"), "CONFIRM DISABLE acme"],
    [c.scim.manage("acme", "rotate"), "CONFIRM ROTATE acme"],
    [c.saml.status("acme-okta", true), "CONFIRM ENABLE SAML acme-okta"],
    [c.saml.status("acme-okta", false), "CONFIRM DISABLE SAML acme-okta"],
    [c.saml.provisioning("acme-okta", "just-in-time"), "CONFIRM PROVISIONING just-in-time acme-okta"],
    [c.saml.retire("acme-okta"), "CONFIRM RETIRE CERTIFICATE acme-okta"],
    [c.samlIdp.create("grafana"), "CONFIRM CREATE SAML SP grafana"],
    [c.samlIdp.update("grafana"), "CONFIRM UPDATE SAML SP grafana"],
    [c.samlIdp.status("grafana", true), "CONFIRM ENABLE SAML SP grafana"],
    [c.samlIdp.status("grafana", false), "CONFIRM DISABLE SAML SP grafana"],
    [c.samlIdp.generate(), "CONFIRM GENERATE SAML IDP KEY"],
    [c.samlIdp.activate(), "CONFIRM ACTIVATE SAML IDP KEY"],
    [c.samlIdp.retire(), "CONFIRM RETIRE SAML IDP KEY"]
  ];
  for (const [conf, phrase] of phrases) {
    assert.equal(conf.phrase, phrase);
    assert.ok(conf.title && conf.question, phrase + " states its consequence");
  }
  const sync = c.rbac.sync("billing", true, true);
  assert.equal(sync.confirmPrune, "CONFIRM PRUNE billing");
  assert.equal(sync.phrase, "CONFIRM ANY SIGNED IN billing");
  assert.match(sync.question, /DELETE undeclared code-managed ones/);
  assert.equal(c.rbac.sync("billing", false, false).confirmPrune, undefined);
  // SAML connections and the SAML IdP keep their typed confirmations.
  for (const conf of [c.saml.status("x", true), c.saml.provisioning("x", "m"), c.saml.retire("x"), c.samlIdp.create("x"), c.samlIdp.update("x"),
    c.samlIdp.status("x", false), c.samlIdp.generate(), c.samlIdp.activate(), c.samlIdp.retire()]) assert.equal(conf.typed, true, conf.phrase);
  // Removing access is a destructive action in the dialog.
  for (const conf of [c.admins.revoke("u"), c.mcp.remove("x"), c.rbac.roleDelete("a", "b"), c.scim.manage("x", "rotate"), c.tokens.audienceRemove("x")])
    assert.equal(conf.destructive, true, conf.title);
});

test("the admin policy and admission dialogs say what changes", () => {
  const c = ui.confirmations;
  assert.match(c.policy.tighten("both-authenticators").question, /cannot be weakened from the UI/);
  assert.match(c.admission.mode("self-service").question, /anyone who can sign in/);
  assert.match(c.tokens.clientKind("c", "agent").question, /existing user grants are revoked/);
  assert.match(c.mcp.disable("x").question, /stop working within a minute/);
});

// ---- Server-side wiring ----------------------------------------------------------------------------

test("/studio stays admin-only in the Worker and the legacy string-built Studio is gone", () => {
  const worker = readFileSync("src/auth/worker.ts", "utf8");
  const route = /if \(\(url\.pathname === "\/studio" \|\| url\.pathname === "\/studio\/users"\) && request\.method === "GET"\) \{([\s\S]*?)\n  \}/.exec(worker)?.[1];
  assert.ok(route, "Studio and the directory share the server authorization gate");
  assert.match(route, /if \(!await isAdmin\(session, env\)\) \{/);
  assert.match(route, /return reject\(403, "Admin session required"\);/);
  assert.match(route, /if \(!await mayAdminister\(env,session!\.user\.id,session!\.session\.id\)\) return Response\.redirect\(issuer\.origin\+"\/security\?setup=admin",302\);/);
  assert.match(route, /return studioPage\(session!\.user\.email, new URL\(env\.NATHAN_ISSUER\)\.origin, \{/);
  assert.match(worker, /import \{ studioPage \} from "\.\.\/ui\/pages\/studio\/StudioPage\.tsx";/);
  for (const gone of ["src/auth/ui.ts", "src/auth/mcp-ui.ts", "src/auth/saml-idp-ui.mjs", "src/auth/rbac-ui.ts", "src/auth/tokens-ui.ts", "src/auth/scim-ui.ts", "src/auth/saml-ui.mjs", "src/auth/admission-ui.ts"])
    assert.equal(existsSync(gone), false, gone + " (string-built Studio section) is removed");
  assert.doesNotMatch(readFileSync("src/auth/provider-ui.mjs", "utf8"), /STUDIO_HTML|STUDIO_SCRIPT|StudioSection|StudioScript/);
});
