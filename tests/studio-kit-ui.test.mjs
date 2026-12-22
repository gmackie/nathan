/**
 * The shared Studio kit (src/ui/pages/studio/kit/): ResourceList, RecordPage, RowMenu, Wizard,
 * EmptyState, CopyField, the pickers, toasts and in-place step-up.
 *
 * Each component is rendered inside the Studio island through renderPage(), which refuses any page
 * whose markup needs a style attribute, an un-nonced <style> or an inline script. That is the
 * server half of the Kumo CSP spike (Dropdown, Combobox, Toast, Breadcrumbs, Pagination, Empty,
 * ClipboardText, Tabs, Dialog); the browser half was checked by hand under the same policy.
 * `npm test` runs scripts/build-ui.mjs beforehand.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

assert.ok(existsSync("src/ui/generated/ui-manifest.json"), "run `node scripts/build-ui.mjs` first (npm test does)");

await mkdir(".nathan/test-ui", { recursive: true });

const outfile = ".nathan/test-ui/studio-kit-ui.mjs";

await build({
  entryPoints: ["tests/fixtures/studio-kit-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" }
});

const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());

const CSP = /^default-src 'none'; connect-src 'self'; img-src 'none'; style-src 'self' 'nonce-[^']+'; script-src 'self' 'nonce-[^']+'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'$/;
const pages = new Map();

async function page(name) {
  if (!pages.has(name)) {
    const response = ui.kitPage(name);
    const html = await response.text();
    const tags = [];
    ui.rewriteTags(html, tag => { tags.push({ name: tag.name, attrs: Object.fromEntries(tag.attributes.map(a => [a.name, a.value])) }); });
    pages.set(name, { response, html, tags, text: html.replace(/<!-- -->/g, "") });
  }

  return pages.get(name);
}

const find = (p, name, attrs = {}) => p.tags.filter(t => t.name === name && Object.entries(attrs).every(([k, v]) => t.attrs[k] === v));

test("every kit component renders under the page's Content-Security-Policy without style attributes or inline scripts", async () => {
  assert.ok(ui.KIT_CASES.length >= 14);

  for (const name of ui.KIT_CASES) {
    const { response, html, tags } = await page(name);
    assert.equal(response.status, 200, name);
    assert.match(response.headers.get("content-security-policy"), CSP, name + ": the policy is the one every Studio page has");
    // Attribute names, from the tag scanner: hostile text in a cell may well read "onerror=".
    const attributes = tags.flatMap(t => Object.keys(t.attrs));
    assert.ok(!attributes.includes("style"), name + ": no style attribute");
    assert.deepEqual(attributes.filter(a => /^on[a-z]+$/.test(a)), [], name + ": no inline event handler");
    assert.equal([...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].filter(m => m[1]).length, 1, name + ": only the import map is inline");
    assert.equal(tags.filter(t => t.name === "img" || t.name === "iframe").length, 0, name + ": no images or frames");
  }
});

test("the build still refuses echarts and shiki, and the kit does not import them", () => {
  const build = readFileSync("scripts/build-ui.mjs", "utf8");
  assert.match(build, /const FORBIDDEN = \/node_modules\\\/\(echarts\|zrender\|shiki\|@shikijs\)\\\/\/;/);
  assert.match(build, /if \(forbidden\.length\) throw Error\("An island bundles echarts or shiki: "/);

  for (const file of readdirSync("src/ui/pages/studio/kit")) {
    const text = readFileSync("src/ui/pages/studio/kit/" + file, "utf8");
    assert.doesNotMatch(text, /kumo\/components\/(chart|code)["']|from "@cloudflare\/kumo"|echarts|shiki/, file + " imports only per-component Kumo entry points");
    assert.match(text, /^\/\*\*[\s\S]*?\*\//, file + " opens with a usage comment");
  }

  const kit = readFileSync("src/ui/pages/studio/kit.tsx", "utf8");

  for (const name of ["ResourceList", "RecordPage", "RowMenu", "Wizard", "EmptyState", "toast", "CopyField", "ApplicationPicker", "PersonPicker", "GroupPicker",
    "RolePicker", "ScopePicker"]) assert.equal(typeof ui[name] === "undefined" ? kit.includes(name) : true, true, name + " is part of the kit");
});

test("ResourceList: a named table, a link or button per row for the keyboard, a labelled menu per row, search and paging", async () => {
  const list = await page("list");
  assert.equal(find(list, "div", { role: "region", "aria-label": "Administrators" }).length, 1);
  assert.equal(find(list, "form", { role: "search" }).length, 1);
  assert.match(list.text, /Search administrators/);
  assert.deepEqual(find(list, "a", { class: "nathan-studio-resources-name" }).map(a => a.attrs.href), ["#/people/directory/u1", "#/people/directory/u%2F2"]);
  assert.deepEqual(find(list, "button").map(b => b.attrs["aria-label"]).filter(Boolean),
    ["Actions for ada@example.com", "Actions for <img src=x onerror=alert(1)>@example.com"], "each menu button says whose it is");
  assert.match(list.html, /&lt;img src=x onerror=alert\(1\)&gt;@example\.com/, "row text is escaped");
  assert.match(list.text, />Actions<\/span>/, "the menu column has a header for screen readers");

  const buttons = await page("list-buttons");
  assert.equal(find(buttons, "button", { class: "nathan-workspace-record-link" }).length, 2, "onRowClick makes the name a button");
  assert.equal(find(buttons, "form", { role: "search" }).length, 0, "no search box without filter or onQueryChange");

  const empty = await page("list-empty");
  assert.match(empty.text, /No MCP servers yet/);
  assert.match(empty.text, /Add the first server\./);
  assert.equal(find(empty, "table").length, 0);
  const loading = await page("list-loading");
  assert.match(loading.text, /role="status">Loading…/);
  assert.doesNotMatch(loading.text, /No MCP servers yet/, "loading is not empty");

  const paged = await page("list-paged");
  assert.ok(paged.text.replace(/<[^>]+>/g, "").includes("Showing 26-50 of 80"), "server paging shows its range");
  assert.ok(find(paged, "button", { "aria-label": "Previous page" }).length && find(paged, "button", { "aria-label": "Next page" }).length);
});

test("RecordPage: breadcrumbs, status, and tabs that are links to #/area/page/id/tab with the ID encoded once", async () => {
  const record = await page("record");
  const id = encodeURIComponent("https://notes.example.com/mcp");
  assert.equal(find(record, "nav", { "aria-label": "Breadcrumb" }).length, 1);

  for (const href of ["#/mcp", "#/mcp/servers"]) assert.ok(find(record, "a", { href }).length, "breadcrumb " + href);
  assert.match(record.text, /<h1 id="studio-panel-title"[^>]*>Notes<\/h1>/);

  for (const badge of ["Enabled", "Tool switches enforced"]) assert.ok(record.text.includes(badge), badge);
  const tabs = find(record, "a", { role: "tab" });
  assert.deepEqual(tabs.map(t => t.attrs.href), ["overview", "scopes", "tools"].map(tab => "#/mcp/servers/" + id + "/" + tab));
  assert.deepEqual(tabs.map(t => t.attrs["aria-selected"]), ["false", "true", "false"]);
  assert.deepEqual(tabs.map(t => t.attrs["aria-current"] ?? null), [null, "page", null]);
  assert.match(record.text, /role="tabpanel" aria-label="Scopes"><p>scopes body<\/p>/);
  assert.doesNotMatch(record.text, /overview body|tools body/, "only the selected tab is rendered");
  assert.ok(find(record, "button", { "aria-label": "Actions for Notes" }).length, "record actions");

  const first = await page("record-first-tab");
  assert.match(first.text, /overview body/, "an unknown tab shows the first one");
  const tabsOf = [{ id: "a", label: "A", render() {} }, { id: "b", label: "B", render() {} }];
  assert.equal(ui.currentTab(tabsOf, "b").id, "b");
  assert.equal(ui.currentTab(tabsOf, null).id, "a");
  assert.equal(ui.currentTab(tabsOf, "zzz").id, "a");
  assert.equal(ui.currentTab([], "a"), undefined);
});

test("RowMenu, EmptyState, CopyField, Facts and the pickers", async () => {
  const menu = await page("menu");
  const trigger = find(menu, "button", { "aria-label": "Actions for ada@example.com" });
  assert.equal(trigger.length, 1);
  assert.equal(trigger[0].attrs["aria-haspopup"], "menu");
  const none = await page("menu-empty");
  assert.match(none.html, /<div data-empty-menu=""><\/div>/, "no actions, no button");

  const empty = await page("empty");
  assert.match(empty.text, /Nothing here/);
  assert.ok(find(empty, "a", { href: "#/home" }).length, "its one action");

  const copy = await page("copy");
  assert.match(copy.text, /Client ID/);
  assert.match(copy.html, /abc&quot;&lt;b&gt;123/, "the value is escaped text");
  assert.ok(find(copy, "button", { "aria-label": "Copy Client ID" }).length, "the copy button names what it copies");

  const facts = await page("facts");
  assert.match(facts.text, /<dt>Client ID<\/dt><dd>abc<\/dd>/);
  assert.match(facts.html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.equal(find(facts, "pre").length, 0, "facts, not JSON");

  const pickers = await page("pickers");

  for (const label of ["Application", "Person", "Group", "Role", "Role of notes", "Scopes", "Scopes of notes"]) assert.ok(pickers.text.includes(">" + label + "<"), label + " is labelled");
  const inputs = find(pickers, "input", { role: "combobox" });
  assert.equal(inputs.length, 7);
  assert.equal(inputs.filter(i => "disabled" in i.attrs).length, 2, "a picker whose parent is not chosen waits");
  assert.match(pickers.text, /Choose an application first\./);
  assert.match(pickers.text, /Choose an MCP server first\./);
  assert.ok(inputs.some(i => i.attrs.value === "Ada"), "a chosen record shows its name, not its ID");
  assert.match(pickers.text, /notes:read/);
});

test("the pickers and the palette read only routes that exist today", () => {
  const routes = new Set();

  for (const file of readdirSync("src/auth/studio-api").filter(f => f.endsWith(".ts")))
    for (const [, path] of readFileSync("src/auth/studio-api/" + file, "utf8").matchAll(/method: "GET", path: "([^"]+)"/g)) routes.add(path);
  // The palette itself reads nothing: each area's file declares how its records are found.
  assert.doesNotMatch(readFileSync("src/ui/pages/studio/CommandPalette.tsx", "utf8"), /apiGet|apiPost|["'`]\/(apps|clients|mcp|groups|directory)/);

  for (const file of ["src/ui/pages/studio/kit/pickers.tsx", "src/ui/pages/studio/areas/home/HomePage.tsx", "src/ui/pages/studio/areas/people.tsx",
    "src/ui/pages/studio/areas/applications.tsx", "src/ui/pages/studio/areas/mcp.tsx"]) {
    const text = readFileSync(file, "utf8");
    const reads = [...text.matchAll(/(?:apiGet(?:<[^(]*>)?|read<[^(]*>)\("([^"]+)"/g)].map(m => m[1]);
    assert.ok(reads.length, file + " reads something");

    for (const path of reads) assert.ok(routes.has(path), file + " reads GET " + path + ", which exists");
    assert.doesNotMatch(text, /apiPost/, file + " never writes");
  }
});

// ---- In-place step-up ------------------------------------------------------------------------------

const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const STALE = () => json(403, { ok: false, error: { code: "step_up_required", message: "Verify your administrator authenticator again to continue. Verification lasts 15 minutes." } });

async function withFetch(responses, run) {
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? "GET", body: init.body });

    return responses.shift()();
  };

  try { return await run(calls); } finally { globalThis.fetch = original; }
}

test("a write refused for a stale verification is repeated once after the administrator verifies, with the same body", async () => {
  const asked = [];

  const remove = ui.setStepUpHandler(async request => {
    asked.push(request);

    return true;
  });

  try {
    await withFetch([STALE, () => json(200, { ok: true, data: { revoked: true } })], async calls => {
      assert.deepEqual(await ui.apiPost("/admins/revoke", { id: "u1", confirm: "CONFIRM REVOKE ADMIN u1" }), { revoked: true });
      assert.deepEqual(asked, [{ write: true }], "asked once, as a write");
      assert.equal(calls.length, 2);
      assert.deepEqual([calls[0].url, calls[0].method, calls[0].body], [calls[1].url, calls[1].method, calls[1].body], "the identical request is repeated");
      assert.equal(calls[0].url, "/studio/api/v1/admins/revoke");
    });
    // Still stale after verifying: the error is shown, never a loop.
    asked.length = 0;
    await withFetch([STALE, STALE], async calls => {
      await assert.rejects(ui.apiPost("/admins/revoke", { id: "u1" }), error => error instanceof ui.ApiError && error.code === "step_up_required");
      assert.equal(calls.length, 2, "repeated once only");
      assert.equal(asked.length, 1);
    });
    // A read is offered too, marked as a read so the dialog can leave it alone after a dismissal.
    asked.length = 0;
    await withFetch([STALE, () => json(200, { ok: true, data: { grants: [] } })], async () => {
      assert.deepEqual(await ui.apiGet("/admins"), { grants: [] });
      assert.deepEqual(asked, [{ write: false }]);
    });
    // Other refusals are never retried.
    asked.length = 0;
    await withFetch([() => json(403, { ok: false, error: { code: "not_admin", message: "Verified administrator required" } })], async calls => {
      await assert.rejects(ui.apiPost("/admins/revoke", { id: "u1" }), error => error.code === "not_admin");
      assert.equal(calls.length, 1);
      assert.equal(asked.length, 0);
    });
  } finally { remove(); }
});

test("declining, or having no step-up dialog, leaves the refusal for the page to show with the link to /security", async () => {
  const remove = ui.setStepUpHandler(async () => false);

  try {
    await withFetch([STALE], async calls => {
      await assert.rejects(ui.apiPost("/admins/revoke", { id: "u1" }), error => error.code === "step_up_required" && error.status === 403);
      assert.equal(calls.length, 1, "nothing is repeated when the administrator declines");
    });
  } finally { remove(); }

  await withFetch([STALE], async calls => {
    await assert.rejects(ui.apiGet("/admins"), error => error.code === "step_up_required");
    assert.equal(calls.length, 1, "without a handler the call behaves as before");
  });
  assert.equal(ui.STEP_UP_FALLBACK, "/security?setup=admin");
  const stepUp = readFileSync("src/ui/pages/studio/kit/step-up.tsx", "utf8");
  assert.match(stepUp, /import \{ passkeyStepUp \} from "\.\.\/\.\.\/security\/security-client\.ts";/, "the same passkey ceremony as the owners' page");
  assert.match(stepUp, /href=\{STEP_UP_FALLBACK\}/, "the authenticator-app fallback stays");
  assert.doesNotMatch(stepUp, /\bfetch\(/, "it makes no request of its own");
  let reloads = 0;
  const stop = ui.onSteppedUp(() => { reloads += 1; });
  ui.notifySteppedUp();
  stop();
  ui.notifySteppedUp();
  assert.equal(reloads, 1, "reads refused before the verification load again once, and stop listening when they unmount");
});
