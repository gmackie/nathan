import test from "node:test";
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import "./fixtures/ts-modules.mjs";

await mkdir(".nathan/test-ui", { recursive: true });

const outfile = ".nathan/test-ui/mcp-studio.mjs";

await build({ entryPoints: ["tests/fixtures/mcp-studio-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" } });

const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());

const identifier = "https://notes.example.test/mcp";

test("the single-server landing opens a record only for an unfiltered one-server registry", () => {
  const row = { identifier };
  assert.equal(ui.singleServerHref({ total: 1, offset: 0, servers: [row] }, ""), "#/mcp/servers/" + encodeURIComponent(identifier));
  assert.equal(ui.singleServerHref({ total: 1, offset: 0, servers: [row] }, "notes"), null);
  assert.equal(ui.singleServerHref({ total: 2, offset: 1, servers: [row] }, ""), null);
  assert.equal(ui.singleServerHref({ total: 0, offset: 0, servers: [] }, ""), null);
});

test("the command palette searches MCP servers and opens the exact server record", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true, data: {
    resources: [{ identifier, name: "Notes", app: "notes" }],
    servers: [{ identifier, name: "Notes", app: "notes" }]
  } }));

  const servers = ui.mcpArea.pages.find(page => page.id === "servers");
  const [result] = await servers.find.load("notes");
  assert.equal(fetch.mock.calls[0].arguments[0], "/studio/api/v1/mcp/servers?q=notes&limit=6");
  assert.equal(result.href, "#/mcp/servers/" + encodeURIComponent(identifier));
});

test("server record tabs round-trip the full supported resource identifier", () => {
  const prefix = "https://notes.example.test/";
  const long = prefix + "a".repeat(512 - prefix.length - 4) + "/mcp";
  const href = ui.mcpServerHref(long, "tools");
  assert.deepEqual(ui.resolveRoute(href, [ui.mcpArea]), { area: "mcp", page: "servers", id: long, tab: "tools" });
});

const detail = {
  server: { identifier, app: "notes", name: "Notes", enabled: true, updatedAt: 1 },
  application: { id: "notes", hostname: "notes.example.test", enabled: true },
  address: { endpoint: identifier, applicationRoot: "https://notes.example.test", hostMatchesApplication: true,
    protectedResourceMetadataUrls: ["https://notes.example.test/.well-known/oauth-protected-resource/mcp"],
    authorizationServer: "https://login.example.test/mcp-oauth", authorizationServerMetadataUrl: "https://login.example.test/.well-known/oauth-authorization-server/mcp-oauth",
    tokenIssuer: "https://login.example.test/api/auth" },
  scopes: [{ scope: "notes:read", label: "Read notes", description: "Read notes", group: "notes", requires: [], sensitive: false, adminOnly: false, hasMetadata: true, tools: ["notes_read"] }],
  aliases: {}, full: null,
  tools: [{ name: "notes_read", title: "Read notes", description: "", effect: "read", scopes: ["notes:read"], enabled: true, state: "ok", missingScopes: [] },
    { name: "notes_remove", title: "Remove notes", description: "", effect: "destructive", scopes: ["notes:delete"], enabled: true, state: "missing_scope", missingScopes: ["notes:delete"] }],
  served: { notInCatalog: ["notes_list"], updatedAt: 1 },
  counts: { scopes: 1, tools: 2, clients: 0, connections: 0 },
  catalog: { state: "attention", tools: 2, callable: 1, off: 0, unmapped: 0, missingScope: 1, unavailable: 0, servedNotInCatalog: 1 },
  enforcement: { enabled: true, gate: "never", gateSeenAt: null, state: "unverified" },
  limits: { tools: 500, toolScopes: 20, toolTitle: 80, toolDescription: 500 }
};

test("remote MCP records show the exact endpoint, application and routed catalog tabs", async () => {
  const response = ui.renderRecord(detail, "overview");
  assert.equal(response.status, 200);
  const rendered = await response.text();
  assert.ok(rendered.includes(identifier));
  assert.ok(rendered.includes("Copy MCP endpoint"));
  assert.ok(rendered.includes('href="#/applications/protected/notes"'));

  for (const tab of ["overview", "scopes", "tools", "clients", "connections", "activity"])
    assert.ok(rendered.includes(`href="${ui.mcpServerHref(identifier, tab)}"`), tab);
});

test("tool rows disclose missing mappings and report gate state separately from catalog state", async () => {
  const response = ui.renderRecord(detail, "tools");
  const rendered = await response.text();

  for (const text of ["gate unverified", "Scope missing", "notes:delete", "notes_list", "Add tool", "Import from manifest"])
    assert.ok(rendered.includes(text), text);
  assert.equal(response.status, 200);
  assert.equal(/ style=/.test(rendered), false, "the deployed renderer emits no inline style attributes");
});

test("destructive catalog confirmations match the exact server phrases", async () => {
  const { mcpConfirmations } = await import("../src/auth/mcp-management.ts");
  const { adminToolConfirmations } = await import("../src/auth/mcp.ts");
  const scope = "notes:read", tool = "notes_list", client = "nmcp_example_client";

  for (const [dialog, phrase] of [
    [ui.mcp.scopeDelete(identifier, scope, ""), mcpConfirmations.scopeDelete(identifier, scope)],
    [ui.mcp.scopeRelax(identifier, scope), mcpConfirmations.scopeRelax(identifier, scope)],
    [ui.mcp.aliasRemove(identifier, "notes:basic"), mcpConfirmations.aliasRemove(identifier, "notes:basic")],
    [ui.mcp.fullChange(identifier), mcpConfirmations.fullChange(identifier)],
    [ui.mcp.toolDelete(identifier, tool, true), mcpConfirmations.toolDelete(identifier, tool)],
    [ui.mcp.enforcement(identifier, true, ""), mcpConfirmations.enforce(identifier, true)],
    [ui.mcp.enforcement(identifier, false, ""), mcpConfirmations.enforce(identifier, false)],
    [ui.mcp.clientRemove(client), mcpConfirmations.clientRemove(client)],
    [ui.mcp.clientRevoke(identifier, client), mcpConfirmations.clientRevoke(identifier, client)],
    [ui.mcp.adminToolSwitch("nathan_approval_watch", true), adminToolConfirmations.off("nathan_approval_watch")],
    [ui.mcp.adminToolSwitch("nathan_approval_watch", false), adminToolConfirmations.restore("nathan_approval_watch")]
  ]) {
    assert.equal(dialog.phrase, phrase);
    assert.equal(dialog.typed, true);
  }
});
