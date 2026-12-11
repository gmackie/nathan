import test from "node:test";
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

await mkdir(".nathan/test-ui", { recursive: true });
const outfile = ".nathan/test-ui/mcp-workspace.mjs";
await build({ entryPoints: ["tests/fixtures/mcp-workspace-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm",
  jsx: "automatic", packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" } });
const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());

test("the native workspace has bookmarkable tabs and preserves the remote OAuth registry route", () => {
  for (const key of Object.keys(ui.MCP_TABS)) {
    // Nathan's own server is a record of MCP › Servers; the old #/mcp-server/<tab> links are aliases of its tabs.
    const route = { area: "mcp", page: "servers", id: "nathan", tab: key };
    assert.deepEqual(ui.studioRoute("#/mcp-server/" + key), route);
    assert.deepEqual(ui.studioRoute("#/mcp/servers/nathan/" + key), route);
    assert.equal(ui.canonicalHash(route), "#/mcp/servers/nathan/" + key);
    assert.equal(ui.mcpWorkspaceTab(key), key);
    const html = ui.renderWorkspace(key);
    assert.match(html, new RegExp(`href="#/mcp-server/${key}"[^>]*aria-current="page"`));
    assert.match(html, /href="#\/mcp"/);
  }
  assert.equal(ui.mcpWorkspaceTab("unknown"), "tools");
  assert.deepEqual(ui.studioRoute("#/mcp-server"), { area: "mcp", page: "servers", id: "nathan", tab: null });
  assert.deepEqual(ui.studioRoute("#/mcp"), { area: "mcp", page: "servers", id: null, tab: null }, "the remote server list keeps its old link");
  assert.equal(ui.studioRoute("#/mcp-server/.."), null);
  assert.equal(ui.studioRoute("#/mcp/tasks"), null);
});
test("task views keep task completion, approval, native receipt and observed access independent", () => {
  const task = { taskId: "mcp_task_one", status: "completed", approvalState: "applied", groupId: "team", requestId: "nhc_" + "a".repeat(64), ttlMs: 3600000,
    observation: { state: "applied", receipt: { id: "native-receipt", membershipVerified: false } } };
  const facts = ui.taskFacts(task);
  assert.deepEqual(facts, { protocol: "completed", approval: "applied", receipt: "Native authorization accepted; evaluation queued", target: "Not independently verified" });
  const html = ui.renderTask(task);
  for (const value of ["MCP task", "Approval record", "Nathan receipt", "Membership / effective access", "Not independently verified", "Open human review"]) assert.ok(html.includes(value));
  assert.match(html, /60 minutes from creation/);
  const cancelled = ui.taskFacts({ status: "cancelled", approvalState: "approved" });
  assert.equal(cancelled.approval, "approved"); assert.equal(cancelled.receipt, "Not observed");
});
test("untrusted task strings are escaped and review links are built only from validated native identities", () => {
  const task = { status: "<img src=x onerror=alert(1)>", statusMessage: "<script>alert(1)</script>", groupId: "../escape", requestId: "javascript:x" };
  const html = ui.renderTask(task);
  assert.doesNotMatch(html, /<(?:img|script)\b/i); assert.match(html, /&lt;script&gt;/);
  assert.equal(ui.taskReviewHref(task), null);
  assert.equal(ui.taskReviewHref({ groupId: "team", requestId: "bad" }), "#/groups/team");
  assert.equal(ui.taskReviewHref({ groupId: "team", requestId: "nhc_" + "b".repeat(64) }), "?approval=nhc_" + "b".repeat(64) + "&approvalGroup=team#/groups/team");
});
