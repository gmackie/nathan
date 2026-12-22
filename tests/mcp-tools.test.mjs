/**
 * The remote MCP tool catalog rules (src/shared/mcp-tools.mjs), without I/O: what a tool record may
 * hold, when a tool is allowed for a token, what the gate's reports may store, and what a manifest
 * import may change. Migration 0054 is exercised with the statements the import produces.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import {
  MAX_TOOLS, MAX_TOOL_NAME, MAX_TOOL_TITLE, MAX_TOOL_DESCRIPTION, MAX_TOOL_SCOPES, MAX_OBSERVED_TOOLS, MAX_OBSERVED_REPORT,
  MCP_GATE_STALE_SECONDS, isToolName, toolText, validateTool, toolFromRow, toolState, toolAccess, enforcementState,
  sanitizeObservedTools, parseObservedTools, mergeObservedTools, validateToolManifest, planToolSync, toolSyncStatements,
  syncRelaxes, syncPrunes, storedScopes, toolPruneConfirmation, toolRelaxConfirmation
} from "../src/shared/mcp-tools.mjs";

const SCOPES = ["notes:export", "notes:read", "notes:write"];
const tool = (name, scopes, extra = {}) => ({ name, title: name, description: "", effect: "read", provider: "app", scopes, enabled: true, source: "studio", ...extra });

test("a tool record is bounded and refuses reserved providers, unknown scopes and unsafe text", () => {
  const ok = validateTool({ name: "notes_list", title: "  List   notes ", description: "Lists your notes.", effect: "read", scopes: ["notes:write", "notes:read"] }, SCOPES);
  assert.deepEqual(ok, { name: "notes_list", title: "List notes", description: "Lists your notes.", effect: "read", provider: "app",
    scopes: ["notes:read", "notes:write"], enabled: true });
  assert.deepEqual(validateTool({ name: "a" }, SCOPES), { name: "a", title: "", description: "", effect: "read", provider: "app", scopes: [], enabled: true },
    "a tool may be stored before it is mapped to a scope; it is not allowed until then");

  for (const [bad, message] of [
    [null, /Invalid tool/], [[], /Invalid tool/],
    [{ name: "" }, /tool name/], [{ name: "notes list" }, /tool name/], [{ name: "nötes" }, /tool name/], [{ name: "a/b" }, /tool name/],
    [{ name: "a".repeat(MAX_TOOL_NAME + 1) }, /tool name/], [{ name: 7 }, /tool name/],
    [{ name: "a", effect: "admin" }, /effect/],
    [{ name: "a", provider: "nathan" }, /reserved for Nathan's own identity tools/],
    [{ name: "a", provider: "other" }, /provider/],
    [{ name: "a", scopes: ["notes:delete"] }, /Unknown scope notes:delete/],
    [{ name: "a", scopes: ["notes:read", "notes:read"] }, /scopes/],
    [{ name: "a", scopes: "notes:read" }, /scopes/],
    [{ name: "a", scopes: ["openid"] }, /scope/], [{ name: "a", scopes: ["nathan:admin"] }, /scope/], [{ name: "a", scopes: ["Notes:Read"] }, /scope/],
    [{ name: "a", scopes: Array.from({ length: MAX_TOOL_SCOPES + 1 }, (_, i) => "notes:s" + i) }, /scopes/],
    [{ name: "a", enabled: "yes" }, /enabled/],
    [{ name: "a", title: "x".repeat(MAX_TOOL_TITLE + 1) }, /title/],
    [{ name: "a", description: "x".repeat(MAX_TOOL_DESCRIPTION + 1) }, /description/],
    [{ name: "a", title: 5 }, /title/],
    [{ name: "a", source: "manifest" }, /unsupported field/], [{ name: "a", allowed: true }, /unsupported field/]
  ]) assert.throws(() => validateTool(bad, SCOPES), message, JSON.stringify(bad));
  assert.equal(validateTool({ name: "A-b_c.d9" }, SCOPES).name, "A-b_c.d9");
  assert.equal(validateTool({ name: "a".repeat(MAX_TOOL_NAME) }, SCOPES).name.length, MAX_TOOL_NAME);
});

test("titles and descriptions refuse control, invisible and direction-changing characters, like client names", () => {
  for (const bad of ["a\u0000b", "a\nb", "a\tb", "a‮b", "a​b", "a⁦b", "a b", "a﻿b", "́a", "a\ud800", "ab", "a­b"]) {
    assert.throws(() => toolText(bad, 80, "title"), /invisible, control or direction-changing/, JSON.stringify(bad));
    assert.throws(() => validateTool({ name: "a", title: bad }, SCOPES), /title/, JSON.stringify(bad));
    assert.throws(() => validateTool({ name: "a", description: bad }, SCOPES), /description/, JSON.stringify(bad));
  }

  assert.equal(toolText("  Café   notes ", 80, "title"), "Café notes", "NFC, whitespace collapsed, trimmed");
  assert.equal(toolText(undefined, 80, "title"), "");
  assert.ok(isToolName("notes_list") && !isToolName("notes list") && !isToolName("") && !isToolName(null));
});

test("a scope that left the catalog stays on the tool when it is edited, and a new unknown scope is refused", () => {
  const kept = validateTool({ name: "notes_export", title: "Export", scopes: ["notes:export", "notes:gone"] }, SCOPES, { keep: ["notes:gone"] });
  assert.deepEqual(kept.scopes, ["notes:export", "notes:gone"]);
  assert.throws(() => validateTool({ name: "notes_export", scopes: ["notes:other"] }, SCOPES, { keep: ["notes:gone"] }), /Unknown scope notes:other/);
});

test("a tool is allowed only when it is on, mapped, and every scope it requires exists and is held", () => {
  const tools = [
    tool("notes_list", ["notes:read"]),
    tool("notes_write", ["notes:read", "notes:write"]),
    tool("notes_export", ["notes:export"]),
    tool("notes_off", ["notes:read"], { enabled: false }),
    tool("notes_unmapped", []),
    tool("notes_gone", ["notes:read", "notes:deleted"]),
    tool("notes_nathan", ["notes:read"], { provider: "nathan" }),
    tool("bad name", ["notes:read"])
  ];

  const states = Object.fromEntries(tools.map(t => [t.name, toolState(t, SCOPES)]));
  assert.deepEqual(Object.fromEntries(Object.entries(states).map(([k, v]) => [k, v.state])), {
    notes_list: "ok", notes_write: "ok", notes_export: "ok", notes_off: "off", notes_unmapped: "unmapped",
    notes_gone: "missing_scope", notes_nathan: "unavailable", "bad name": "unavailable" });
  assert.deepEqual(states.notes_gone.missingScopes, ["notes:deleted"]);
  assert.deepEqual(Object.values(states).filter(s => s.callable).length, 3);

  const reader = toolAccess(tools, SCOPES, ["notes:read"]);
  assert.deepEqual(reader.allowed, ["notes_list"]);
  assert.deepEqual(reader.needScopes, { notes_write: ["notes:read", "notes:write"], notes_export: ["notes:export"] },
    "only tools that are on and fully mapped to existing scopes are named with what they need");
  assert.deepEqual(toolAccess(tools, SCOPES, SCOPES).allowed, ["notes_export", "notes_list", "notes_write"]);
  assert.deepEqual(toolAccess(tools, SCOPES, []).allowed, []);
  // Holding a scope name that is not in the catalog allows nothing that requires it.
  assert.deepEqual(toolAccess(tools, SCOPES, ["notes:read", "notes:deleted"]).allowed, ["notes_list"]);
  // A tool that is off stays out even if it would otherwise be reported first as unmapped or missing.
  assert.equal(toolState(tool("x", [], { enabled: false }), SCOPES).state, "off");
  assert.equal(toolState(tool("x", ["notes:deleted"], { enabled: false }), SCOPES).callable, false);
  assert.equal(toolState({ scopes: ["notes:read"], enabled: 1, provider: "app", name: "x" }, SCOPES).callable, false, "enabled must be exactly true");
});

test("deleting a scope never leaves a tool callable without it", () => {
  const exporter = tool("notes_export", ["notes:read", "notes:export"]);
  assert.deepEqual(toolAccess([exporter], SCOPES, SCOPES).allowed, ["notes_export"]);
  const after = SCOPES.filter(s => s !== "notes:export");
  assert.deepEqual(toolAccess([exporter], after, after).allowed, [], "the requirement stays, so the tool is blocked");
  assert.deepEqual(toolAccess([exporter], after, SCOPES).allowed, [], "even for a token that still names the deleted scope");
  assert.deepEqual(toolAccess([exporter], after, after).needScopes, {}, "and no challenge asks for a scope that cannot be granted");
});

test("stored rows fail closed when they cannot be read", () => {
  const row = { name: "notes_list", title: "List", description: "", effect: "read", provider: "app", scopes: '["notes:write","notes:read"]', enabled: 1, source: "manifest", created_at: 5, updated_at: 6 };
  assert.deepEqual(toolFromRow(row), { name: "notes_list", title: "List", description: "", effect: "read", provider: "app",
    scopes: ["notes:read", "notes:write"], enabled: true, source: "manifest", createdAt: 5, updatedAt: 6 });

  for (const scopes of ["not json", "{}", '"notes:read"', "[1,2]", JSON.stringify(Array.from({ length: MAX_TOOL_SCOPES + 1 }, (_, i) => "s:" + i))])
    assert.equal(toolState(toolFromRow({ ...row, scopes }), SCOPES).callable, false, scopes);
  assert.equal(toolFromRow({ ...row, enabled: 0 }).enabled, false);
  assert.equal(toolFromRow({ ...row, effect: "other" }).effect, "destructive", "an unknown effect is shown as the most severe");
  assert.equal(toolState(toolFromRow({ ...row, provider: "nathan" }), SCOPES).callable, false);
  assert.equal(toolFromRow({ ...row, source: "other" }).source, "studio");
});

test("enforcement state tells Studio whether a gate is in front of the tools", () => {
  const now = 2_000_000_000;
  assert.deepEqual(enforcementState({ enforcement: false, gateSeenAt: null, now }), { enabled: false, gate: "never", gateSeenAt: null, state: "off" });
  assert.equal(enforcementState({ enforcement: false, gateSeenAt: now - 60, now }).state, "off");
  assert.equal(enforcementState({ enforcement: false, gateSeenAt: now - 60, now }).gate, "recent", "an SDK with the gate is already deployed");
  assert.equal(enforcementState({ enforcement: true, gateSeenAt: now - 60, now }).state, "enforced");
  assert.equal(enforcementState({ enforcement: true, gateSeenAt: null, now }).state, "unverified");
  assert.equal(enforcementState({ enforcement: true, gateSeenAt: now - MCP_GATE_STALE_SECONDS - 1, now }).state, "unverified");
  assert.equal(enforcementState({ enforcement: true, gateSeenAt: now - MCP_GATE_STALE_SECONDS - 1, now }).gate, "stale");
  assert.equal(enforcementState({ enforcement: true, gateSeenAt: "yesterday", now }).gate, "never");
});

test("names the gate reports are untrusted: valid names only, each once, bounded", () => {
  assert.deepEqual(sanitizeObservedTools(["notes_list", "notes list", "notes_list", "a‮b", 7, null, "<script>", "ok.tool-1", "a".repeat(129)]), ["notes_list", "ok.tool-1"]);
  assert.deepEqual(sanitizeObservedTools("b a  c a\u0000 d!"), ["a", "b", "c"]);
  assert.deepEqual(sanitizeObservedTools({ a: 1 }), []);
  assert.deepEqual(sanitizeObservedTools(undefined), []);
  const many = Array.from({ length: 1000 }, (_, i) => "tool_" + String(i).padStart(4, "0"));
  assert.equal(sanitizeObservedTools(many).length, MAX_OBSERVED_REPORT);
  assert.deepEqual(sanitizeObservedTools("x".repeat(1_000_000)), [], "an oversized report is dropped, not scanned");
  assert.deepEqual(parseObservedTools('["b","a","b","no good"]'), ["a", "b"]);
  assert.deepEqual(parseObservedTools("not json"), []);
  assert.deepEqual(parseObservedTools(null), []);

  assert.deepEqual(mergeObservedTools(["a"], ["a"]), { names: ["a"], changed: false }, "nothing new, nothing to write");
  assert.deepEqual(mergeObservedTools(["b"], ["a", "b"]), { names: ["a", "b"], changed: true });
  const full = many.slice(0, MAX_OBSERVED_TOOLS);
  assert.deepEqual(mergeObservedTools(full, ["zzz_new"]), { names: [...full].sort(), changed: false }, "a full list ignores further names");
  assert.equal(mergeObservedTools(many.slice(0, MAX_OBSERVED_TOOLS - 1), ["zzz_1", "zzz_2"]).names.length, MAX_OBSERVED_TOOLS);
});

const MANIFEST = {
  notes_list: { title: "List notes", effect: "read", scopes: ["notes:read"] },
  notes_write: { title: "Write a note", description: "Creates or edits one note.", effect: "write", scopes: ["notes:write"] },
  notes_export: { title: "Export", effect: "destructive", scopes: ["notes:export"], enabled: false }
};

test("a tool manifest is validated for syntax and bounds", () => {
  const parsed = validateToolManifest(MANIFEST);
  assert.deepEqual(parsed.map(t => t.name), ["notes_export", "notes_list", "notes_write"]);
  assert.deepEqual(parsed[0], { name: "notes_export", title: "Export", description: "", effect: "destructive", scopes: ["notes:export"], enabled: false });
  assert.equal("enabled" in parsed[1], false, "an omitted switch says nothing");

  for (const [bad, message] of [
    [[], /tools must map/], [null, /tools must map/],
    [{ "bad name": {} }, /tool name/], [{ a: [] }, /must be an object/], [{ a: { name: "b" } }, /unsupported field name/],
    [{ a: { source: "studio" } }, /unsupported field/], [{ a: { effect: "x" } }, /effect/], [{ a: { provider: "nathan" } }, /reserved/],
    [{ a: { scopes: ["openid"] } }, /scope/], [{ a: { title: "a‮b" } }, /title/], [{ a: { enabled: 1 } }, /enabled/],
    [Object.fromEntries(Array.from({ length: MAX_TOOLS + 1 }, (_, i) => ["t" + i, {}])), /at most 200/]
  ]) assert.throws(() => validateToolManifest(bad), message, JSON.stringify(bad).slice(0, 80));

  for (const bad of [{ a: { provider: "nathan" } }, { a: { effect: "x" } }]) assert.throws(() => validateToolManifest(bad), /^Error: Invalid MCP tool manifest: /);
});

test("an import adds missing tools and only tightens the ones it created", () => {
  const manifest = validateToolManifest(MANIFEST);
  const first = planToolSync([], manifest, SCOPES);
  assert.deepEqual(first.ops.map(o => [o.op, o.name, o.enabled]), [["tool.create", "notes_export", false], ["tool.create", "notes_list", true], ["tool.create", "notes_write", true]]);
  assert.deepEqual(first.differences, []);
  assert.throws(() => planToolSync([], manifest, ["notes:read"]), /Unknown scope notes:export required by tool notes_export/);

  const imported = manifest.map(t => tool(t.name, t.scopes, { title: t.title, description: t.description, effect: t.effect, enabled: t.enabled !== false, source: "manifest" }));
  assert.deepEqual(planToolSync(imported, manifest, SCOPES), { ops: [], differences: [] }, "idempotent");

  // Studio tightened notes_list (another scope), switched notes_write off and took over notes_export.
  const edited = [
    { ...imported[0], title: "Export everything", source: "studio" },
    { ...imported[1], scopes: ["notes:read", "notes:write"] },
    { ...imported[2], enabled: false }
  ];

  const changedManifest = validateToolManifest({ ...MANIFEST, notes_list: { title: "List all notes", effect: "read", scopes: ["notes:read"] },
    notes_export: { title: "Export", effect: "destructive", scopes: ["notes:export", "notes:read"] } });

  const plan = planToolSync(edited, changedManifest, SCOPES);
  assert.deepEqual(plan.ops, [{ op: "tool.update", name: "notes_list", title: "List all notes", description: "", effect: "read",
    scopes: ["notes:read", "notes:write"], enabled: true, changes: ["title"] }], "its title follows the manifest; Studio's extra scope stays");
  assert.deepEqual(plan.differences.map(d => [d.name, d.field]), [
    ["notes_export", "title"], ["notes_export", "scopes"], ["notes_list", "scopes"], ["notes_write", "enabled"]]);
  assert.match(plan.differences.find(d => d.name === "notes_list").reason, /--remove-scopes/);
  assert.match(plan.differences.find(d => d.name === "notes_write").reason, /--enable/);
  assert.equal(plan.differences.find(d => d.name === "notes_export").reason, "managed in Identity Studio");
  assert.equal(syncRelaxes(plan.ops), false);

  const relaxed = planToolSync(edited, changedManifest, SCOPES, { removeScopes: true, enable: true });
  assert.deepEqual(relaxed.ops.map(o => [o.name, o.scopes, o.enabled, o.changes]), [
    ["notes_list", ["notes:read"], true, ["title", "scope-notes:write"]],
    ["notes_write", ["notes:write"], true, ["on"]]]);
  assert.equal(syncRelaxes(relaxed.ops), true);
  assert.deepEqual(relaxed.differences.map(d => d.name), ["notes_export", "notes_export"], "a tool taken over in Studio is never changed");

  // The manifest adds a requirement: that tightens, so it applies. Its switch does not: once a tool
  // exists, switching it off is Studio's decision.
  const tighter = planToolSync(imported, validateToolManifest({ ...MANIFEST,
    notes_list: { title: "List notes", effect: "read", scopes: ["notes:read", "notes:write"] },
    notes_write: { ...MANIFEST.notes_write, enabled: false } }), SCOPES);

  assert.deepEqual(tighter.ops.map(o => [o.name, o.scopes, o.enabled, o.changes]), [
    ["notes_list", ["notes:read", "notes:write"], true, ["scope+notes:write"]]]);
  assert.deepEqual(tighter.differences.map(d => [d.name, d.field, d.catalog, d.manifest]), [["notes_write", "enabled", true, false]]);
  assert.equal(syncRelaxes(tighter.ops), false);
});

test("an import deletes only tools it created, only with prune, and never exceeds the tool limit", () => {
  const current = [tool("old_import", ["notes:read"], { source: "manifest" }), tool("studio_tool", ["notes:read"])];
  const kept = planToolSync(current, [], SCOPES);
  assert.deepEqual(kept.ops, []);
  assert.deepEqual(kept.differences.map(d => [d.name, d.reason]), [["old_import", "not in the manifest; deleted only with --prune"], ["studio_tool", "created in Identity Studio"]]);
  const pruned = planToolSync(current, [], SCOPES, { prune: true });
  assert.deepEqual(pruned.ops, [{ op: "tool.delete", name: "old_import" }]);
  assert.equal(syncPrunes(pruned.ops), true);
  assert.equal(syncPrunes(kept.ops), false);
  const full = Array.from({ length: MAX_TOOLS }, (_, i) => tool("t" + i, ["notes:read"]));
  assert.throws(() => planToolSync(full, validateToolManifest({ one_more: { scopes: ["notes:read"] } }), SCOPES), /Too many tools/);
  assert.equal(toolPruneConfirmation("https://n/mcp"), "CONFIRM PRUNE MCP TOOLS https://n/mcp");
  assert.equal(toolRelaxConfirmation("https://n/mcp"), "CONFIRM RELAX MCP TOOLS https://n/mcp");
});

test("migration 0058: import statements never overwrite a change made in Studio after the plan", () => {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");

  for (const file of readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort()) db.exec(readFileSync("migrations/" + file, "utf8"));
  const R = "https://notes.example.com/mcp";
  db.exec("INSERT INTO nathan_applications(id,hostname) VALUES ('notes','notes.example.com')");
  db.prepare("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,?,?)").run(R, "notes", "test");
  db.prepare("INSERT INTO nathan_mcp_resources(identifier,app_id,name,created_by) VALUES (?,?,?,?)").run(R, "notes", "Notes", "test");
  const existing = db.prepare("SELECT tool_enforcement AS e, gate_seen_at AS g, observed_tools AS o FROM nathan_mcp_resources WHERE identifier=?").get(R);
  assert.deepEqual({ ...existing }, { e: 0, g: null, o: "[]" }, "enforcement is off and nothing is recorded for a server that existed before");

  const run = statements => {
    db.exec("BEGIN");

    try {
      for (const s of statements) {
        assert.ok(s.params.length <= 10 && s.sql.length <= 5000, "within the D1 REST helper's limits");
        db.prepare(s.sql).run(...s.params);
      }

      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  };

  const rows = () => db.prepare("SELECT * FROM nathan_mcp_tools WHERE resource=? ORDER BY name").all(R).map(r => toolFromRow({ ...r }));

  const manifest = validateToolManifest(MANIFEST);
  run(toolSyncStatements(R, planToolSync([], manifest, SCOPES).ops, [], "cli:acct"));
  assert.deepEqual(rows().map(t => [t.name, t.enabled, t.source, t.scopes]), [
    ["notes_export", false, "manifest", ["notes:export"]], ["notes_list", true, "manifest", ["notes:read"]], ["notes_write", true, "manifest", ["notes:write"]]]);
  assert.equal(db.prepare("SELECT target FROM nathan_security_audit WHERE action='mcp_tools_sync'").get().target, R + " created=3 updated=0 deleted=0");
  assert.deepEqual(toolSyncStatements(R, [], rows(), "cli:acct"), [], "nothing to do writes nothing, not even an audit row");

  // A plan is made, then Studio switches notes_list off and tightens notes_write before it is applied.
  const planned = rows();

  const retitled = validateToolManifest({ ...MANIFEST, notes_list: { title: "List every note", effect: "read", scopes: ["notes:read"] },
    notes_write: { ...MANIFEST.notes_write, title: "Write" } });

  const ops = planToolSync(planned, retitled, SCOPES).ops;
  assert.deepEqual(ops.map(o => o.name), ["notes_list", "notes_write"]);
  db.prepare("UPDATE nathan_mcp_tools SET enabled=0 WHERE resource=? AND name='notes_list'").run(R);
  db.prepare("UPDATE nathan_mcp_tools SET scopes=? WHERE resource=? AND name='notes_write'").run(storedScopes(["notes:write", "notes:read"]), R);
  assert.throws(() => run(toolSyncStatements(R, ops, planned, "cli:acct")), /nathan_security_audit\.outcome/);
  const after = Object.fromEntries(rows().map(t => [t.name, t]));
  assert.equal(after.notes_list.title, planned.find(t => t.name === "notes_list").title);
  assert.equal(after.notes_list.enabled, false, "an update that did not ask for it never switches a tool back on");
  assert.equal(after.notes_write.title, "Write a note", "its scopes changed after the plan, so the update did not apply");
  assert.deepEqual(after.notes_write.scopes, ["notes:read", "notes:write"]);

  // A tool taken over in Studio is not deleted by a prune planned before that.
  const prune = planToolSync(rows(), [], SCOPES, { prune: true }).ops;
  db.prepare("UPDATE nathan_mcp_tools SET source='studio' WHERE resource=? AND name='notes_export'").run(R);
  assert.throws(() => run(toolSyncStatements(R, prune, rows(), "cli:acct")), /nathan_security_audit\.outcome/);
  assert.deepEqual(rows().map(t => t.name), ["notes_export", "notes_list", "notes_write"]);

  // Storage itself refuses what the service refuses.
  const insert = (name, extra = {}) => db.prepare("INSERT INTO nathan_mcp_tools(resource,name,effect,provider,scopes,enabled,source,created_by) VALUES (?,?,?,?,?,?,?,?)")
    .run(R, name, extra.effect ?? "read", extra.provider ?? "app", extra.scopes ?? "[]", extra.enabled ?? 1, extra.source ?? "studio", "test");

  assert.throws(() => insert("x", { effect: "admin" }), /CHECK/);
  assert.throws(() => insert("x", { provider: "other" }), /CHECK/);
  assert.throws(() => insert("x", { scopes: "not json" }), /CHECK/);
  assert.throws(() => insert("x", { enabled: 2 }), /CHECK/);
  assert.throws(() => insert("", {}), /CHECK/);
  assert.throws(() => db.prepare("UPDATE nathan_mcp_resources SET tool_enforcement=2 WHERE identifier=?").run(R), /CHECK/);
  // Removing the server removes its tools.
  db.prepare("DELETE FROM nathan_token_audiences WHERE identifier=?").run(R);
  assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_mcp_tools").get().n, 0);
  db.close();
});

test("tool catalog inputs never coerce names or enable flags", () => {
  const hostile = { toString() { throw Error("unexpected conversion"); } };

  for (const name of [Object("notes_list"), ["notes_list"], hostile, Object.create(null)]) {
    assert.equal(isToolName(name), false);
    assert.throws(() => validateTool({ name }, SCOPES), /Invalid tool name/);
  }

  for (const enabled of [Object(false), 1, "true", null]) {
    assert.throws(() => validateTool({ name: "notes_list", enabled }, SCOPES), /Invalid enabled flag/);
  }
});
