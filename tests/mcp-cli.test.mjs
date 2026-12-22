/**
 * `nathan mcp plan|sync` (scripts/lib/mcp-sync.mjs): the manifest import of a server's tool
 * catalog through a Cloudflare D1 REST stand-in backed by node:sqlite with the real migrations.
 * Modelled on tests/rbac-cli.test.mjs.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { syncMcpTools, validateMcpManifest, parseMcpArguments, requiredWords } from "../scripts/lib/mcp-sync.mjs";

const ORIGIN = "https://login.example.com";
const R = "https://notes.example.com/mcp";

const MANIFEST = {
  id: "notes", hostname: "notes.example.com",
  rbac: { permissions: { "notes:read": "Read notes" }, roles: {} },
  mcp: [{
    identifier: R, name: "Notes", full: null, aliases: {}, enabled: true,
    scopes: { "notes:read": { label: "Read notes" } },
    tools: {
      notes_list: { title: "List notes", effect: "read", scopes: ["notes:read"] },
      notes_write: { title: "Write a note", description: "Creates or edits one note.", effect: "write", scopes: ["notes:write"] },
      notes_export: { title: "Export", effect: "destructive", scopes: ["notes:export"], enabled: false }
    }
  }]
};

function fakeApi() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");

  for (const file of readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort()) db.exec(readFileSync("migrations/" + file, "utf8"));
  db.exec("INSERT INTO nathan_applications(id,hostname,enabled) VALUES ('notes','notes.example.com',1)");

  for (const key of ["notes:read", "notes:write", "notes:export"]) db.prepare("INSERT INTO nathan_rbac_permissions(app_id,key) VALUES ('notes',?)").run(key);
  db.prepare("INSERT INTO nathan_token_audiences(identifier,app_id,created_by) VALUES (?,?,?)").run(R, "notes", "test");
  db.prepare("INSERT INTO nathan_mcp_resources(identifier,app_id,name,created_by) VALUES (?,?,?,?)").run(R, "notes", "Notes", "test");
  const queries = [];
  const check = (sql, params) => assert.ok(sql.length <= 5000 && params.length <= 10, "within the D1 REST helper's limits");

  return {
    db, queries,
    async queryDatabase(_id, sql, params = []) {
      check(sql, params); queries.push(sql);

      return db.prepare(sql).all(...params);
    },
    /** One transaction, as D1 runs a batch. */
    async batchDatabase(_id, statements) {
      db.exec("BEGIN");

      try {
        const out = statements.map(s => {
          check(s.sql, s.params); queries.push(s.sql);

          return db.prepare(s.sql).all(...s.params);
        });

        db.exec("COMMIT");

        return out;
      } catch (error) { db.exec("ROLLBACK"); throw error; }
    }
  };
}

const run = (api, extra = {}) => syncMcpTools({ api, databaseId: "db", manifest: MANIFEST, issuerOrigin: ORIGIN, actor: "cli:acct", apply: false, ...extra });
const catalog = api => api.db.prepare("SELECT name, title, effect, scopes, enabled, source, created_by FROM nathan_mcp_tools WHERE resource=? ORDER BY name").all(R).map(r => ({ ...r }));
const audits = api => api.db.prepare("SELECT outcome, target FROM nathan_security_audit WHERE actor='cli:acct' AND action='mcp_tools_sync' ORDER BY rowid").all().map(r => ({ ...r }));

test("mcp plan is read-only and shows the diff; sync applies it as the CLI actor and is idempotent", async () => {
  const api = fakeApi();
  const planned = await run(api);
  assert.equal(planned.applied, false);
  assert.deepEqual(planned.servers.map(s => [s.identifier, s.app]), [[R, "notes"]]);
  assert.deepEqual(planned.servers[0].ops.map(o => [o.op, o.name, o.enabled]), [["tool.create", "notes_export", false], ["tool.create", "notes_list", true], ["tool.create", "notes_write", true]]);
  assert.deepEqual(planned.servers[0].differences, []);
  assert.ok(api.queries.every(q => /^SELECT/i.test(q)), "plan never writes");
  assert.deepEqual(catalog(api), []);

  const applied = await run(api, { apply: true, confirm: async () => true });
  assert.equal(applied.applied, true);
  assert.deepEqual(catalog(api).map(t => [t.name, t.enabled, t.source, t.created_by, t.scopes]), [
    ["notes_export", 0, "manifest", "cli:acct", '["notes:export"]'], ["notes_list", 1, "manifest", "cli:acct", '["notes:read"]'], ["notes_write", 1, "manifest", "cli:acct", '["notes:write"]']]);
  assert.deepEqual(audits(api), [{ outcome: "attempted", target: R }, { outcome: "succeeded", target: R + " created=3 updated=0 deleted=0" }]);
  assert.equal(api.db.prepare("SELECT tool_enforcement AS e FROM nathan_mcp_resources WHERE identifier=?").get(R).e, 0, "an import never switches enforcement on");

  const writes = api.queries.length;
  const again = await run(api, { apply: true, confirm: async () => assert.fail("nothing to confirm") });
  assert.deepEqual([again.applied, again.servers[0].ops], [false, []], "idempotent");
  assert.ok(api.queries.slice(writes).every(q => /^SELECT/i.test(q)), "and a sync with nothing to do writes nothing");
  assert.equal(audits(api).length, 2);
});

test("plan reports where the manifest and the catalog differ, and sync leaves Studio's decisions alone", async () => {
  const api = fakeApi();
  await run(api, { apply: true, confirm: async () => true });
  // In Studio: notes_list gets another required scope and is switched off, notes_export is switched
  // on, notes_write is retitled (which makes it Studio's), and a tool is added by hand.
  api.db.prepare("UPDATE nathan_mcp_tools SET scopes=?, enabled=0 WHERE resource=? AND name='notes_list'").run('["notes:read","notes:write"]', R);
  api.db.prepare("UPDATE nathan_mcp_tools SET enabled=1 WHERE resource=? AND name='notes_export'").run(R);
  api.db.prepare("UPDATE nathan_mcp_tools SET title='Save a note', source='studio' WHERE resource=? AND name='notes_write'").run(R);
  api.db.prepare("INSERT INTO nathan_mcp_tools(resource,name,scopes,created_by) VALUES (?,?,?,'u-admin')").run(R, "studio_tool", '["notes:read"]');
  const before = catalog(api);
  const plan = (await run(api)).servers[0];
  assert.deepEqual(plan.ops, [], "nothing here is the import's to change");
  assert.deepEqual(plan.differences.map(d => [d.name, d.field, d.reason]), [
    ["notes_export", "enabled", "switched on in Identity Studio; the manifest's switch applies only when a tool is created"],
    ["notes_list", "scopes", "the catalog requires notes:write; a required scope is removed only with --remove-scopes"],
    ["notes_list", "enabled", "switched off; a tool is switched on only with --enable"],
    ["notes_write", "title", "managed in Identity Studio"],
    ["studio_tool", "presence", "created in Identity Studio"]]);
  await run(api, { apply: true, confirm: async () => assert.fail("no changes") });
  assert.deepEqual(catalog(api), before, "sync never removes a required scope or switches a tool back on by itself");

  // The explicit flags, and their typed words.
  const relaxed = await run(api, { removeScopes: true, enable: true });
  assert.deepEqual(relaxed.servers[0].ops.map(o => [o.name, o.changes]), [["notes_list", ["scope-notes:write", "on"]]]);
  assert.deepEqual(requiredWords(relaxed.servers), ["RELAX"]);

  const pruning = await syncMcpTools({ api, databaseId: "db", issuerOrigin: ORIGIN, actor: "cli:acct", apply: false, prune: true,
    manifest: { ...MANIFEST, mcp: [{ identifier: R, tools: { notes_list: MANIFEST.mcp[0].tools.notes_list } }] } });

  assert.deepEqual(pruning.servers[0].ops.map(o => o.op + ":" + o.name), ["tool.delete:notes_export"], "only tools the import created and still owns");
  assert.deepEqual(requiredWords(pruning.servers), ["PRUNE"]);
  assert.deepEqual(requiredWords((await run(api)).servers), []);
  await run(api, { apply: true, removeScopes: true, enable: true, confirm: async () => true });
  const list = catalog(api).find(t => t.name === "notes_list");
  assert.deepEqual([list.scopes, list.enabled], ['["notes:read"]', 1]);
  assert.equal(catalog(api).find(t => t.name === "notes_write").title, "Save a note");
});

test("sync stops without writing when the operator declines", async () => {
  const api = fakeApi();
  await assert.rejects(run(api, { apply: true, confirm: async () => false }), /Cancelled/);
  await assert.rejects(run(api, { apply: true }), /Cancelled/);
  assert.deepEqual(catalog(api), []);
  assert.deepEqual(audits(api), []);
});

test("a sync whose batch fails is audited attempted then failed, changes nothing, and can be run again", async () => {
  const api = fakeApi();
  const batch = api.batchDatabase;
  api.batchDatabase = async () => { throw Error("Cloudflare D1 batch failed"); };

  await assert.rejects(run(api, { apply: true, confirm: async () => true }), /batch failed/);
  assert.deepEqual(audits(api), [{ outcome: "attempted", target: R }, { outcome: "failed", target: R }]);
  assert.deepEqual(catalog(api), []);
  // A statement that fails inside the batch rolls the whole server back.
  api.batchDatabase = (id, statements) => batch(id, [...statements.slice(0, 2), { sql: "INSERT INTO no_such_table VALUES (1)", params: [] }]);
  await assert.rejects(run(api, { apply: true, confirm: async () => true }), /no_such_table/);
  assert.deepEqual(catalog(api), [], "all or nothing");
  api.batchDatabase = batch;
  await run(api, { apply: true, confirm: async () => true });
  assert.equal(catalog(api).length, 3);
  assert.deepEqual(audits(api).map(a => a.outcome), ["attempted", "failed", "attempted", "failed", "attempted", "succeeded"]);
});

test("a manifest is refused when its server is not registered, belongs to another app, or names an unknown scope", async () => {
  const api = fakeApi();
  const withServer = server => ({ api, databaseId: "db", issuerOrigin: ORIGIN, actor: "cli:acct", apply: true, confirm: async () => true, manifest: { id: "notes", mcp: [server] } });
  await assert.rejects(syncMcpTools(withServer({ identifier: "https://other.example.com/mcp", tools: {} })), /is not registered in Nathan/);
  await assert.rejects(syncMcpTools({ ...withServer({ identifier: R, tools: {} }), manifest: { id: "billing", mcp: [{ identifier: R, tools: {} }] } }), /belongs to application notes, not billing/);
  await assert.rejects(syncMcpTools(withServer({ identifier: R, tools: { x: { scopes: ["notes:delete"] } } })), /Unknown scope notes:delete required by tool x/);
  assert.deepEqual(catalog(api), []);
  assert.deepEqual(audits(api), [], "refused before anything was attempted");
  // A server without `tools` is left alone, and says so.
  const skipped = await syncMcpTools({ ...withServer({ identifier: R }), apply: false });
  assert.deepEqual([skipped.servers, skipped.skipped], [[], [R]]);

  for (const [bad, message] of [
    [null, /expected an object/], [{ mcp: [] }, /mcp must list/], [{ mcp: [{ identifier: R, tools: {} }], grants: [] }, /grants are never part of a manifest/],
    [{ mcp: [{ identifier: R, tools: {} }], surprise: 1 }, /unsupported field surprise/], [{ id: "Bad Id", mcp: [{ identifier: R }] }, /id must be/],
    [{ mcp: [{ identifier: R, tool: {} }] }, /unsupported mcp field tool/], [{ mcp: [{ identifier: "http://notes.example.com/mcp" }] }, /identifier: Invalid audience/],
    [{ mcp: [{ identifier: ORIGIN + "/mcp", tools: {} }] }, /reserved by Nathan/], [{ mcp: [{ identifier: R }, { identifier: R }] }, /duplicate mcp server/],
    [{ mcp: [{ identifier: R, tools: { a: { provider: "nathan" } } }] }, /reserved for Nathan's own identity tools/],
    [{ mcp: [{ identifier: R, tools: { "bad name": {} } }] }, /tool name/], [{ mcp: [{ identifier: R, tools: [] }] }, /tools must map/]
  ]) assert.throws(() => validateMcpManifest(bad, ORIGIN), message, JSON.stringify(bad));
});

test("the command line: one manifest, the IdP config by flag, no unknown flags", () => {
  assert.deepEqual(parseMcpArguments(["plan", "app.manifest.json"]),
    { sub: "plan", manifest: "app.manifest.json", config: "nathan.config.json", prune: false, removeScopes: false, enable: false });
  assert.deepEqual(parseMcpArguments(["sync", "app.json", "--apply", "--prune", "--config", "idp.json", "--remove-scopes", "--enable"]),
    { sub: "sync", manifest: "app.json", config: "idp.json", prune: true, removeScopes: true, enable: true });

  for (const bad of [[], ["plan"], ["apply", "a.json"], ["plan", "a.json", "b.json"], ["sync", "a.json", "--force"], ["plan", "a.json", "--config"]])
    assert.equal(parseMcpArguments(bad), null, JSON.stringify(bad));
  const help = execFileSync(process.execPath, ["scripts/nathan.mjs", "mcp"], { encoding: "utf8" });
  assert.match(help, /nathan mcp plan <manifest\.json>/);
  assert.match(help, /nathan mcp sync <manifest\.json> --apply \[--prune\] \[--remove-scopes\] \[--enable\]/);
  assert.match(execFileSync(process.execPath, ["scripts/nathan.mjs", "help"], { encoding: "utf8" }), /mcp plan <manifest\.json>/);
});
