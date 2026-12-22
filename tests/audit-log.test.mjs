/**
 * Plan Phase 4: the audit-log search, facets, export and "activity for this record" reads
 * (src/auth/audit-log.ts) against every migration on node:sqlite, and through the Studio API router.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { searchAudit, auditFacets, exportAudit, recordActivity, prefixEnd, csvCell, AuditQueryError, AUDIT_PAGE, AUDIT_EXPORT } =
  await import("../src/auth/audit-log.ts");

const { handleStudioApiV1, STUDIO_API_V1 } = await import("../src/auth/studio-api/index.ts");
const { recentAudit } = await import("../src/auth/admin-service.ts");

const ISSUER = "https://login.example.test";

function setup() {
  const db = migratedDatabase();
  // Two migrations write a row of their own (0011, 0017); the tests start from an empty log.
  db.exec("DELETE FROM nathan_security_audit");
  const seen = [];
  const inner = d1(db);

  // Records every statement that runs, so a test can ask SQLite for its query plan.
  const wrap = statement => ({
    ...statement,
    bind: (...values) => wrap(statement.bind(...values)),
    first: () => {
      seen.push(statement);

      return statement.first();
    },
    all: () => {
      seen.push(statement);

      return statement.all();
    },
    run: () => {
      seen.push(statement);

      return statement.run();
    }
  });

  const env = { NATHAN_ISSUER: ISSUER, DB: { prepare: sql => wrap(inner.prepare(sql)), batch: list => {
    seen.push(...list);

    return inner.batch(list);
  } } };

  let n = 0;

  const add = (actor, action, target, outcome = "succeeded", at = 1_700_000_000) => {
    const id = "evt-" + String(++n).padStart(5, "0");
    db.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome,created_at) VALUES (?,?,?,?,?,?)").run(id, actor, action, target, outcome, at);

    return id;
  };

  const plan = statement => db.prepare("EXPLAIN QUERY PLAN " + statement.sql).all(...statement.params).map(row => row.detail).join("\n");

  return { db, env, add, seen, plan, rows: () => db.prepare("SELECT * FROM nathan_security_audit ORDER BY rowid").all().map(r => ({ ...r })) };
}

const ids = result => result.events.map(e => e.id);

test("search filters by actor, action, target prefix, outcome and time range, newest first", async () => {
  const t = setup();
  const a = t.add("u-admin", "admin_grant", "u-bob", "succeeded", 100);
  const b = t.add("u-admin", "admin_grant", "u-carol", "failed", 200);
  const c = t.add("scim:acme", "scim_user_deprovision", "acme:u-bob", "succeeded", 300);
  const d = t.add("u-admin", "client_status", "client-1", "succeeded", 300);
  const e = t.add("u-other", "admin_revoke", "u-bob", "succeeded", 400);

  assert.deepEqual(ids(await searchAudit(t.env, {})), [e, d, c, b, a], "newest first; the later row first within one second");
  assert.deepEqual(ids(await searchAudit(t.env, { actor: "u-admin" })), [d, b, a]);
  assert.deepEqual(ids(await searchAudit(t.env, { action: "admin_grant" })), [b, a]);
  assert.deepEqual(ids(await searchAudit(t.env, { outcome: "failed" })), [b]);
  assert.deepEqual(ids(await searchAudit(t.env, { target: "u-" })), [e, b, a], "a prefix");
  assert.deepEqual(ids(await searchAudit(t.env, { target: "u-bob" })), [e, a]);
  assert.deepEqual(ids(await searchAudit(t.env, { target: "U-" })), [], "case-sensitive");
  assert.deepEqual(ids(await searchAudit(t.env, { actor: "u-admin", action: "admin_grant", outcome: "succeeded" })), [a], "filters combine");
  assert.deepEqual(ids(await searchAudit(t.env, { from: "200", to: "300" })), [d, c, b], "both ends inclusive");
  assert.deepEqual(ids(await searchAudit(t.env, { from: "1970-01-01T00:05:00Z" })), [e, d, c], "ISO 8601");
  assert.deepEqual(ids(await searchAudit(t.env, { to: "150" })), [a]);
  const page = await searchAudit(t.env, {});
  assert.deepEqual(Object.keys(page.events[0]).sort(), ["action", "actor", "actorEmail", "created_at", "id", "outcome", "target"]);
  assert.equal(page.limit, AUDIT_PAGE.default); assert.equal(page.hasMore, false); assert.equal(page.nextCursor, null);
});

test("the actor's email is the current email of a Nathan user, and null for anything else", async () => {
  const t = setup();
  t.db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'u-admin\',\'A\',\'admin@example.test\',1,0,0)').run();
  t.add("u-admin", "x", "t"); t.add("scim:acme", "x", "t"); t.add("u-deleted", "x", "t");
  const byActor = Object.fromEntries((await searchAudit(t.env, {})).events.map(e => [e.actor, e.actorEmail]));
  assert.deepEqual(byActor, { "u-admin": "admin@example.test", "scim:acme": null, "u-deleted": null });
});

test("a target prefix is matched literally: wildcards, the last code points and astral characters", async () => {
  const t = setup();
  const percent = t.add("a", "x", "100%_done"), plain = t.add("a", "x", "100 percent");
  const max = t.add("a", "x", "z\u{10FFFF}tail"), high = t.add("a", "x", "z퟿q"), emoji = t.add("a", "x", "grp\u{1F600}:1");
  assert.deepEqual(ids(await searchAudit(t.env, { target: "100%" })), [percent]);
  assert.deepEqual(ids(await searchAudit(t.env, { target: "100" })), [plain, percent]);
  assert.deepEqual(ids(await searchAudit(t.env, { target: "z\u{10FFFF}" })), [max], "a prefix ending in the last code point");
  assert.deepEqual(ids(await searchAudit(t.env, { target: "z" })), [high, max]);
  assert.deepEqual(ids(await searchAudit(t.env, { target: "z퟿" })), [high], "the code point before the surrogate block");
  assert.deepEqual(ids(await searchAudit(t.env, { target: "grp\u{1F600}" })), [emoji]);
  assert.equal(prefixEnd("ab"), "ac");
  assert.equal(prefixEnd("a\u{10FFFF}"), "b");
  assert.equal(prefixEnd("\u{10FFFF}"), null);
  assert.equal(prefixEnd("a퟿"), "a");
});

test("invalid filters, limits and cursors are refused without repeating the value", async () => {
  const t = setup();

  const refused = async input => {
    const error = await searchAudit(t.env, input).then(() => null, e => e);
    assert.ok(error instanceof AuditQueryError, JSON.stringify(input));
    assert.doesNotMatch(error.message, /evil/);
  };

  await refused({ actor: "evil\u0000" });
  await refused({ target: "evil\uD800" });
  await refused({ action: "evil".repeat(40) });
  await refused({ from: "evil" });
  await refused({ to: "12/08/2026" });
  await refused({ from: "300", to: "200" });
  await refused({ limit: "0" });
  await refused({ limit: String(AUDIT_PAGE.max + 1) });
  await refused({ cursor: "evil" });
  await refused({ cursor: "1.2" });
  await refused({ cursor: "1.2.3.4" });
  assert.equal((await searchAudit(t.env, { limit: String(AUDIT_PAGE.max) })).limit, AUDIT_PAGE.max);
});

test("cursor paging is a snapshot: every row once, in order, and no row inserted between or during pages", async () => {
  const t = setup();
  const original = [];

  // Many rows share a second, so the row sequence has to break the tie.
  for (let i = 0; i < 130; i++) original.push(t.add(i % 3 ? "u-admin" : "u-other", "act", "target-" + i, "succeeded", 1000 + Math.floor(i / 20)));
  const seen = [];
  let result = await searchAudit(t.env, { limit: "17" }), pages = 1, inserted = 0;
  seen.push(...ids(result));

  while (result.nextCursor) {
    const reading = searchAudit(t.env, { limit: "17", cursor: result.nextCursor });
    // A writer runs while the page is being read (the D1 stand-in yields at every await) ...
    t.add("u-writer", "act", "during-" + inserted++, "succeeded", 1000 + 6);
    result = await reading;
    // ... and between pages: at the newest second, later, and earlier (a clock that stepped back).
    t.add("u-writer", "act", "between-" + inserted++, "succeeded", 1000 + 6);
    t.add("u-writer", "act", "later-" + inserted++, "succeeded", 5000 + pages);
    t.add("u-writer", "act", "earlier-" + inserted++, "succeeded", 1000 + (pages % 6));
    t.add("u-writer", "act", "oldest-" + inserted++, "succeeded", 1);
    seen.push(...ids(result));
    assert.equal(result.hasMore, result.nextCursor !== null);
    pages++;
  }

  assert.ok(pages >= 8 && inserted >= 35);
  assert.deepEqual(seen, [...original].reverse(), "exactly the rows that existed at the first page, once each, newest first");
  // A new search sees the rows written meanwhile.
  assert.equal((await searchAudit(t.env, { actor: "u-writer", limit: "200" })).events.length, inserted);
});

test("a filtered search pages the same way", async () => {
  const t = setup();

  for (let i = 0; i < 60; i++) t.add(i % 2 ? "u-admin" : "u-other", "act", "t" + i, "succeeded", 2000 + (i % 4));
  const order = t.db.prepare("SELECT id FROM nathan_security_audit WHERE actor='u-admin' ORDER BY created_at DESC, rowid DESC").all().map(r => r.id);
  const seen = [];
  let cursor;

  do {
    const result = await searchAudit(t.env, { actor: "u-admin", limit: "7", ...(cursor && { cursor }) });
    t.add("u-admin", "act", "new", "succeeded", 2003); t.add("u-admin", "act", "old", "succeeded", 1999);
    seen.push(...ids(result)); cursor = result.nextCursor;
  } while (cursor);

  assert.deepEqual(seen, order);
});

test("facets list every action and outcome, the most active recent actors, and the time span", async () => {
  const t = setup();
  assert.deepEqual(await auditFacets(t.env), { actions: [], outcomes: [], actors: [], truncated: { actions: false, outcomes: false }, oldest: null, newest: null });
  t.db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'u-admin\',\'A\',\'admin@example.test\',1,0,0)').run();

  for (let i = 0; i < 5; i++) t.add("u-admin", "admin_grant", "x", "succeeded", 100 + i);
  t.add("scim:acme", "scim_user_deprovision", "acme:u", "succeeded", 50);
  t.add("u-admin", "client_status", "c", "failed", 900);
  t.add("system:logout-queue", "backchannel_logout_failed", "c:u", "failed", 20);
  const facets = await auditFacets(t.env);
  assert.deepEqual(facets.actions, ["admin_grant", "backchannel_logout_failed", "client_status", "scim_user_deprovision"]);
  assert.deepEqual(facets.outcomes, ["failed", "succeeded"]);
  assert.deepEqual(facets.actors, [{ actor: "u-admin", email: "admin@example.test", events: 6 }, { actor: "scim:acme", email: null, events: 1 },
    { actor: "system:logout-queue", email: null, events: 1 }]);
  assert.deepEqual([facets.oldest, facets.newest], [20, 900]);
});

test("an export is bounded, flags what it left out, continues from its cursor and is itself audited", async () => {
  const t = setup();

  for (let i = 0; i < 30; i++) t.add("u-admin", "act", "target-" + i, i % 2 ? "succeeded" : "failed", 100 + i);
  const before = t.rows().length;

  const first = await exportAudit(t.env, { format: "json", limit: 12 }, "u-admin");
  assert.equal(first.count, 12); assert.equal(first.truncated, true); assert.equal(first.limit, 12);
  assert.equal(first.contentType, "application/json");
  assert.match(first.filename, /^nathan-audit-\d{4}-\d{2}-\d{2}T\d{6}Z\.json$/);
  const rows = JSON.parse(first.content);
  assert.deepEqual(Object.keys(rows[0]), ["time", "actor", "action", "target", "outcome", "id"]);
  assert.equal(rows[0].target, "target-29"); assert.equal(rows[0].time, new Date(129_000).toISOString());
  const rest = await exportAudit(t.env, { format: "json", limit: 100, cursor: first.nextCursor }, "u-admin");
  assert.equal(rest.count, 18); assert.equal(rest.truncated, false); assert.equal(rest.nextCursor, null);
  assert.equal(JSON.parse(rest.content).at(-1).target, "target-0");
  assert.equal(JSON.parse(rest.content).some(row => row.action === "audit_export"), false, "an export never contains its own audit rows");

  const audited = t.rows().slice(before);
  assert.deepEqual(audited.map(r => [r.actor, r.action, r.target, r.outcome]), [
    ["u-admin", "audit_export", "format=json rows=12 truncated=1 filters=none", "succeeded"],
    ["u-admin", "audit_export", "format=json rows=18 truncated=0 filters=none", "succeeded"]]);

  const filtered = await exportAudit(t.env, { format: "csv", actor: "u-admin", outcome: "failed", target: "target-1", from: 100 }, "u-admin");
  assert.equal(filtered.limit, AUDIT_EXPORT.default);
  assert.equal(filtered.contentType, "text/csv; charset=utf-8");
  const lines = filtered.content.trimEnd().split("\r\n");
  assert.equal(lines[0], "time,actor,action,target,outcome,id");
  assert.equal(lines.length, 1 + 5, "target-10, 12, 14, 16, 18");
  assert.match(lines[1], /^"1970-01-01T00:01:58\.000Z","u-admin","act","target-18","failed","evt-000\d\d"$/);
  // The audit row names the filters that were set, never their values.
  assert.equal(t.rows().at(-1).target, "format=csv rows=5 truncated=0 filters=actor+target+outcome+from");

  for (const bad of [{ format: "xml" }, { format: "csv", limit: AUDIT_EXPORT.max + 1 }, { format: "csv", limit: 0 }, { format: "json", actor: "a\u0001" }]) {
    const count = t.rows().length;
    await assert.rejects(exportAudit(t.env, bad, "u-admin"), AuditQueryError);
    assert.deepEqual(t.rows().slice(count).map(r => [r.action, r.target, r.outcome]), [["audit_export", "-", "rejected"]]);
  }

  assert.equal((await exportAudit(t.env, { format: "json", limit: AUDIT_EXPORT.max }, "u-admin")).limit, AUDIT_EXPORT.max);
});

test("an export returns nothing when its audit row cannot be written", async () => {
  const t = setup();
  t.add("u-admin", "act", "t");
  const prepare = t.env.DB.prepare;
  t.env.DB.prepare = sql => {
    if (/^INSERT INTO nathan_security_audit/.test(sql)) throw Error("D1 unavailable");

    return prepare(sql);
  };

  await assert.rejects(exportAudit(t.env, { format: "json" }, "u-admin"), /D1 unavailable/);
});

test("CSV cells are always quoted and a formula is defused", () => {
  assert.equal(csvCell('a "quoted", value'), '"a ""quoted"", value"');
  assert.equal(csvCell("line\nbreak"), '"line\nbreak"');

  for (const formula of ["=HYPERLINK(\"https://evil.example\")", "+1", "-1", "@SUM(A1)", "\tx", "\rx"])
    assert.ok(csvCell(formula).startsWith("\"'"), formula);
  assert.equal(csvCell("user=1"), '"user=1"');
  assert.equal(csvCell(null), '""');
});

test("a record's activity: its own rows, rows that start with its id, and for a person what they did and their directory link", async () => {
  const t = setup();
  t.db.exec("INSERT INTO nathan_scim_connections(id,domain,created_by) VALUES ('acme','acme.example','t')");
  t.db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (\'u-bob\',\'B\',\'bob@acme.example\',1,0,0)').run();
  t.db.prepare("INSERT INTO nathan_scim_users(connection_id,scim_id,external_id,user_name,active,user_id,link_state) VALUES ('acme','s1','e1','bob',1,'u-bob','linked')").run();
  const grant = t.add("u-admin", "admin_grant", "u-bob", "succeeded", 10);
  const session = t.add("u-admin", "account_session_end", "u-bob:sess-1", "succeeded", 20);
  const spaced = t.add("u-admin", "mcp_grant_revoke", "u-bob client=c1", "succeeded", 30);
  const scim = t.add("scim:acme", "scim_user_deprovision", "acme:u-bob", "succeeded", 40);
  const linked = t.add("scim:acme", "scim_user_link", "acme:u-bob:email", "succeeded", 5);
  const did = t.add("u-bob", "people_profile_set", "u-bob", "succeeded", 50);
  const acted = t.add("u-bob", "mcp_consent", "client=c1 resource=r", "succeeded", 60);
  t.add("u-admin", "admin_grant", "u-bobby", "succeeded", 70);       // another id that starts the same
  t.add("u-admin", "x", "acme:u-bobby", "succeeded", 80);
  t.add("u-admin", "x", "prefix u-bob", "succeeded", 90);

  const person = await recordActivity(t.env, { id: "u-bob", kind: "user" });
  assert.deepEqual(ids(person), [acted, did, scim, spaced, session, grant, linked]);
  assert.deepEqual(person.events.map(e => e.relation), ["actor", "both", "target", "target", "target", "target", "target"]);
  assert.equal(person.events[0].actorEmail, "bob@acme.example");

  assert.deepEqual(ids(await recordActivity(t.env, { id: "u-bob" })), [did, spaced, session, grant], "kind record: targets only");
  const connection = await recordActivity(t.env, { id: "acme", kind: "connection" });
  assert.equal(connection.events.length, 3, "its targets and what the connection did");
  assert.deepEqual(new Set(connection.events.map(e => e.relation)), new Set(["both", "target"]));

  const paged = [];
  let cursor;

  do {
    const result = await recordActivity(t.env, { id: "u-bob", kind: "user", limit: "3", ...(cursor && { cursor }) });
    paged.push(...ids(result)); cursor = result.nextCursor;
  } while (cursor);

  assert.deepEqual(paged, ids(person));
  await assert.rejects(recordActivity(t.env, { id: "" }), AuditQueryError);
  await assert.rejects(recordActivity(t.env, { id: "u", kind: "nope" }), AuditQueryError);
});

test("migration 0057: every filter and a record's activity read an index, and filtered pages need no sort", async () => {
  const t = setup();
  const indexes = t.db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='nathan_security_audit' AND name LIKE 'nathan_%' ORDER BY name").all().map(r => r.name);
  assert.deepEqual(indexes, ["nathan_security_audit_action_idx", "nathan_security_audit_actor_idx", "nathan_security_audit_created_idx",
    "nathan_security_audit_outcome_idx", "nathan_security_audit_target_idx"]);

  for (let i = 0; i < 400; i++) t.add("u-" + (i % 7), "act-" + (i % 5), "target-" + i, i % 9 ? "succeeded" : "failed", 1000 + i);

  const planOf = async run => {
    t.seen.length = 0; await run();

    return t.plan(t.seen.find(s => /FROM nathan_security_audit/.test(s.sql) && /ORDER BY created_at DESC, rowid DESC LIMIT/.test(s.sql)));
  };

  for (const [filter, index] of [[{ actor: "u-1" }, "actor"], [{ action: "act-1" }, "action"], [{ outcome: "failed" }, "outcome"], [{ target: "target-1" }, "target"]]) {
    const plan = await planOf(() => searchAudit(t.env, { ...filter, cursor: "1200.300.400" }));
    assert.match(plan, new RegExp("USING INDEX nathan_security_audit_" + index + "_idx"), JSON.stringify(filter) + "\n" + plan);
    assert.doesNotMatch(plan, /SCAN nathan_security_audit(?! USING)/, plan);

    if (index !== "target") assert.doesNotMatch(plan, /TEMP B-TREE/, "an exact filter pages straight off its index\n" + plan);
  }

  const record = await planOf(() => recordActivity(t.env, { id: "u-1", kind: "user" }));
  assert.match(record, /nathan_security_audit_target_idx/, record);
  assert.match(record, /nathan_security_audit_actor_idx/, record);
  assert.doesNotMatch(record, /SCAN nathan_security_audit(?! USING)/, record);

  t.seen.length = 0;
  await auditFacets(t.env);

  for (const statement of t.seen.filter(s => /WITH RECURSIVE/.test(s.sql)))
    assert.match(t.plan(statement), /USING COVERING INDEX nathan_security_audit_(action|outcome)_idx/, t.plan(statement));
});

// ---- Through the Studio API router ----------------------------------------------------------------

const ADMIN = { id: "u-admin", email: "admin@example.test", emailVerified: true, role: "admin", name: "Admin" };

function studio() {
  const t = setup();
  const run = (sql, ...params) => t.db.prepare(sql).run(...params);
  run('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (?,?,?,1,0,0,?)', ADMIN.id, ADMIN.name, ADMIN.email, ADMIN.role);
  run('INSERT INTO "session"(id, token, userId, expiresAt, createdAt, updatedAt) VALUES (\'s-admin\',\'s-admin\',?,unixepoch()+3600,unixepoch(),unixepoch())', ADMIN.id);
  run("INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,admin_user_id,state) VALUES ('primary','cf-1',?,?,'complete')", ADMIN.email, ADMIN.id);
  run('INSERT INTO "passkey"("id","publicKey","userId","credentialID","counter","deviceType","backedUp") VALUES (\'pk1\',\'k\',?,\'cred\',0,\'singleDevice\',0)', ADMIN.id);
  run('INSERT INTO "twoFactor"("id","secret","backupCodes","userId","verified") VALUES (\'tf1\',\'s\',\'[]\',?,1)', ADMIN.id);
  run("INSERT INTO nathan_admin_assurance(session_id,user_id,method) VALUES ('s-admin',?,'passkey')", ADMIN.id);
  Object.assign(t.env, { NATHAN_ADMIN_EMAILS: ADMIN.email, NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_SECURITY_PROFILE: "business", NATHAN_ADMIN_STEPUP_REQUIRED: "true" });
  const auth = { api: { getSession: async ({ headers }) => headers.get("Cookie") === "admin" ? { user: ADMIN, session: { id: "s-admin" } } : null } };

  const call = async (path, { method = "GET", body } = {}) => {
    const headers = new Headers({ Cookie: "admin" });

    if (method !== "GET") { headers.set("Origin", ISSUER); headers.set("Content-Type", "application/json"); }

    const response = await handleStudioApiV1(new Request(ISSUER + STUDIO_API_V1 + path, { method, headers, body: method === "GET" ? undefined : JSON.stringify(body) }), t.env, auth);

    return { status: response.status, json: await response.json() };
  };

  return { ...t, call };
}

test("GET /audit is unchanged: the newest 75 rows with the legacy fields", async () => {
  const t = studio();

  for (let i = 0; i < 90; i++) t.add("u-admin", "act", "t" + i, "succeeded", 100 + i);
  const response = await t.call("/audit");
  assert.equal(response.status, 200);
  assert.equal(response.json.data.events.length, 75);
  assert.deepEqual(Object.keys(response.json.data.events[0]), ["id", "actor", "action", "target", "outcome", "created_at"]);
  assert.deepEqual(response.json.data.events, await recentAudit(t.env));
  assert.equal(response.json.data.events[0].target, "t89");
});

test("record activity can look up the full address of a registered MCP server", async () => {
  const t = studio();
  const address = "https://mcp.example.test/".padEnd(508, "a") + "/mcp";
  t.add("u-admin", "mcp_tool_update", address + ":one", "succeeded", 100);
  t.add("u-admin", "mcp_tool_update", address + "-other:one", "succeeded", 101);
  const read = id => t.call("/audit/record?" + new URLSearchParams({ id }));
  const response = await read(address);
  assert.equal(response.status, 200);
  assert.deepEqual(response.json.data.events.map(event => event.target), [address + ":one"]);
  assert.equal((await read(address + "a")).status, 400);
});

test("the search, facets, record and export routes answer in the envelope and refuse bad input with 400", async () => {
  const t = studio();

  for (let i = 0; i < 9; i++) t.add("u-admin", "act", "u-bob:" + i, "succeeded", 100 + i);
  const search = await t.call("/audit/search?actor=u-admin&limit=4");
  assert.equal(search.status, 200);
  assert.equal(search.json.data.events.length, 4); assert.equal(search.json.data.hasMore, true);
  const next = await t.call("/audit/search?actor=u-admin&limit=4&cursor=" + search.json.data.nextCursor);
  assert.equal(next.json.data.events[0].target, "u-bob:4");
  assert.equal((await t.call("/audit/facets")).json.data.actions[0], "act");
  assert.equal((await t.call("/audit/record?id=u-bob&kind=user")).json.data.events.length, 9);

  for (const bad of ["/audit/search?limit=201", "/audit/search?cursor=nope", "/audit/search?from=nope", "/audit/record", "/audit/record?id=x&kind=nope"]) {
    const response = await t.call(bad);
    assert.equal(response.status, 400, bad); assert.equal(response.json.error.code, "validation_failed", bad);
  }

  const before = t.rows().length;
  const exported = await t.call("/audit/export", { method: "POST", body: { format: "csv", limit: 5 } });
  assert.equal(exported.status, 200);
  assert.equal(exported.json.data.count, 5); assert.equal(exported.json.data.truncated, true);
  assert.deepEqual(t.rows().slice(before).map(r => [r.actor, r.action, r.outcome]), [["u-admin", "audit_export", "succeeded"]]);
  const refused = await t.call("/audit/export", { method: "POST", body: { format: "csv", limit: 5001 } });
  assert.equal(refused.status, 400);
  assert.deepEqual(t.rows().at(-1).outcome, "refused_schema", "the router audits a write it refused");
  assert.equal((await t.call("/audit/export")).status, 405, "an export is never a GET");
});
