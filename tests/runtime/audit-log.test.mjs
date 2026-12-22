/**
 * Plan Phase 4 in workerd: the audit-log search, export and record activity over the Studio API,
 * on workerd's D1 with migration 0057 applied.
 *
 * - cursor paging returns every row once while other requests insert rows at the same time;
 * - an export is bounded, says what it left out and writes its own audit row;
 * - GET /audit and the legacy /studio/api/audit still return the same newest 75 rows.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { authWorker, randomKey, enrollAdmin, insertSession, studioPost } from "./helpers.mjs";

const HOST = "login.example.test", ORIGIN = "https://" + HOST;
const SECRET = randomKey() + randomKey();
let mf, db, admin;
const worker = { fetch: (url, init) => mf.dispatchFetch(url, init) };
const get = (path, cookie = admin.cookie) => mf.dispatchFetch(ORIGIN + "/studio/api/v1" + path, { headers: { Cookie: cookie } });

const data = async response => {
  assert.equal(response.status, 200, await response.clone().text());

  return (await response.json()).data;
};

const all = async (statement, ...params) => (await db.prepare(statement).bind(...params).all()).results;
let n = 0;

/** Inserts audit rows in one D1 batch; `at` omitted uses the database clock, as the Worker's own rows do. */
const insert = (count, { actor = "seed", action = "seeded", target = "t", at } = {}) => db.batch(Array.from({ length: count }, () => {
  const id = "row-" + String(++n).padStart(5, "0");

  return at === undefined
    ? db.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,'succeeded')").bind(id, actor, action, target + "-" + n)
    : db.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome,created_at) VALUES (?,?,?,?,'succeeded',?)").bind(id, actor, action, target + "-" + n, at);
}));

before(async () => {
  mf = await authWorker(HOST, { BETTER_AUTH_SECRET: SECRET });
  db = await mf.getD1Database("DB");
  admin = await enrollAdmin(db, SECRET);
});

after(() => mf?.dispose());

test("migration 0057 created the audit indexes in workerd D1", async () => {
  const indexes = (await all("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='nathan_security_audit' AND name LIKE 'nathan_%' ORDER BY name")).map(r => r.name);
  assert.deepEqual(indexes, ["nathan_security_audit_action_idx", "nathan_security_audit_actor_idx", "nathan_security_audit_created_idx",
    "nathan_security_audit_outcome_idx", "nathan_security_audit_target_idx"]);
  const plan = (await all("EXPLAIN QUERY PLAN SELECT id FROM nathan_security_audit WHERE actor=? AND created_at<=? ORDER BY created_at DESC, rowid DESC LIMIT 5", "x", 1)).map(r => r.detail).join("\n");
  assert.match(plan, /USING INDEX nathan_security_audit_actor_idx/, plan);
  assert.doesNotMatch(plan, /TEMP B-TREE/, plan);
});

test("cursor paging is a snapshot while rows are inserted concurrently", async () => {
  // Rows from before the first page, most of them within the same seconds; half are dated ahead of the clock.
  await insert(90, { actor: "paged", at: 1_900_000_000 });
  await insert(90, { actor: "paged" });
  const order = sql => all(sql + " ORDER BY created_at DESC, rowid DESC");
  const original = (await order("SELECT id FROM nathan_security_audit")).map(r => r.id);
  assert.ok(original.length >= 180);

  let page = await data(await get("/audit/search?limit=25"));
  const seen = page.events.map(e => e.id);
  let pages = 1;

  while (page.nextCursor && pages < 100) {
    // Every later page is read while writers insert: with the database clock (which sorts among the
    // rows still to come), dated ahead, dated back, and a Studio write that audits itself.
    [page] = await Promise.all([
      get("/audit/search?limit=25&cursor=" + page.nextCursor).then(data),
      insert(7, { actor: "writer" }),
      insert(3, { actor: "writer", at: 1_950_000_000 + pages }),
      insert(3, { actor: "writer", at: 1_000 + pages }),
      studioPost(worker, ORIGIN, "/studio/api/v1/audit/export", { format: "json", limit: 1 }, admin.cookie).then(r => r.arrayBuffer())
    ]);
    assert.ok(page.events.length <= 25);
    seen.push(...page.events.map(e => e.id));
    assert.equal(page.hasMore, page.nextCursor !== null);
    pages++;
  }

  assert.ok(pages >= 8, "several pages: " + pages);
  assert.deepEqual(seen, original, "exactly the rows that existed at the first page, once each and in order");
  assert.ok((await all("SELECT id FROM nathan_security_audit WHERE actor='writer'")).length >= 13 * (pages - 1), "the writers did insert");
  const fresh = await data(await get("/audit/search?actor=writer&limit=5"));
  assert.equal(fresh.events.length, 5, "a new search sees them");

  // A filtered search pages the same way.
  const mine = (await order("SELECT id FROM nathan_security_audit WHERE actor='paged'")).map(r => r.id), filtered = [];
  let cursor = null;

  do {
    const [next] = await Promise.all([get("/audit/search?actor=paged&limit=40" + (cursor ? "&cursor=" + cursor : "")).then(data),
      cursor ? insert(5, { actor: "paged", at: 1_950_000_000 }) : null, cursor ? insert(5, { actor: "paged", at: 5 }) : null]);

    filtered.push(...next.events.map(e => e.id)); cursor = next.nextCursor;
  } while (cursor);

  assert.deepEqual(filtered, mine);
});

test("an export is bounded, reports what it left out and writes its own audit row", async () => {
  await insert(60, { actor: "exported", action: "export_me", target: "=cmd" });
  const post = body => studioPost(worker, ORIGIN, "/studio/api/v1/audit/export", body, admin.cookie);
  const exportsBefore = (await all("SELECT id FROM nathan_security_audit WHERE action='audit_export'")).length;

  const over = await post({ format: "csv", limit: 5001 });
  assert.equal(over.status, 400, "more than 5000 rows is refused");
  assert.equal((await over.json()).error.code, "validation_failed");
  const refusedRow = (await all("SELECT actor, action, target, outcome FROM nathan_security_audit ORDER BY rowid DESC LIMIT 1"))[0];
  assert.deepEqual({ ...refusedRow }, { actor: "admin-1", action: "audit.export", target: "studio_api_v1", outcome: "refused_schema" });

  const first = await data(await post({ format: "csv", actor: "exported", limit: 25 }));
  assert.deepEqual([first.format, first.count, first.limit, first.truncated, first.contentType], ["csv", 25, 25, true, "text/csv; charset=utf-8"]);
  const lines = first.content.trimEnd().split("\r\n");
  assert.equal(lines.length, 26, "a header and 25 rows");
  assert.equal(lines[0], "time,actor,action,target,outcome,id");
  assert.match(lines[1], /^"\d{4}-\d{2}-\d{2}T[\d:.]+Z","exported","export_me","'=cmd-\d+","succeeded","row-\d+"$/, "a formula in a target is defused");
  const rest = await data(await post({ format: "json", actor: "exported", limit: 5000, cursor: first.nextCursor }));
  assert.deepEqual([rest.count, rest.truncated, rest.nextCursor], [35, false, null], "the cursor continues where the bounded export stopped");

  const everything = await data(await post({ format: "json", limit: 5000 }));
  assert.ok(everything.count <= 5000);
  const rows = JSON.parse(everything.content);
  const written = (await all("SELECT actor, target, outcome FROM nathan_security_audit WHERE action='audit_export' ORDER BY rowid")).slice(exportsBefore);
  assert.deepEqual(written.map(r => ({ ...r })), [
    { actor: "admin-1", target: "format=csv rows=25 truncated=1 filters=actor", outcome: "succeeded" },
    { actor: "admin-1", target: "format=json rows=35 truncated=0 filters=actor", outcome: "succeeded" },
    { actor: "admin-1", target: "format=json rows=" + rows.length + " truncated=0 filters=none", outcome: "succeeded" }]);
  assert.equal(rows.filter(r => r.action === "audit_export" && r.target === written[2].target).length, 0, "an export does not contain its own row");
  assert.equal(rows.filter(r => r.action === "audit_export").length >= 2, true, "earlier exports are in the log like any other event");

  // The export is a write: a GET, another origin or a non-administrator gets nothing.
  assert.equal((await get("/audit/export")).status, 405);

  const cross = await mf.dispatchFetch(ORIGIN + "/studio/api/v1/audit/export", { method: "POST", body: JSON.stringify({ format: "csv" }),
    headers: { Cookie: admin.cookie, Origin: "https://evil.example", "Content-Type": "application/json" } });

  assert.equal((await cross.json()).error.code, "cross_origin");
  const now = new Date().toISOString();
  await db.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt","role") VALUES (\'u-member\',\'M\',\'member@example.test\',1,?,?,\'user\')').bind(now, now).run();
  const member = await insertSession(db, SECRET, "u-member");

  for (const path of ["/audit/search", "/audit/facets", "/audit/record?id=admin-1"]) assert.equal((await get(path, member.cookie)).status, 403, path);
  assert.equal((await studioPost(worker, ORIGIN, "/studio/api/v1/audit/export", { format: "csv" }, member.cookie)).status, 403);
});

test("facets and a record's activity over the API; GET /audit is unchanged", async () => {
  const facets = await data(await get("/audit/facets"));
  assert.ok(facets.actions.includes("audit_export") && facets.actions.includes("export_me"));
  assert.ok(facets.outcomes.includes("succeeded") && facets.outcomes.includes("refused_schema"));
  const me = facets.actors.find(a => a.actor === "admin-1");
  assert.equal(me.email, "admin@example.test");
  assert.ok(facets.newest >= facets.oldest);

  const activity = await data(await get("/audit/record?id=admin-1&kind=user&limit=10"));
  assert.ok(activity.events.length > 0);
  assert.ok(activity.events.every(e => e.actor === "admin-1" || e.target === "admin-1" || e.target.startsWith("admin-1:")));
  assert.ok(activity.events.some(e => e.relation === "actor" && e.actorEmail === "admin@example.test"));

  const legacy = await (await mf.dispatchFetch(ORIGIN + "/studio/api/audit", { headers: { Cookie: admin.cookie } })).json();
  const v1 = await data(await get("/audit"));
  assert.equal(v1.events.length, 75);
  assert.deepEqual(Object.keys(v1.events[0]), ["id", "actor", "action", "target", "outcome", "created_at"]);
  assert.deepEqual(v1.events.map(e => e.created_at), legacy.events.map(e => e.created_at));
  const refused = await get("/audit/search?from=yesterday");
  assert.equal(refused.status, 400);
  assert.equal((await refused.json()).error.code, "validation_failed");
});
