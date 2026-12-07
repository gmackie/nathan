/**
 * Actual Worker + SQLite D1 tests for durable MCP observation work. Authentication is an explicit
 * already-validated context fixture; the sanitized approval-read port is a controlled fixture.
 * These do not stand in for dispatcher/JWT, human passkey, or real Open Approval integration tests.
 */
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import { readFileSync } from "node:fs";
import { start, migrate } from "./runtime/helpers.mjs";
import { TASKS_EXTENSION, EVENTS_EXTENSION, TASK_EVENT_NAME, APPROVAL_EVENT_NAME, DIRECTORY_EVENT_NAME, WORK_PROTOCOL_VERSION, WORK_LIMITS } from "../src/mcp/extensions.mjs";

const negotiate = { protocolVersion: WORK_PROTOCOL_VERSION, clientCapabilities: { extensions: { [TASKS_EXTENSION]: {}, [EVENTS_EXTENSION]: {} } } };
const sources = new Map(), gates = new Map(), sourceReads = [];
let mf, db, serial = 0;
const run = (sql, ...params) => db.prepare(sql).bind(...params).run();
const first = (sql, ...params) => db.prepare(sql).bind(...params).first();
const context = (actor = "person-" + ++serial, clientId = "client-a") => ({ actor, clientId, sessionId: "session-" + actor,
  expiresAt: Math.floor(Date.now() / 1000) + 3600, scopes: ["nathan:read"] });
function source(group = "team-" + ++serial, state = "pending") {
  const requestId = "nhc_" + serial.toString(16).padStart(64, "0");
  const value = { enabled: true, required: true, available: true, observedAt: new Date().toISOString(),
    request: { id: requestId, groupId: group, revision: 1, state, actionDigest: "a".repeat(64), requesterId: "requester",
      createdAt: Math.floor(Date.now() / 1000), updatedAt: Math.floor(Date.now() / 1000), expiresAt: Math.floor(Date.now() / 1000) + 7200,
      adds: 5, removes: 0, memberCount: 10, history: [{ id: 1, type: "created", at: Math.floor(Date.now() / 1000), reason: "Private review history" }] },
    reviewUrl: "https://login.example.test/studio#/groups/" + group + "/approvals/" + requestId };
  sources.set(group, value);
  return { group, requestId, value };
}
async function invoke(who, method, params = {}, extra = {}) {
  const response = await mf.dispatchFetch("https://work.test/", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ context: who, method, params, negotiation: negotiate, ...extra }) });
  return response.json();
}
async function watch(who, item, extra = {}) {
  return invoke(who, "tools/call", { name: "nathan_approval_watch", arguments: { group: item.group, requestId: item.requestId } }, extra);
}
const get = (who, taskId, extra = {}) => invoke(who, "tasks/get", { taskId }, extra);
const cancel = (who, taskId) => invoke(who, "tasks/cancel", { taskId });
const poll = (who, cursor = null, rest = {}) => invoke(who, "events/poll", { name: TASK_EVENT_NAME, arguments: {}, cursor, ...rest });
const isError = (reply, code) => assert.equal(reply.error?.code, code, JSON.stringify(reply));
function gate(sessionId) {
  let release, arrived;
  const held = new Promise(resolve => { release = resolve; });
  const entered = new Promise(resolve => { arrived = resolve; });
  gates.set(sessionId, { held, arrived });
  return { entered, release: () => { gates.delete(sessionId); release(); } };
}

before(async () => {
  const bundled = await build({ write: false, bundle: true, format: "esm", platform: "neutral", target: "es2022",
    stdin: { resolveDir: process.cwd(), sourcefile: "mcp-work-test-worker.ts", loader: "ts", contents: `
      import { dispatchMcpWork, listObservedTasks, listObservedTasksForActor, listObservedEventsForActor, workCapabilities, workTools } from './src/auth/mcp-work.ts';
      export default { async fetch(request, env) {
        const body = await request.json();
        const configured = { ...env, NATHAN_MCP_TASKS_ENABLED: 'true', NATHAN_MCP_EVENTS_ENABLED: 'true', ...body.flags };
        // A test-only barrier between the cancellation read and its actual D1 UPDATE makes the
        // stale-read race deterministic. The statement itself still executes in real SQLite D1.
        if (body.pauseCancel) configured.DB = {
          batch: statements => env.DB.batch(statements),
          prepare(sql) {
            const statement = env.DB.prepare(sql);
            if (!sql.includes("SET status='cancelled'")) return statement;
            return { bind(...values) { const bound = statement.bind(...values); return { async run() {
              await env.FIXTURE_CANCEL_BARRIER.fetch('https://barrier.test/', { method: 'POST', body: body.context.sessionId });
              return bound.run();
            } }; } };
          }
        };
        try {
          if (body.method === 'fixture/catalog') return Response.json({ capabilities: workCapabilities(configured), tools: workTools(configured) });
          if (body.method === 'fixture/inventory') return Response.json(await listObservedTasks(configured, body.context, body.params));
          if (body.method === 'fixture/browser-inventory') return Response.json(await listObservedTasksForActor(configured, body.context.actor, body.params));
          if (body.method === 'fixture/browser-events') return Response.json(await listObservedEventsForActor(configured, body.context.actor, body.params));
          return Response.json(await dispatchMcpWork(configured, body.context, body.method, body.params, body.negotiation));
        } catch (error) { return Response.json({ error: { code: error.code ?? -32603, message: error.message, ...(error.data ? { data: error.data } : {}) } }); }
      } };` },
    plugins: [{ name: "sanitized-approval-read-fixture", setup(builder) {
      builder.onResolve({ filter: /^\.\/mcp-read-model$/ }, () => ({ path: "approval-port", namespace: "fixture" }));
      builder.onLoad({ filter: /.*/, namespace: "fixture" }, () => ({ loader: "ts", resolveDir: process.cwd(), contents: `
        import { z } from 'zod';
        export const approvalMcpInput = z.strictObject({ group: z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/), requestId: z.string().regex(/^nhc_[a-f0-9]{64}$/).optional() });
        export async function readApproval(env, context, input) {
          const response = await env.FIXTURE_SOURCE.fetch('https://source.test/read', { method: 'POST', body: JSON.stringify({ context, input }) });
          if (!response.ok) throw Error('Fixture approval read refused');
          return response.json();
        }` }));
    } }] });
  mf = await start({ script: bundled.outputFiles[0].text, d1Databases: { DB: "mcp-work" },
    serviceBindings: { FIXTURE_SOURCE: async request => {
      const { context: who, input } = await request.json();
      sourceReads.push({ actor: who.actor, clientId: who.clientId, input });
      const waiting = gates.get(who.sessionId);
      if (waiting) { waiting.arrived(); await waiting.held; }
      const value = sources.get(input.group);
      if (!value) return new Response("Unknown fixture", { status: 404 });
      return Response.json(value);
    }, FIXTURE_CANCEL_BARRIER: async request => {
      const session = await request.text(), waiting = gates.get("cancel:" + session);
      if (waiting) { waiting.arrived(); await waiting.held; }
      return new Response(null, { status: 204 });
    } } });
  db = await mf.getD1Database("DB");
  // Read the real source-feed table definitions, without provisioning unrelated auth tables.
  const rbac = readFileSync("migrations/0011_rbac.sql", "utf8");
  for (const table of ["nathan_rbac_changes", "nathan_rbac_feed_state"]) {
    const definition = rbac.match(new RegExp("CREATE TABLE IF NOT EXISTS " + table + " \\([\\s\\S]*?\\n\\);"));
    assert.ok(definition, "source migration defines " + table);
    await run(definition[0]);
  }
  await run("INSERT INTO nathan_rbac_feed_state(id,pruned_through) VALUES ('primary',0)");
  await migrate(db, "migrations/0053_mcp_work.sql");
});
after(() => mf?.dispose());

test("flags and each request's current capability control advertisement and task creation", async () => {
  const who = context(), item = source();
  const disabled = await invoke(who, "fixture/catalog", {}, { flags: { NATHAN_MCP_TASKS_ENABLED: "TRUE", NATHAN_MCP_EVENTS_ENABLED: "1" } });
  assert.deepEqual(disabled, { capabilities: { extensions: {} }, tools: [] });
  const enabled = await invoke(who, "fixture/catalog");
  assert.deepEqual(enabled.capabilities.extensions, { [TASKS_EXTENSION]: {}, [EVENTS_EXTENSION]: {} });
  assert.equal(enabled.tools[0].name, "nathan_approval_watch");
  for (const negotiation of [
    { protocolVersion: WORK_PROTOCOL_VERSION, clientCapabilities: {} },
    { protocolVersion: "2025-11-25", clientCapabilities: { extensions: { [TASKS_EXTENSION]: {} } } },
    { protocolVersion: WORK_PROTOCOL_VERSION, clientCapabilities: { extensions: { [TASKS_EXTENSION]: null } } }
  ]) {
    const reply = await watch(who, item, { negotiation });
    assert.equal(reply.resultType, "complete"); assert.equal(reply.structuredContent.observationOnly, true);
    assert.equal(reply.structuredContent.membershipVerified, false); assert.equal(reply.structuredContent.reviewUrl, item.value.reviewUrl);
  }
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_tasks WHERE actor=?", who.actor)).n, 0);
});

test("parallel watch retries persist one task and atomic creation event before returning a flat handle", async () => {
  const who = context(), item = source();
  const replies = await Promise.all(Array.from({ length: 6 }, () => watch(who, item)));
  assert.equal(new Set(replies.map(reply => reply.taskId)).size, 1);
  for (const reply of replies) {
    assert.equal(reply.resultType, "task"); assert.equal(reply.status, "working"); assert.equal(reply.ttlMs, 3_600_000);
    assert.equal(typeof reply.createdAt, "string"); assert.equal(reply.task, undefined); assert.equal(reply.inputRequests, undefined);
  }
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_tasks WHERE actor=?", who.actor)).n, 1);
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_task_events WHERE actor=?", who.actor)).n, 1);
  assert.equal((await get(who, replies[0].taskId)).status, "working");
});

test("tasks and inventory isolate person and OAuth client while allowing a renewed session", async () => {
  const who = context(), item = source(), task = await watch(who, item);
  for (const other of [context(), { ...who, clientId: "client-b" }]) {
    for (const method of ["tasks/get", "tasks/cancel", "tasks/update"]) {
      const params = { taskId: task.taskId, ...(method === "tasks/update" ? { inputResponses: {} } : {}) };
      isError(await invoke(other, method, params), -32602);
    }
    assert.deepEqual((await invoke(other, "fixture/inventory")).tasks, []);
  }
  assert.equal((await get({ ...who, sessionId: "renewed" }, task.taskId)).status, "working");
  isError(await get({ ...who, expiresAt: Math.floor(Date.now() / 1000) - 1 }, task.taskId), -32001);
  const another = await watch({ ...who, clientId: "client-b" }, item);
  assert.notEqual(another.taskId, task.taskId);
  assert.equal((await invoke(who, "fixture/inventory")).tasks.length, 1);
  assert.equal((await invoke(who, "fixture/browser-inventory")).tasks.length, 2);
});

test("only terminal observed outcomes complete; accepted native receipt never means verified membership", async () => {
  const who = context(), item = source(), task = await watch(who, item);
  for (const state of ["approved", "executing", "uncertain"]) {
    item.value.request.state = state; item.value.request.revision++;
    const reply = await get(who, task.taskId);
    assert.equal(reply.status, "working"); assert.equal(reply.result, undefined); assert.equal(reply.inputRequests, undefined);
  }
  item.value.request.state = "applied"; item.value.request.revision++;
  item.value.receipt = { id: "native-receipt", acceptedAt: Math.floor(Date.now() / 1000), membershipVerified: false };
  const result = await get(who, task.taskId);
  assert.equal(result.status, "completed"); assert.equal(result.result.resultType, "complete");
  assert.equal(result.result.structuredContent.membershipVerified, false);
  assert.equal(result.result.structuredContent.receipt.membershipVerified, false);
  assert.match(result.statusMessage, /not verified/);
  assert.equal(JSON.stringify(result).includes("Private review history"), false);
  const eventCount = (await first("SELECT count(*) AS n FROM nathan_mcp_task_events WHERE task_id=?", task.taskId)).n;
  assert.deepEqual(await get(who, task.taskId), result);
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_task_events WHERE task_id=?", task.taskId)).n, eventCount);
});

test("a cancelled task cannot be revived by an in-flight terminal observation", async () => {
  const who = context(), item = source(), task = await watch(who, item);
  item.value.request.state = "applied"; item.value.request.revision++;
  const held = gate(who.sessionId), reading = get(who, task.taskId);
  await held.entered;
  try { assert.deepEqual(await cancel(who, task.taskId), { resultType: "complete" }); }
  finally { held.release(); }
  assert.equal((await reading).status, "cancelled");
  assert.equal((await get(who, task.taskId)).status, "cancelled");
  assert.equal(item.value.request.state, "applied", "monitor cancellation never calls the approval mutation service");
  assert.deepEqual(await cancel(who, task.taskId), { resultType: "complete" });
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_task_events WHERE task_id=?", task.taskId)).n, 2);
});

test("concurrent terminal observations use CAS and append a single completion event", async () => {
  const who = context(), item = source(), task = await watch(who, item);
  item.value.request.state = "rejected"; item.value.request.revision++;
  const replies = await Promise.all(Array.from({ length: 6 }, () => get(who, task.taskId)));
  assert.ok(replies.every(reply => reply.status === "completed"));
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_task_events WHERE task_id=?", task.taskId)).n, 2);
  assert.equal((await first("SELECT revision FROM nathan_mcp_tasks WHERE id=?", task.taskId)).revision, 2);
});

test("cancellation wins over a newer nonterminal revision without overwriting committed completion", async () => {
  for (const state of ["approved", "applied"]) {
    const who = context(), item = source(), task = await watch(who, item);
    const held = gate("cancel:" + who.sessionId);
    const cancelling = invoke(who, "tasks/cancel", { taskId: task.taskId }, { pauseCancel: true });
    await held.entered;
    try {
      item.value.request.state = state; item.value.request.revision++;
      const observed = await get(who, task.taskId);
      assert.equal(observed.status, state === "approved" ? "working" : "completed");
      assert.equal((await first("SELECT revision FROM nathan_mcp_tasks WHERE id=?", task.taskId)).revision, 2);
    } finally { held.release(); }
    assert.deepEqual(await cancelling, { resultType: "complete" });
    assert.equal((await get(who, task.taskId)).status, state === "approved" ? "cancelled" : "completed");
    assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_task_events WHERE task_id=?", task.taskId)).n, state === "approved" ? 3 : 2);
    assert.equal(item.value.request.state, state, "monitoring cancellation never changes the source approval");
  }
});

test("expiry is enforced for get, update, cancellation and inventory before lazy cleanup", async () => {
  const who = context(), item = source(), task = await watch(who, item);
  const now = Date.now();
  await run("UPDATE nathan_mcp_tasks SET created_at=?,expires_at=? WHERE id=?", now - 2000, now - 1000, task.taskId);
  for (const method of ["tasks/get", "tasks/cancel", "tasks/update"])
    isError(await invoke(who, method, { taskId: task.taskId, ...(method === "tasks/update" ? { inputResponses: {} } : {}) }), -32602);
  assert.deepEqual((await invoke(who, "fixture/inventory")).tasks, []);
  const next = await watch(who, item);
  assert.equal(next.resultType, "task"); assert.notEqual(next.taskId, task.taskId);
});

test("unissued input responses are ignored and cannot impersonate a human approval", async () => {
  const who = context(), item = source(), task = await watch(who, item), beforeReads = sourceReads.length;
  assert.deepEqual(await invoke(who, "tasks/update", { taskId: task.taskId,
    inputResponses: { approve: { action: "accept", userId: "primary-owner", method: "passkey" } } }), { resultType: "complete" });
  assert.equal(sourceReads.length, beforeReads);
  assert.equal((await get(who, task.taskId)).status, "working"); assert.equal(item.value.request.state, "pending");
  isError(await invoke(who, "tasks/update", { taskId: task.taskId, inputResponses: [] }), -32602);
  isError(await invoke(who, "tasks/update", { taskId: task.taskId, inputResponses: { blob: "x".repeat(20_000) } }), -32602);
});

test("current methods require opt-in per request; unsupported legacy and delivery methods stay absent", async () => {
  const who = context(), item = source(), task = await watch(who, item);
  for (const method of ["tasks/get", "tasks/update", "tasks/cancel", "events/list", "events/poll"]) {
    const reply = await invoke(who, method, { taskId: task.taskId }, { negotiation: { protocolVersion: WORK_PROTOCOL_VERSION, clientCapabilities: {} } });
    isError(reply, -32021); assert.ok(reply.error.data.requiredCapabilities.extensions);
    isError(await invoke(who, method, {}, { negotiation: { protocolVersion: "2025-11-25", clientCapabilities: negotiate.clientCapabilities } }), -32601);
  }
  for (const method of ["tasks/list", "tasks/result", "events/stream", "events/subscribe", "subscriptions/listen"])
    assert.equal(await invoke(who, method), null);
  const catalog = await invoke(who, "events/list");
  assert.deepEqual(catalog.events.map(event => event.name), [TASK_EVENT_NAME, APPROVAL_EVENT_NAME, DIRECTORY_EVENT_NAME]);
  assert.ok(catalog.events.every(event => JSON.stringify(event.delivery) === '["poll"]'));
  isError(await get(who, task.taskId, { flags: { NATHAN_MCP_TASKS_ENABLED: "false" } }), -32601);
});

test("active task capacity is enforced atomically under concurrent creation", async () => {
  const who = context(), items = Array.from({ length: WORK_LIMITS.activePerClient + 3 }, () => source());
  const replies = await Promise.all(items.map(item => watch(who, item)));
  assert.equal(replies.filter(reply => reply.resultType === "task").length, WORK_LIMITS.activePerClient);
  assert.equal(replies.filter(reply => reply.error?.code === -32000).length, 3);
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_tasks WHERE actor=?", who.actor)).n, WORK_LIMITS.activePerClient);
});

test("poll starts now, delivers bounded ordered pages, and replays the same cursor without loss", async () => {
  const who = context(), old = await watch(who, source());
  const initial = await poll(who);
  assert.deepEqual(initial.events, []); assert.equal(initial.truncated, false);
  const absent = await invoke(who, "events/poll", { name: TASK_EVENT_NAME, arguments: {} });
  assert.deepEqual(absent.events, []); assert.equal(typeof absent.cursor, "string");
  const task = await watch(who, source()); await cancel(who, task.taskId);
  const firstPage = await poll(who, initial.cursor, { maxEvents: 1 });
  assert.equal(firstPage.events.length, 1); assert.equal(firstPage.hasMore, true);
  assert.equal(firstPage.events[0].data.taskId, task.taskId); assert.notEqual(firstPage.events[0].data.taskId, old.taskId);
  const replay = await poll(who, initial.cursor, { maxEvents: 1 });
  assert.deepEqual(replay.events, firstPage.events); assert.equal(replay.cursor, firstPage.cursor);
  const secondPage = await poll(who, firstPage.cursor, { maxEvents: 1 });
  assert.equal(secondPage.events.length, 1); assert.equal(secondPage.events[0].data.status, "cancelled");
  assert.equal(secondPage.hasMore, false); assert.equal(secondPage.truncated, false);
  assert.ok(Number(secondPage.events[0].eventId.split("_").at(-1)) > Number(firstPage.events[0].eventId.split("_").at(-1)));
  assert.deepEqual((await poll(who, secondPage.cursor)).events, []);
});

test("signed event cursors bind person, OAuth client, event name and normalized filter", async () => {
  const who = context(), task = await watch(who, source()), initial = await poll(who);
  for (const other of [context(), { ...who, clientId: "client-b" }]) isError(await poll(other, initial.cursor), -32602);
  isError(await poll(who, initial.cursor, { arguments: { taskId: task.taskId } }), -32602);
  isError(await poll(who, initial.cursor, { name: "unregistered.event" }), -32602);
  const [payload, signature] = initial.cursor.split(".");
  isError(await poll(who, payload + "." + (signature[0] === "A" ? "B" : "A") + signature.slice(1)), -32602);
  isError(await poll({ ...who, expiresAt: 1 }, initial.cursor), -32001);
  const filtered = await poll(who, null, { arguments: { taskId: task.taskId } });
  await watch(who, source()); await cancel(who, task.taskId);
  const result = await poll(who, filtered.cursor, { arguments: { taskId: task.taskId } });
  assert.equal(result.events.length, 1); assert.equal(result.events[0].data.taskId, task.taskId);
});

test("retention and maxAge report gaps and preserve recent events even when timestamps interleave", async () => {
  const who = context(), initial = await poll(who), old = await watch(who, source());
  await run("UPDATE nathan_mcp_task_events SET created_at=? WHERE task_id=?", Date.now() - WORK_LIMITS.eventRetentionMs - 60_000, old.taskId);
  const recent = await watch(who, source());
  const retained = await poll(who, initial.cursor);
  assert.equal(retained.truncated, true); assert.deepEqual(retained.events.map(event => event.data.taskId), [recent.taskId]);
  const start = await poll(who), fresh = await watch(who, source()), backdated = await watch(who, source());
  await run("UPDATE nathan_mcp_task_events SET created_at=? WHERE task_id=?", Date.now() - 600_000, backdated.taskId);
  const ageLimited = await poll(who, start.cursor, { maxAgeMs: 60_000 });
  assert.equal(ageLimited.truncated, true); assert.deepEqual(ageLimited.events.map(event => event.data.taskId), [fresh.taskId]);
  assert.equal(ageLimited.hasMore, false);
});

test("event retention count is bounded and advances a durable gap watermark", async () => {
  const who = context(), initial = await poll(who);
  await run("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<?) " +
    "INSERT INTO nathan_mcp_task_events(actor,client_id,task_id,group_id,request_id,revision,status,approval_state,created_at) " +
    "SELECT ?,?,'fixture-task','team','fixture-request',x,'working','pending',? FROM n", WORK_LIMITS.retainedEvents + 2, who.actor, who.clientId, Date.now());
  const reply = await poll(who, initial.cursor, { maxEvents: 1 });
  assert.equal(reply.truncated, true); assert.equal(reply.hasMore, true); assert.equal(reply.events.length, 1);
  assert.ok((await first("SELECT count(*) AS n FROM nathan_mcp_task_events")).n <= WORK_LIMITS.retainedEvents);
  assert.ok((await first("SELECT pruned_through FROM nathan_mcp_event_retention")).pruned_through > 0);
});

test("approval events use real source history without a task and keep native acceptance separate", async () => {
  const who = context(), item = source(), args = { group: item.group, requestId: item.requestId };
  const initial = await poll(who, null, { name: APPROVAL_EVENT_NAME, arguments: args });
  assert.deepEqual(initial.events, []);
  item.value.request.history.push({ id: 2, type: "approved", at: Math.floor(Date.now() / 1000), actorId: "primary", reason: "Private reason" });
  item.value.request.state = "approved"; item.value.request.revision++;
  const decision = await poll(who, initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: args });
  assert.equal(decision.events.length, 1); assert.equal(decision.events[0].data.kind, "approved");
  assert.equal(decision.events[0].data.source, "open_approval"); assert.equal(decision.events[0].data.membershipVerified, false);
  assert.equal(JSON.stringify(decision).includes("Private reason"), false);
  assert.equal(JSON.stringify(decision).includes("actorId"), false);
  item.value.available = false;
  item.value.receipt = { id: "native-proof", acceptedAt: Math.floor(Date.now() / 1000), membershipVerified: false };
  const receipt = await poll(who, decision.cursor, { name: APPROVAL_EVENT_NAME, arguments: args });
  assert.deepEqual(receipt.events.map(event => [event.data.kind, event.data.source]), [["native_receipt_accepted", "nathan"]]);
  assert.equal(receipt.events[0].data.membershipVerified, false);
  assert.deepEqual((await poll(who, receipt.cursor, { name: APPROVAL_EVENT_NAME, arguments: args })).events, []);
  assert.equal((await first("SELECT count(*) AS n FROM nathan_mcp_tasks WHERE actor=?", who.actor)).n, 0);
});

test("approval cursor pins caller, client, group and request; gaps and closure are explicit", async () => {
  const who = context(), item = source(), args = { group: item.group, requestId: item.requestId };
  const initial = await poll(who, null, { name: APPROVAL_EVENT_NAME, arguments: args });
  isError(await poll(context(), initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: args }), -32602);
  isError(await poll({ ...who, clientId: "another" }, initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: args }), -32602);
  isError(await poll(who, initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: { ...args, requestId: "nhc_" + "f".repeat(64) } }), -32602);
  isError(await poll(who, initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: { ...args, group: "other-group" } }), -32602);
  item.value.request.history = [{ id: 4, type: "stale", at: Math.floor(Date.now() / 1000) }];
  item.value.closure = { closedAt: Math.floor(Date.now() / 1000), reason: "Private closure reason" };
  const history = await poll(who, initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: args, maxEvents: 1 });
  assert.equal(history.truncated, true); assert.equal(history.hasMore, true); assert.equal(history.events[0].data.historyId, 4);
  const closure = await poll(who, history.cursor, { name: APPROVAL_EVENT_NAME, arguments: args });
  assert.equal(closure.events[0].data.kind, "source_request_closed"); assert.equal(closure.hasMore, false);
  assert.equal(JSON.stringify(closure).includes("Private closure reason"), false);
});

test("approval polling refuses uncertain initial anchors and skips old events with an explicit gap", async () => {
  const who = context(), item = source(), args = { group: item.group, requestId: item.requestId };
  item.value.available = false;
  isError(await poll(who, null, { name: APPROVAL_EVENT_NAME, arguments: args }), -32000);
  item.value.available = true;
  const initial = await poll(who, null, { name: APPROVAL_EVENT_NAME, arguments: args });
  item.value.request.history.push({ id: 2, type: "approved", at: Math.floor(Date.now() / 1000) - 600 },
    { id: 3, type: "execution_claimed", at: Math.floor(Date.now() / 1000) });
  const result = await poll(who, initial.cursor, { name: APPROVAL_EVENT_NAME, arguments: args, maxAgeMs: 60_000 });
  assert.equal(result.truncated, true); assert.deepEqual(result.events.map(event => event.data.historyId), [3]);
  item.value.request.actionDigest = "b".repeat(64);
  isError(await poll(who, result.cursor, { name: APPROVAL_EVENT_NAME, arguments: args }), -32603);
});

test("directory events are scoped ordered source rows with no raw detail or personal attribute values", async () => {
  const who = context(), args = { principalType: "user", principalId: who.actor };
  const initial = await poll(who, null, { name: DIRECTORY_EVENT_NAME, arguments: args });
  const add = (kind, id) => run("INSERT INTO nathan_rbac_changes(kind,app_id,principal_type,principal_id,detail,actor) VALUES (?,'app','user',?,?,?)",
    kind, id, JSON.stringify({ profileValue: "Private profile value", group: "team" }), "fixture");
  await add("member.added", who.actor); await add("member.removed", "unrelated"); await add("user.banned", who.actor);
  const firstPage = await poll(who, initial.cursor, { name: DIRECTORY_EVENT_NAME, arguments: args, maxEvents: 1 });
  assert.equal(firstPage.events.length, 1); assert.equal(firstPage.events[0].data.kind, "member.added"); assert.equal(firstPage.hasMore, true);
  assert.equal(JSON.stringify(firstPage).includes("Private profile value"), false);
  const second = await poll(who, firstPage.cursor, { name: DIRECTORY_EVENT_NAME, arguments: args });
  assert.deepEqual(second.events.map(event => event.data.kind), ["user.banned"]); assert.equal(second.hasMore, false);
  isError(await poll(who, initial.cursor, { name: DIRECTORY_EVENT_NAME, arguments: {} }), -32602);
  isError(await poll({ ...who, clientId: "another" }, initial.cursor, { name: DIRECTORY_EVENT_NAME, arguments: args }), -32602);
  isError(await poll(who, initial.cursor, { name: DIRECTORY_EVENT_NAME, arguments: { principalType: "user" } }), -32602);
});

test("directory feed's actual pruning watermark reports a replay gap and advances quiet cursors", async () => {
  const who = context(), initial = await poll(who, null, { name: DIRECTORY_EVENT_NAME });
  await run("INSERT INTO nathan_rbac_changes(kind,principal_type,principal_id,actor) VALUES ('user.banned','user',?,'fixture')", who.actor);
  const head = (await first("SELECT MAX(seq) AS seq FROM nathan_rbac_changes")).seq;
  await db.batch([db.prepare("UPDATE nathan_rbac_feed_state SET pruned_through=? WHERE id='primary'").bind(head),
    db.prepare("DELETE FROM nathan_rbac_changes WHERE seq<=?").bind(head)]);
  const gap = await poll(who, initial.cursor, { name: DIRECTORY_EVENT_NAME });
  assert.equal(gap.truncated, true); assert.deepEqual(gap.events, []);
  assert.equal((await poll(who, gap.cursor, { name: DIRECTORY_EVENT_NAME })).truncated, false);
});

test("browser event snapshots never fabricate an OAuth context or expose another person's records", async () => {
  const who = context(), firstTask = await watch(who, source());
  const secondTask = await watch({ ...who, clientId: "client-b" }, source());
  const outsider = context(); await watch(outsider, source());
  const snapshot = await invoke(who, "fixture/browser-events", { limit: 100 });
  assert.deepEqual(new Set(snapshot.events.map(event => event.data.taskId)), new Set([firstTask.taskId, secondTask.taskId]));
  const filtered = await invoke(who, "fixture/browser-events", { clientId: "client-b" });
  assert.deepEqual(filtered.events.map(event => event.data.taskId), [secondTask.taskId]);
  assert.deepEqual((await invoke(who, "fixture/browser-events", { clientId: "unknown-client" })).events, []);
});
