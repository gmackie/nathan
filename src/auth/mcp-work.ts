/**
 * Durable, observation-only MCP work. The caller must authenticate every request with
 * authenticatedMcpContext; tool arguments, task handles and event cursors never establish identity.
 * Tasks schema: ext-tasks/schema/2026-07-28/schema.ts (flat current extension, not SDK v1 Tasks).
 * Events schema: ext-events/specification/beta/events/events.mdx, poll delivery only.
 */
import { z } from "zod";
import type { AuthEnv } from "./env";
import type { McpContext } from "./mcp-context";
import { approvalMcpInput, readApproval, type ApprovalReadModel } from "./mcp-read-model";
import { TASKS_EXTENSION, EVENTS_EXTENSION, TASK_EVENT_NAME, APPROVAL_EVENT_NAME, DIRECTORY_EVENT_NAME, WORK_LIMITS, WORK_EVENT_TYPES,
  WORK_PROTOCOL_VERSION, negotiatedWorkExtension, workCapabilities, workTools } from "../mcp/extensions.mjs";
import { CHANGE_RETENTION_SECONDS } from "../shared/rbac-store.mjs";
export { workCapabilities, workTools };

export type McpWorkNegotiation = {
  protocolVersion: string;
  clientCapabilities?: { extensions?: Record<string, unknown> };
};
export class McpWorkError extends Error {
  constructor(message: string, readonly code = -32602, readonly data?: Record<string, unknown>) { super(message); }
}

type TaskStatus = "working" | "completed" | "failed" | "cancelled";
type TaskRow = {
  id: string; actor: string; client_id: string; group_id: string; request_id: string; action_digest: string;
  status: TaskStatus; revision: number; created_at: number; updated_at: number; expires_at: number;
  approval_state: string | null; approval_revision: number | null; status_message: string; review_url: string;
  observation_json: string; result_json: string | null; error_json: string | null;
};
type EventRow = {
  seq: number; task_id: string; group_id: string; request_id: string; revision: number;
  status: TaskStatus; approval_state: string | null; created_at: number;
};
const taskId = z.string().regex(/^mcp_task_[a-f0-9]{32}$/);
const taskParams = z.strictObject({ taskId });
const updateParams = z.strictObject({ taskId, inputResponses: z.record(z.string().min(1).max(128), z.unknown()) });
const eventArguments = z.strictObject({ taskId: taskId.optional() });
const pollParams = z.strictObject({ name: z.enum([TASK_EVENT_NAME, APPROVAL_EVENT_NAME, DIRECTORY_EVENT_NAME]), arguments: z.unknown().default({}),
  cursor: z.string().min(1).max(1024).nullable().optional(),
  maxAgeMs: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
  maxEvents: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).optional() });
const inventoryParams = z.strictObject({ offset: z.number().int().min(0).max(100000).default(0),
  limit: z.number().int().min(1).max(WORK_LIMITS.inventoryPage).default(24) });
const approvalEventArguments = approvalMcpInput.required();
const principalId = z.string().min(1).max(256).regex(/^[^\x00-\x1f\x7f]+$/);
const directoryEventArguments = z.strictObject({ principalType: z.enum(["user", "group"]).optional(), principalId: principalId.optional() })
  .refine(args => Boolean(args.principalType) === Boolean(args.principalId));
const terminalApproval = new Set(["applied", "rejected", "cancelled", "expired", "stale"]);
const encoder = new TextEncoder();

function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new McpWorkError("Invalid parameters for MCP work");
  return parsed.data;
}
function skippedHistory(row: unknown): boolean {
  if (row === null || typeof row !== "object" || Array.isArray(row) || !("skipped" in row) ||
      (row.skipped !== 0 && row.skipped !== 1)) throw new McpWorkError("Invalid event history result", -32603);
  return row.skipped === 1;
}
function json(value: unknown): string {
  const encoded = JSON.stringify(value);
  if (encoder.encode(encoded).byteLength > WORK_LIMITS.resultBytes) throw new McpWorkError("MCP work data exceeds the bounded result size");
  return encoded;
}
function assertContext(context: McpContext) {
  if (!context || !context.actor || !context.clientId || !context.sessionId ||
      !Number.isSafeInteger(context.expiresAt) || context.expiresAt <= Math.floor(Date.now() / 1000) ||
      !context.scopes?.some(scope => scope === "nathan:read" || scope === "nathan:admin")) {
    throw new McpWorkError("Current MCP authorization is required", -32001);
  }
}
function requireExtension(env: AuthEnv, negotiation: McpWorkNegotiation, identifier: string) {
  const enabled = identifier === TASKS_EXTENSION ? env.NATHAN_MCP_TASKS_ENABLED : env.NATHAN_MCP_EVENTS_ENABLED;
  if (enabled !== "true" || negotiation.protocolVersion !== WORK_PROTOCOL_VERSION) throw new McpWorkError("Method not available", -32601);
  if (!negotiatedWorkExtension(negotiation, identifier)) throw new McpWorkError("Missing required client capability", -32021,
    { requiredCapabilities: { extensions: { [identifier]: {} } } });
}
function withoutMeta(params: unknown): unknown {
  if (!params || typeof params !== "object" || Array.isArray(params)) return params;
  const { _meta, ...rest } = params as Record<string, unknown>;
  return rest;
}
function randomHex() { return [...crypto.getRandomValues(new Uint8Array(16))].map(byte => byte.toString(16).padStart(2, "0")).join(""); }
function iso(time: number) { return new Date(time).toISOString(); }
function taskShape(row: TaskRow, resultType: "complete" | "task" = "complete"): Record<string, unknown> {
  return { resultType, taskId: row.id, status: row.status, statusMessage: row.status_message,
    createdAt: iso(row.created_at), lastUpdatedAt: iso(row.updated_at), ttlMs: row.expires_at - row.created_at,
    ...(row.status === "working" ? { pollIntervalMs: WORK_LIMITS.pollIntervalMs } : {}),
    ...(resultType === "complete" && row.status === "completed" ? { result: JSON.parse(row.result_json!) } : {}),
    ...(resultType === "complete" && row.status === "failed" ? { error: JSON.parse(row.error_json!) } : {}) };
}

/** Keep only facts necessary to observe a pinned request. No people, permits, proof or free-text history. */
function observation(source: ApprovalReadModel, group: string, requestId?: string) {
  const request = source.request;
  return { observationOnly: true, membershipVerified: false, groupId: group,
    requestId: request?.id ?? requestId ?? null, state: request?.state ?? null,
    revision: request?.revision ?? null, actionDigest: request?.actionDigest ?? null,
    available: source.available, reviewUrl: source.reviewUrl,
    ...(source.receipt ? { receipt: { id: source.receipt.id, acceptedAt: source.receipt.acceptedAt, membershipVerified: false } } : {}),
    ...(source.closure ? { closure: { closedAt: source.closure.closedAt } } : {}) };
}
function toolResult(source: ApprovalReadModel, group: string, requestId?: string) {
  const structuredContent = observation(source, group, requestId);
  return { resultType: "complete", content: [{ type: "text", text: JSON.stringify({ ...structuredContent,
    message: "Observation only. Review in Nathan. A native receipt does not verify effective membership or access." }) }], structuredContent };
}
function message(source: ApprovalReadModel): string {
  if (source.closure) return "The recorded approval request was closed. Monitoring is complete.";
  if (!source.available) return "Approval status is unavailable. Monitoring can be retried; no change was authorized.";
  if (source.request?.state === "applied") return "Native authorization was accepted and evaluation queued. Membership and access are not verified.";
  if (source.request?.state === "uncertain") return "Execution outcome is uncertain. Monitoring continues; no retry or change is authorized by this task.";
  return source.request ? "Observed approval state: " + source.request.state + ". This task only monitors the request." : "No current approval record is available.";
}

/** Lazy physical cleanup; logical expiry is always enforced even before deletion. */
async function prune(env: AuthEnv, now: number) {
  const cutoff = now - WORK_LIMITS.eventRetentionMs;
  const predicate = "created_at<? OR seq<COALESCE((SELECT seq FROM nathan_mcp_task_events ORDER BY seq DESC LIMIT 1 OFFSET ?),0)";
  await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_mcp_tasks WHERE id IN (SELECT id FROM nathan_mcp_tasks WHERE expires_at<=? LIMIT 256)").bind(now),
    env.DB.prepare("UPDATE nathan_mcp_event_retention SET pruned_through=MAX(pruned_through,COALESCE((SELECT MAX(seq) FROM nathan_mcp_task_events WHERE " + predicate + "),0)) WHERE id=1")
      .bind(cutoff, WORK_LIMITS.retainedEvents - 1),
    env.DB.prepare("DELETE FROM nathan_mcp_task_events WHERE " + predicate).bind(cutoff, WORK_LIMITS.retainedEvents - 1)
  ]);
}
async function ownTask(env: AuthEnv, context: McpContext, id: string): Promise<TaskRow> {
  const row = await env.DB.prepare("SELECT * FROM nathan_mcp_tasks WHERE id=? AND actor=? AND client_id=? AND expires_at>?")
    .bind(id, context.actor, context.clientId, Date.now()).first<TaskRow>();
  if (!row) throw new McpWorkError("Task is unavailable or expired");
  return row;
}

async function watch(env: AuthEnv, context: McpContext, input: unknown, negotiation: McpWorkNegotiation) {
  const args = parse(approvalMcpInput, input);
  const source = await readApproval(env, context, args);
  if (!negotiatedWorkExtension(negotiation, TASKS_EXTENSION) || !source.request || !source.available ||
      source.closure || terminalApproval.has(source.request.state)) return toolResult(source, args.group, args.requestId);
  const now = Date.now(), request = source.request, id = "mcp_task_" + randomHex();
  const saved = json(observation(source, args.group, request.id));
  await prune(env, now);
  // Global lazy cleanup is bounded. Remove this expired unique watch even if that sweep filled up.
  await env.DB.prepare("DELETE FROM nathan_mcp_tasks WHERE actor=? AND client_id=? AND group_id=? AND request_id=? AND expires_at<=?")
    .bind(context.actor, context.clientId, args.group, request.id, now).run();
  // Capacity checks and uniqueness are in the INSERT, so simultaneous requests cannot oversubscribe.
  await env.DB.prepare("INSERT INTO nathan_mcp_tasks(id,actor,client_id,group_id,request_id,action_digest,status,created_at,updated_at,expires_at," +
    "approval_state,approval_revision,status_message,review_url,observation_json) SELECT ?,?,?,?,?,?,'working',?,?,?,?,?,?,?,? " +
    "WHERE (SELECT count(*) FROM nathan_mcp_tasks WHERE actor=? AND client_id=? AND status='working' AND expires_at>?)<? " +
    "AND (SELECT count(*) FROM nathan_mcp_tasks WHERE actor=? AND client_id=? AND expires_at>?)<? " +
    "AND (SELECT count(*) FROM nathan_mcp_tasks WHERE expires_at>?)<? ON CONFLICT DO NOTHING")
    .bind(id, context.actor, context.clientId, args.group, request.id, request.actionDigest,
      now, now, now + WORK_LIMITS.taskTtlMs, request.state, request.revision, message(source), source.reviewUrl, saved,
      context.actor, context.clientId, now, WORK_LIMITS.activePerClient,
      context.actor, context.clientId, now, WORK_LIMITS.retainedPerClient, now, WORK_LIMITS.retainedGlobal).run();
  const row = await env.DB.prepare("SELECT * FROM nathan_mcp_tasks WHERE actor=? AND client_id=? AND group_id=? AND request_id=? AND action_digest=? AND status='working' AND expires_at>?")
    .bind(context.actor, context.clientId, args.group, request.id, request.actionDigest, now).first<TaskRow>();
  if (!row) throw new McpWorkError("Observation task capacity reached; read the approval directly or retry after tasks expire", -32000);
  return taskShape(row, "task");
}

async function refresh(env: AuthEnv, context: McpContext, row: TaskRow): Promise<TaskRow> {
  if (row.status !== "working") return row;
  const source = await readApproval(env, context, { group: row.group_id, requestId: row.request_id });
  if (source.request && (source.request.id !== row.request_id || source.request.groupId !== row.group_id || source.request.actionDigest !== row.action_digest)) {
    throw new McpWorkError("The observed approval no longer matches this task", -32603);
  }
  if (source.request && row.approval_revision !== null && source.request.revision < row.approval_revision) return ownTask(env, context, row.id);
  const snapshot = json(observation(source, row.group_id, row.request_id));
  const complete = Boolean(source.closure || (source.request && terminalApproval.has(source.request.state)));
  const status = complete ? "completed" : "working", statusMessage = message(source);
  if (snapshot !== row.observation_json || status !== row.status || statusMessage !== row.status_message) {
    const result = complete ? json(toolResult(source, row.group_id, row.request_id)) : null;
    // Only the exact working revision may advance. A concurrent cancellation or completion wins.
    await env.DB.prepare("UPDATE nathan_mcp_tasks SET status=?,revision=revision+1,updated_at=?,approval_state=?,approval_revision=?," +
      "status_message=?,observation_json=?,result_json=? WHERE id=? AND actor=? AND client_id=? AND revision=? AND status='working' AND expires_at>?")
      .bind(status, Date.now(), source.request?.state ?? row.approval_state, source.request?.revision ?? row.approval_revision,
        statusMessage, snapshot, result, row.id, context.actor, context.clientId, row.revision, Date.now()).run();
  }
  return ownTask(env, context, row.id);
}

function bytesToBase64(bytes: Uint8Array) { return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, ""); }
function base64ToBytes(text: string) {
  if (!/^[A-Za-z0-9_-]+$/.test(text)) throw new McpWorkError("Invalid event cursor");
  try { return Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), char => char.charCodeAt(0)); }
  catch { throw new McpWorkError("Invalid event cursor"); }
}
async function cursorKey(env: AuthEnv) {
  let row = await env.DB.prepare("SELECT secret FROM nathan_mcp_work_keys WHERE id='event-cursor-v1'").first<{ secret: string }>();
  if (!row) {
    await env.DB.prepare("INSERT OR IGNORE INTO nathan_mcp_work_keys(id,secret) VALUES ('event-cursor-v1',?)").bind(randomHex() + randomHex()).run();
    row = await env.DB.prepare("SELECT secret FROM nathan_mcp_work_keys WHERE id='event-cursor-v1'").first<{ secret: string }>();
  }
  if (!row) throw new McpWorkError("Event cursor service is unavailable", -32603);
  return crypto.subtle.importKey("raw", encoder.encode(row.secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function cursorBinding(context: McpContext, name: string, args: Record<string, string | undefined>) {
  return bytesToBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(JSON.stringify([
    context.actor, context.clientId, name, Object.keys(args).sort().map(key => [key, args[key]])
  ])))));
}
async function signCursor(key: CryptoKey, binding: string, position: unknown) {
  const payload = encoder.encode(JSON.stringify([1, binding, position]));
  return bytesToBase64(payload) + "." + bytesToBase64(new Uint8Array(await crypto.subtle.sign("HMAC", key, payload)));
}
async function readCursor(key: CryptoKey, binding: string, cursor: string) {
  const parts = cursor.split(".");
  if (parts.length !== 2) throw new McpWorkError("Invalid event cursor");
  const payload = base64ToBytes(parts[0]), signature = base64ToBytes(parts[1]);
  if (!await crypto.subtle.verify("HMAC", key, signature, payload)) throw new McpWorkError("Invalid event cursor");
  let value: unknown;
  try { value = JSON.parse(new TextDecoder().decode(payload)); } catch { throw new McpWorkError("Invalid event cursor"); }
  if (!Array.isArray(value) || value.length !== 3 || value[0] !== 1 || value[1] !== binding)
    throw new McpWorkError("Event cursor does not belong to this request");
  return value[2] as unknown;
}

function sequenceCursor(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new McpWorkError("Invalid event cursor position");
  return value;
}

async function pollEvents(env: AuthEnv, context: McpContext, input: unknown) {
  const params = parse(pollParams, input);
  if (params.name === APPROVAL_EVENT_NAME) return pollApprovalEvents(env, context, params);
  if (params.name === DIRECTORY_EVENT_NAME) return pollDirectoryEvents(env, context, params);
  const args = { ...params, arguments: parse(eventArguments, params.arguments) }, now = Date.now();
  await prune(env, now);
  const [key, binding] = await Promise.all([cursorKey(env), cursorBinding(context, args.name, args.arguments)]);
  const headSql = "SELECT MAX(pruned_through,COALESCE((SELECT seq FROM sqlite_sequence WHERE name='nathan_mcp_task_events'),0)) AS head,pruned_through FROM nathan_mcp_event_retention WHERE id=1";
  const response = async (events: EventRow[], sequence: number, truncated: boolean, hasMore: boolean) => ({
    resultType: "complete", events: events.map(event => ({ eventId: "nathan_mcp_" + event.seq, name: TASK_EVENT_NAME,
      timestamp: iso(event.created_at), data: { taskId: event.task_id, groupId: event.group_id, requestId: event.request_id,
        revision: event.revision, status: event.status, approvalState: event.approval_state } })),
    cursor: await signCursor(key, binding, sequence), truncated, hasMore, nextPollMs: WORK_LIMITS.pollIntervalMs
  });
  // Omission is equivalent to null in the current Events specification.
  if (args.cursor == null) {
    const head = await env.DB.prepare(headSql).first<{ head: number }>();
    return response([], head?.head ?? 0, false, false);
  }
  const sequence = sequenceCursor(await readCursor(key, binding, args.cursor));
  const filter = args.arguments.taskId ? " AND task_id=?" : "";
  const owner: unknown[] = [context.actor, context.clientId, ...(args.arguments.taskId ? [args.arguments.taskId] : [])];
  const limit = Math.min(args.maxEvents ?? 50, WORK_LIMITS.eventPage);
  const ageFloor = args.maxAgeMs === undefined ? 0 : now - args.maxAgeMs;
  // Watermark, skipped-history check and delivery page share one D1 snapshot. Concurrent pruning
  // cannot silently remove events between the gap check and the page read.
  const batch = await env.DB.batch([
    env.DB.prepare(headSql),
    env.DB.prepare("SELECT EXISTS(SELECT 1 FROM nathan_mcp_task_events WHERE actor=? AND client_id=?" + filter + " AND seq>? AND created_at<?) AS skipped")
      .bind(...owner, sequence, ageFloor),
    env.DB.prepare("SELECT seq,task_id,group_id,request_id,revision,status,approval_state,created_at FROM nathan_mcp_task_events WHERE actor=? AND client_id=?" + filter + " AND seq>? AND created_at>=? ORDER BY seq LIMIT ?")
      .bind(...owner, sequence, ageFloor, limit + 1)
  ]);
  const headRow = batch[0].results[0] as { head: number; pruned_through: number };
  const head = headRow.head;
  if (sequence > head) throw new McpWorkError("Invalid event cursor position");
  const truncated = sequence < headRow.pruned_through || skippedHistory(batch[1].results[0]);
  const rows = batch[2].results as EventRow[];
  const hasMore = rows.length > limit, events = rows.slice(0, limit);
  return response(events, hasMore ? events.at(-1)!.seq : head, truncated, hasMore);
}

type PollParams = z.infer<typeof pollParams>;
type WireEvent = { eventId: string; name: string; timestamp: string; data: Record<string, unknown> };
const approvalPosition = z.strictObject({ history: z.number().int().min(0), receipt: z.string().max(256).nullable(),
  closure: z.number().int().min(0).nullable(), digest: z.string().regex(/^[a-f0-9]{64}$/).nullable() });

/** Poll the source-owned history directly. A task is not required and no synthetic approval is made. */
async function pollApprovalEvents(env: AuthEnv, context: McpContext, params: PollParams) {
  const args = parse(approvalEventArguments, params.arguments);
  const [key, binding] = await Promise.all([cursorKey(env), cursorBinding(context, APPROVAL_EVENT_NAME, args)]);
  const before = params.cursor == null ? null : parse(approvalPosition, await readCursor(key, binding, params.cursor));
  // This read independently checks current group visibility and the requested record every time.
  const source = await readApproval(env, context, args);
  if (source.request && (source.request.id !== args.requestId || source.request.groupId !== args.group))
    throw new McpWorkError("Approval event source does not match the requested record", -32603);
  if (!before && !source.available) throw new McpWorkError("Approval source is unavailable; retry before starting an event cursor", -32000);
  if (before?.digest && source.request && before.digest !== source.request.actionDigest)
    throw new McpWorkError("Approval event source identity changed", -32603);
  const history = [...(source.request?.history ?? [])].sort((a, b) => a.id - b.id);
  if (history.length > 2048 || history.some((event, index) => !Number.isSafeInteger(event.id) || event.id <= 0 ||
      !Number.isSafeInteger(event.at) || event.at < 0 || (index > 0 && event.id === history[index - 1].id)))
    throw new McpWorkError("Approval history exceeds the supported source bounds", -32603);
  const head = history.at(-1)?.id ?? 0;
  if (before && source.request && head < before.history)
    throw new McpWorkError("Approval history is temporarily behind this cursor; retry without replacing it", -32000);
  const position = before ? { ...before, digest: source.request?.actionDigest ?? before.digest } : {
    history: head, receipt: source.receipt?.id ?? null, closure: source.closure?.closedAt ?? null,
    digest: source.request?.actionDigest ?? null
  };
  const response = async (events: WireEvent[], truncated: boolean, hasMore: boolean) => ({ resultType: "complete", events,
    cursor: await signCursor(key, binding, position), truncated, hasMore, nextPollMs: WORK_LIMITS.pollIntervalMs });
  if (!before) return response([], false, false);
  const candidates: { event: WireEvent; at: number; consume(): void }[] = [];
  const base = { groupId: args.group, requestId: args.requestId, membershipVerified: false, reviewUrl: source.reviewUrl };
  let expected = before.history + 1, truncated = false;
  for (const event of history.filter(event => event.id > before.history)) {
    if (event.id !== expected) truncated = true;
    expected = event.id + 1;
    candidates.push({ at: event.at * 1000, event: { eventId: args.requestId + ":history:" + event.id, name: APPROVAL_EVENT_NAME,
      timestamp: iso(event.at * 1000), data: { ...base, source: "open_approval", kind: event.type, historyId: event.id } },
      consume() { position.history = event.id; } });
  }
  // Native acceptance and closure are independent durable facts, not inferred remote transitions.
  if (source.receipt && source.receipt.id !== before.receipt) {
    if (before.receipt) throw new McpWorkError("Native receipt identity changed", -32603);
    const receipt = source.receipt;
    candidates.push({ at: receipt.acceptedAt * 1000, event: { eventId: args.requestId + ":receipt:" + receipt.id, name: APPROVAL_EVENT_NAME,
      timestamp: iso(receipt.acceptedAt * 1000), data: { ...base, source: "nathan", kind: "native_receipt_accepted", receiptId: receipt.id } },
      consume() { position.receipt = receipt.id; } });
  }
  if (source.closure && source.closure.closedAt !== before.closure) {
    if (before.closure !== null) throw new McpWorkError("Native closure identity changed", -32603);
    const closure = source.closure;
    candidates.push({ at: closure.closedAt * 1000, event: { eventId: args.requestId + ":closure:" + closure.closedAt, name: APPROVAL_EVENT_NAME,
      timestamp: iso(closure.closedAt * 1000), data: { ...base, source: "nathan", kind: "source_request_closed" } },
      consume() { position.closure = closure.closedAt; } });
  }
  const limit = Math.min(params.maxEvents ?? 50, WORK_LIMITS.eventPage), events: WireEvent[] = [];
  const ageFloor = params.maxAgeMs === undefined ? 0 : Date.now() - params.maxAgeMs;
  let hasMore = false;
  for (const candidate of candidates) {
    if (candidate.at < ageFloor) { candidate.consume(); truncated = true; continue; }
    if (events.length === limit) { hasMore = true; break; }
    events.push(candidate.event); candidate.consume();
  }
  return response(events, truncated, hasMore);
}

/** Same ordered source and pruning watermark as directoryChanges; allowlisted event projection. */
async function pollDirectoryEvents(env: AuthEnv, context: McpContext, params: PollParams) {
  const args = parse(directoryEventArguments, params.arguments);
  const [key, binding] = await Promise.all([cursorKey(env), cursorBinding(context, DIRECTORY_EVENT_NAME, args)]);
  const sequence = params.cursor == null ? null : sequenceCursor(await readCursor(key, binding, params.cursor));
  const headSql = "SELECT MAX(pruned_through,COALESCE((SELECT MAX(seq) FROM nathan_rbac_changes),0)) AS head,pruned_through FROM nathan_rbac_feed_state WHERE id='primary'";
  const response = async (events: WireEvent[], position: number, truncated: boolean, hasMore: boolean) => ({ resultType: "complete", events,
    cursor: await signCursor(key, binding, position), truncated, hasMore, nextPollMs: WORK_LIMITS.pollIntervalMs });
  if (sequence === null) {
    const row = await env.DB.prepare(headSql).first<{ head: number }>();
    return response([], row?.head ?? 0, false, false);
  }
  const filter = args.principalType ? " AND principal_type=? AND principal_id=?" : "";
  const scoped: unknown[] = args.principalType ? [args.principalType, args.principalId] : [];
  const limit = Math.min(params.maxEvents ?? 50, WORK_LIMITS.eventPage);
  const ageFloor = Math.ceil((Date.now() - Math.min(params.maxAgeMs ?? CHANGE_RETENTION_SECONDS * 1000, CHANGE_RETENTION_SECONDS * 1000)) / 1000);
  const batch = await env.DB.batch([
    env.DB.prepare(headSql),
    env.DB.prepare("SELECT EXISTS(SELECT 1 FROM nathan_rbac_changes WHERE seq>?" + filter + " AND created_at<?) AS skipped")
      .bind(sequence, ...scoped, ageFloor),
    env.DB.prepare("SELECT seq,kind,app_id,principal_type,principal_id,created_at FROM nathan_rbac_changes WHERE seq>?" + filter + " AND created_at>=? ORDER BY seq LIMIT ?")
      .bind(sequence, ...scoped, ageFloor, limit + 1)
  ]);
  const row = batch[0].results[0] as { head: number; pruned_through: number };
  if (sequence > row.head) throw new McpWorkError("Invalid directory cursor position");
  type Change = { seq: number; kind: string; app_id: string | null; principal_type: string | null; principal_id: string | null; created_at: number };
  const rows = batch[2].results as Change[], page = rows.slice(0, limit), hasMore = rows.length > limit;
  return response(page.map(change => ({ eventId: "nathan_directory_" + change.seq, name: DIRECTORY_EVENT_NAME, timestamp: iso(change.created_at * 1000),
    data: { kind: change.kind, applicationId: change.app_id, principalType: change.principal_type, principalId: change.principal_id } })),
    hasMore ? page.at(-1)!.seq : row.head, sequence < row.pruned_through || skippedHistory(batch[1].results[0]), hasMore);
}

/** Called after current authentication, rate limiting, protocol and Mcp-Name validation. */
export async function dispatchMcpWork(env: AuthEnv, context: McpContext, method: string, params: unknown,
  negotiation: McpWorkNegotiation): Promise<Record<string, unknown> | null> {
  const watchCall = method === "tools/call" && (params as { name?: unknown } | null)?.name === "nathan_approval_watch";
  if (!watchCall && !["tasks/get", "tasks/update", "tasks/cancel", "events/list", "events/poll"].includes(method)) return null;
  assertContext(context);
  if (watchCall) {
    if (env.NATHAN_MCP_TASKS_ENABLED !== "true") throw new McpWorkError("Tool not available", -32601);
    return watch(env, context, (params as { arguments?: unknown }).arguments ?? {}, negotiation);
  }
  requireExtension(env, negotiation, method.startsWith("tasks/") ? TASKS_EXTENSION : EVENTS_EXTENSION);
  const input = withoutMeta(params);
  if (method === "events/list") {
    parse(z.strictObject({}), input ?? {});
    return { resultType: "complete", events: WORK_EVENT_TYPES };
  }
  if (method === "events/poll") return pollEvents(env, context, input);
  const args = method === "tasks/update" ? parse(updateParams, input) : parse(taskParams, input);
  const row = await ownTask(env, context, args.taskId);
  if (method === "tasks/get") return taskShape(await refresh(env, context, row));
  if (method === "tasks/update") {
    // Observation has no outstanding client input requests. The Tasks spec recommends ignoring
    // unknown/already-answered keys. Accepting this ACK cannot create a decision or passkey proof.
    json((args as z.infer<typeof updateParams>).inputResponses);
    if (Object.keys((args as z.infer<typeof updateParams>).inputResponses).length > 32) throw new McpWorkError("Too many input responses");
    return { resultType: "complete" };
  }
  // Cancelling monitoring wins against a newer nonterminal observation, while a terminal
  // completion wins if it committed first. Do not fence cancellation to an obsolete read revision.
  await env.DB.prepare("UPDATE nathan_mcp_tasks SET status='cancelled',revision=revision+1,updated_at=?,status_message=? " +
    "WHERE id=? AND actor=? AND client_id=? AND status='working' AND expires_at>?")
    .bind(Date.now(), "Monitoring was cancelled. The approval and any native execution are unchanged.", row.id,
      context.actor, context.clientId, Date.now()).run();
  return { resultType: "complete" };
}

async function inventory(env: AuthEnv, actor: string, clientId: string | null, input: unknown) {
  const { offset, limit } = parse(inventoryParams, input ?? {}), now = Date.now();
  const filter = "actor=? AND expires_at>?" + (clientId === null ? "" : " AND client_id=?");
  const values = [actor, now, ...(clientId === null ? [] : [clientId])];
  const result = await env.DB.prepare("SELECT * FROM nathan_mcp_tasks WHERE " + filter + " ORDER BY created_at DESC,id LIMIT ? OFFSET ?")
    .bind(...values, limit + 1, offset).all<TaskRow>();
  return { tasks: result.results.slice(0, limit).map(row => ({ ...taskShape(row), clientId: row.client_id,
    groupId: row.group_id, requestId: row.request_id, reviewUrl: row.review_url, observationOnly: true,
    approvalState: row.approval_state, approvalRevision: row.approval_revision,
    observation: JSON.parse(row.observation_json), observedAt: iso(row.updated_at) })),
    offset, limit, hasMore: result.results.length > limit };
}
/** Application inventory, deliberately not a nonexistent current tasks/list protocol method. */
export async function listObservedTasks(env: AuthEnv, context: McpContext, query: unknown = {}) {
  assertContext(context);
  return inventory(env, context.actor, context.clientId, query);
}
/** Read-only browser inventory. The Studio route supplies its currently authenticated actor. */
export async function listObservedTasksForActor(env: AuthEnv, actor: string, query: unknown = {}) {
  if (typeof actor !== "string" || actor.length < 1 || actor.length > 256) throw new McpWorkError("Current browser authorization is required", -32001);
  return inventory(env, actor, null, query);
}

/** Browser snapshot of the signed-in person's actual task transitions across their OAuth clients. */
export async function listObservedEventsForActor(env: AuthEnv, actor: string, query: unknown = {}) {
  if (typeof actor !== "string" || actor.length < 1 || actor.length > 256) throw new McpWorkError("Current browser authorization is required", -32001);
  const { offset, limit, clientId } = parse(inventoryParams.extend({ clientId: principalId.optional() }), query);
  const cutoff = Date.now() - WORK_LIMITS.eventRetentionMs;
  const rows = (await env.DB.prepare("SELECT * FROM nathan_mcp_task_events WHERE actor=? AND created_at>=?" +
    (clientId ? " AND client_id=?" : "") + " ORDER BY seq DESC LIMIT ? OFFSET ?")
    .bind(actor, cutoff, ...(clientId ? [clientId] : []), limit + 1, offset).all<EventRow & { client_id: string }>()).results;
  return { events: rows.slice(0, limit).map(event => ({ eventId: "nathan_mcp_" + event.seq, name: TASK_EVENT_NAME,
    timestamp: iso(event.created_at), clientId: event.client_id, data: { taskId: event.task_id, groupId: event.group_id,
      requestId: event.request_id, status: event.status, revision: event.revision, approvalState: event.approval_state } })),
    offset, limit, hasMore: rows.length > limit };
}
