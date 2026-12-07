/** Current, explicitly negotiated extensions; never the SDK v1 experimental Tasks dialect. */
export const WORK_PROTOCOL_VERSION = "2026-07-28";
export const TASKS_EXTENSION = "io.modelcontextprotocol/tasks";
export const EVENTS_EXTENSION = "io.modelcontextprotocol/events";
export const TASK_EVENT_NAME = "nathan.mcp.task.changed";
export const APPROVAL_EVENT_NAME = "nathan.approval.changed";
export const DIRECTORY_EVENT_NAME = "nathan.directory.changed";

export const WORK_LIMITS = Object.freeze({
  taskTtlMs: 3_600_000,
  pollIntervalMs: 5_000,
  activePerClient: 16,
  retainedPerClient: 128,
  retainedGlobal: 4096,
  resultBytes: 16_384,
  eventRetentionMs: 86_400_000,
  retainedEvents: 10_000,
  eventPage: 100,
  inventoryPage: 100
});

export function negotiatedWorkExtension(negotiation, identifier) {
  const extensions = negotiation?.clientCapabilities?.extensions;
  return negotiation?.protocolVersion === WORK_PROTOCOL_VERSION && extensions !== null &&
    typeof extensions === "object" && !Array.isArray(extensions) && Object.hasOwn(extensions, identifier) &&
    extensions[identifier] !== null && typeof extensions[identifier] === "object" && !Array.isArray(extensions[identifier]);
}

export function workCapabilities(env) {
  const extensions = {};
  if (env.NATHAN_MCP_TASKS_ENABLED === "true") extensions[TASKS_EXTENSION] = {};
  if (env.NATHAN_MCP_EVENTS_ENABLED === "true") extensions[EVENTS_EXTENSION] = {};
  return { extensions };
}

const watch = Object.freeze({
  name: "nathan_approval_watch",
  title: "Observe an approval",
  description: "Read an existing approval. With the current Tasks extension, observe it for up to one hour, polling tasks/get. " +
    "The task never approves or applies a change. Cancelling monitoring leaves the approval unchanged. " +
    "An applied native receipt records accepted authorization and queued evaluation, not verified membership or access.",
  inputSchema: { type: "object", properties: {
    group: { type: "string", pattern: "^[a-z][a-z0-9_-]{0,79}$" },
    requestId: { type: "string", pattern: "^nhc_[a-f0-9]{64}$" }
  }, required: ["group"], additionalProperties: false },
  outputSchema: { type: "object", properties: {
    observationOnly: { const: true }, membershipVerified: { const: false }, reviewUrl: { type: "string" }
  }, required: ["observationOnly", "membershipVerified", "reviewUrl"] },
  // Monitoring writes only its own bookkeeping, so claiming readOnly would hide that side effect.
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
});

export function workTools(env) {
  return env.NATHAN_MCP_TASKS_ENABLED === "true" ? [watch] : [];
}

export const WORK_EVENT_TYPES = Object.freeze([{
  name: TASK_EVENT_NAME,
  description: "Durable transitions of this person's approval observation tasks for this OAuth client. " +
    "Approval status is observed when tasks/get runs; this is not a live subscription to Open Approval. " +
    "History is bounded. On truncated=true, re-read task or approval state.",
  delivery: ["poll"],
  inputSchema: { type: "object", properties: { taskId: { type: "string", pattern: "^mcp_task_[a-f0-9]{32}$" } }, additionalProperties: false },
  payloadSchema: { type: "object", properties: {
    taskId: { type: "string" }, groupId: { type: "string" }, requestId: { type: "string" },
    revision: { type: "integer", minimum: 1 },
    status: { type: "string", enum: ["working", "completed", "failed", "cancelled"] },
    approvalState: { type: ["string", "null"] }
  }, required: ["taskId", "groupId", "requestId", "revision", "status", "approvalState"], additionalProperties: false }
}, {
  name: APPROVAL_EVENT_NAME,
  description: "One existing approval's durable Open Approval history and Nathan's native receipt/closure facts. " +
    "Each poll reauthorizes the read. Cached history can remain available during an upstream outage. " +
    "Receipt acceptance is not verified effective membership. Approval history is ordered by its source IDs; native facts have their own stable IDs.",
  delivery: ["poll"],
  inputSchema: { type: "object", properties: {
    group: { type: "string", pattern: "^[a-z][a-z0-9_-]{0,79}$" },
    requestId: { type: "string", pattern: "^nhc_[a-f0-9]{64}$" }
  }, required: ["group", "requestId"], additionalProperties: false },
  payloadSchema: { type: "object", properties: {
    groupId: { type: "string" }, requestId: { type: "string" }, kind: { type: "string" },
    source: { type: "string", enum: ["open_approval", "nathan"] }, historyId: { type: "integer" },
    receiptId: { type: "string" }, membershipVerified: { const: false }, reviewUrl: { type: "string" }
  }, required: ["groupId", "requestId", "kind", "source", "membershipVerified", "reviewUrl"], additionalProperties: false }
}, {
  name: DIRECTORY_EVENT_NAME,
  description: "Nathan's existing ordered directory/RBAC change feed: lifecycle, recorded membership and authorization-policy changes. " +
    "This is not a complete profile-attribute change log and does not verify downstream application access. " +
    "Optional principal filtering matches the principal recorded by that source event. Source retention is 30 days; gaps require a fresh authoritative read.",
  delivery: ["poll"],
  inputSchema: { type: "object", properties: {
    principalType: { type: "string", enum: ["user", "group"] },
    principalId: { type: "string", minLength: 1, maxLength: 256 }
  }, dependentRequired: { principalType: ["principalId"], principalId: ["principalType"] }, additionalProperties: false },
  payloadSchema: { type: "object", properties: {
    kind: { type: "string" }, applicationId: { type: ["string", "null"] },
    principalType: { type: ["string", "null"] }, principalId: { type: ["string", "null"] }
  }, required: ["kind", "applicationId", "principalType", "principalId"], additionalProperties: false }
}]);
