/** Nathan's own MCP runtime inventory. The existing /mcp route manages remote OAuth resources. */
import { z } from "zod";
import type { StudioContext, StudioRoute } from "./router";
import { studioError, rejected } from "./http";
import { mcpAdminToolInput } from "./schemas-mcp";
import { mcpServerInventory, applyAdminToolSwitch } from "../mcp";
import type { McpContext } from "../mcp-context";
import { listObservedTasksForActor, listObservedEventsForActor, McpWorkError } from "../mcp-work";
import { WORK_EVENT_TYPES, WORK_LIMITS } from "../../mcp/extensions.mjs";
import { timestampMs } from "../../shared/token-claims.mjs";

const noInput = z.strictObject({});
const pageFields = {
  offset: z.string().regex(/^\d{1,6}$/).refine(value => Number(value) <= 100000).optional(),
  limit: z.string().regex(/^\d{1,3}$/).refine(value => Number(value) >= 1 && Number(value) <= 100).optional()
};
const tasksQuery = z.strictObject(pageFields);
const eventsQuery = z.strictObject({ ...pageFields, clientId: z.string().min(1).max(256).regex(/^[^\x00-\x1f\x7f]+$/).optional() });
const page = (query: { offset?: string; limit?: string }) => ({ offset: Number(query.offset ?? 0), limit: Number(query.limit ?? 24) });
const refusal = (error: unknown) => error instanceof McpWorkError
  ? studioError(400, "validation_failed", "Invalid MCP workspace query")
  : studioError(503, "unavailable", "MCP workspace is unavailable");

/** A browser read view has no delegated OAuth write scope and cannot create protocol tasks. */
async function browserContext({ env, principal }: StudioContext): Promise<McpContext> {
  const session = await env.DB.prepare('SELECT "expiresAt" FROM "session" WHERE "id"=? AND "userId"=?')
    .bind(principal.sessionId, principal.userId).first<{ expiresAt: unknown }>();
  const expiresAt = Math.floor(timestampMs(session?.expiresAt) / 1000);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Math.floor(Date.now() / 1000)) throw Error("Session ended");
  return { actor: principal.userId, clientId: "nathan-studio-read-view", sessionId: principal.sessionId, expiresAt, scopes: ["nathan:read"] };
}

export const routes: StudioRoute[] = [
  { method: "GET", path: "/mcp/server", action: "mcp.server.read", input: noInput, refusal,
    run: async context => mcpServerInventory(context.env, await browserContext(context), "browser") },
  // The per-tool switch (migration 0055). It can only turn a tool off or remove that switch.
  { method: "POST", path: "/mcp/server/tools", action: "mcp.server.tools.apply", input: mcpAdminToolInput, maxBytes: 4096,
    refusal: error => rejected(error instanceof Error && /^(Unknown|Explicit)/.test(error.message) ? error.message.slice(0, 200) : "MCP tool change rejected"),
    run: ({ env, actor }, body) => applyAdminToolSwitch(env, body, actor) },
  { method: "GET", path: "/mcp/server/tasks", action: "mcp.tasks.read", input: tasksQuery, refusal,
    run: async ({ env, actor }, query) => ({ enabled: env.NATHAN_MCP_TASKS_ENABLED === "true", scope: "current-administrator",
      ...await listObservedTasksForActor(env, actor, page(query)), observedAt: new Date().toISOString(),
      note: "Your retained observation tasks across OAuth clients. Protocol handles remain scoped to their original person and client. Cancelling monitoring does not cancel approval." }) },
  { method: "GET", path: "/mcp/server/events", action: "mcp.events.read", input: eventsQuery, refusal,
    run: async ({ env, actor }, query) => ({ enabled: env.NATHAN_MCP_EVENTS_ENABLED === "true", scope: "current-administrator", snapshot: true,
      catalog: WORK_EVENT_TYPES, ...await listObservedEventsForActor(env, actor, { ...page(query), ...(query.clientId ? { clientId: query.clientId } : {}) }),
      observedAt: new Date().toISOString(), retentionMs: WORK_LIMITS.eventRetentionMs,
      note: "This is a bounded snapshot of your retained task transitions, optionally narrowed to an OAuth client. It is not a protocol polling cursor. Retention can remove earlier history; refresh the authoritative task or approval after a gap." }) }
];
