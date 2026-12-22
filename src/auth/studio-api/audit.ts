/**
 * NATH-24 Studio API v1: the security audit log. GET /audit is the newest 75 rows, unchanged.
 * Plan Phase 4 adds search with cursor paging, facets, a bounded export and the activity of one
 * record (../audit-log.ts).
 */
import { recentAudit } from "../admin-service";
import { AuditQueryError, searchAudit, auditFacets, exportAudit, recordActivity } from "../audit-log";
import type { StudioRoute } from "./router";
import { rejected, studioError } from "./http";
import { noInput } from "./schemas";
import { auditSearchQuery, auditRecordQuery, auditExportInput } from "./schemas-account";

/** A filter the service refused is a validation failure; its message never repeats the submitted value. */
const refusal: NonNullable<StudioRoute["refusal"]> = error => error instanceof AuditQueryError
  ? studioError(400, "validation_failed", error.message) : rejected("Audit log unavailable");

export const routes: StudioRoute[] = [
  { method: "GET", path: "/audit", action: "audit.read", input: noInput, run: async ({ env }) => ({ events: await recentAudit(env) }) },

  { method: "GET", path: "/audit/search", action: "audit.search", input: auditSearchQuery, refusal, run: ({ env }, query) => searchAudit(env, query) },
  { method: "GET", path: "/audit/facets", action: "audit.facets", input: noInput, refusal, run: ({ env }) => auditFacets(env) },
  { method: "GET", path: "/audit/record", action: "audit.record.read", input: auditRecordQuery, refusal, run: ({ env }, query) => recordActivity(env, query) },
  // A POST: it writes an audit row and returns the log in bulk, so it gets the same-origin and JSON checks of a write.
  { method: "POST", path: "/audit/export", action: "audit.export", input: auditExportInput, maxBytes: 4096, refusal,
    run: ({ env, actor }, body) => exportAudit(env, body, actor) }
];
