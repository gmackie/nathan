/**
 * Plan Phase 4 (People, sessions and audit): reads over the security audit log
 * (nathan_security_audit, migration 0003; indexes in migration 0057).
 *
 *   searchAudit      filter by actor, action, target prefix, outcome and time range, newest first
 *   auditFacets      the distinct actions, outcomes and actors, for the filter controls
 *   exportAudit      a bounded CSV or JSON export of a search; the export itself is audited
 *   recordActivity   the rows about one record (a person, application, client, group, connection ...)
 *
 * Paging is a snapshot. Rows are ordered by (created_at, rowid), newest first, and the cursor holds
 * the position of the last row returned and the newest rowid that existed when the first page was
 * read. Later pages continue from that position and leave out every row written since, so while
 * rows are inserted no row is repeated, skipped or added, even if the clock steps back. The table
 * is append-only, so rowid grows with every insert.
 *
 * Every value from the request is bound as a parameter. The SQL text only ever varies in which
 * fixed conditions it contains, so each filter can use its index.
 *
 * `recentAudit` (./admin-service.ts) stays the read behind GET /audit and the admin MCP tool
 * nathan_audit_recent; nothing here changes it.
 */
import { isText } from "../shared/security.mjs";
import { queryBatch } from "./query-batch.ts";
import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { AUDIT_PAGE, AUDIT_EXPORT, AUDIT_RECORD_ID_MAX, AUDIT_RECORD_KINDS } from "./studio-api/schemas-account";

export { AUDIT_PAGE, AUDIT_EXPORT };

/** Distinct values returned per facet; more than this sets `truncated`. */
export const AUDIT_FACET_LIMIT = 200;

/** The actors facet lists who caused the newest rows: this many rows are read, this many actors returned. */
export const AUDIT_ACTOR_FACET = { rows: 2000, actors: 50 };

/** A refusal with a message that is safe to show the administrator (never submitted values). */
export class AuditQueryError extends Error {}

const invalid = (message: string) => new AuditQueryError(message);

export type AuditEvent = { id: string; actor: string; action: string; target: string; outcome: string; created_at: number };

type Row = AuditEvent & { seq: number };

export type AuditFilters = { actor?: string; action?: string; target?: string; outcome?: string; from?: number; to?: number };

const COLUMNS = "rowid AS seq, id, actor, action, target, outcome, created_at";
const CONTROL = /[\x00-\x1f\x7f]/;

/** A surrogate without its pair: not text D1 can store, and it would break the prefix bound below. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function text(value: string | null | undefined, name: string, max: number): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;

  if (!isText(value) || value.length > max || CONTROL.test(value) || LONE_SURROGATE.test(value)) throw invalid("Invalid " + name);

  return value;
}

/**
 * The smallest string greater than every string that starts with `prefix`, or null when there is
 * none. SQLite compares text as UTF-8 bytes, which is code point order, so `target >= prefix AND
 * target < prefixEnd(prefix)` is exactly "starts with prefix", and it is an index range.
 */
export function prefixEnd(prefix: string): string | null {
  const points = [...prefix];

  while (points.length) {
    const last = points.pop()!.codePointAt(0)!;

    // Skip the surrogate block: U+D7FF is followed by U+E000.
    if (last < 0x10FFFF) return points.join("") + String.fromCodePoint(last === 0xD7FF ? 0xE000 : last + 1);
  }

  return null;
}

/** Unix seconds, or an ISO 8601 date or date-time. */
function time(value: number | string | null | undefined, name: string): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;

  if (!isText(value) && Number.isSafeInteger(value) && value >= 0 && value < 1e11) return value;

  if (!isText(value) || value.length > 40) throw invalid("Invalid " + name);

  if (/^\d{1,11}$/.test(value)) return Number(value);
  const ms = /^\d{4}-\d{2}-\d{2}/.test(value) ? Date.parse(value) : NaN;

  if (!Number.isFinite(ms) || ms < 0) throw invalid("Invalid " + name);

  return Math.floor(ms / 1000);
}

function pageSize(value: string | number | null | undefined, bounds: { default: number; max: number }): number {
  if (value === undefined || value === null || value === "") return bounds.default;
  const n = !isText(value) ? value : /^\d{1,6}$/.test(value) ? Number(value) : NaN;

  if (!Number.isSafeInteger(n) || n < 1 || n > bounds.max) throw invalid("Limit must be between 1 and " + bounds.max);

  return n;
}

type Cursor = { at: number; seq: number; ceiling: number };

function cursorOf(value: string | null | undefined): Cursor | null {
  if (value === undefined || value === null || value === "") return null;
  const match = isText(value) ? /^(\d{1,11})\.(\d{1,15})\.(\d{1,15})$/.exec(value) : null;

  if (!match) throw invalid("Invalid cursor");

  return { at: Number(match[1]), seq: Number(match[2]), ceiling: Number(match[3]) };
}

/** The filters of a search or an export, checked. `target` is a case-sensitive prefix. */
export function auditFilters(input: any): AuditFilters {
  const filters: AuditFilters = {
    actor: text(input?.actor, "actor", 256), action: text(input?.action, "action", 128),
    target: text(input?.target, "target", 400), outcome: text(input?.outcome, "outcome", 64),
    from: time(input?.from, "start time"), to: time(input?.to, "end time")
  };

  if (filters.from !== undefined && filters.to !== undefined && filters.from > filters.to) throw invalid("The start time is after the end time");

  return filters;
}

function where(filters: AuditFilters) {
  const conditions: string[] = [], params: unknown[] = [];
  const add = (sql: string, ...values: unknown[]) => { conditions.push(sql); params.push(...values); };

  if (filters.actor !== undefined) add("actor=?", filters.actor);

  if (filters.action !== undefined) add("action=?", filters.action);

  if (filters.outcome !== undefined) add("outcome=?", filters.outcome);

  if (filters.target !== undefined) {
    const end = prefixEnd(filters.target);

    if (end === null) add("target>=?", filters.target); else add("target>=? AND target<?", filters.target, end);
  }

  if (filters.from !== undefined) add("created_at>=?", filters.from);

  if (filters.to !== undefined) add("created_at<=?", filters.to);

  return { conditions, params };
}

async function page(env: AuthEnv, conditions: string[], params: unknown[], limit: number, cursor: Cursor | null) {
  const all = [...conditions], values = [...params];

  if (cursor) {
    all.push("created_at<=? AND (created_at<? OR rowid<?)", "rowid<=?");
    values.push(cursor.at, cursor.at, cursor.seq, cursor.ceiling);
  }

  const select = env.DB.prepare("SELECT " + COLUMNS + " FROM nathan_security_audit" + (all.length ? " WHERE " + all.map(c => "(" + c + ")").join(" AND ") : "") +
    " ORDER BY created_at DESC, rowid DESC LIMIT ?").bind(...values, limit + 1);

  // The first page fixes the snapshot: the newest rowid, read in the same batch as the page.
  const [selected, top] = cursor
    ? await queryBatch<[Row]>(env.DB, [select])
    : await queryBatch<[Row, { top: number }]>(env.DB, [select, env.DB.prepare("SELECT coalesce(max(rowid),0) AS top FROM nathan_security_audit")]);

  const ceiling = cursor ? cursor.ceiling : Number(top?.results[0].top);
  const rows = selected.results;
  const items = rows.slice(0, limit), last = items[items.length - 1];
  const hasMore = rows.length > limit;

  return { items, hasMore, nextCursor: hasMore && last ? last.created_at + "." + last.seq + "." + ceiling : null };
}

const event = ({ seq, ...row }: Row): AuditEvent => row;

/** The email of each actor that is a Nathan user: one read for the page, so the page query keeps its index plan. */
async function actorEmails(env: AuthEnv, actors: string[]): Promise<Map<string, string>> {
  const ids = [...new Set(actors)];

  if (!ids.length) return new Map();

  const rows = (await env.DB.prepare('SELECT "id" AS id, "email" AS email FROM "user" WHERE "id" IN (SELECT value FROM json_each(?))')
    .bind(JSON.stringify(ids)).all<{ id: string; email: string }>()).results;

  return new Map(rows.map(row => [row.id, row.email]));
}

/** One page of the audit log, newest first. `actorEmail` is the actor's current email when the actor is a Nathan user. */
export async function searchAudit(env: AuthEnv, input: any) {
  const filters = auditFilters(input), limit = pageSize(input?.limit, AUDIT_PAGE), cursor = cursorOf(input?.cursor);
  const { conditions, params } = where(filters);
  const result = await page(env, conditions, params, limit, cursor);
  const emails = await actorEmails(env, result.items.map(row => row.actor));

  return { events: result.items.map(row => ({ ...event(row), actorEmail: emails.get(row.actor) ?? null })),
    nextCursor: result.nextCursor, hasMore: result.hasMore, limit };
}

/** One index seek per distinct value (a loose index scan), so the cost follows the number of values, not of rows. */
const distinct = (column: "action" | "outcome") =>
  "WITH RECURSIVE v(x) AS (SELECT min(" + column + ") FROM nathan_security_audit UNION ALL " +
  "SELECT (SELECT min(" + column + ") FROM nathan_security_audit WHERE " + column + ">v.x) FROM v WHERE v.x IS NOT NULL) " +
  "SELECT x FROM v WHERE x IS NOT NULL LIMIT " + (AUDIT_FACET_LIMIT + 1);

/**
 * The values the filter controls offer and the time span the log covers. Actions and outcomes are
 * complete (up to AUDIT_FACET_LIMIT each). Actors are whoever caused the newest rows, most active
 * first, with the email of each actor that is a Nathan user; any actor can still be searched for.
 */
export async function auditFacets(env: AuthEnv) {
  const [actions, outcomes, actors, span] = await queryBatch<[
    { x: string }, { x: string }, { actor: string; events: number }, { oldest: number | null; newest: number | null }
  ]>(env.DB, [
    env.DB.prepare(distinct("action")), env.DB.prepare(distinct("outcome")),
    env.DB.prepare("SELECT actor, count(*) AS events FROM (SELECT actor FROM nathan_security_audit ORDER BY created_at DESC, rowid DESC LIMIT ?) " +
      "GROUP BY actor ORDER BY events DESC, actor LIMIT ?").bind(AUDIT_ACTOR_FACET.rows, AUDIT_ACTOR_FACET.actors),
    env.DB.prepare("SELECT min(created_at) AS oldest, max(created_at) AS newest FROM nathan_security_audit")
  ]);

  const values = (result: D1Result<{ x: string }>) => result.results.map(r => r.x);
  const a = values(actions), o = values(outcomes);
  const who = actors.results;
  const emails = await actorEmails(env, who.map(row => row.actor));
  const range = span.results[0] ?? {};

  return {
    actions: a.slice(0, AUDIT_FACET_LIMIT), outcomes: o.slice(0, AUDIT_FACET_LIMIT),
    actors: who.map(row => ({ actor: row.actor, email: emails.get(row.actor) ?? null, events: Number(row.events) })),
    truncated: { actions: a.length > AUDIT_FACET_LIMIT, outcomes: o.length > AUDIT_FACET_LIMIT },
    oldest: range.oldest ?? null, newest: range.newest ?? null
  };
}

// ---- export --------------------------------------------------------------------------------------

/**
 * One CSV cell. Always quoted. A value a spreadsheet would run as a formula (it starts with
 * = + - @, a tab or a carriage return) gets a leading apostrophe: audit targets can carry text that
 * someone outside chose, such as a client name.
 */
export function csvCell(value: string | number | null | undefined): string {
  const raw = String(value ?? "");

  return '"' + (/^[=+\-@\t\r]/.test(raw) ? "'" + raw : raw).replaceAll('"', '""') + '"';
}

const CSV_COLUMNS = ["time", "actor", "action", "target", "outcome", "id"] as const;

const exported = (row: AuditEvent) => ({ time: new Date(row.created_at * 1000).toISOString(), actor: row.actor, action: row.action,
  target: row.target, outcome: row.outcome, id: row.id });

/**
 * A bounded export of a search, newest first, as CSV or JSON text. When more rows match than the
 * limit, `truncated` is true and `nextCursor` continues the export. Writes an audit row
 * (`audit_export`) naming the format, the number of rows and which filters were set (never their
 * values), after the rows are read, so an export does not contain its own row. If that row cannot
 * be written, nothing is returned.
 */
export async function exportAudit(env: AuthEnv, input: any, actor: string) {
  try {
    const format = input?.format;

    if (format !== "csv" && format !== "json") throw invalid("Invalid export format");
    const filters = auditFilters(input), limit = pageSize(input?.limit, AUDIT_EXPORT), cursor = cursorOf(input?.cursor);
    const { conditions, params } = where(filters);
    const result = await page(env, conditions, params, limit, cursor);
    const rows = result.items.map(event).map(exported);

    const content = format === "csv"
      ? [CSV_COLUMNS.join(","), ...rows.map(row => CSV_COLUMNS.map(column => csvCell(row[column])).join(","))].join("\r\n") + "\r\n"
      : JSON.stringify(rows);

    const used = Object.entries(filters).flatMap(([key, value]) => value === undefined ? [] : [key]);
    await audit(env, actor, "audit_export", "format=" + format + " rows=" + rows.length + " truncated=" + (result.hasMore ? 1 : 0) +
      " filters=" + (used.join("+") || "none"), "succeeded");

    return { format, contentType: format === "csv" ? "text/csv; charset=utf-8" : "application/json",
      filename: "nathan-audit-" + new Date().toISOString().slice(0, 19).replaceAll(":", "") + "Z." + format,
      count: rows.length, limit, truncated: result.hasMore, nextCursor: result.nextCursor, content };
  } catch (error) {
    await audit(env, actor, "audit_export", "-", error instanceof AuditQueryError ? "rejected" : "failed").catch(() => {});
    throw error;
  }
}

// ---- activity of one record ----------------------------------------------------------------------

export type RecordKind = typeof AUDIT_RECORD_KINDS[number];

/**
 * The audit rows about one record. Audit targets start with the id of the record they are about,
 * alone or followed by ":" or a space and detail (for example `<connection>:<user>` or
 * `<grant> client=...`). A row matches when its target is the id or starts with `id:` or `id `.
 *
 * - kind "user" also matches rows the person caused (actor = id), and rows of the person's SCIM
 *   link, whose targets start with `<connection>:<user id>`;
 * - kind "connection" also matches rows the SCIM connection caused (actor = `scim:<id>`).
 *
 * `relation` says why a row matched: "target", "actor" or "both".
 */
export async function recordActivity(env: AuthEnv, input: any) {
  const id = text(input?.id, "record id", AUDIT_RECORD_ID_MAX);

  if (id === undefined) throw invalid("Invalid record id");
  const kind: RecordKind = input?.kind === undefined || input?.kind === "" ? "record" : input.kind;

  if (!AUDIT_RECORD_KINDS.includes(kind)) throw invalid("Invalid record kind");
  const limit = pageSize(input?.limit, AUDIT_PAGE), cursor = cursorOf(input?.cursor);

  const targets = [id], actors: string[] = [];

  if (kind === "user") {
    actors.push(id);
    const links = (await env.DB.prepare("SELECT connection_id AS connection FROM nathan_scim_users WHERE user_id=? LIMIT 5").bind(id).all<{ connection: string }>()).results;

    for (const link of links) targets.push(link.connection + ":" + id);
  } else if (kind === "connection") actors.push("scim:" + id);

  const terms: string[] = [], params: unknown[] = [];

  for (const key of targets) {
    // `;` follows `:` and `!` follows the space: each range is exactly the targets with that prefix.
    terms.push("target=?", "(target>=? AND target<?)", "(target>=? AND target<?)");
    params.push(key, key + ":", key + ";", key + " ", key + "!");
  }

  for (const key of actors) { terms.push("actor=?"); params.push(key); }

  const result = await page(env, [terms.join(" OR ")], params, limit, cursor);
  const emails = await actorEmails(env, result.items.map(row => row.actor));
  const about = (target: string) => targets.some(key => target === key || target.startsWith(key + ":") || target.startsWith(key + " "));

  return {
    id, kind,
    events: result.items.map(row => {
      const asTarget = about(row.target), asActor = actors.includes(row.actor);

      return { ...event(row), actorEmail: emails.get(row.actor) ?? null, relation: asTarget && asActor ? "both" : asActor ? "actor" : "target" };
    }),
    nextCursor: result.nextCursor, hasMore: result.hasMore, limit
  };
}
