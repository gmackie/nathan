/**
 * NATH-61: Identity Studio's view of a user's directory attributes, and the administrator fallback
 * for them: Studio values override every source adapter per key. Also the level ladder (ordering
 * levels for range rules) and adapter priority.
 *
 * Administrator only, with Studio's step-up, through /studio/api/v1 (src/auth/studio-api/directory.ts).
 * Every write and every refused write is audited. Audit targets name the user and the changed keys,
 * never the values: attribute values are personal data and stay out of logs, audit and the feed.
 */
import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { auditStatement } from "../shared/rbac-store.mjs";
import { ATTRIBUTE_KEYS, ATTRIBUTE_LABELS, attributeValue, isAttributeKey, AttributeError, MAX_ATTRIBUTE_LENGTH } from "../shared/directory-attributes.mjs";
import { refreshLevelRanks, refreshProfile, refreshProfiles, profileQueries } from "../shared/directory-profile.mjs";

type Statement = { sql: string; params: unknown[] };
const STUDIO = { kind: "studio", id: "studio" } as const;
export const MAX_LADDER_LEVELS = 200;
const PRIORITY_KINDS = ["scim", "hris", "sis"] as const;

/** A refusal whose message is safe to show (the Studio route maps other errors to a generic one). */
export class DirectoryRefusal extends Error {}
const refuse = (message: string) => new DirectoryRefusal(message);

async function commit(env: AuthEnv, statements: Statement[]) {
  await env.DB.batch(statements.map(s => env.DB.prepare(s.sql).bind(...s.params)));
}
async function userById(env: AuthEnv, id: unknown) {
  if (typeof id !== "string" || !id || id.length > 256) throw refuse("User not found");
  const row = await env.DB.prepare('SELECT "id" AS id, "email" AS email FROM "user" WHERE "id"=?').bind(id).first<{ id: string; email: string }>();
  if (!row) throw refuse("User not found");
  return row;
}

/** The resolved profile, each source's raw values (Studio first) and the catalog, for one user. */
export async function directoryProfile(env: AuthEnv, userId: unknown) {
  const user = await userById(env, userId);
  const [profileQuery, valuesQuery] = profileQueries(user.id);
  const [profile, values] = await env.DB.batch([
    env.DB.prepare(profileQuery.sql).bind(...profileQuery.params),
    env.DB.prepare(valuesQuery.sql).bind(...valuesQuery.params)
  ]);
  const p: any = profile.results[0] ?? null;
  // Studio managers are stored as user ids; show them by email.
  const managerIds = (values.results as any[]).filter(v => v.key === "manager" && v.source_kind === "studio").map(v => v.value);
  const emails = new Map<string, string>();
  for (const id of managerIds) {
    const row = await env.DB.prepare('SELECT "email" AS email FROM "user" WHERE "id"=?').bind(id).first<{ email: string }>();
    if (row) emails.set(id, row.email);
  }
  return {
    user: { id: user.id, email: user.email },
    catalog: ATTRIBUTE_KEYS.map(key => ({ key, label: ATTRIBUTE_LABELS[key as keyof typeof ATTRIBUTE_LABELS] })),
    profile: p && {
      manager: p.manager_user_id ? { id: p.manager_user_id, email: p.manager_email, name: p.manager_name } : null,
      costCenter: p.cost_center, department: p.department, division: p.division, organization: p.organization,
      employeeNumber: p.employee_number, title: p.title, employeeType: p.employee_type,
      level: p.level, levelRank: p.level_rank, startDate: p.start_date ?? null,
      // An explicit flag wins; otherwise a manager is someone with at least one direct report.
      isManager: p.is_manager_flag === null || p.is_manager_flag === undefined ? Number(p.reports) > 0 : p.is_manager_flag === 1,
      isManagerSource: p.is_manager_flag === null || p.is_manager_flag === undefined ? "reports" : "flag",
      directReports: Number(p.reports)
    },
    values: (values.results as any[]).map(v => ({
      key: v.key, source: v.source_kind === "studio" ? "studio" : v.source_kind + ":" + v.source_id,
      value: v.source_kind === "studio" && v.key === "manager" ? (emails.get(v.value) ?? v.value) : v.value,
      updatedBy: v.updated_by, updatedAt: v.updated_at
    }))
  };
}

async function currentStudioValues(env: AuthEnv, userId: string) {
  const rows = (await env.DB.prepare("SELECT key, value FROM nathan_user_attribute_values WHERE user_id=? AND source_kind='studio' AND source_id='studio'")
    .bind(userId).all<{ key: string; value: string }>()).results;
  return Object.fromEntries(rows.map(r => [r.key, r.value])) as Record<string, string>;
}

/**
 * Sets or clears Studio overrides. `attributes` maps keys to a value (set) or null (clear the
 * override, so the sources apply again); keys not named stay as they are. Each named key is written
 * on its own (no read-modify-write of the whole set), so concurrent edits of different keys never
 * undo each other. The manager is given by email and stored as that user's id.
 */
async function setOverrides(env: AuthEnv, body: any, actor: string) {
  const user = await userById(env, body?.userId);
  const input = body?.attributes;
  if (!input || typeof input !== "object" || Array.isArray(input) || !Object.keys(input).length) throw refuse("Select at least one attribute");
  const current = await currentStudioValues(env, user.id);
  const changed: string[] = [], writes: Statement[] = [];
  for (const [key, raw] of Object.entries(input)) {
    if (!isAttributeKey(key)) throw refuse("Unknown directory attribute");
    let value: string | null;
    if (key === "manager") {
      // An email (up to 254 characters), not a stored attribute value.
      if (raw !== null && (typeof raw !== "string" || raw.length > 254 || /[\x00-\x1f\x7f]/.test(raw))) throw refuse("Invalid value for manager");
      value = typeof raw === "string" && raw.trim() ? raw.trim() : null;
    } else {
      try { value = attributeValue(key, raw); }
      catch (error) { throw refuse(error instanceof AttributeError ? error.message : "Invalid directory attribute"); }
    }
    if (key === "manager" && value !== null) {
      const manager = await env.DB.prepare('SELECT "id" AS id FROM "user" WHERE lower("email")=lower(?)').bind(value).first<{ id: string }>();
      if (!manager) throw refuse("Manager not found: give a Nathan user's email");
      if (manager.id === user.id) throw refuse("A user cannot be their own manager");
      value = manager.id;
    }
    if ((current[key] ?? null) === value) continue;
    writes.push({ sql: "DELETE FROM nathan_user_attribute_values WHERE user_id=? AND key=? AND source_kind=? AND source_id=?",
      params: [user.id, key, STUDIO.kind, STUDIO.id] });
    if (value !== null) writes.push({ sql: "INSERT INTO nathan_user_attribute_values(user_id,key,source_kind,source_id,value,updated_by) VALUES (?,?,?,?,?,?)",
      params: [user.id, key, STUDIO.kind, STUDIO.id, value, actor] });
    changed.push(key);
  }
  if (changed.length) await commit(env, [
    ...writes, ...refreshProfile(user.id),
    auditStatement(actor, "directory_attributes_set", user.id + ":" + changed.sort().join(","), "succeeded")
  ]);
  return { userId: user.id, changed: changed.sort() };
}

/** Replaces the level ladder with `levels`, lowest first, and re-ranks every profile. */
async function setLadder(env: AuthEnv, body: any, actor: string) {
  if (body?.confirm !== "CONFIRM LEVEL LADDER") throw refuse("Explicit confirmation required");
  const levels = body?.levels;
  if (!Array.isArray(levels) || levels.length > MAX_LADDER_LEVELS) throw refuse("Invalid level ladder");
  const seen = new Set<string>(), clean: string[] = [];
  for (const raw of levels) {
    let level: string | null;
    try { level = attributeValue("level", raw); } catch { throw refuse("Invalid level ladder"); }
    if (level === null || level.length > MAX_ATTRIBUTE_LENGTH || seen.has(level.toLowerCase())) throw refuse("Invalid level ladder");
    seen.add(level.toLowerCase());
    clean.push(level);
  }
  await commit(env, [
    { sql: "DELETE FROM nathan_level_ladder", params: [] },
    ...clean.map((level, rank) => ({ sql: "INSERT INTO nathan_level_ladder(level,rank,updated_by) VALUES (?,?,?)", params: [level, rank, actor] })),
    refreshLevelRanks(),
    auditStatement(actor, "directory_level_ladder_set", String(clean.length), "succeeded")
  ]);
  return { levels: clean };
}

/** Sets an adapter's priority among non-Studio sources (lower wins) and re-resolves its users. */
async function setPriority(env: AuthEnv, body: any, actor: string) {
  const kind = body?.kind, id = body?.id, priority = body?.priority;
  if (!PRIORITY_KINDS.includes(kind) || typeof id !== "string" || !/^[a-z][a-z0-9-]{1,62}$/.test(id)) throw refuse("Unknown attribute source");
  if (!Number.isInteger(priority) || priority < 1 || priority > 1000) throw refuse("Priority must be 1 to 1000");
  if (kind === "scim" && !await env.DB.prepare("SELECT 1 AS ok FROM nathan_scim_connections WHERE id=?").bind(id).first())
    throw refuse("Unknown attribute source");
  await commit(env, [
    { sql: "INSERT INTO nathan_attribute_sources(source_kind,source_id,priority,updated_by) VALUES (?,?,?,?) " +
      "ON CONFLICT(source_kind,source_id) DO UPDATE SET priority=excluded.priority, updated_by=excluded.updated_by, updated_at=unixepoch()",
      params: [kind, id, priority, actor] },
    ...refreshProfiles("SELECT DISTINCT user_id FROM nathan_user_attribute_values WHERE source_kind=? AND source_id=?", [kind, id]),
    auditStatement(actor, "directory_source_priority", kind + ":" + id + ":" + priority, "succeeded")
  ]);
  return { kind, id, priority };
}

/** The level ladder (lowest first) and configured adapter priorities. */
export async function directorySettings(env: AuthEnv) {
  const [ladder, sources] = await env.DB.batch([
    env.DB.prepare("SELECT level, rank FROM nathan_level_ladder ORDER BY rank"),
    env.DB.prepare("SELECT source_kind AS kind, source_id AS id, priority FROM nathan_attribute_sources ORDER BY priority, source_kind, source_id")
  ]);
  return { levels: (ladder.results as any[]).map(r => r.level), sources: sources.results, defaultPriority: 100 };
}

const ACTIONS: Record<string, string> = { set: "directory_attributes_set", ladder: "directory_level_ladder_set", priority: "directory_source_priority" };
export async function applyDirectoryOperation(env: AuthEnv, body: any, actor: string) {
  const op = body?.op;
  try {
    if (op === "set") return await setOverrides(env, body, actor);
    if (op === "ladder") return await setLadder(env, body, actor);
    if (op === "priority") return await setPriority(env, body, actor);
    throw refuse("Unknown directory operation");
  } catch (error) {
    const target = op === "set" && typeof body?.userId === "string" ? body.userId.slice(0, 256) : String(op ?? "unknown").slice(0, 32);
    await audit(env, actor, ACTIONS[op] ?? "directory_operation", target, "rejected").catch(() => {});
    throw error;
  }
}
