/**
 * NATH-62..64: evaluates dynamic groups and applies their membership (materialized in
 * nathan_group_members, so access decisions and the Gatekeeper feed are unchanged).
 *
 * For a rule or generated group, desired membership = active (not blocked) users whose resolved
 * profile matches the rule, plus include overrides, minus exclude overrides. Evaluation:
 * - computes the difference with the evaluator-owned rows (reason 'rule' or 'override');
 * - always removes blocked users at once (deprovisioning is never held back);
 * - otherwise, if the group is frozen, or the counted changes of the last 24 hours (a sliding window,
 *   this change included) are more than 25% of the members before them and at least 5 people (owner
 *   decision 2026-12-06), holds the change in nathan_group_pending and freezes the group instead;
 *   directories change people one request at a time, so the window stops a large change arriving
 *   piecemeal; a group's first population is exempt, and so is exactly the change a primary owner
 *   approved (bound by fingerprint): anything outside it is held again;
 * - applies removals first, in batches that each start with a compare-and-set on eval_seq, so two
 *   evaluators never both apply (no duplicate feed rows); a group too large for one invocation is
 *   recomputed and continued, and marked populated only when complete.
 * Generators create one generated group per attribute value or per manager, never delete one (a
 * value that disappears leaves an empty, orphaned group whose grants an administrator reviews), and
 * attestation maintenance freezes groups whose primary owner has not attested for 120 days.
 */
import type { AuthEnv } from "../env";
import { Budget } from "../scim/lifecycle";
import { changeStatement, auditStatement } from "../../shared/rbac-store.mjs";
import { compileRule, validateRule, freezes } from "../../shared/group-rules.mjs";

type Statement = { sql: string; params: unknown[] };
const statement = (sql: string, ...params: unknown[]): Statement => ({ sql, params });
export const GROUP_LIMITS = { members: 20000, statementsPerBatch: 90, generatedGroups: 5000, generatorValues: 2000 };
export const ATTESTATION = { dueDays: 90, freezeDays: 120 };
/** Changes count toward the freeze over this sliding window (seconds). */
export const FREEZE_WINDOW = 86400;
export type Pending = { adds_json: string; removes_json: string; fingerprint: string | null; current_count: number;
  approved_adds_json: string | null; approved_removes_json: string | null; approved_by: string | null; approved_at: number | null };
const SYSTEM = "system:groups";
const NOT_BLOCKED = "ifnull(u.\"banned\",0) NOT IN (1,'1')";

export type GroupRow = {
  id: string; name: string; description: string; kind: "static" | "rule" | "generated"; source: string; state: "active" | "frozen";
  frozen_reason: string | null; frozen_at: number | null; rule_json: string | null; rule_version: number; populated: number;
  eval_seq: number; generator_id: string | null; generator_key: string | null; orphaned: number;
  approval_seq: number;
  attested_at: number | null; attested_by: string | null; evaluated_at: number | null; created_at: number;
};
export type EvaluationResult = { group: string; added: number; removed: number; frozen: boolean; held: number; more: boolean };

async function rows<T>(env: AuthEnv, sql: string, ...params: unknown[]): Promise<T[]> {
  return (await env.DB.prepare(sql).bind(...params).all<T>()).results;
}
async function first<T>(env: AuthEnv, sql: string, ...params: unknown[]): Promise<T | null> {
  return env.DB.prepare(sql).bind(...params).first<T>();
}
export async function commit(env: AuthEnv, statements: Statement[]) {
  if (statements.length) await env.DB.batch(statements.map(s => env.DB.prepare(s.sql).bind(...s.params)));
}
export const groupRow = (env: AuthEnv, id: string) => first<GroupRow>(env, "SELECT * FROM nathan_groups WHERE id=?", id);

/** Users a rule matches now (active accounts only). Throws on an invalid rule. */
export async function ruleMembers(env: AuthEnv, rule: unknown): Promise<string[]> {
  const compiled = compileRule(validateRule(rule));
  return (await rows<{ id: string }>(env,
    "SELECT p.user_id AS id FROM nathan_user_profiles p JOIN \"user\" u ON u.\"id\"=p.user_id WHERE " + NOT_BLOCKED +
    " AND " + compiled.sql + " LIMIT " + (GROUP_LIMITS.members + 1), ...compiled.params)).map(r => r.id);
}

/** Desired evaluator-owned membership of a dynamic group: user id → reason. */
export async function desiredMembers(env: AuthEnv, group: { id: string; rule_json: string | null }, rule?: unknown) {
  const source = rule ?? (group.rule_json ? JSON.parse(group.rule_json) : null);
  const matched = source ? await ruleMembers(env, source) : [];
  if (matched.length > GROUP_LIMITS.members) throw Error("The rule matches more than " + GROUP_LIMITS.members + " people");
  const overrides = await rows<{ user_id: string; effect: string; blocked: number }>(env,
    "SELECT o.user_id, o.effect, ifnull(u.\"banned\",0) IN (1,'1') AS blocked FROM nathan_group_overrides o JOIN \"user\" u ON u.\"id\"=o.user_id " +
    "WHERE o.group_id=? AND (o.expires_at IS NULL OR o.expires_at>unixepoch())", group.id);
  const desired = new Map<string, "rule" | "override">(matched.map(id => [id, "rule"]));
  for (const o of overrides) {
    if (o.effect === "exclude") desired.delete(o.user_id);
    else if (!Number(o.blocked)) desired.set(o.user_id, "override");
  }
  return desired;
}

/** Current evaluator-owned membership, with whether each member is blocked. */
async function currentMembers(env: AuthEnv, groupId: string) {
  const current = await rows<{ user_id: string; reason: string; blocked: number }>(env,
    "SELECT m.user_id, m.reason, ifnull(u.\"banned\",0) IN (1,'1') AS blocked FROM nathan_group_members m JOIN \"user\" u ON u.\"id\"=m.user_id " +
    "WHERE m.group_id=? AND m.reason IN ('rule','override')", groupId);
  return new Map(current.map(r => [r.user_id, { reason: r.reason, blocked: Boolean(Number(r.blocked)) }]));
}

export type MembershipDiff = { adds: [string, string][]; removes: string[]; blockedRemoves: string[]; reasons: [string, string][]; current: number };
export async function membershipDiff(env: AuthEnv, group: { id: string; rule_json: string | null }, rule?: unknown): Promise<MembershipDiff> {
  const desired = await desiredMembers(env, group, rule), current = await currentMembers(env, group.id);
  const diff: MembershipDiff = { adds: [], removes: [], blockedRemoves: [], reasons: [], current: current.size };
  for (const [id, reason] of desired) {
    const now = current.get(id);
    if (!now) diff.adds.push([id, reason]);
    else if (now.reason !== reason) diff.reasons.push([id, reason]);
  }
  for (const [id, now] of current) if (!desired.has(id)) (now.blocked ? diff.blockedRemoves : diff.removes).push(id);
  diff.adds.sort((a, b) => a[0] < b[0] ? -1 : 1); diff.removes.sort(); diff.blockedRemoves.sort();
  return diff;
}

const guard = (groupId: string, seq: number) => statement(
  "UPDATE nathan_groups SET eval_seq=CASE WHEN eval_seq=? THEN eval_seq+1 ELSE -1 END WHERE id=?", seq, groupId);
const removal = (groupId: string, userId: string, cause: string) => [
  statement("DELETE FROM nathan_group_members WHERE group_id=? AND user_id=? AND reason IN ('rule','override')", groupId, userId),
  changeStatement({ kind: "member.removed", principalType: "user", principalId: userId, detail: { group: groupId, source: "dynamic", cause }, actor: SYSTEM })
];
const addition = (groupId: string, userId: string, reason: string) => [
  statement("INSERT INTO nathan_group_members(group_id,user_id,added_by,reason) VALUES (?,?,?,?) " +
    "ON CONFLICT(group_id,user_id) DO UPDATE SET reason=excluded.reason WHERE nathan_group_members.reason IN ('rule','override','manual','legacy')",
    groupId, userId, SYSTEM, reason),
  changeStatement({ kind: "member.added", principalType: "user", principalId: userId, detail: { group: groupId, source: "dynamic", reason }, actor: SYSTEM })
];
const logStatement = (groupId: string, added: number, removed: number, exempt: boolean) =>
  statement("INSERT INTO nathan_group_change_log(group_id,added,removed,exempt) VALUES (?,?,?,?)", groupId, added, removed, exempt ? 1 : 0);

/** The held change's fingerprint: an approval names it, so it approves exactly what was reviewed. */
export async function changeFingerprint(ruleVersion: number, adds: string[], removes: string[]) {
  return (await sha(ruleVersion + "\n+" + [...adds].sort().join(",") + "\n-" + [...removes].sort().join(","))).slice(0, 16);
}

/**
 * Removes blocked accounts from dynamic groups, on its own: a rule that cannot be evaluated (or a
 * frozen group) never keeps a deprovisioned person in. Not counted toward the freeze.
 */
export async function removeBlockedMembers(env: AuthEnv, groupId?: string, limit = 40) {
  const blocked = await rows<{ group_id: string; user_id: string }>(env,
    "SELECT m.group_id, m.user_id FROM nathan_group_members m JOIN \"user\" u ON u.\"id\"=m.user_id " +
    "WHERE m.reason IN ('rule','override') AND ifnull(u.\"banned\",0) IN (1,'1')" + (groupId ? " AND m.group_id=?" : "") + " LIMIT " + limit,
    ...(groupId ? [groupId] : []));
  const statements = blocked.flatMap(b => removal(b.group_id, b.user_id, "user.blocked"));
  for (let i = 0; i < statements.length; i += GROUP_LIMITS.statementsPerBatch) await commit(env, statements.slice(i, i + GROUP_LIMITS.statementsPerBatch));
  return blocked.length;
}

/** Counted (non-exempt) changes of the last 24 hours. */
async function recentChanges(env: AuthEnv, groupId: string) {
  const row = await first<{ added: number | null; removed: number | null }>(env,
    "SELECT sum(added) AS added, sum(removed) AS removed FROM nathan_group_change_log WHERE group_id=? AND exempt=0 AND at>unixepoch()-?", groupId, FREEZE_WINDOW);
  return { added: Number(row?.added ?? 0), removed: Number(row?.removed ?? 0) };
}

/**
 * Evaluates one dynamic group and applies (or holds) its change. Static groups are left alone.
 * With a budget, stops early and reports `more`; the next call recomputes and continues.
 */
export async function evaluateGroup(env: AuthEnv, groupId: string, budget?: Budget): Promise<EvaluationResult> {
  const result: EvaluationResult = { group: groupId, added: 0, removed: 0, frozen: false, held: 0, more: false };
  const group = await groupRow(env, groupId);
  if (!group || group.kind === "static") return result;
  // Deprovisioned members leave first and independently of the rule (frozen or not, valid or not).
  result.removed += await removeBlockedMembers(env, groupId, 200);
  if (budget) budget.used += 6;
  const diff = await membershipDiff(env, group);
  // The compare-and-set belongs to the state/rule snapshot read above. Adopting a later sequence
  // after async reads would let a stale evaluation overwrite a concurrent approval or rule edit.
  let seq = Number(group.eval_seq);
  const pending = await first<Pending>(env, "SELECT * FROM nathan_group_pending WHERE group_id=?", groupId);
  const approvedAdds = new Set<string>(pending?.approved_adds_json ? JSON.parse(pending.approved_adds_json) : []);
  const approvedRemoves = new Set<string>(pending?.approved_removes_json ? JSON.parse(pending.approved_removes_json) : []);
  // Exempt: exactly what the primary owner approved, or the whole change on first population.
  const first_ = !Number(group.populated);
  const exemptAdds = diff.adds.filter(([id]) => first_ || approvedAdds.has(id));
  const exemptRemoves = diff.removes.filter(id => first_ || approvedRemoves.has(id));
  const restAdds = diff.adds.filter(([id]) => !first_ && !approvedAdds.has(id));
  const restRemoves = diff.removes.filter(id => !first_ && !approvedRemoves.has(id));
  const recent = await recentChanges(env, groupId);
  const base = Math.max(0, diff.current - recent.added + recent.removed);
  const holdRest = group.state === "frozen" ||
    freezes({ current: base, adds: recent.added + restAdds.length, removes: recent.removed + restRemoves.length, populated: !first_ });
  const applyExempt = group.state !== "frozen";
  const applyAdds = applyExempt ? [...exemptAdds, ...(holdRest ? [] : restAdds)] : [];
  const applyRemoves = applyExempt ? [...exemptRemoves, ...(holdRest ? [] : restRemoves)] : [];
  const heldAdds = holdRest ? restAdds.map(a => a[0]) : [], heldRemoves = holdRest ? restRemoves : [];
  if (!applyExempt) { heldAdds.push(...exemptAdds.map(a => a[0])); heldRemoves.push(...exemptRemoves); }
  const held = heldAdds.length + heldRemoves.length;
  result.held = held;

  const batches: Statement[][] = [];
  let batch: Statement[] = [];
  const push = (...items: Statement[]) => {
    if (batch.length + items.length > GROUP_LIMITS.statementsPerBatch) { batches.push(batch); batch = []; }
    batch.push(...items);
  };
  // Removals first (they reduce access), then additions, then reason changes.
  for (const id of applyRemoves) push(...removal(groupId, id, "rule"));
  for (const [id, reason] of applyAdds) push(...addition(groupId, id, reason));
  if (applyExempt) for (const [id, reason] of diff.reasons)
    push(statement("UPDATE nathan_group_members SET reason=? WHERE group_id=? AND user_id=? AND reason IN ('rule','override')", reason, groupId, id));
  batches.push(batch);

  // Final statements: the held change (with its fingerprint), freeze or unfreeze, approval cleanup.
  const tail: Statement[] = [];
  const approvalLeft = [...approvedAdds].some(id => diff.adds.some(a => a[0] === id && !applyAdds.some(x => x[0] === id))) ||
    [...approvedRemoves].some(id => diff.removes.includes(id) && !applyRemoves.includes(id));
  if (held) {
    const fingerprint = await changeFingerprint(Number(group.rule_version), heldAdds, heldRemoves);
    tail.push(statement("INSERT INTO nathan_group_pending(group_id,adds_json,removes_json,fingerprint,current_count,updated_at) VALUES (?,?,?,?,?,unixepoch()) " +
      "ON CONFLICT(group_id) DO UPDATE SET adds_json=excluded.adds_json, removes_json=excluded.removes_json, fingerprint=excluded.fingerprint, " +
      "current_count=excluded.current_count, updated_at=unixepoch()" + (approvalLeft ? "" : ", approved_adds_json=NULL, approved_removes_json=NULL, approved_by=NULL, approved_at=NULL"),
      groupId, JSON.stringify([...heldAdds].sort()), JSON.stringify([...heldRemoves].sort()), fingerprint, diff.current));
    if (group.state !== "frozen") {
      result.frozen = true;
      tail.push(statement("UPDATE nathan_groups SET state='frozen', frozen_reason='change', frozen_at=unixepoch(), updated_at=unixepoch() WHERE id=?", groupId),
        changeStatement({ kind: "group.frozen", principalType: "group", principalId: groupId,
          detail: { cause: "change", adds: heldAdds.length, removes: heldRemoves.length, members: diff.current }, actor: SYSTEM }),
        auditStatement(SYSTEM, "group_freeze", groupId + ":change:+" + heldAdds.length + "-" + heldRemoves.length, "succeeded"));
    }
  } else {
    if (group.state === "frozen" && group.frozen_reason === "change")
      // The data that caused the freeze was corrected: nothing is waiting, so the freeze lifts.
      tail.push(statement("UPDATE nathan_groups SET state='active', frozen_reason=NULL, frozen_at=NULL, updated_at=unixepoch() WHERE id=?", groupId),
        changeStatement({ kind: "group.unfrozen", principalType: "group", principalId: groupId, detail: { cause: "resolved" }, actor: SYSTEM }));
    if (!approvalLeft || group.state === "frozen") tail.push(statement("DELETE FROM nathan_group_pending WHERE group_id=?", groupId));
  }
  tail.push(statement("UPDATE nathan_groups SET populated=CASE WHEN EXISTS (SELECT 1 FROM nathan_group_members WHERE group_id=?) THEN 1 ELSE populated END, " +
    "evaluated_at=unixepoch() WHERE id=?", groupId, groupId));
  batches[batches.length - 1].push(...tail);

  for (const body of batches) {
    // Each batch logs what it applies (exempt or counted), so the window is exact even across invocations.
    const adds = body.filter(s => s.sql.startsWith("INSERT INTO nathan_group_members")).length;
    const removes = body.filter(s => s.sql.startsWith("DELETE FROM nathan_group_members")).length;
    if (adds || removes) {
      const ids = new Set(body.filter(s => s.sql.startsWith("INSERT INTO nathan_group_members") || s.sql.startsWith("DELETE FROM nathan_group_members")).map(s => String(s.params[1])));
      const exempt = first_ || [...ids].every(id => approvedAdds.has(id) || approvedRemoves.has(id));
      body.push(logStatement(groupId, adds, removes, exempt));
    }
    if (budget && budget.remaining < body.length + 1) { result.more = true; break; }
    try {
      await env.DB.batch([guard(groupId, seq), ...body].map(s => env.DB.prepare(s.sql).bind(...s.params)));
      if (budget) budget.used += body.length + 1;
    } catch (error) {
      // Another evaluator, or a settings change, moved the group on (the guard rolled this batch
      // back): it is recomputed on the next pass.
      const now = await first<{ seq: number }>(env, "SELECT eval_seq AS seq FROM nathan_groups WHERE id=?", groupId);
      if (now && Number(now.seq) !== seq) { result.more = true; return result; }
      throw error;
    }
    seq++;
    result.added += adds;
    result.removed += removes;
  }
  return result;
}

// ---- generators -------------------------------------------------------------------------------

const ATTRIBUTE_COLUMNS: Record<string, string> = { costCenter: "cost_center", department: "department", division: "division",
  organization: "organization", title: "title", employeeType: "employee_type", level: "level" };
export type GeneratorRow = { id: string; name: string; kind: "attribute" | "manager"; attribute: string | null; scope: "direct" | "all" | null;
  filter_json: string | null; owner_id: string | null; enabled: number; created_by: string; created_at: number; updated_at: number };

async function sha(text: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}
/** A stable, readable group id for one generated group. */
export async function generatedGroupId(generatorId: string, key: string) {
  const slug = key.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || "x";
  return ("gen-" + generatorId + "-" + slug).slice(0, 64) + "-" + (await sha(generatorId + "\u0000" + key)).slice(0, 8);
}
/** The rule of one generated group. */
export function generatedRule(generator: Pick<GeneratorRow, "kind" | "attribute" | "scope" | "filter_json">, key: string, value: string) {
  const own = generator.kind === "attribute"
    ? { match: { attribute: generator.attribute, op: "eq", value } }
    : { reportsTo: { user: key, depth: generator.scope } };
  const filter = generator.filter_json ? JSON.parse(generator.filter_json) : null;
  return validateRule(filter ? { all: [own, filter] } : own);
}

/** The values (or managers) a generator makes groups for: key → display value. */
export async function generatorKeys(env: AuthEnv, generator: Pick<GeneratorRow, "kind" | "attribute" | "filter_json">): Promise<Map<string, string>> {
  const filter = generator.filter_json ? compileRule(validateRule(JSON.parse(generator.filter_json))) : null;
  const where = NOT_BLOCKED + (filter ? " AND " + filter.sql : "");
  const params = filter ? filter.params : [];
  if (generator.kind === "attribute") {
    const column = ATTRIBUTE_COLUMNS[generator.attribute!];
    if (!column) throw Error("Unknown generator attribute");
    const found = await rows<{ v: string }>(env, "SELECT min(p." + column + ") AS v FROM nathan_user_profiles p JOIN \"user\" u ON u.\"id\"=p.user_id " +
      "WHERE p." + column + " IS NOT NULL AND " + where + " GROUP BY lower(p." + column + ") ORDER BY 1 LIMIT " + GROUP_LIMITS.generatorValues, ...params);
    return new Map(found.map(r => [r.v.toLowerCase(), r.v]));
  }
  // Managers: active people with at least one active direct report who passes the filter.
  const found = await rows<{ id: string; label: string }>(env,
    "SELECT m.\"id\" AS id, coalesce(nullif(m.\"name\",''), m.\"email\") AS label FROM \"user\" m WHERE ifnull(m.\"banned\",0) NOT IN (1,'1') AND m.\"id\" IN " +
    "(SELECT p.manager_user_id FROM nathan_user_profiles p JOIN \"user\" u ON u.\"id\"=p.user_id WHERE p.manager_user_id IS NOT NULL AND " + where + ") " +
    "ORDER BY m.\"email\" LIMIT " + GROUP_LIMITS.generatorValues, ...params);
  return new Map(found.map(r => [r.id, r.label]));
}

/**
 * Creates and updates one generator's groups. Returns false when it ran out of budget (the caller
 * leaves the generators flagged and continues next time).
 */
export async function syncGenerator(env: AuthEnv, generator: GeneratorRow, budget?: Budget): Promise<boolean> {
  const keys = generator.enabled ? await generatorKeys(env, generator) : new Map<string, string>();
  const existing = await rows<{ id: string; generator_key: string; rule_json: string; orphaned: number; name: string }>(env,
    "SELECT id, generator_key, rule_json, orphaned, name FROM nathan_groups WHERE generator_id=?", generator.id);
  if (budget) budget.used += 3;
  const known = new Map(existing.map(g => [g.generator_key, g]));
  const statements: Statement[] = [];
  let total = Number((await first<{ n: number }>(env, "SELECT count(*) AS n FROM nathan_groups WHERE kind='generated'"))?.n ?? 0);
  for (const [key, value] of keys) {
    const rule = JSON.stringify(generatedRule(generator, key, value));
    const name = (generator.name + ": " + value).slice(0, 100);
    const group = known.get(key);
    if (!group) {
      if (total >= GROUP_LIMITS.generatedGroups) break;
      total++;
      const id = await generatedGroupId(generator.id, key);
      const exists = "WHERE EXISTS (SELECT 1 FROM nathan_groups WHERE id=? AND generator_id=?)";
      statements.push(
        statement("INSERT INTO nathan_groups(id,name,description,created_by,kind,rule_json,rule_version,generator_id,generator_key) VALUES (?,?,?,?,'generated',?,1,?,?) " +
          "ON CONFLICT(id) DO NOTHING", id, name, ("Generated by " + generator.name).slice(0, 200), SYSTEM, rule, generator.id, key),
        statement("INSERT OR IGNORE INTO nathan_group_rule_history(group_id,version,rule_json,changed_by) SELECT ?,1,?,? " + exists, id, rule, SYSTEM, id, generator.id),
        ...(generator.owner_id ? [statement("INSERT OR IGNORE INTO nathan_group_owners(group_id,user_id,role,added_by) SELECT ?,?,'primary',? " + exists,
          id, generator.owner_id, SYSTEM, id, generator.id)] : []),
        // Owner decision: in a "reports of" group the manager is a secondary owner.
        ...(generator.kind === "manager" && key !== generator.owner_id ? [statement("INSERT OR IGNORE INTO nathan_group_owners(group_id,user_id,role,added_by) SELECT ?,?,'secondary',? " + exists,
          id, key, SYSTEM, id, generator.id)] : []),
        statement("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) SELECT ? " + exists, id, id, generator.id),
        changeStatement({ kind: "group.upserted", principalType: "group", principalId: id, detail: { generator: generator.id }, actor: SYSTEM }));
    } else if (group.rule_json !== rule || Number(group.orphaned) || group.name !== name) {
      statements.push(statement("UPDATE nathan_groups SET rule_version=rule_version+(rule_json IS NOT ?), rule_json=?, name=?, orphaned=0, eval_seq=eval_seq+1, updated_at=unixepoch() WHERE id=?",
        rule, rule, name, group.id),
        statement("INSERT OR IGNORE INTO nathan_group_rule_history(group_id,version,rule_json,changed_by) SELECT id,rule_version,rule_json,? FROM nathan_groups WHERE id=?", SYSTEM, group.id),
        statement("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) VALUES (?)", group.id));
    }
  }
  // Values that disappeared: the group stays (it may carry grants), is marked orphaned and empties
  // through normal evaluation (which freezes a large change for its owner, like any other).
  for (const group of existing) if (!keys.has(group.generator_key) && !Number(group.orphaned))
    statements.push(statement("UPDATE nathan_groups SET orphaned=1, updated_at=unixepoch() WHERE id=?", group.id),
      statement("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) VALUES (?)", group.id));
  for (let i = 0; i < statements.length; i += GROUP_LIMITS.statementsPerBatch) {
    const chunk = statements.slice(i, i + GROUP_LIMITS.statementsPerBatch);
    if (budget && budget.remaining < chunk.length + 5) return false;
    await commit(env, chunk);
    if (budget) budget.used += chunk.length;
  }
  return true;
}

// ---- maintenance and the work loop --------------------------------------------------------------

/** Removes expired overrides and freezes groups whose attestation is more than 120 days old. */
export async function groupMaintenance(env: AuthEnv) {
  const expired = await rows<{ group_id: string; user_id: string }>(env,
    "SELECT group_id, user_id FROM nathan_group_overrides WHERE expires_at IS NOT NULL AND expires_at<=unixepoch() LIMIT 200");
  const statements: Statement[] = [];
  for (const o of expired) statements.push(
    statement("DELETE FROM nathan_group_overrides WHERE group_id=? AND user_id=? AND expires_at<=unixepoch()", o.group_id, o.user_id),
    statement("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) VALUES (?)", o.group_id),
    auditStatement(SYSTEM, "group_override_expire", o.group_id + ":" + o.user_id, "succeeded"));
  const overdue = await rows<{ id: string }>(env,
    "SELECT g.id FROM nathan_groups g WHERE g.state='active' AND EXISTS (SELECT 1 FROM nathan_group_owners o WHERE o.group_id=g.id AND o.role='primary') " +
    "AND coalesce(g.attested_at, g.created_at) < unixepoch()-? LIMIT 100", ATTESTATION.freezeDays * 86400);
  for (const g of overdue) statements.push(
    statement("UPDATE nathan_groups SET state='frozen', frozen_reason='attestation', frozen_at=unixepoch(), eval_seq=eval_seq+1 WHERE id=? AND state='active'", g.id),
    changeStatement({ kind: "group.frozen", principalType: "group", principalId: g.id, detail: { cause: "attestation" }, actor: SYSTEM }),
    auditStatement(SYSTEM, "group_freeze", g.id + ":attestation", "succeeded"));
  statements.push(statement("DELETE FROM nathan_group_change_log WHERE at<unixepoch()-?", 2 * FREEZE_WINDOW));
  for (let i = 0; i < statements.length; i += GROUP_LIMITS.statementsPerBatch) await commit(env, statements.slice(i, i + GROUP_LIMITS.statementsPerBatch));
  return { expired: expired.length, frozen: overdue.length };
}

/**
 * One bounded pass of group work: maintenance (at most once a minute), generators, then queued
 * evaluations. Called after group and directory writes (waitUntil), opportunistically, and by cron.
 */
export async function runGroupWork(env: AuthEnv, options: { statements?: number; force?: boolean } = {}) {
  const budget = new Budget(options.statements ?? 400);
  const now = Math.floor(Date.now() / 1000);
  // One pass at a time across isolates: a lease, released at the end (or after 60 seconds).
  const lease = await env.DB.prepare("UPDATE nathan_group_eval_state SET work_until=? WHERE id='primary' AND work_until<?").bind(now + 60, now).run();
  if (!lease.meta?.changes) return { evaluated: [] as EvaluationResult[], pending: -1 };
  try { return await groupWorkPass(env, budget, now, options); }
  finally { await env.DB.prepare("UPDATE nathan_group_eval_state SET work_until=0 WHERE id='primary'").run().catch(() => {}); }
}
async function groupWorkPass(env: AuthEnv, budget: Budget, now: number, options: { force?: boolean }) {
  const state = await first<{ dirty: number; generators_dirty: number; maintenance_at: number }>(env, "SELECT * FROM nathan_group_eval_state WHERE id='primary'");
  if (!state) return { evaluated: [] as EvaluationResult[], pending: 0 };
  // Deprovisioned members of any dynamic group go first, whatever else is queued.
  await removeBlockedMembers(env, undefined, 100);
  if (options.force || Number(state.maintenance_at) < now - 60) {
    const claimed = await env.DB.prepare("UPDATE nathan_group_eval_state SET maintenance_at=? WHERE id='primary' AND maintenance_at=?")
      .bind(now, state.maintenance_at).run();
    if (claimed.meta?.changes) await groupMaintenance(env);
  }
  if (Number(state.generators_dirty)) {
    await env.DB.prepare("UPDATE nathan_group_eval_state SET generators_dirty=0 WHERE id='primary'").run();
    let complete = true;
    for (const generator of await rows<GeneratorRow>(env, "SELECT * FROM nathan_group_generators ORDER BY id")) {
      try { if (!await syncGenerator(env, generator, budget)) { complete = false; break; } }
      catch { /* a generator whose filter no longer validates makes no groups; Studio shows it */ }
    }
    if (!complete) await env.DB.prepare("UPDATE nathan_group_eval_state SET generators_dirty=1 WHERE id='primary'").run();
  }
  if (Number(state.dirty)) {
    // Clear first: a change made while we enqueue sets the flag again and is picked up next pass.
    await env.DB.batch([
      env.DB.prepare("UPDATE nathan_group_eval_state SET dirty=0 WHERE id='primary'"),
      env.DB.prepare("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) SELECT id FROM nathan_groups WHERE kind<>'static'")
    ]);
  }
  const evaluated: EvaluationResult[] = [];
  const queue = await rows<{ group_id: string }>(env, "SELECT group_id FROM nathan_group_eval_queue ORDER BY queued_at, group_id LIMIT 50");
  for (const item of queue) {
    if (budget.remaining < 40) break;
    try {
      const result = await evaluateGroup(env, item.group_id, budget);
      evaluated.push(result);
      if (!result.more) await env.DB.prepare("DELETE FROM nathan_group_eval_queue WHERE group_id=?").bind(item.group_id).run();
      else {
        // An unfinished (large) group goes to the back, so it never holds the others up.
        await env.DB.prepare("UPDATE nathan_group_eval_queue SET queued_at=unixepoch()+1 WHERE group_id=?").bind(item.group_id).run();
        if (budget.remaining < 60) break;
      }
    } catch {
      // A group whose stored rule no longer validates stays queued (behind the others) for its owner to fix.
      await env.DB.prepare("UPDATE nathan_group_eval_queue SET queued_at=unixepoch() WHERE group_id=?").bind(item.group_id).run();
    }
  }
  const pending = Number((await first<{ n: number }>(env, "SELECT count(*) AS n FROM nathan_group_eval_queue"))?.n ?? 0);
  return { evaluated, pending };
}

/** Evaluates one group now, within a budget, and leaves any remainder queued for runGroupWork. */
export async function evaluateNow(env: AuthEnv, groupId: string) {
  await env.DB.prepare("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) VALUES (?)").bind(groupId).run();
  const result = await evaluateGroup(env, groupId, new Budget(300));
  if (!result.more) await env.DB.prepare("DELETE FROM nathan_group_eval_queue WHERE group_id=?").bind(groupId).run();
  return result;
}

export const membersHash = (ids: string[]) => sha([...ids].sort().join("\n"));
