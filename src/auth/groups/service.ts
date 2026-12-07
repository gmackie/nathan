/**
 * NATH-63/64: group management. One service behind Identity Studio (administrators), the owners'
 * page (/groups) and the admin MCP. Every write is authorized here, audited (refusals too) and
 * re-checks current state; the routes only authenticate.
 *
 * Who may do what (owner decisions 2026-12-06):
 * | action                                   | admin | primary owner | secondary owner |
 * | read a group, preview a rule             |  yes  |      yes      |       yes       |
 * | members of a static group, overrides     |  yes  |      yes      |       yes       |
 * | change the rule                          |  yes  |      yes      |       yes       |
 * | unfreeze (approve the held change)       |  yes  |      yes      |       no        |
 * | add, remove or transfer owners           |  yes  |      yes      |       no        |
 * | delete the group                         |  yes  |      yes      |       no        |
 * | attest (quarterly)                       |  yes  |      yes      |       no        |
 * | create groups, generators, grant roles   |  yes  |      no       |       no        |
 * An owner never adds themselves (as a member or an include override): another owner or an
 * administrator does. SCIM-mapped groups are managed by the directory. Groups still grant nothing by
 * themselves; only administrators grant roles to them (Roles and access).
 */
import type { AuthEnv } from "../env";
import { groupApprovalConfiguration } from "../open-approval-config";
import { guardedGroupStatements, groupActorAssertion, type GroupAssertion, type GroupStatement } from "./commit-guard";
import { changeStatement, auditStatement } from "../../shared/rbac-store.mjs";
import { isGroupId } from "../../shared/policy.mjs";
import { validateRule, describeRule, ruleUsers, RuleError, freezes } from "../../shared/group-rules.mjs";
import { ATTESTATION, GROUP_LIMITS, commit, desiredMembers, evaluateNow, generatedRule, generatorKeys, groupRow, membershipDiff,
  membersHash, runGroupWork, syncGenerator, type GeneratorRow, type GroupRow, type Pending } from "./engine";

type Statement = { sql: string; params: unknown[] };
const statement = (sql: string, ...params: unknown[]): Statement => ({ sql, params });
export type GroupActor = { userId: string; admin: boolean };
export type OwnerRole = "primary" | "secondary" | null;
const MAX_STATIC_AND_RULE_GROUPS = 500;
const GENERATOR_ID = /^[a-z][a-z0-9-]{1,30}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CONTROL = /[\x00-\x1f\x7f]/;

/** A refusal whose message is safe to show to the caller. */
export class GroupRefusal extends Error {
  constructor(message: string, readonly status = 409) { super(message); }
}
const refuse = (message: string, status = 409) => new GroupRefusal(message, status);

async function rows<T>(env: AuthEnv, sql: string, ...params: unknown[]): Promise<T[]> {
  return (await env.DB.prepare(sql).bind(...params).all<T>()).results;
}
async function first<T>(env: AuthEnv, sql: string, ...params: unknown[]): Promise<T | null> {
  return env.DB.prepare(sql).bind(...params).first<T>();
}

/** The caller's live ownership of a group (a blocked owner has none). */
export async function ownerRole(env: AuthEnv, groupId: string, userId: string): Promise<OwnerRole> {
  const row = await first<{ role: OwnerRole }>(env,
    "SELECT o.role FROM nathan_group_owners o JOIN \"user\" u ON u.\"id\"=o.user_id WHERE o.group_id=? AND o.user_id=? AND ifnull(u.\"banned\",0) NOT IN (1,'1')",
    groupId, userId);
  return row?.role ?? null;
}
async function requireGroup(env: AuthEnv, id: unknown): Promise<GroupRow> {
  if (!isGroupId(id)) throw refuse("Unknown group", 404);
  const group = await groupRow(env, id as string);
  if (!group) throw refuse("Unknown group", 404);
  return group;
}
/** The group, if the actor may act on it with `need` (any owner, or the primary owner). */
async function authorize(env: AuthEnv, actor: GroupActor, id: unknown, need: "read" | "owner" | "primary" | "admin") {
  const group = await requireGroup(env, id);
  if (actor.admin) return { group, role: "admin" as const };
  const role = await ownerRole(env, group.id, actor.userId);
  // Unknown and not-yours look the same to a non-administrator.
  if (!role) throw refuse("Unknown group", 404);
  if (need === "admin" || (need === "primary" && role !== "primary")) throw refuse("Only the group's primary owner or an administrator can do this", 403);
  return { group, role };
}
async function userByEmail(env: AuthEnv, email: unknown) {
  // One message for a malformed and an unknown address (less of an account-existence oracle).
  if (typeof email !== "string" || email.length > 254 || !EMAIL.test(email.trim())) throw refuse("No Nathan user has that email");
  const user = await first<{ id: string; email: string; banned: unknown }>(env,
    'SELECT "id" AS id, "email" AS email, "banned" AS banned FROM "user" WHERE lower("email")=lower(?)', email.trim());
  if (!user) throw refuse("No Nathan user has that email");
  return user;
}
const blocked = (value: unknown) => value === 1 || value === "1" || value === true;
function text(value: unknown, max: number, field: string) {
  const v = value ?? "";
  if (typeof v !== "string" || v.length > max || CONTROL.test(v)) throw refuse(field + " must be text up to " + max + " characters");
  return v.trim();
}
function parseRule(rule: unknown) {
  try { return validateRule(rule); }
  catch (error) { throw refuse(error instanceof RuleError ? error.message : "Invalid rule"); }
}
/**
 * Accepts `reportsTo: { email }` as well as `{ user }` (people know emails, rules store ids), then
 * validates. A copy is returned; the input is not changed.
 */
async function resolveRule(env: AuthEnv, rule: unknown): Promise<any> {
  const walk = async (node: any, depth: number): Promise<any> => {
    if (depth > 10 || !node || typeof node !== "object" || Array.isArray(node)) return node;
    if (Array.isArray(node.all)) return { ...node, all: await Promise.all(node.all.map((c: any) => walk(c, depth + 1))) };
    if (Array.isArray(node.any)) return { ...node, any: await Promise.all(node.any.map((c: any) => walk(c, depth + 1))) };
    if (node.not) return { ...node, not: await walk(node.not, depth + 1) };
    if (node.reportsTo && typeof node.reportsTo === "object" && node.reportsTo.email !== undefined && node.reportsTo.user === undefined) {
      const { email, ...rest } = node.reportsTo;
      return { ...node, reportsTo: { ...rest, user: (await userByEmail(env, email)).id } };
    }
    return node;
  };
  return parseRule(await walk(rule, 0));
}
async function ruleUsersExist(env: AuthEnv, rule: unknown) {
  for (const id of ruleUsers(rule))
    if (!await first(env, 'SELECT 1 AS ok FROM "user" WHERE "id"=?', id)) throw refuse("A reportsTo user does not exist");
}
/** Invalidates an evaluation in flight (its compare-and-set fails) after a settings change. */
const bump = (groupId: string) => statement("UPDATE nathan_groups SET eval_seq=eval_seq+1 WHERE id=?", groupId);
const history = (groupId: string, version: number, rule: unknown, actor: GroupActor) => statement(
  "INSERT OR REPLACE INTO nathan_group_rule_history(group_id,version,rule_json,changed_by) VALUES (?,?,?,?)", groupId, version, JSON.stringify(rule), actor.userId);
/** Previews by owners are limited (they reveal counts over directory data). */
const PREVIEWS_PER_HOUR = 60;
async function previewAllowed(env: AuthEnv, userId: string) {
  const hour = Math.floor(Date.now() / 3600000);
  const row = await env.DB.prepare("INSERT INTO nathan_mcp_limits(id,request_count,expires_at) VALUES (?,1,?) " +
    "ON CONFLICT(id) DO UPDATE SET request_count=request_count+1 RETURNING request_count").bind("group-preview:" + userId + ":" + hour, (hour + 2) * 3600)
    .first<{ request_count: number }>();
  return Boolean(row && row.request_count <= PREVIEWS_PER_HOUR);
}
/** Refuses a rule an owner (not an administrator) writes that would put themselves in. */
async function refuseSelfAdmission(env: AuthEnv, actor: GroupActor, group: { id: string; rule_json: string | null }, rule: unknown) {
  if (actor.admin) return;
  const desired = await desiredMembers(env, group, rule);
  const member = await first(env, "SELECT 1 AS ok FROM nathan_group_members WHERE group_id=? AND user_id=?", group.id, actor.userId);
  if (desired.has(actor.userId) && !member) throw refuse("This rule would add you to the group; ask another owner or an administrator", 403);
}
/** A rule must stay within the member limit when it is saved, not only when it is evaluated. */
async function refuseOversized(env: AuthEnv, rule: unknown) {
  try { await desiredMembers(env, { id: "", rule_json: null }, rule); }
  catch { throw refuse("The rule matches more than " + GROUP_LIMITS.members + " people"); }
}
const audit = (actor: GroupActor, action: string, target: string, outcome = "succeeded") =>
  auditStatement(actor.userId, action, target.slice(0, 300), outcome);
async function auditRefusal(env: AuthEnv, actor: GroupActor, action: string, target: string) {
  await env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
    .bind(crypto.randomUUID(), actor.userId, action, target.slice(0, 300), "rejected").run().catch(() => {});
}

// ---- reads ------------------------------------------------------------------------------------------

async function names(env: AuthEnv, ids: string[]) {
  const out: Record<string, { email: string; name: string }> = {};
  for (let i = 0; i < ids.length; i += 90) {
    const chunk = ids.slice(i, i + 90);
    if (!chunk.length) continue;
    for (const r of await rows<{ id: string; email: string; name: string }>(env,
      'SELECT "id" AS id, "email" AS email, coalesce("name",\'\') AS name FROM "user" WHERE "id" IN (' + chunk.map(() => "?").join(",") + ")", ...chunk))
      out[r.id] = { email: r.email, name: r.name };
  }
  return out;
}
function attestation(group: { attested_at: number | null; created_at: number }, hasPrimary: boolean) {
  if (!hasPrimary) return { status: "no_owner" as const, dueAt: null };
  const since = Number(group.attested_at ?? group.created_at);
  const now = Math.floor(Date.now() / 1000);
  const dueAt = since + ATTESTATION.dueDays * 86400;
  return { status: now >= since + ATTESTATION.freezeDays * 86400 ? "overdue" as const : now >= dueAt ? "due" as const : "ok" as const,
    dueAt, freezesAt: since + ATTESTATION.freezeDays * 86400, lastAttestedAt: group.attested_at };
}

/** Groups the actor can see (administrators: all; owners: theirs), with counts and status. */
export async function listGroups(env: AuthEnv, actor: GroupActor, query: { search?: string; kind?: string; attention?: boolean } = {}) {
  const where: string[] = [], params: unknown[] = [];
  if (!actor.admin) { where.push("g.id IN (SELECT group_id FROM nathan_group_owners WHERE user_id=?)"); params.push(actor.userId); }
  if (query.kind && ["static", "rule", "generated"].includes(query.kind)) { where.push("g.kind=?"); params.push(query.kind); }
  if (query.search) { where.push("(g.id LIKE ? ESCAPE '\\' OR g.name LIKE ? ESCAPE '\\')"); const like = "%" + query.search.replace(/[%_\\]/g, "\\$&").slice(0, 100) + "%"; params.push(like, like); }
  const list = await rows<any>(env,
    "SELECT g.id, g.name, g.description, g.source, g.kind, g.state, g.frozen_reason, g.orphaned, g.generator_id, g.attested_at, g.created_at, g.evaluated_at, " +
    "(SELECT count(*) FROM nathan_group_members m WHERE m.group_id=g.id) AS members, " +
    "(SELECT count(*) FROM nathan_rbac_grants r WHERE r.principal_type='group' AND r.principal_id=g.id) AS grants, " +
    "(SELECT u.\"email\" FROM nathan_group_owners o JOIN \"user\" u ON u.\"id\"=o.user_id WHERE o.group_id=g.id AND o.role='primary') AS primary_owner, " +
    "(SELECT count(*) FROM nathan_group_owners o JOIN \"user\" u ON u.\"id\"=o.user_id WHERE o.group_id=g.id AND o.role='primary' AND ifnull(u.\"banned\",0) NOT IN (1,'1')) AS has_primary, " +
    "(SELECT o.role FROM nathan_group_owners o WHERE o.group_id=g.id AND o.user_id=?) AS my_role " +
    "FROM nathan_groups g" + (where.length ? " WHERE " + where.join(" AND ") : "") + " ORDER BY g.state='frozen' DESC, g.kind, g.name LIMIT 1000",
    actor.userId, ...params);
  const groups = list.map(g => {
    const att = attestation(g, Number(g.has_primary) > 0);
    return { id: g.id, name: g.name, description: g.description, kind: g.kind, source: g.source, state: g.state, frozenReason: g.frozen_reason,
      orphaned: Boolean(Number(g.orphaned)), generator: g.generator_id, members: Number(g.members), grants: Number(g.grants),
      primaryOwner: g.primary_owner, myRole: actor.admin ? (g.my_role ?? "admin") : g.my_role, attestation: att, evaluatedAt: g.evaluated_at };
  });
  const filtered = query.attention ? groups.filter(g => g.state === "frozen" || g.attestation.status !== "ok" || g.orphaned) : groups;
  return {
    groups: filtered,
    summary: {
      total: groups.length, frozen: groups.filter(g => g.state === "frozen").length,
      attestationDue: groups.filter(g => g.attestation.status === "due" || g.attestation.status === "overdue").length,
      withoutOwner: groups.filter(g => g.attestation.status === "no_owner" && g.source !== "scim").length,
      orphaned: groups.filter(g => g.orphaned).length
    }
  };
}

/** One group: rule, owners, members (paged), overrides, held change, attestation and grants. */
export async function groupDetail(env: AuthEnv, actor: GroupActor, id: unknown, page: { offset?: number; search?: string } = {}) {
  const { group, role } = await authorize(env, actor, id, "read");
  const offset = Math.max(0, Math.min(Number(page.offset) || 0, 100000));
  const search = typeof page.search === "string" && page.search ? "%" + page.search.replace(/[%_\\]/g, "\\$&").slice(0, 100) + "%" : null;
  const [owners, members, total, overrides, pending, grants, history] = await Promise.all([
    rows<any>(env, "SELECT o.user_id AS id, o.role, o.created_at, u.\"email\" AS email, u.\"name\" AS name, ifnull(u.\"banned\",0) IN (1,'1') AS blocked " +
      "FROM nathan_group_owners o JOIN \"user\" u ON u.\"id\"=o.user_id WHERE o.group_id=? ORDER BY o.role='primary' DESC, u.\"email\"", group.id),
    rows<any>(env, "SELECT m.user_id AS id, m.reason, m.created_at, u.\"email\" AS email, u.\"name\" AS name, p.title, p.department, p.cost_center AS costCenter, p.level " +
      "FROM nathan_group_members m JOIN \"user\" u ON u.\"id\"=m.user_id LEFT JOIN nathan_user_profiles p ON p.user_id=m.user_id WHERE m.group_id=?" +
      (search ? " AND (u.\"email\" LIKE ? ESCAPE '\\' OR u.\"name\" LIKE ? ESCAPE '\\')" : "") + " ORDER BY u.\"email\" LIMIT 100 OFFSET ?",
      ...[group.id, ...(search ? [search, search] : []), offset]),
    first<{ n: number }>(env, "SELECT count(*) AS n FROM nathan_group_members WHERE group_id=?", group.id),
    rows<any>(env, "SELECT o.user_id AS id, o.effect, o.expires_at AS expiresAt, o.reason, o.created_at AS createdAt, o.created_by AS createdBy, u.\"email\" AS email " +
      "FROM nathan_group_overrides o JOIN \"user\" u ON u.\"id\"=o.user_id WHERE o.group_id=? ORDER BY o.created_at DESC LIMIT 500", group.id),
    first<any>(env, "SELECT adds_json, removes_json, fingerprint, current_count, updated_at FROM nathan_group_pending WHERE group_id=?", group.id),
    rows<any>(env, "SELECT r.app_id AS app, r.role_key AS role FROM nathan_rbac_grants r WHERE r.principal_type='group' AND r.principal_id=? ORDER BY r.app_id, r.role_key", group.id),
    rows<any>(env, "SELECT attested_by AS attestedBy, member_count AS members, created_at AS at, note FROM nathan_group_attestations WHERE group_id=? ORDER BY created_at DESC LIMIT 8", group.id)
  ]);
  const rule = group.rule_json ? JSON.parse(group.rule_json) : null;
  const refNames = rule ? await names(env, ruleUsers(rule)) : {};
  let held = null;
  if (pending) {
    const adds: string[] = JSON.parse(pending.adds_json), removes: string[] = JSON.parse(pending.removes_json);
    const who = await names(env, [...adds.slice(0, 50), ...removes.slice(0, 50)]);
    held = { adds: adds.length, removes: removes.length, members: Number(pending.current_count), updatedAt: pending.updated_at, fingerprint: pending.fingerprint,
      sampleAdds: adds.slice(0, 50).map(i => who[i]?.email ?? i), sampleRemoves: removes.slice(0, 50).map(i => who[i]?.email ?? i) };
  }
  const attesters = await names(env, history.map(h => h.attestedBy));
  const hasPrimary = owners.some(o => o.role === "primary" && !Number(o.blocked));
  const generator = group.generator_id ? await first<any>(env, "SELECT id, name, kind, attribute, scope FROM nathan_group_generators WHERE id=?", group.generator_id) : null;
  return {
    group: { id: group.id, name: group.name, description: group.description, kind: group.kind, source: group.source, state: group.state,
      frozenReason: group.frozen_reason, frozenAt: group.frozen_at, orphaned: Boolean(Number(group.orphaned)), populated: Boolean(Number(group.populated)),
      evaluatedAt: group.evaluated_at, createdAt: group.created_at, ruleVersion: group.rule_version,
      rule, ruleText: rule ? describeRule(rule, Object.fromEntries(Object.entries(refNames).map(([k, v]) => [k, v.name || v.email]))) : null,
      ruleRefs: Object.fromEntries(Object.entries(refNames).map(([k, v]) => [k, v.email])),
      generator },
    openApproval: { required: groupApprovalConfiguration(env, group.id).required },
    myRole: role,
    can: {
      // Rule groups: any owner; a static group becomes a rule group only by an administrator;
      // generated groups take their rule from the generator; SCIM-mapped groups from the directory.
      editRule: group.source !== "scim" && (group.kind === "rule" || (group.kind === "static" && actor.admin)),
      editMembers: group.kind === "static" && group.source !== "scim",
      overrides: group.kind !== "static",
      unfreeze: role === "admin" || role === "primary",
      manageOwners: role === "admin" || role === "primary",
      attest: role === "admin" || role === "primary",
      delete: (role === "admin" || role === "primary") && group.source !== "scim"
    },
    owners: owners.map(o => ({ id: o.id, email: o.email, name: o.name, role: o.role, blocked: Boolean(Number(o.blocked)), since: o.created_at })),
    members: { total: Number(total?.n ?? 0), offset, items: members.map(m => ({ id: m.id, email: m.email, name: m.name, reason: m.reason, since: m.created_at,
      title: m.title, department: m.department, costCenter: m.costCenter, level: m.level })) },
    overrides: overrides.map(o => ({ ...o, expired: o.expiresAt !== null && o.expiresAt <= Math.floor(Date.now() / 1000) })),
    held, grants,
    attestation: { ...attestation(group, hasPrimary), history: history.map(h => ({ ...h, attestedBy: attesters[h.attestedBy]?.email ?? h.attestedBy })) }
  };
}

/** What a rule would do to a group (or, without a group, who it matches). Read-only. */
export async function previewRule(env: AuthEnv, actor: GroupActor, input: { group?: unknown; rule: unknown }) {
  const rule = await resolveRule(env, input.rule);
  await ruleUsersExist(env, rule);
  let target: { id: string; rule_json: string | null; populated: number } = { id: "", rule_json: null, populated: 0 };
  if (input.group !== undefined && input.group !== null && input.group !== "") target = (await authorize(env, actor, input.group, "owner")).group;
  else if (!actor.admin) throw refuse("Only administrators preview rules outside a group", 403);
  if (!actor.admin) {
    if (!await previewAllowed(env, actor.userId)) throw refuse("Too many previews; try again in an hour", 429);
    await env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), actor.userId, "group_preview", target.id, "succeeded").run();
  }
  const diff = await membershipDiff(env, target, rule);
  const desired = await desiredMembers(env, target, rule);
  const who = await names(env, [...diff.adds.slice(0, 25).map(a => a[0]), ...diff.removes.slice(0, 25)]);
  const refNames = await names(env, ruleUsers(rule));
  return {
    rule, ruleText: describeRule(rule, Object.fromEntries(Object.entries(refNames).map(([k, v]) => [k, v.name || v.email]))),
    matches: desired.size, current: diff.current, adds: diff.adds.length, removes: diff.removes.length,
    // Owners see who would leave (current members) but only how many would join: names of people
    // outside the group would reveal directory data about them.
    sampleAdds: actor.admin ? diff.adds.slice(0, 25).map(a => who[a[0]]?.email ?? a[0]) : [],
    sampleRemoves: diff.removes.slice(0, 25).map(i => who[i]?.email ?? i),
    wouldFreeze: Boolean(target.id) && freezes({ current: diff.current, adds: diff.adds.length, removes: diff.removes.length, populated: Boolean(Number(target.populated)) })
  };
}

// ---- writes -----------------------------------------------------------------------------------------

const after = (env: AuthEnv, groupId: string) => evaluateNow(env, groupId).catch(() => null);

async function createGroup(env: AuthEnv, actor: GroupActor, body: any) {
  if (!actor.admin) throw refuse("Only administrators create groups", 403);
  if (!isGroupId(body.id)) throw refuse("Group ids are lowercase letters, digits, - or _, starting with a letter");
  const name = text(body.name, 100, "Name");
  if (!name) throw refuse("Give the group a name");
  const description = text(body.description, 200, "Description");
  const kind = body.kind === "rule" ? "rule" : body.kind === "static" || body.kind === undefined ? "static" : null;
  if (!kind) throw refuse("A new group is static or rule");
  const rule = kind === "rule" ? await resolveRule(env, body.rule) : null;
  if (rule) { await ruleUsersExist(env, rule); await refuseOversized(env, rule); }
  if (await first(env, "SELECT 1 AS ok FROM nathan_groups WHERE id=?", body.id)) throw refuse("A group with that id already exists");
  if (Number((await first<{ n: number }>(env, "SELECT count(*) AS n FROM nathan_groups WHERE kind<>'generated'"))?.n ?? 0) >= MAX_STATIC_AND_RULE_GROUPS) throw refuse("Too many groups");
  const owner = body.owner ? await userByEmail(env, body.owner) : null;
  if (owner && blocked(owner.banned)) throw refuse("A blocked user cannot own a group");
  await commit(env, [
    statement("INSERT INTO nathan_groups(id,name,description,created_by,kind,rule_json,rule_version) VALUES (?,?,?,?,?,?,?)",
      body.id, name, description, actor.userId, kind, rule ? JSON.stringify(rule) : null, rule ? 1 : 0),
    ...(owner ? [statement("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES (?,?,'primary',?)", body.id, owner.id, actor.userId)] : []),
    ...(rule ? [history(body.id, 1, rule, actor)] : []),
    changeStatement({ kind: "group.upserted", principalType: "group", principalId: body.id, detail: { kind }, actor: actor.userId }),
    audit(actor, "group_create", body.id + ":" + kind)
  ]);
  const evaluation = rule ? await after(env, body.id) : null;
  return { group: body.id, kind, evaluation };
}

async function setRule(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "owner");
  if (group.source === "scim") throw refuse("Membership of SCIM-mapped groups is managed by the directory");
  if (group.kind === "generated") throw refuse("A generated group's rule comes from its generator; change the generator");
  if (group.kind === "static" && !actor.admin) throw refuse("Only administrators turn a static group into a rule group", 403);
  const rule = await resolveRule(env, body.rule);
  await ruleUsersExist(env, rule);
  const json = JSON.stringify(rule);
  if (json === group.rule_json) return { group: group.id, changed: false };
  await refuseOversized(env, rule);
  await refuseSelfAdmission(env, actor, group, rule);
  const converting = group.kind === "static";
  const members = converting ? Number((await first<{ n: number }>(env, "SELECT count(*) AS n FROM nathan_group_members WHERE group_id=?", group.id))?.n ?? 0) : 0;
  // An owner's rule filling a group never populated before is not a "first population": it freezes
  // like any other large change (only an administrator's first rule is exempt).
  const populated = converting ? (members > 0 || !actor.admin ? 1 : 0) : (!actor.admin ? 1 : Number(group.populated));
  await commit(env, [
    statement("UPDATE nathan_groups SET kind='rule', rule_json=?, rule_version=rule_version+1, populated=?, eval_seq=eval_seq+1, updated_at=unixepoch() WHERE id=?",
      json, populated, group.id),
    history(group.id, Number(group.rule_version) + 1, rule, actor),
    // Converting: existing hand-made members become the evaluator's, so the rule decides them now
    // (a large difference freezes for the primary owner, like any other change).
    ...(converting ? [statement("UPDATE nathan_group_members SET reason='rule' WHERE group_id=? AND reason IN ('manual','legacy')", group.id)] : []),
    changeStatement({ kind: "group.rule_changed", principalType: "group", principalId: group.id, detail: { version: Number(group.rule_version) + 1 }, actor: actor.userId }),
    audit(actor, "group_rule_set", group.id + ":v" + (Number(group.rule_version) + 1))
  ]);
  return { group: group.id, changed: true, evaluation: await after(env, group.id) };
}

async function setMember(env: AuthEnv, actor: GroupActor, body: any, add: boolean) {
  const { group } = await authorize(env, actor, body.group, "owner");
  if (group.source === "scim") throw refuse("Membership of SCIM-mapped groups is managed by the directory");
  if (group.kind !== "static") throw refuse("Members of a rule group come from its rule; use an include or exclude override");
  const user = await userByEmail(env, body.email);
  if (add && user.id === actor.userId && !actor.admin) throw refuse("Ask another owner or an administrator to add you", 403);
  if (add && blocked(user.banned)) throw refuse("A blocked user cannot be added");
  const present = await first(env, "SELECT 1 AS ok FROM nathan_group_members WHERE group_id=? AND user_id=?", group.id, user.id);
  if (add === Boolean(present)) return { group: group.id, changed: false };
  if (group.state === "frozen" && add) throw refuse("The group is frozen; its primary owner must review it first");
  await commit(env, add ? [
    statement("INSERT INTO nathan_group_members(group_id,user_id,added_by,reason) VALUES (?,?,?,'manual')", group.id, user.id, actor.userId),
    changeStatement({ kind: "member.added", principalType: "user", principalId: user.id, detail: { group: group.id, source: actor.admin ? "studio" : "owner" }, actor: actor.userId }),
    audit(actor, "group_member_add", group.id + ":" + user.id)
  ] : [
    statement("DELETE FROM nathan_group_members WHERE group_id=? AND user_id=?", group.id, user.id),
    changeStatement({ kind: "member.removed", principalType: "user", principalId: user.id, detail: { group: group.id, source: actor.admin ? "studio" : "owner" }, actor: actor.userId }),
    audit(actor, "group_member_remove", group.id + ":" + user.id)
  ]);
  return { group: group.id, changed: true };
}

async function setOverride(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "owner");
  if (group.kind === "static") throw refuse("Overrides apply to rule and generated groups; add or remove members directly");
  const user = await userByEmail(env, body.email);
  const effect = body.effect === "include" || body.effect === "exclude" ? body.effect : null;
  if (!effect) throw refuse("An override includes or excludes someone");
  // An owner never sets an override on themselves, either way (an exclusion of oneself, set to
  // expire, would replace another owner's permanent exclusion).
  if (user.id === actor.userId && !actor.admin) throw refuse("Ask another owner or an administrator to change overrides for you", 403);
  if (effect === "include" && blocked(user.banned)) throw refuse("A blocked user cannot be included");
  let expiresAt: number | null = null;
  if (body.expiresAt !== undefined && body.expiresAt !== null && body.expiresAt !== "") {
    const at = typeof body.expiresAt === "number" ? body.expiresAt : Math.floor(Date.parse(String(body.expiresAt)) / 1000);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(at) || at <= now + 60 || at > now + 366 * 86400) throw refuse("A temporary override ends between one minute and a year from now");
    expiresAt = Math.floor(at);
  }
  const reason = text(body.reason, 200, "Reason");
  await commit(env, [
    statement("INSERT INTO nathan_group_overrides(group_id,user_id,effect,expires_at,reason,created_by) VALUES (?,?,?,?,?,?) " +
      "ON CONFLICT(group_id,user_id) DO UPDATE SET effect=excluded.effect, expires_at=excluded.expires_at, reason=excluded.reason, created_by=excluded.created_by, created_at=unixepoch()",
      group.id, user.id, effect, expiresAt, reason, actor.userId),
    bump(group.id),
    audit(actor, "group_override_set", group.id + ":" + user.id + ":" + effect + (expiresAt ? ":temporary" : ":permanent"))
  ]);
  return { group: group.id, override: { user: user.email, effect, expiresAt }, evaluation: await after(env, group.id) };
}

async function removeOverride(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "owner");
  const user = await userByEmail(env, body.email);
  const existing = await first<{ effect: string }>(env, "SELECT effect FROM nathan_group_overrides WHERE group_id=? AND user_id=?", group.id, user.id);
  if (!existing) return { group: group.id, changed: false };
  if (user.id === actor.userId && !actor.admin) throw refuse("Ask another owner or an administrator to change overrides for you", 403);
  await commit(env, [
    statement("DELETE FROM nathan_group_overrides WHERE group_id=? AND user_id=?", group.id, user.id),
    bump(group.id),
    audit(actor, "group_override_remove", group.id + ":" + user.id)
  ]);
  return { group: group.id, changed: true, evaluation: await after(env, group.id) };
}

async function setOwner(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "primary");
  if (group.source === "scim") throw refuse("SCIM-mapped groups are managed by the directory");
  const user = await userByEmail(env, body.email);
  const role = body.role;
  if (role !== "primary" && role !== "secondary" && role !== "none") throw refuse("Owner role is primary, secondary or none");
  const current = await first<{ role: string }>(env, "SELECT role FROM nathan_group_owners WHERE group_id=? AND user_id=?", group.id, user.id);
  if ((current?.role ?? "none") === role) return { group: group.id, changed: false };
  if (role !== "none" && blocked(user.banned)) throw refuse("A blocked user cannot own a group");
  const statements: Statement[] = [];
  if (role === "primary") {
    if (body.confirm !== "CONFIRM TRANSFER " + group.id + " TO " + user.email.toLowerCase()) throw refuse("Explicit confirmation required");
    // The previous primary owner stays on as a secondary owner.
    statements.push(statement("UPDATE nathan_group_owners SET role='secondary' WHERE group_id=? AND role='primary'", group.id),
      statement("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES (?,?,'primary',?) ON CONFLICT(group_id,user_id) DO UPDATE SET role='primary'",
        group.id, user.id, actor.userId));
  } else if (role === "secondary") {
    if (current?.role === "primary") throw refuse("Transfer the primary role to someone else first");
    statements.push(statement("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) VALUES (?,?,'secondary',?)", group.id, user.id, actor.userId));
  } else {
    if (current?.role === "primary" && !actor.admin) throw refuse("Transfer the primary role to someone else first");
    if (body.confirm !== "CONFIRM REMOVE OWNER " + group.id + " " + user.email.toLowerCase()) throw refuse("Explicit confirmation required");
    statements.push(statement("DELETE FROM nathan_group_owners WHERE group_id=? AND user_id=?", group.id, user.id));
  }
  await commit(env, [...statements,
    changeStatement({ kind: "group.owner_changed", principalType: "group", principalId: group.id, detail: { user: user.id, role }, actor: actor.userId }),
    audit(actor, "group_owner_set", group.id + ":" + user.id + ":" + role)]);
  return { group: group.id, owner: user.email, role, changed: true };
}

export type HeldUnfreezeTransaction = {
  /** Internal bridge-only receipt/authority assertions; never read from browser JSON. */
  assertions?: GroupAssertion[];
  statements?: GroupStatement[];
  expected?: { evalSeq: number; approvalSeq: number; ruleVersion: number; fingerprint: string; addsJson: string; removesJson: string };
  deferEvaluation?: boolean;
};

/** Native execution primitive. Public callers use applyGroupOperation, including its required-approval gate. */
export async function executeHeldUnfreeze(env: AuthEnv, actor: GroupActor, body: any, transaction: HeldUnfreezeTransaction = {}) {
  const { group } = await authorize(env, actor, body.group, "primary");
  if (group.state !== "frozen") return { group: group.id, changed: false };
  if (group.frozen_reason === "attestation") throw refuse("This group is frozen for a missed attestation; attest to unfreeze it");
  if (body.confirm !== "CONFIRM UNFREEZE " + group.id) throw refuse("Explicit confirmation required");
  const pending = await first<Pending>(env, "SELECT * FROM nathan_group_pending WHERE group_id=?", group.id);
  // The approval names the change that was reviewed: if the held change moved on since, review again.
  if (!pending || !pending.fingerprint || body.fingerprint !== pending.fingerprint)
    throw refuse("The held change has changed since you reviewed it; review it again before approving");
  const summary = "+" + JSON.parse(pending.adds_json).length + "-" + JSON.parse(pending.removes_json).length;
  const expected = transaction.expected ?? { evalSeq: group.eval_seq, approvalSeq: group.approval_seq,
    ruleVersion: group.rule_version, fingerprint: pending.fingerprint, addsJson: pending.adds_json, removesJson: pending.removes_json };
  await commit(env, guardedGroupStatements([
    { sql: `EXISTS(SELECT 1 FROM nathan_groups g JOIN nathan_group_pending p ON p.group_id=g.id
        WHERE g.id=? AND g.state='frozen' AND g.frozen_reason='change' AND g.eval_seq=? AND g.approval_seq=?
        AND g.rule_version=? AND p.fingerprint=? AND p.adds_json=? AND p.removes_json=?)`,
      params: [group.id, expected.evalSeq, expected.approvalSeq, expected.ruleVersion, expected.fingerprint, expected.addsJson, expected.removesJson] },
    groupActorAssertion(env, actor, group.id),
    ...(transaction.assertions ?? [])
  ], [
    statement("UPDATE nathan_groups SET state='active', frozen_reason=NULL, frozen_at=NULL, eval_seq=eval_seq+1, updated_at=unixepoch() WHERE id=? AND state='frozen'", group.id),
    statement("UPDATE nathan_group_pending SET approved_adds_json=adds_json, approved_removes_json=removes_json, approved_by=?, approved_at=unixepoch(), " +
      "adds_json='[]', removes_json='[]', fingerprint=NULL WHERE group_id=? AND fingerprint=?", actor.userId, group.id, pending.fingerprint),
    changeStatement({ kind: "group.unfrozen", principalType: "group", principalId: group.id, detail: { cause: "approved" }, actor: actor.userId }),
    ...(transaction.deferEvaluation ? [statement("INSERT OR IGNORE INTO nathan_group_eval_queue(group_id) VALUES (?)", group.id)] : []),
    audit(actor, "group_unfreeze", group.id + ":" + summary),
    ...(transaction.statements ?? [])
  ]));
  return { group: group.id, changed: true, evaluation: transaction.deferEvaluation ? null : await after(env, group.id) };
}

const unfreeze = (env: AuthEnv, actor: GroupActor, body: any) => executeHeldUnfreeze(env, actor, body);

async function attest(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "primary");
  const note = text(body.note, 500, "Note");
  const ids = (await rows<{ user_id: string }>(env, "SELECT user_id FROM nathan_group_members WHERE group_id=?", group.id)).map(r => r.user_id);
  const statements: Statement[] = [
    statement("INSERT INTO nathan_group_attestations(id,group_id,attested_by,member_count,members_sha256,note) VALUES (?,?,?,?,?,?)",
      crypto.randomUUID(), group.id, actor.userId, ids.length, await membersHash(ids), note),
    statement("UPDATE nathan_groups SET attested_at=unixepoch(), attested_by=?, updated_at=unixepoch() WHERE id=?", actor.userId, group.id),
    changeStatement({ kind: "group.attested", principalType: "group", principalId: group.id, detail: { members: ids.length }, actor: actor.userId }),
    audit(actor, "group_attest", group.id + ":" + ids.length)
  ];
  if (group.state === "frozen" && group.frozen_reason === "attestation") statements.push(
    statement("UPDATE nathan_groups SET state='active', frozen_reason=NULL, frozen_at=NULL, eval_seq=eval_seq+1 WHERE id=? AND frozen_reason='attestation'", group.id),
    changeStatement({ kind: "group.unfrozen", principalType: "group", principalId: group.id, detail: { cause: "attested" }, actor: actor.userId }));
  await commit(env, statements);
  if (group.kind !== "static") await after(env, group.id);
  return { group: group.id, members: ids.length };
}

async function deleteGroup(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "primary");
  if (group.source === "scim" && !actor.admin) throw refuse("SCIM-mapped groups are managed by the directory");
  if (group.kind === "generated") throw refuse("A generated group comes back while its generator runs; change or delete the generator");
  if (body.confirm !== "CONFIRM DELETE GROUP " + group.id) throw refuse("Explicit confirmation required");
  await commit(env, [
    // Every role grant the group carried is revoked visibly in the feed, not only by cascade.
    statement("INSERT INTO nathan_rbac_changes(kind,app_id,principal_type,principal_id,detail,actor) SELECT 'grant.revoked',app_id,'group',principal_id," +
      "json_object('role',role_key,'cause','group.deleted'),? FROM nathan_rbac_grants WHERE principal_type='group' AND principal_id=? ORDER BY app_id,role_key", actor.userId, group.id),
    statement("DELETE FROM nathan_rbac_grants WHERE principal_type='group' AND principal_id=?", group.id),
    statement("DELETE FROM nathan_groups WHERE id=?", group.id),
    changeStatement({ kind: "group.deleted", principalType: "group", principalId: group.id, actor: actor.userId }),
    audit(actor, "group_delete", group.id)
  ]);
  return { deleted: group.id, note: "Its memberships, owners, overrides and grants were removed with it" };
}

async function updateGroup(env: AuthEnv, actor: GroupActor, body: any) {
  const { group } = await authorize(env, actor, body.group, "primary");
  const name = body.name === undefined ? group.name : text(body.name, 100, "Name");
  if (!name) throw refuse("Give the group a name");
  const description = body.description === undefined ? group.description : text(body.description, 200, "Description");
  if (group.kind === "generated" && name !== group.name) throw refuse("A generated group's name comes from its generator");
  await commit(env, [
    statement("UPDATE nathan_groups SET name=?, description=?, updated_at=unixepoch() WHERE id=?", name, description, group.id),
    changeStatement({ kind: "group.upserted", principalType: "group", principalId: group.id, actor: actor.userId }),
    audit(actor, "group_update", group.id)
  ]);
  return { group: group.id };
}

// ---- generators ---------------------------------------------------------------------------------

export async function listGenerators(env: AuthEnv) {
  const list = await rows<any>(env, "SELECT g.*, u.\"email\" AS owner_email, (SELECT count(*) FROM nathan_groups x WHERE x.generator_id=g.id) AS groups, " +
    "(SELECT count(*) FROM nathan_groups x WHERE x.generator_id=g.id AND x.orphaned=1) AS orphaned FROM nathan_group_generators g LEFT JOIN \"user\" u ON u.\"id\"=g.owner_id ORDER BY g.name");
  return { generators: list.map(g => ({ id: g.id, name: g.name, kind: g.kind, attribute: g.attribute, scope: g.scope,
    filter: g.filter_json ? JSON.parse(g.filter_json) : null, filterText: g.filter_json ? describeRule(JSON.parse(g.filter_json)) : null,
    owner: g.owner_email, enabled: Boolean(Number(g.enabled)), groups: Number(g.groups), orphaned: Number(g.orphaned), updatedAt: g.updated_at })) };
}

async function upsertGenerator(env: AuthEnv, actor: GroupActor, body: any) {
  if (!actor.admin) throw refuse("Only administrators manage generators", 403);
  if (typeof body.id !== "string" || !GENERATOR_ID.test(body.id)) throw refuse("Generator ids are 2 to 31 lowercase letters, digits or -, starting with a letter");
  const name = text(body.name, 100, "Name");
  if (!name) throw refuse("Give the generator a name");
  const kind = body.kind === "attribute" || body.kind === "manager" ? body.kind : null;
  if (!kind) throw refuse("A generator makes groups per attribute value or per manager");
  const attribute = kind === "attribute" ? body.attribute : null;
  if (kind === "attribute" && !["costCenter", "department", "division", "organization", "title", "employeeType", "level"].includes(attribute))
    throw refuse("Choose an attribute: cost center, department, division, organization, title, employee type or level");
  const scope = kind === "manager" ? body.scope : null;
  if (kind === "manager" && scope !== "direct" && scope !== "all") throw refuse("Choose direct reports or the whole organization");
  const filter = body.filter === undefined || body.filter === null ? null : await resolveRule(env, body.filter);
  if (filter) await ruleUsersExist(env, filter);
  const owner = body.owner ? await userByEmail(env, body.owner) : null;
  if (owner && blocked(owner.banned)) throw refuse("A blocked user cannot own groups");
  const shape = { kind, attribute, scope, filter_json: filter ? JSON.stringify(filter) : null };
  const before = await first<{ owner_id: string | null }>(env, "SELECT owner_id FROM nathan_group_generators WHERE id=?", body.id);
  // Preview the values now so a generator that would exceed the limits is refused before it runs.
  const keys = await generatorKeys(env, shape as GeneratorRow);
  const existing = await first<{ n: number }>(env, "SELECT count(*) AS n FROM nathan_groups WHERE kind='generated'");
  if (!await first(env, "SELECT 1 AS ok FROM nathan_group_generators WHERE id=?", body.id) && Number(existing?.n ?? 0) + keys.size > GROUP_LIMITS.generatedGroups)
    throw refuse("This generator would create more than " + GROUP_LIMITS.generatedGroups + " groups in total");
  const enabled = body.enabled === false ? 0 : 1;
  await commit(env, [
    statement("INSERT INTO nathan_group_generators(id,name,kind,attribute,scope,filter_json,owner_id,enabled,created_by) VALUES (?,?,?,?,?,?,?,?,?) " +
      "ON CONFLICT(id) DO UPDATE SET name=excluded.name, kind=excluded.kind, attribute=excluded.attribute, scope=excluded.scope, filter_json=excluded.filter_json, " +
      "owner_id=excluded.owner_id, enabled=excluded.enabled, updated_at=unixepoch()",
      body.id, name, kind, attribute, scope, shape.filter_json, owner?.id ?? null, enabled, actor.userId),
    statement("UPDATE nathan_group_eval_state SET generators_dirty=1 WHERE id='primary'"),
    // A new generator owner becomes primary owner of its existing groups; the previous one stays secondary.
    ...(before && owner && before.owner_id !== owner.id ? [
      statement("UPDATE nathan_group_owners SET role='secondary' WHERE role='primary' AND user_id<>? AND group_id IN (SELECT id FROM nathan_groups WHERE generator_id=?)", owner.id, body.id),
      statement("INSERT INTO nathan_group_owners(group_id,user_id,role,added_by) SELECT id,?,'primary',? FROM nathan_groups WHERE generator_id=? " +
        "ON CONFLICT(group_id,user_id) DO UPDATE SET role='primary'", owner.id, actor.userId, body.id)] : []),
    audit(actor, "group_generator_upsert", body.id + ":" + kind)
  ]);
  const generator = await first<GeneratorRow>(env, "SELECT * FROM nathan_group_generators WHERE id=?", body.id);
  await syncGenerator(env, generator!).catch(() => false);
  return { generator: body.id, groups: keys.size, sample: [...keys.values()].slice(0, 20) };
}

async function deleteGenerator(env: AuthEnv, actor: GroupActor, body: any) {
  if (!actor.admin) throw refuse("Only administrators manage generators", 403);
  const generator = await first<{ id: string }>(env, "SELECT id FROM nathan_group_generators WHERE id=?", body.id);
  if (!generator) throw refuse("Unknown generator", 404);
  if (body.confirm !== "CONFIRM DELETE GENERATOR " + generator.id) throw refuse("Explicit confirmation required");
  // Its groups stay (they may carry grants) and become ordinary rule groups with their last rule.
  await commit(env, [
    statement("UPDATE nathan_groups SET kind='rule', generator_id=NULL, generator_key=NULL WHERE generator_id=?", generator.id),
    statement("DELETE FROM nathan_group_generators WHERE id=?", generator.id),
    audit(actor, "group_generator_delete", generator.id)
  ]);
  return { deleted: generator.id, note: "Its groups were kept as rule groups with their last rule" };
}

/** Generator preview: the groups it would make (read-only). */
export async function previewGenerator(env: AuthEnv, actor: GroupActor, body: any) {
  if (!actor.admin) throw refuse("Only administrators manage generators", 403);
  const kind = body.kind === "attribute" || body.kind === "manager" ? body.kind : null;
  if (!kind) throw refuse("A generator makes groups per attribute value or per manager");
  const filter = body.filter ? await resolveRule(env, body.filter) : null;
  const shape = { kind, attribute: kind === "attribute" ? body.attribute : null, scope: kind === "manager" ? body.scope ?? "direct" : null, filter_json: filter ? JSON.stringify(filter) : null };
  let keys: Map<string, string>;
  try { keys = await generatorKeys(env, shape as GeneratorRow); } catch (error) { throw refuse(error instanceof Error ? error.message : "Invalid generator"); }
  const sample = [...keys.entries()].slice(0, 20);
  const counts = [];
  for (const [key, value] of sample.slice(0, 10)) {
    const rule = generatedRule(shape as GeneratorRow, key, value);
    counts.push({ value, members: (await desiredMembers(env, { id: "", rule_json: null }, rule)).size });
  }
  return { groups: keys.size, sample: sample.map(s => s[1]), counts };
}

// ---- dispatch -----------------------------------------------------------------------------------

const OPERATIONS: Record<string, (env: AuthEnv, actor: GroupActor, body: any) => Promise<unknown>> = {
  "group.create": createGroup, "group.update": updateGroup, "group.delete": deleteGroup, "rule.set": setRule,
  "member.add": (e, a, b) => setMember(e, a, b, true), "member.remove": (e, a, b) => setMember(e, a, b, false),
  "override.set": setOverride, "override.remove": removeOverride, "owner.set": setOwner,
  unfreeze, attest, "generator.upsert": upsertGenerator, "generator.delete": deleteGenerator,
  "work.run": async (e, a) => { if (!a.admin) throw refuse("Only administrators run group work", 403); return runGroupWork(e, { force: true }); }
};
export const GROUP_OPERATIONS = Object.keys(OPERATIONS);

/** Applies one group operation for an authenticated actor. Refusals are audited. */
export async function applyGroupOperation(env: AuthEnv, actor: GroupActor, body: any) {
  const op = body?.op;
  const run = typeof op === "string" ? OPERATIONS[op] : undefined;
  try {
    if (!run) throw refuse("Unknown group operation");
    if (op === "unfreeze" && groupApprovalConfiguration(env, String(body?.group ?? "")).required)
      throw refuse("Open Approval is required for this group. Apply its approved request through the Open Approval workflow.");
    return await run(env, actor, body);
  } catch (error) {
    const target = String(body?.group ?? body?.id ?? op ?? "unknown");
    await auditRefusal(env, actor, "group_" + String(op ?? "unknown").replace(/[^a-z]/g, "_").slice(0, 40), target);
    if (error instanceof GroupRefusal) throw error;
    // Constraint failures (a concurrent change) and the like: a generic, safe refusal.
    throw refuse("Group change rejected");
  }
}
