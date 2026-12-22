/**
 * Member MCP tools: execution. The definitions are in ../mcp/member-tools.mjs.
 *
 * One entry point, executeMemberTool(env, caller, name, args), for tools an ordinary signed-in
 * person may call. It is not wired to a route here; the transport decides who the caller is and
 * which scopes and tools their token allows, then calls this.
 *
 * What this module guarantees, whatever the transport does:
 * - The caller is a user id and never carries an administrator flag. Every service call is made as
 *   `admin: false`, so an administrator gets the member view and a non-owner gets nothing more.
 * - A blocked, SCIM-deprovisioned or unknown account gets nothing, and neither does a session
 *   completed with an App Review code.
 * - People and org reads go through the service behind the /people pages (./people/service.ts), so
 *   the directory's enable switch, population rule and visible-field settings apply. The result is
 *   then copied field by field into the shape the tool advertises, and a field the directory did
 *   not return is not copied: a hidden field is never present, not even as null.
 * - Group reads and writes go through the service behind the /groups page (./groups/service.ts) as a
 *   non-administrator, so ownership, the self-admission rule, frozen groups, SCIM-mapped groups and
 *   the service's own audit rows (refusals included) apply unchanged.
 * - Writes need what the /groups page needs: a passkey verification within the last 15 minutes
 *   on the session that authorized the MCP connection and, as for the
 *   administrator group tools, an exact confirmation.
 * - Arguments are checked against the tool's advertised input schema, and every result against its
 *   output schema (closed objects, bounded strings and arrays) before it is returned.
 * Names, descriptions, statuses and notes are returned as data in their own fields; no message this
 * module writes contains them.
 */
import { isText, isRecord } from "../shared/security.mjs";
import type { JsonValue, JsonObject } from "../shared/json";
import { z } from "zod";
import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { orgChart, personProfile, searchPeople, viewerContext, PeopleRefusal } from "./people/service";
import { applyGroupOperation, groupDetail, listGroups, ownerRole, GroupRefusal } from "./groups/service";
import { groupRow } from "./groups/engine";
import { ACTIVE_GROUP_ACCOUNT } from "./groups/commit-guard";
import { groupApprovalConfiguration } from "./open-approval-config";
import { reviewSession } from "./review-login";
import { PeopleInputError, requestToday } from "../shared/people.mjs";
import { liveSession } from "../shared/token-claims.mjs";
import { MEMBER_LIMITS, isMemberWriteTool, memberRequiredConfirm, memberTool } from "../mcp/member-tools.mjs";

export { MEMBER_LIMITS, MEMBER_READ_TOOLS, MEMBER_SCOPES, MEMBER_TOOLS, MEMBER_WRITE_TOOLS, isMemberWriteTool, memberRequiredConfirm, memberTool } from "../mcp/member-tools.mjs";

/**
 * Who is calling. `sessionId` is the session the caller's authorization is bound to, when the
 * transport knows it (an access token's `sid` or a mounted-site consent): it must be the caller's
 * own live session and carry any passkey verification required for the operation.
 */
export type MemberCaller = { userId: string; sessionId?: string };

export type MemberRefusalCode = "unknown_tool" | "invalid_arguments" | "account_unavailable" | "people_disabled" | "not_member" | "not_found" |
  "step_up_required" | "confirmation_required" | "forbidden" | "operation_rejected" | "rate_limited" | "unavailable";

/** A refusal whose message is safe to show to the caller. */
export class MemberToolRefusal extends Error {
  constructor(readonly code: MemberRefusalCode, message: string, readonly status = 409) { super(message); }
}

const refuse = (code: MemberRefusalCode, message: string, status = 409) => new MemberToolRefusal(code, message, status);
const ACCOUNT_REFUSED = "This account cannot use Nathan's member tools";

type Json = JsonObject;

type DirectoryField = string | number | boolean | null | undefined;

type MemberArguments = {
  q?: string; location?: string; department?: string; id?: string; group?: string; search?: string;
  offset?: number; limit?: number; email?: string; expiresAt?: string; reason?: string; confirm?: string;
};

const CONTROL = /[\x00-\x1f\x7f]/;
const identifier = (value: string): boolean => isText(value) && value.length > 0 && value.length <= 256 && !CONTROL.test(value);

/** The member view, always: these tools never act with administrator rights. */
const member = (userId: string) => ({ userId, admin: false });

/** The /people pages use the browser's local date; a tool call has none, so the date is UTC. */
const today = () => requestToday(null, Date.now());

// ---- bounded copies ----------------------------------------------------------------------------------

// C0 and C1 controls, line and paragraph separators, and the characters that reorder displayed text.
const UNSAFE_LINE = /[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
const UNSAFE_TEXT = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

/** Text for a result: those characters become spaces (tabs and newlines stay when `lines`), then it is cut to `max`. */
function clip(value: DirectoryField, max: number, lines = false): string {
  const text = (isText(value) ? value : value === null || value === undefined ? "" : String(value)).replace(lines ? UNSAFE_TEXT : UNSAFE_LINE, " ");

  if (text.length <= max) return text;
  // Never end on half of a surrogate pair.
  const cut = text.slice(0, max);

  return /[\ud800-\udbff]$/.test(cut) ? cut.slice(0, -1) : cut;
}

const clipOrNull = (value: DirectoryField, max: number) => value === null || value === undefined || value === "" ? null : clip(value, max);

const count = (value: DirectoryField) => {
  const n = Number(value);

  return Number.isSafeInteger(n) && n >= 0 ? Math.min(n, 1000000) : 0;
};

const epoch = (value: DirectoryField) => {
  const n = Number(value);

  return value !== null && value !== undefined && Number.isSafeInteger(n) ? n : null;
};

/** One person as the employee directory lists them. `location` and `pronouns` are copied only when the directory returned them. */
type MemberCard = {
  id: string; name: string; title: string | null; department: string | null; location?: string | null; pronouns?: string | null;
  status?: { emoji: string | null; text: string | null; until: number | null } | null;
  out?: { kind: string; label: string; until: string } | null; directReports?: number;
};

function card(source: any) {
  const out: MemberCard = { id: String(source.id), name: clip(source.name, 200) || "Unnamed member",
    title: clipOrNull(source.title, 256), department: clipOrNull(source.department, 128) };

  if (Object.hasOwn(source, "location")) out.location = clipOrNull(source.location, 80);

  if (Object.hasOwn(source, "pronouns")) out.pronouns = clipOrNull(source.pronouns, 40);
  out.status = source.status ? { emoji: clipOrNull(source.status.emoji, 16), text: clipOrNull(source.status.text, 80), until: epoch(source.status.until) } : null;
  out.out = source.out ? { kind: clip(source.out.kind, 16), label: clip(source.out.label, 40), until: clip(source.out.until, 10) } : null;

  if (source.reports !== undefined) out.directReports = count(source.reports);

  return out;
}

// ---- the caller ------------------------------------------------------------------------------------------

/**
 * The caller's id, once the account is known to be active: it exists, is not blocked and is not
 * deprovisioned by SCIM. With a session id, that session must be the caller's, unexpired and not an
 * App Review session. Everything else is refused with one message.
 */
async function activeCaller(env: AuthEnv, caller: MemberCaller): Promise<string> {
  const denied = () => refuse("account_unavailable", ACCOUNT_REFUSED, 403);
  const userId = caller?.userId;

  if (!identifier(userId)) throw denied();

  if (!await env.DB.prepare('SELECT 1 AS ok FROM "user" u WHERE u.id=? AND ' + ACTIVE_GROUP_ACCOUNT).bind(userId).first()) throw denied();

  if (caller.sessionId !== undefined) {
    if (!identifier(caller.sessionId)) throw denied();

    const session = await env.DB.prepare('SELECT "id","userId","expiresAt" FROM "session" WHERE "id"=? AND "userId"=? LIMIT 1')
      .bind(caller.sessionId, userId).first();

    if (!liveSession(session, { userId, sessionId: caller.sessionId }) || await reviewSession(env, caller.sessionId)) throw denied();
  }

  return userId;
}

export type PasskeyAssurance = { verified: boolean; verifiedAt: number | null; expiresAt: number | null };

/**
 * Check the passkey evidence used by the /groups page. The session must be live, belong to the
 * user, and be eligible for regular sign-in. For an MCP authorization, the transport supplies the
 * session bound to the connection. A passkey sign-in creates a new session, so a stale connection
 * needs to be authorized again.
 */
export async function recentPasskeyOnLiveSession(env: AuthEnv, userId: string, sessionId?: string): Promise<PasskeyAssurance> {
  const none = { verified: false, verifiedAt: null, expiresAt: null } as const;

  if (!identifier(userId) || (sessionId !== undefined && !identifier(sessionId))) return none;

  const rows = (await env.DB.prepare(
    'SELECT a.session_id AS id, a.verified_at AS verifiedAt, s."userId" AS userId, s."expiresAt" AS expiresAt ' +
    'FROM nathan_admin_assurance a JOIN "session" s ON s."id"=a.session_id AND s."userId"=a.user_id ' +
    "WHERE a.user_id=?1 AND a.method='passkey' AND a.verified_at BETWEEN unixepoch()-?2 AND unixepoch() AND (?3 IS NULL OR a.session_id=?3) " +
    "ORDER BY a.verified_at DESC LIMIT 20").bind(userId, MEMBER_LIMITS.stepUpSeconds, sessionId ?? null)
    .all<{ id: string; verifiedAt: number; userId: string; expiresAt: unknown }>()).results;

  for (const row of rows) {
    if (!liveSession(row, { userId, sessionId: row.id }) || await reviewSession(env, row.id)) continue;
    const verifiedAt = Number(row.verifiedAt);

    return { verified: true, verifiedAt, expiresAt: verifiedAt + MEMBER_LIMITS.stepUpSeconds };
  }

  return none;
}

// ---- schemas ---------------------------------------------------------------------------------------------

type JsonSchema = Parameters<typeof z.fromJSONSchema>[0];

const schemas = new Map<string, z.ZodType>();

function compiled(key: string, schema: JsonSchema) {
  let found = schemas.get(key);

  if (!found) { found = z.fromJSONSchema(schema); schemas.set(key, found); }

  return found;
}

function checkedArguments(tool: { name: string; inputSchema: JsonSchema }, args: JsonValue | undefined): MemberArguments {
  const input = args === undefined || args === null ? {} : args;
  const plain = isRecord(input) && (Object.getPrototypeOf(input) === Object.prototype || Object.getPrototypeOf(input) === null);
  const checked = plain ? compiled("in:" + tool.name, tool.inputSchema).safeParse(input) : null;

  if (!checked?.success) throw refuse("invalid_arguments", "Tool arguments do not match its advertised schema", 400);

  if (!isRecord(checked.data)) throw refuse("invalid_arguments", "Expected a tool argument object", 400);

  return checked.data;
}

/** A result that does not fit what the tool advertises is a defect here, and is withheld rather than returned. */
function checkedResult(tool: { name: string; outputSchema: JsonSchema }, result: Json): Json {
  const checked = compiled("out:" + tool.name, tool.outputSchema).safeParse(result);

  if (!checked.success) throw Error("Member tool result does not match its schema");

  return result;
}

// ---- people and org reads --------------------------------------------------------------------------------

async function directorySearch(env: AuthEnv, userId: string, args: MemberArguments): Promise<Json> {
  const limit = args.limit ?? MEMBER_LIMITS.searchDefault;

  if (args.location !== undefined && args.location.trim()) {
    // The directory ignores a filter on a hidden field, which would return everyone as if they matched.
    const { visible } = await viewerContext(env, member(userId));

    if (!visible.has("location")) throw refuse("invalid_arguments", "Location is not shown in this directory, so it cannot be used as a filter", 400);
  }

  const found = await searchPeople(env, member(userId), { search: args.q, department: args.department, location: args.location, offset: args.offset ?? 0, today: today() });
  const people = found.people.slice(0, limit);

  return { people: people.map(card), total: count(found.total), offset: found.offset, limit, hasMore: found.more || found.people.length > people.length };
}

async function directoryPerson(env: AuthEnv, userId: string, args: MemberArguments): Promise<Json> {
  const profile = await personProfile(env, member(userId), args.id, today());

  const optional: Partial<Record<"email" | "phone" | "timezone" | "bio" | "birthday" | "startDate", string>> = {};

  // Optional fields: the directory returns null for a field members may not see. Null is not copied.
  const copy = (key: "email" | "phone" | "timezone" | "bio" | "birthday" | "startDate", max: number, lines = false) => {
    const value = profile[key];

    if (isText(value) && value) optional[key] = clip(value, max, lines);
  };

  copy("email", 254); copy("phone", 40); copy("timezone", 64); copy("bio", 600, true); copy("birthday", 5); copy("startDate", 10);
  const skills = Array.isArray(profile.skills) ? profile.skills.filter(isText).filter(Boolean).slice(0, MEMBER_LIMITS.skills) : [];

  return {
    person: card(profile.person), self: profile.self === true, ...optional,
    ...(skills.length > 0 && { skills: skills.map((s: string) => clip(s, 40)) }),
    details: profile.details.slice(0, MEMBER_LIMITS.details).map(d => ({ field: clip(d.field, 32), label: clip(d.label, 40), value: clip(d.value, 256) })),
    chain: profile.chain.slice(0, MEMBER_LIMITS.chain).map(card),
    reports: profile.reports.slice(0, MEMBER_LIMITS.profileReports).map(card),
    reportsTotal: profile.reports.length,
    reportsMore: profile.reports.length > MEMBER_LIMITS.profileReports,
    timeOff: profile.timeOff.slice(0, MEMBER_LIMITS.timeOff)
      .map(t => ({ kind: clip(t.kind, 16), label: clip(t.label, 40), startsOn: clip(t.startsOn, 10), endsOn: clip(t.endsOn, 10) }))
  };
}

async function directoryOrgChart(env: AuthEnv, userId: string, args: MemberArguments): Promise<Json> {
  const offset = args.offset ?? 0, limit = args.limit ?? MEMBER_LIMITS.orgDefault;
  const chart: any = await orgChart(env, member(userId), args.id ?? null, today());
  const roots = args.id === undefined;
  const all: any[] = roots ? chart.root : chart.reports;
  const page = all.slice(offset, offset + limit);

  return { roots, focus: chart.person ? card(chart.person) : null, chain: chart.chain.slice(0, MEMBER_LIMITS.chain).map(card),
    people: page.map(card), total: all.length, offset, limit, hasMore: offset + page.length < all.length,
    ...(roots && { unplaced: count(chart.unplaced) }) };
}

// ---- group reads -----------------------------------------------------------------------------------------

type Membership = { id: string; name: string; description: string; kind: string; reason: string; since: number };

/** The caller's own memberships (nobody else's); an inactive account has none. */
const MEMBERSHIP_SQL = "SELECT g.id AS id, g.name AS name, g.description AS description, g.kind AS kind, m.reason AS reason, m.created_at AS since " +
  'FROM nathan_group_members m JOIN nathan_groups g ON g.id=m.group_id JOIN "user" u ON u.id=m.user_id WHERE m.user_id=? AND ' + ACTIVE_GROUP_ACCOUNT;

const summary = (g: { id: string; name: DirectoryField; description: DirectoryField; kind: string }) =>
  ({ id: String(g.id), name: clip(g.name, 100), description: clip(g.description, 200), kind: String(g.kind) });

async function myGroups(env: AuthEnv, userId: string, args: MemberArguments): Promise<Json> {
  const offset = args.offset ?? 0, limit = args.limit ?? MEMBER_LIMITS.groupsDefault;
  // One after the other: a failure in the second must not leave the first promise unhandled.
  const owned = await listGroups(env, member(userId));
  const memberships = await env.DB.prepare(MEMBERSHIP_SQL + " ORDER BY g.id LIMIT " + (MEMBER_LIMITS.memberships + 1)).bind(userId).all<Membership>();
  const groups = new Map<string, Json>();

  for (const g of owned.groups) groups.set(g.id, { ...summary(g), member: false, ownerRole: g.myRole === "primary" || g.myRole === "secondary" ? g.myRole : null,
    state: g.state, members: count(g.members), attestation: g.attestation.status });

  for (const m of memberships.results.slice(0, MEMBER_LIMITS.memberships)) {
    const known = groups.get(m.id);

    if (known) known.member = true;
    else groups.set(m.id, { ...summary(m), member: true, ownerRole: null });
  }

  const key = (g: Json) => String(g.name).toLowerCase() + "\u0000" + String(g.id);
  const all = [...groups.values()].sort((a, b) => key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0);
  const page = all.slice(offset, offset + limit);

  // The owners' list holds at most 1,000 groups and memberships are read up to their own bound.
  return { groups: page, total: all.length, offset, limit, hasMore: offset + page.length < all.length,
    truncated: memberships.results.length > MEMBER_LIMITS.memberships || owned.groups.length >= 1000 };
}

async function myGroup(env: AuthEnv, userId: string, args: MemberArguments): Promise<Json> {
  const offset = args.offset ?? 0, limit = args.limit ?? MEMBER_LIMITS.membersDefault;
  const membership = await env.DB.prepare(MEMBERSHIP_SQL + " AND m.group_id=?").bind(userId, args.group).first<Membership>();
  let detail: Awaited<ReturnType<typeof groupDetail>> | null = null;

  try { detail = await groupDetail(env, member(userId), args.group, { offset, search: args.search }); }
  catch (error) { if (!(error instanceof GroupRefusal) || error.status !== 404) throw error; }

  const relationship = (role: string | null) => ({ member: Boolean(membership), ownerRole: role,
    ...(membership && { reason: clip(membership.reason, 16), since: epoch(membership.since) ?? 0 }) });

  if (!detail) {
    // Not an owner. A member sees the group's name and their own membership; anyone else sees nothing.
    if (!membership) throw refuse("not_found", "Unknown group", 404);

    return { group: summary(membership), relationship: relationship(null), can: { changeMembers: false, via: "none" } };
  }

  const g = detail.group, items = detail.members.items, page = items.slice(0, limit);
  // The service pages 100 members at a time; `total` is the whole group, also when searching.
  const moreInService = args.search ? items.length === 100 : offset + items.length < detail.members.total;

  return {
    group: { ...summary(g), source: clip(g.source, 16), state: g.state, frozenReason: g.frozenReason ?? null, orphaned: g.orphaned === true,
      ruleText: clipOrNull(g.ruleText, 2000) },
    relationship: relationship(detail.myRole === "primary" || detail.myRole === "secondary" ? detail.myRole : null),
    can: { changeMembers: detail.can.editMembers || detail.can.overrides, via: detail.can.editMembers ? "member" : detail.can.overrides ? "override" : "none" },
    openApprovalRequired: detail.openApproval.required === true,
    owners: detail.owners.slice(0, MEMBER_LIMITS.owners).map(o => ({ id: String(o.id), name: clip(o.name, 200), email: clip(o.email, 254), role: o.role, blocked: o.blocked === true })),
    members: { items: page.map(m => ({ id: String(m.id), name: clip(m.name, 200), email: clip(m.email, 254), reason: clip(m.reason, 16), since: epoch(m.since) })),
      total: count(detail.members.total), offset, limit, hasMore: page.length < items.length || moreInService },
    overrides: detail.overrides.slice(0, MEMBER_LIMITS.overrides).map(o => ({ email: clip(o.email, 254), effect: o.effect, expiresAt: epoch(o.expiresAt),
      expired: o.expired === true, reason: clip(o.reason, 200) })),
    overridesMore: detail.overrides.length > MEMBER_LIMITS.overrides,
    held: detail.held ? { adds: count(detail.held.adds), removes: count(detail.held.removes) } : null,
    attestation: { status: detail.attestation.status, dueAt: epoch(detail.attestation.dueAt), freezesAt: epoch("freezesAt" in detail.attestation ? detail.attestation.freezesAt : null) },
    grants: detail.grants.slice(0, MEMBER_LIMITS.grants).map(r => ({ app: clip(r.app, 64), role: clip(r.role, 64) })),
    grantsMore: detail.grants.length > MEMBER_LIMITS.grants
  };
}

// ---- group writes ----------------------------------------------------------------------------------------

/**
 * Adds or removes one member in a group the caller owns, through the /groups page's own operations:
 * `member.add` / `member.remove` in a static group, an include or exclude override in a rule or
 * generated group. The service decides everything else (ownership, self-admission, blocked people,
 * SCIM-mapped and frozen groups) and audits it. A caller who is not an owner is passed to the service
 * too, so the refusal is the page's ("Unknown group") and is audited like the page's.
 */
async function changeMember(env: AuthEnv, userId: string, name: string, args: MemberArguments, sessionId?: string): Promise<Json> {
  if (!args.group || !args.email) throw refuse("invalid_arguments", "A group and email are required", 400);
  const add = name === "nathan_my_group_add_member";
  const assurance = await recentPasskeyOnLiveSession(env, userId, sessionId);

  if (!assurance.verified) throw refuse("step_up_required",
    "Sign in with your passkey and authorize this MCP connection again. The verification lasts 15 minutes.", 403);

  if (args.confirm !== memberRequiredConfirm(name, args)) throw refuse("confirmation_required", "Explicit confirmation string does not match the requested change");
  const actor = member(userId);
  const role = await ownerRole(env, args.group, userId);
  const group = role ? await groupRow(env, args.group) : null;
  const action = add ? "add" : "remove";

  if (!group || group.kind === "static") {
    if (group && (args.expiresAt !== undefined || args.reason !== undefined))
      throw refuse("invalid_arguments", "expiresAt and reason apply only to rule and generated groups; members of a static group have no end date", 400);
    const result = await applyGroupOperation(env, actor, { op: add ? "member.add" : "member.remove", group: args.group, email: args.email });
    const changed = z.object({ changed: z.boolean() }).parse(result).changed;

    return { group: args.group, action, via: "member", changed, held: false,
      message: add ? (changed ? "Added to the group." : "Already a member; nothing changed.") : (changed ? "Removed from the group." : "Not a member; nothing changed.") };
  }

  const result = await applyGroupOperation(env, actor, { op: "override.set", group: args.group, email: args.email, effect: add ? "include" : "exclude",
    expiresAt: args.expiresAt, reason: args.reason });

  const { override, evaluation: e } = z.object({
    override: z.object({ expiresAt: z.number().nullable() }),
    evaluation: z.object({ added: z.number().optional(), removed: z.number().optional(),
      frozen: z.boolean().optional(), held: z.number().optional(), more: z.boolean().optional() }).nullish()
  }).parse(result);

  // The same reading of an evaluation as the /groups page: the override is stored, the membership change may be held.
  const held = Boolean(e && (e.frozen || (e.held && !e.added && !e.removed)));

  const review = groupApprovalConfiguration(env, args.group).required
    ? " The change is held: the group is frozen and its primary owner reviews it through Open Approval in Nathan, in a browser."
    : " The change is held: the group is frozen for its primary owner to review on the /groups page.";

  return { group: args.group, action, via: "override", changed: true, held,
    override: { effect: add ? "include" : "exclude", expiresAt: epoch(override.expiresAt) },
    ...(e && { evaluation: { added: count(e.added), removed: count(e.removed), more: e.more === true } }),
    message: (add ? "Include override recorded." : "Exclude override recorded; clear it on the /groups page to let the rule decide again.") +
      (held ? review : e?.more ? " The rest of the evaluation follows within a minute." : "") };
}

// ---- dispatch --------------------------------------------------------------------------------------------

const READS = new Map(Object.entries({
  nathan_directory_search: directorySearch, nathan_directory_person: directoryPerson, nathan_directory_org_chart: directoryOrgChart,
  nathan_my_groups: myGroups, nathan_my_group: myGroup
}));

/** A service's refusal as this module's; anything unexpected becomes one generic message. */
function refusalOf(cause: unknown): MemberToolRefusal {
  if (cause instanceof MemberToolRefusal) return cause;

  if (cause instanceof GroupRefusal) {
    const status = [403, 404, 429].includes(cause.status) ? cause.status : 409;

    return refuse(status === 404 ? "not_found" : status === 403 ? "forbidden" : status === 429 ? "rate_limited" : "operation_rejected", cause.message, status);
  }

  if (cause instanceof PeopleRefusal) {
    if (cause.code === "people_disabled") return refuse("people_disabled", "The people directory is turned off for this organization, so the people tools are unavailable", 404);

    if (cause.code === "not_member") return refuse("not_member", cause.message, 403);

    if (cause.code === "not_found") return refuse("not_found", cause.message, 404);

    return refuse(cause.code === "validation_failed" ? "invalid_arguments" : "operation_rejected", cause.message, cause.code === "validation_failed" ? 400 : 409);
  }

  if (cause instanceof PeopleInputError) return refuse("invalid_arguments", cause.message, 400);

  return refuse("unavailable", "Nathan's member tools are unavailable right now", 500);
}

/**
 * Runs one member tool for `caller` and returns its structured result, which matches the tool's
 * output schema. Throws MemberToolRefusal (code, safe message, HTTP-like status) for everything
 * else: an unknown tool, bad arguments, an inactive account, a refusal by the people or group
 * service, a missing passkey verification or confirmation, or an unexpected failure.
 *
 * Writes are audited here as `member_mcp_write` (target `<tool>:<group>`, succeeded or rejected) in
 * addition to the group service's own rows. Scopes and per-tool switches are not checked here.
 */
export async function executeMemberTool(env: AuthEnv, caller: MemberCaller, name: string, args: JsonValue | undefined): Promise<Json> {
  const tool = memberTool(name);

  if (!tool) throw refuse("unknown_tool", "Unknown tool", 404);
  const userId = await activeCaller(env, caller).catch(error => { throw refusalOf(error); });
  const write = isMemberWriteTool(tool.name);
  let target = tool.name, result: Json;

  try {
    const input = checkedArguments(tool, args);

    if (write) {
      target = tool.name + ":" + input.group;
      result = await changeMember(env, userId, tool.name, input, caller.sessionId);
    } else {
      const read = READS.get(tool.name);

      if (!read) throw refuse("unknown_tool", "Unknown tool", 404);
      result = await read(env, userId, input);
    }
  } catch (error) {
    if (write) await audit(env, userId, "member_mcp_write", target, "rejected").catch(() => {});
    throw refusalOf(error);
  }

  // The change is made and the group service has audited it in the same transaction. This row only
  // adds that it came through a member tool, so failing to write it does not undo or misreport the change.
  if (write) await audit(env, userId, "member_mcp_write", target, "succeeded").catch(() => {});

  try { return checkedResult(tool, result); }
  catch (error) { throw refusalOf(error); }
}
