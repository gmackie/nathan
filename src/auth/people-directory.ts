/**
 * Bounded, administrator-only People read models over Nathan's authoritative records.
 * The Studio router supplies the existing verified-admin/session/step-up boundary. These queries
 * never provision identities, change memberships or infer attributes that Nathan has not stored.
 */
import { isAdminUser } from "./admin-service";
import { directoryProfile } from "./directory-attributes";
import type { AuthEnv } from "./env";
import { userBanned } from "../shared/token-claims.mjs";
import type {
  PeopleGroup, PeopleListResult, PeopleOrgResult, PeoplePerson, PeoplePersonResult, PeopleState
} from "../shared/people-directory";

const DEFAULT_LIMIT = 24;
const MAX_LIMIT = 100;
const MAX_OFFSET = 999_999;
const FACET_LIMIT = 200;

export class PeopleDirectoryRefusal extends Error {
  constructor(readonly reason: "invalid_query" | "not_found") {
    super(reason === "not_found" ? "Person not found" : "Invalid directory query");
  }
}

type Query = Record<string, unknown>;
function queryObject(input: unknown): Query {
  if (input === undefined) return {};
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new PeopleDirectoryRefusal("invalid_query");
  return input as Query;
}
function queryText(query: Query, key: string, max: number, required = false): string {
  const value = query[key];
  if (value === undefined && !required) return "";
  if (typeof value !== "string" || value.length > max || (required && !value.length))
    throw new PeopleDirectoryRefusal("invalid_query");
  return value;
}
function page(query: Query) {
  const integer = (key: string, fallback: number, min: number, max: number, digits: number) => {
    const value = query[key];
    if (value === undefined) return fallback;
    if (typeof value !== "string" || !/^\d+$/.test(value) || value.length > digits || Number(value) < min || Number(value) > max)
      throw new PeopleDirectoryRefusal("invalid_query");
    return Number(value);
  };
  return { offset: integer("offset", 0, 0, MAX_OFFSET, 6), limit: integer("limit", DEFAULT_LIMIT, 1, MAX_LIMIT, 3) };
}

type PersonRow = {
  id: string; name: string; email: string; emailVerified: number; role: string | null;
  banned: number | null; banExpires: string | number | null; owner: number; adminGrant: number;
  bootstrapState: string | null; deprovisioned: number;
  title: string | null; department: string | null; division: string | null; organization: string | null;
  costCenter: string | null; employeeType: string | null; level: string | null;
  isManagerFlag: number | null; directReports: number;
  managerId: string | null; managerName: string | null; managerEmail: string | null;
};

// D1 date columns can hold epoch seconds, milliseconds, numeric text or ISO text. This is the
// SQL counterpart of token-claims.userBanned for filtering/counting; a malformed expiry remains
// blocked. The returned projection still uses userBanned itself with the same request timestamp.
const BAN_EXPIRY_MS = `CASE
  WHEN typeof(u.banExpires) IN ('integer','real') OR
    (typeof(u.banExpires)='text' AND u.banExpires<>'' AND u.banExpires NOT GLOB '*[^0-9]*')
  THEN CASE WHEN abs(CAST(u.banExpires AS REAL))<100000000000
    THEN CAST(u.banExpires AS REAL)*1000 ELSE CAST(u.banExpires AS REAL) END
  ELSE (julianday(u.banExpires)-2440587.5)*86400000 END`;

const PERSON_SELECT = `SELECT
  u.id,u.name,u.email,u.emailVerified,u.role,u.banned,u.banExpires,
  EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=u.id) AS owner,
  EXISTS(SELECT 1 FROM nathan_admin_grants g WHERE g.user_id=u.id AND g.email=lower(trim(u.email)) AND g.enabled=1) AS adminGrant,
  (SELECT b.state FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=u.id AND b.admin_email=lower(trim(u.email))) AS bootstrapState,
  EXISTS(SELECT 1 FROM nathan_scim_users d WHERE d.user_id=u.id AND d.link_state='deprovisioned' AND d.override_cause IS NULL) AS deprovisioned,
  p.title,p.department,p.division,p.organization,p.cost_center AS costCenter,p.employee_type AS employeeType,p.level,
  p.is_manager_flag AS isManagerFlag,
  (SELECT count(*) FROM nathan_user_profiles r WHERE r.manager_user_id=u.id) AS directReports,
  m.id AS managerId,m.name AS managerName,m.email AS managerEmail,
  ${BAN_EXPIRY_MS} AS banExpiresMs
  FROM "user" u LEFT JOIN nathan_user_profiles p ON p.user_id=u.id
  LEFT JOIN "user" m ON m.id=p.manager_user_id`;
const PERSON_ORDER = "ORDER BY u.name COLLATE NOCASE,u.email COLLATE NOCASE,u.id";

function person(row: PersonRow, env: AuthEnv, now: number): PeoplePerson {
  const state: PeopleState = row.deprovisioned === 1 ? "deprovisioned" : userBanned(row, now) ? "blocked" : "active";
  const emailVerified = row.emailVerified === 1;
  const manualAdmin = isAdminUser({ ...row, emailVerified }, env);
  const bootstrapOwner = manualAdmin && (env.NATHAN_BOOTSTRAP_REQUIRED !== "true" ||
    (row.bootstrapState !== null && row.bootstrapState !== "pending"));
  // The badge describes the listed account. The management Access assertion binds the requester in authorization.
  const administrator = state === "active" && emailVerified && row.role === "admin" &&
    (bootstrapOwner ? env.NATHAN_BOOTSTRAP_REQUIRED !== "true" || row.bootstrapState === "complete" : row.adminGrant === 1);
  return {
    id: row.id, name: row.name, email: row.email, emailVerified, state, administrator, owner: row.owner === 1,
    title: row.title, department: row.department, division: row.division, organization: row.organization,
    costCenter: row.costCenter, employeeType: row.employeeType, level: row.level,
    isManager: row.isManagerFlag == null ? Number(row.directReports) > 0 : row.isManagerFlag === 1,
    directReports: Number(row.directReports),
    manager: row.managerId ? { id: row.managerId, name: row.managerName!, email: row.managerEmail! } : null
  };
}

const STATE_SQL = "CASE WHEN deprovisioned=1 THEN 'deprovisioned' WHEN banned=1 AND (banExpiresMs IS NULL OR banExpiresMs>?1) THEN 'blocked' ELSE 'active' END";
const FILTER_SQL = `(?2='' OR instr(lower(name),lower(?2))>0 OR instr(lower(email),lower(?2))>0
  OR instr(lower(coalesce(title,'')),lower(?2))>0 OR instr(lower(coalesce(department,'')),lower(?2))>0
  OR instr(lower(coalesce(division,'')),lower(?2))>0 OR instr(lower(coalesce(organization,'')),lower(?2))>0)
  AND (?3='' OR department=?3) AND (?4='' OR employeeType=?4) AND (?5='' OR ${STATE_SQL}=?5)`;

/** Global facets and filtered totals are evaluated in the same batch as the requested page. */
export async function listPeople(env: AuthEnv, input: unknown = {}): Promise<PeopleListResult> {
  const query = queryObject(input), pagination = page(query);
  const q = queryText(query, "q", 254).trim();
  const department = queryText(query, "department", 128).trim();
  const employeeType = queryText(query, "employeeType", 128).trim();
  const state = queryText(query, "state", 32);
  if (query.state !== undefined && !["active", "blocked", "deprovisioned"].includes(state)) throw new PeopleDirectoryRefusal("invalid_query");
  const now = Date.now(), params = [now, q, department, employeeType, state];
  const [rows, total, departments, employeeTypes] = await env.DB.batch([
    env.DB.prepare(`WITH directory AS (${PERSON_SELECT}) SELECT * FROM directory WHERE ${FILTER_SQL}
      ORDER BY name COLLATE NOCASE,email COLLATE NOCASE,id LIMIT ?6 OFFSET ?7`).bind(...params, pagination.limit, pagination.offset),
    env.DB.prepare(`WITH directory AS (${PERSON_SELECT}) SELECT count(*) AS total FROM directory WHERE ${FILTER_SQL}`).bind(...params),
    env.DB.prepare(`SELECT DISTINCT p.department AS value FROM nathan_user_profiles p JOIN "user" u ON u.id=p.user_id
      WHERE p.department IS NOT NULL AND trim(p.department)<>'' ORDER BY value COLLATE NOCASE,value LIMIT ?`).bind(FACET_LIMIT + 1),
    env.DB.prepare(`SELECT DISTINCT p.employee_type AS value FROM nathan_user_profiles p JOIN "user" u ON u.id=p.user_id
      WHERE p.employee_type IS NOT NULL AND trim(p.employee_type)<>'' ORDER BY value COLLATE NOCASE,value LIMIT ?`).bind(FACET_LIMIT + 1)
  ]);
  const count = Number((total.results as { total: number }[])[0]?.total ?? 0);
  return {
    people: (rows.results as PersonRow[]).map(row => person(row, env, now)), total: count, ...pagination,
    hasMore: pagination.offset + rows.results.length < count,
    departments: (departments.results as { value: string }[]).slice(0, FACET_LIMIT).map(row => row.value),
    employeeTypes: (employeeTypes.results as { value: string }[]).slice(0, FACET_LIMIT).map(row => row.value),
    departmentsMore: departments.results.length > FACET_LIMIT, employeeTypesMore: employeeTypes.results.length > FACET_LIMIT
  };
}

async function findPerson(env: AuthEnv, id: string): Promise<PersonRow> {
  const row = await env.DB.prepare(`${PERSON_SELECT} WHERE u.id=?`).bind(id).first<PersonRow>();
  if (!row) throw new PeopleDirectoryRefusal("not_found");
  return row;
}

/** One profile with bounded membership/ownership and reports, plus existing attribute provenance. */
export async function peoplePerson(env: AuthEnv, input: unknown): Promise<PeoplePersonResult> {
  const query = queryObject(input), id = queryText(query, "id", 256, true), now = Date.now();
  const row = await findPerson(env, id);
  const [relations, directory] = await Promise.all([
    env.DB.batch([
      env.DB.prepare(`SELECT g.id,g.name,g.kind,g.source,m.user_id IS NOT NULL AS member,o.role AS ownerRole
        FROM nathan_groups g JOIN (
          SELECT group_id FROM nathan_group_members WHERE user_id=?1
          UNION SELECT group_id FROM nathan_group_owners WHERE user_id=?1
        ) linked ON linked.group_id=g.id
        LEFT JOIN nathan_group_members m ON m.group_id=g.id AND m.user_id=?1
        LEFT JOIN nathan_group_owners o ON o.group_id=g.id AND o.user_id=?1
        ORDER BY g.name COLLATE NOCASE,g.id LIMIT ?2`).bind(id, MAX_LIMIT + 1),
      env.DB.prepare(`${PERSON_SELECT} WHERE p.manager_user_id=?1 ${PERSON_ORDER} LIMIT ?2`).bind(id, DEFAULT_LIMIT + 1)
    ]),
    directoryProfile(env, id)
  ]);
  const [groups, reports] = relations;
  return {
    person: person(row, env, now),
    groups: (groups.results as (Omit<PeopleGroup, "member"> & { member: number })[]).slice(0, MAX_LIMIT).map(group => ({
      id: String(group.id), name: String(group.name), kind: group.kind as PeopleGroup["kind"],
      source: group.source as PeopleGroup["source"], member: group.member === 1, ownerRole: group.ownerRole as PeopleGroup["ownerRole"]
    })),
    groupsMore: groups.results.length > MAX_LIMIT,
    reports: (reports.results.slice(0, DEFAULT_LIMIT) as PersonRow[]).map(report => person(report, env, now)),
    reportsMore: reports.results.length > DEFAULT_LIMIT,
    directory
  };
}

/** A single branch at a time. No recursive traversal or client-side whole-directory fan-out. */
export async function peopleOrg(env: AuthEnv, input: unknown = {}): Promise<PeopleOrgResult> {
  const query = queryObject(input), pagination = page(query), now = Date.now();
  const id = queryText(query, "id", 256, query.id !== undefined);
  const focus = id ? await findPerson(env, id) : null;
  const condition = focus ? "p.manager_user_id=?1" : "p.manager_user_id IS NULL";
  const params = focus ? [focus.id] : [];
  const [rows, total, manager] = await env.DB.batch([
    env.DB.prepare(`${PERSON_SELECT} WHERE ${condition} ${PERSON_ORDER} LIMIT ? OFFSET ?`).bind(...params, pagination.limit, pagination.offset),
    env.DB.prepare(`SELECT count(*) AS total FROM "user" u LEFT JOIN nathan_user_profiles p ON p.user_id=u.id WHERE ${condition}`).bind(...params),
    env.DB.prepare(`${PERSON_SELECT} WHERE u.id=?`).bind(focus?.managerId ?? null)
  ]);
  const count = Number((total.results as { total: number }[])[0]?.total ?? 0);
  return {
    focus: focus ? person(focus, env, now) : null,
    manager: manager.results[0] ? person(manager.results[0] as PersonRow, env, now) : null,
    people: (rows.results as PersonRow[]).map(row => person(row, env, now)), total: count, ...pagination,
    hasMore: pagination.offset + rows.results.length < count, roots: !focus
  };
}
