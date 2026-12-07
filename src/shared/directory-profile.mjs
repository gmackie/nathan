/**
 * NATH-61: D1 statements that keep nathan_user_profiles (migration 0045) equal to the resolved raw
 * attribute values. Every writer adds these to the same batch as its change, so a profile is never
 * out of step with its values:
 * - a source replaces its own values for a user (replaceSourceValues), then the user's profile is
 *   recomputed (refreshProfiles);
 * - when a user's link to a source changes, the reports that name that user as manager through the
 *   source are recomputed (refreshReportsOf).
 *
 * Resolution per key: the Studio value wins, then the source with the lowest priority
 * (nathan_attribute_sources, default 100), then source kind and id for a stable order. A manager is
 * resolved through the source: a SCIM manager is the Nathan user linked to that SCIM id in the same
 * connection while that directory user is active and not deprovisioned (a leaver stops being anyone's
 * manager, so reports re-resolve when the manager's state changes); a Studio manager is a Nathan user
 * id. A user is never their own manager.
 *
 * @typedef {{ sql: string, params: unknown[] }} Statement
 */
import { ATTRIBUTE_KEYS } from "./directory-attributes.mjs";

const COLUMNS = /** @type {const} */ ({ costCenter: "cost_center", department: "department", division: "division",
  organization: "organization", employeeNumber: "employee_number", title: "title", employeeType: "employee_type", level: "level", startDate: "start_date" });

const RANK = "CASE v.source_kind WHEN 'studio' THEN 0 ELSE coalesce((SELECT s.priority FROM nathan_attribute_sources s " +
  "WHERE s.source_kind=v.source_kind AND s.source_id=v.source_id),100) END, v.source_kind, v.source_id";
/** @param {string} key @param {string} expr */
const winner = (key, expr = "v.value") =>
  "(SELECT " + expr + " FROM nathan_user_attribute_values v WHERE v.user_id=u.\"id\" AND v.key='" + key + "' ORDER BY " + RANK + " LIMIT 1)";
const MANAGER = winner("manager", "CASE v.source_kind " +
  "WHEN 'scim' THEN (SELECT su.user_id FROM nathan_scim_users su WHERE su.connection_id=v.source_id AND su.scim_id=v.value " +
  "AND su.deleted=0 AND su.active=1 AND su.link_state='linked') " +
  "WHEN 'studio' THEN (SELECT x.\"id\" FROM \"user\" x WHERE x.\"id\"=v.value) END");

const PROFILE_SQL =
  "INSERT INTO nathan_user_profiles(user_id,manager_user_id," + Object.values(COLUMNS).join(",") + ",level_rank,is_manager_flag,updated_at) " +
  "SELECT r.id, NULLIF(r.manager, r.id), " + Object.values(COLUMNS).map(c => "r." + c).join(", ") + ", " +
  "(SELECT l.rank FROM nathan_level_ladder l WHERE l.level=r.level), " +
  "CASE r.flag WHEN 'true' THEN 1 WHEN 'false' THEN 0 END, unixepoch() FROM (" +
  "SELECT u.\"id\" AS id, " + MANAGER + " AS manager, " +
  Object.entries(COLUMNS).map(([key, column]) => winner(key) + " AS " + column).join(", ") + ", " + winner("isManager") + " AS flag " +
  "FROM \"user\" u WHERE u.\"id\" IN (USERS)) r WHERE 1 " +
  "ON CONFLICT(user_id) DO UPDATE SET manager_user_id=excluded.manager_user_id, " +
  Object.values(COLUMNS).map(c => c + "=excluded." + c).join(", ") +
  ", level_rank=excluded.level_rank, is_manager_flag=excluded.is_manager_flag, updated_at=unixepoch()";

/**
 * Recomputes the profiles of the users selected by `usersSql` (a SELECT of user ids), and drops
 * profiles left without any value. @param {string} usersSql @param {unknown[]} params @returns {Statement[]}
 */
export function refreshProfiles(usersSql, params = []) {
  return [
    { sql: PROFILE_SQL.replace("USERS", () => usersSql), params },
    { sql: "DELETE FROM nathan_user_profiles WHERE user_id IN (" + usersSql + ") AND NOT EXISTS " +
      "(SELECT 1 FROM nathan_user_attribute_values v WHERE v.user_id=nathan_user_profiles.user_id)", params }
  ];
}
/** @param {string} userId */
export const refreshProfile = userId => refreshProfiles("SELECT ?", [userId]);

/**
 * Recomputes the reports that name a manager by `reference` through one source (after the manager's
 * link to that source changed). @param {string} sourceKind @param {string} sourceId @param {string} reference
 */
export const refreshReportsOf = (sourceKind, sourceId, reference) => refreshProfiles(
  "SELECT user_id FROM nathan_user_attribute_values WHERE source_kind=? AND source_id=? AND key='manager' AND value=?",
  [sourceKind, sourceId, reference]);

/**
 * Replaces one source's values for a user (keys absent from `attributes` are cleared) and recomputes
 * the profile. @param {{ userId: string, sourceKind: string, sourceId: string, attributes: Record<string,string>, actor: string }} input
 * @returns {Statement[]}
 */
export function replaceSourceValues({ userId, sourceKind, sourceId, attributes, actor }) {
  /** @type {Statement[]} */
  const out = [{ sql: "DELETE FROM nathan_user_attribute_values WHERE user_id=? AND source_kind=? AND source_id=?", params: [userId, sourceKind, sourceId] }];
  for (const key of ATTRIBUTE_KEYS) {
    const value = attributes[key];
    if (typeof value === "string" && value) out.push({
      sql: "INSERT INTO nathan_user_attribute_values(user_id,key,source_kind,source_id,value,updated_by) VALUES (?,?,?,?,?,?)",
      params: [userId, key, sourceKind, sourceId, value, actor]
    });
  }
  return [...out, ...refreshProfile(userId)];
}

/** Clears one source's values for a user and recomputes the profile. @param {string} userId @param {string} sourceKind @param {string} sourceId */
export const clearSourceValues = (userId, sourceKind, sourceId) => [
  { sql: "DELETE FROM nathan_user_attribute_values WHERE user_id=? AND source_kind=? AND source_id=?", params: [userId, sourceKind, sourceId] },
  ...refreshProfile(userId)
];

/** Re-ranks every profile after the level ladder changed. @returns {Statement} */
export const refreshLevelRanks = () => ({
  sql: "UPDATE nathan_user_profiles SET level_rank=(SELECT l.rank FROM nathan_level_ladder l WHERE l.level=nathan_user_profiles.level), updated_at=unixepoch() " +
    "WHERE level_rank IS NOT (SELECT l.rank FROM nathan_level_ladder l WHERE l.level=nathan_user_profiles.level)",
  params: []
});

/** Reads one user's resolved profile (with their direct-report count) and raw values. @returns {Statement[]} @param {string} userId */
export const profileQueries = userId => [
  { sql: "SELECT p.*, (SELECT count(*) FROM nathan_user_profiles r WHERE r.manager_user_id=p.user_id) AS reports, " +
    "m.\"email\" AS manager_email, m.\"name\" AS manager_name FROM nathan_user_profiles p LEFT JOIN \"user\" m ON m.\"id\"=p.manager_user_id WHERE p.user_id=?", params: [userId] },
  { sql: "SELECT key, source_kind, source_id, value, updated_by, updated_at FROM nathan_user_attribute_values WHERE user_id=? ORDER BY key, source_kind, source_id", params: [userId] }
];
