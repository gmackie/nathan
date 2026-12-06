/**
 * NATH-62: dynamic group rules. A rule is a small JSON tree over the resolved directory profile
 * (nathan_user_profiles, NATH-61). This module validates it, describes it in words, and compiles it to
 * one parameterized SQL condition. Pure: no I/O.
 *
 *   rule      := { all: rule[] } | { any: rule[] } | { not: rule } | predicate
 *   predicate := { match: { attribute: <attribute>, op: "eq"|"neq"|"in"|"exists", value? } }
 *              | { level: { gte?: <level>, lte?: <level> } }        (ranks from the level ladder)
 *              | { reportsTo: { user: <user id>, depth: "direct"|"all" } }
 *              | { isManager: boolean }
 *
 * Column names and operators come only from fixed tables here; every value is a bound parameter.
 * Whole-org reporting lines walk the manager chain with a depth cap (MAX_DEPTH), so even malformed
 * data (a manager cycle) terminates.
 */

export const RULE_ATTRIBUTES = Object.freeze({
  costCenter: "cost_center", department: "department", division: "division", organization: "organization",
  employeeNumber: "employee_number", title: "title", employeeType: "employee_type", level: "level"
});
// params: D1 binds at most 100 values per statement; a rule may use 90 (the query adds its own).
export const RULE_LIMITS = Object.freeze({ depth: 8, predicates: 32, inValues: 100, valueLength: 128, params: 90 });
export const MAX_DEPTH = 32;
const CONTROL = /[\x00-\x1f\x7f]/;

export class RuleError extends Error {}
const fail = (/** @type {string} */ message) => { throw new RuleError(message); };

/** @param {unknown} value */
function text(value) {
  if (typeof value !== "string" || !value.trim() || value.length > RULE_LIMITS.valueLength || CONTROL.test(value)) fail("Rule values are text up to 128 characters");
  return /** @type {string} */ (value).trim();
}
const isObject = (/** @type {unknown} */ v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);

/**
 * A validated, normalized copy of `rule` (unknown keys dropped), or a RuleError.
 * @param {unknown} rule @returns {any}
 */
export function validateRule(rule) {
  let predicates = 0;
  /** @param {any} node @param {number} depth @returns {any} */
  const walk = (node, depth) => {
    if (depth > RULE_LIMITS.depth) fail("Rules nest at most " + RULE_LIMITS.depth + " levels");
    if (!isObject(node)) fail("Each rule part is an object");
    const keys = Object.keys(node);
    if (keys.length !== 1) fail("Each rule part has exactly one of all, any, not, match, level, reportsTo or isManager");
    if ("all" in node || "any" in node) {
      const key = "all" in node ? "all" : "any", list = node[key];
      if (!Array.isArray(list) || list.length < 1 || list.length > RULE_LIMITS.predicates) fail(key + " needs 1 to 32 parts");
      return { [key]: list.map(child => walk(child, depth + 1)) };
    }
    if ("not" in node) return { not: walk(node.not, depth + 1) };
    if (++predicates > RULE_LIMITS.predicates) fail("Rules have at most " + RULE_LIMITS.predicates + " conditions");
    return predicate(node);
  };
  /** @param {any} node */
  const predicate = node => {
    if ("match" in node) {
      const { attribute, op, value } = isObject(node.match) ? node.match : { attribute: undefined };
      if (typeof attribute !== "string" || !Object.hasOwn(RULE_ATTRIBUTES, attribute)) fail("Unknown rule attribute");
      if (op === "exists") return { match: { attribute, op } };
      if (op === "eq" || op === "neq") return { match: { attribute, op, value: text(value) } };
      if (op === "in") {
        if (!Array.isArray(value) || value.length < 1 || value.length > RULE_LIMITS.inValues) fail("in needs 1 to 100 values");
        return { match: { attribute, op, value: [...new Set(value.map(text))] } };
      }
      return fail("Attribute operators are eq, neq, in and exists");
    }
    if ("level" in node) {
      if (!isObject(node.level)) fail("level needs gte and/or lte");
      const out = /** @type {Record<string,string>} */ ({});
      for (const bound of ["gte", "lte"]) if (node.level[bound] !== undefined) out[bound] = text(node.level[bound]);
      if (!Object.keys(out).length) fail("level needs gte and/or lte");
      return { level: out };
    }
    if ("reportsTo" in node) {
      const r = node.reportsTo;
      if (!isObject(r) || typeof r.user !== "string" || !r.user || r.user.length > 256 || CONTROL.test(r.user)) fail("reportsTo needs a user");
      if (r.depth !== "direct" && r.depth !== "all") fail("reportsTo depth is direct or all");
      return { reportsTo: { user: r.user, depth: r.depth } };
    }
    if ("isManager" in node) {
      if (typeof node.isManager !== "boolean") fail("isManager is true or false");
      return { isManager: node.isManager };
    }
    return fail("Unknown rule part");
  };
  const valid = walk(rule, 1);
  if (compileRule(valid).params.length > RULE_LIMITS.params) fail("Rules use at most " + RULE_LIMITS.params + " values in total");
  return valid;
}

/** User ids a rule refers to (reportsTo), for checks and display. @param {any} rule @returns {string[]} */
export function ruleUsers(rule) {
  const out = new Set();
  const walk = (/** @type {any} */ node) => {
    if (!isObject(node)) return;
    if (node.all || node.any) (node.all ?? node.any).forEach(walk);
    else if (node.not) walk(node.not);
    else if (node.reportsTo) out.add(node.reportsTo.user);
  };
  walk(rule);
  return /** @type {string[]} */ ([...out]);
}

const LABELS = { costCenter: "cost center", department: "department", division: "division", organization: "organization",
  employeeNumber: "employee number", title: "title", employeeType: "employee type", level: "level" };
/**
 * The rule in words, for previews, audit-free display and confirmations. `names` maps user ids in
 * reportsTo to a display name. @param {any} rule @param {Record<string,string>} [names] @returns {string}
 */
export function describeRule(rule, names = {}) {
  /** @param {any} node @param {boolean} nested @returns {string} */
  const say = (node, nested) => {
    if (node.all || node.any) {
      const parts = (node.all ?? node.any).map((/** @type {any} */ c) => say(c, true));
      const joined = parts.join(node.all ? " and " : " or ");
      return nested && parts.length > 1 ? "(" + joined + ")" : joined;
    }
    if (node.not) return "not " + say(node.not, true);
    if (node.match) {
      const label = LABELS[/** @type {keyof typeof LABELS} */ (node.match.attribute)];
      if (node.match.op === "exists") return label + " is set";
      if (node.match.op === "in") return label + " is one of " + node.match.value.join(", ");
      return label + (node.match.op === "eq" ? " is " : " is not ") + node.match.value;
    }
    if (node.level) return "level " + [node.level.gte ? "at least " + node.level.gte : "", node.level.lte ? "at most " + node.level.lte : ""].filter(Boolean).join(" and ");
    if (node.reportsTo) {
      const who = names[node.reportsTo.user] ?? node.reportsTo.user;
      return node.reportsTo.depth === "direct" ? "reports directly to " + who : "is in " + who + "'s organization";
    }
    if (node.isManager !== undefined) return node.isManager ? "is a manager" : "is an individual contributor";
    return "?";
  };
  return say(rule, false);
}

const RANK = "(SELECT l.rank FROM nathan_level_ladder l WHERE l.level=?)";
const IS_MANAGER = "(CASE WHEN p.is_manager_flag IS NOT NULL THEN p.is_manager_flag " +
  "ELSE EXISTS(SELECT 1 FROM nathan_user_profiles r WHERE r.manager_user_id=p.user_id) END)";

/**
 * Compiles a validated rule to a SQL condition over `nathan_user_profiles p`.
 * @param {any} rule @returns {{ sql: string, params: unknown[] }}
 */
export function compileRule(rule) {
  /** @type {unknown[]} */
  const params = [];
  /** @param {any} node @returns {string} */
  const sql = node => {
    if (node.all || node.any) return "(" + (node.all ?? node.any).map(sql).join(node.all ? " AND " : " OR ") + ")";
    if (node.not) return "(NOT " + sql(node.not) + ")";
    if (node.match) {
      const column = "p." + RULE_ATTRIBUTES[/** @type {keyof typeof RULE_ATTRIBUTES} */ (node.match.attribute)];
      if (node.match.op === "exists") return "(" + column + " IS NOT NULL)";
      // Text matches ignore case: directories differ in spelling ("Engineering" vs "engineering").
      if (node.match.op === "in") { params.push(...node.match.value); return "(" + column + " COLLATE NOCASE IN (" + node.match.value.map(() => "?").join(",") + "))"; }
      params.push(node.match.value);
      return node.match.op === "eq" ? "(" + column + "=? COLLATE NOCASE)" : "(" + column + " IS NOT NULL AND " + column + "<>? COLLATE NOCASE)";
    }
    if (node.level) {
      // An unknown bound matches nobody (a ladder level was renamed or removed): fail closed.
      const parts = ["p.level_rank IS NOT NULL"];
      if (node.level.gte) { parts.push("p.level_rank>=" + RANK); params.push(node.level.gte); }
      if (node.level.lte) { parts.push("p.level_rank<=" + RANK); params.push(node.level.lte); }
      return "(" + parts.join(" AND ") + ")";
    }
    if (node.reportsTo) {
      if (node.reportsTo.depth === "direct") { params.push(node.reportsTo.user); return "(p.manager_user_id=?)"; }
      params.push(node.reportsTo.user, MAX_DEPTH);
      return "(p.user_id IN (WITH RECURSIVE chain(id,depth) AS (SELECT user_id,1 FROM nathan_user_profiles WHERE manager_user_id=? " +
        "UNION SELECT c.user_id,chain.depth+1 FROM nathan_user_profiles c JOIN chain ON c.manager_user_id=chain.id WHERE chain.depth<?) SELECT id FROM chain))";
    }
    if (node.isManager !== undefined) return "(" + IS_MANAGER + "=" + (node.isManager ? 1 : 0) + ")";
    throw new RuleError("Unknown rule part");
  };
  return { sql: sql(rule), params };
}

/**
 * Whether a membership change must freeze the group (NATH-63, owner decision 2026-12-06): more than
 * 25% of the current members change, and at least 5 do. A group's first population never freezes.
 * @param {{ current: number, adds: number, removes: number, populated: boolean }} change
 */
export function freezes({ current, adds, removes, populated }) {
  const changed = adds + removes;
  return populated && changed >= 5 && changed > 0.25 * Math.max(current, 1);
}
