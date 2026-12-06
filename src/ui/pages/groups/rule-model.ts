/**
 * NATH-65: the rule builder's editable model and its conversion to and from the rule JSON that
 * src/shared/group-rules.mjs validates. Pure (no React, no DOM), so tests can check round trips.
 *
 * The builder edits a top-level "all"/"any" list of conditions, where a condition may itself be a
 * one-level group with its own "all"/"any". Each condition can be negated. A stored rule the builder
 * cannot show (deeper nesting) opens in the JSON editor instead.
 */

export const RULE_ATTRIBUTES = {
  costCenter: "Cost center", department: "Department", division: "Division", organization: "Organization",
  title: "Title", employeeType: "Employee type", employeeNumber: "Employee number", level: "Level (exact)"
} as const;
export type RuleAttribute = keyof typeof RULE_ATTRIBUTES;
export const MATCH_OPS = { eq: "is", neq: "is not", in: "is one of", exists: "is set" } as const;
export type MatchOp = keyof typeof MATCH_OPS;
export const CONDITION_KINDS = { match: "Attribute", level: "Level range", reportsTo: "Reports to", isManager: "Manager or IC", group: "Group of conditions" } as const;
export type ConditionKind = keyof typeof CONDITION_KINDS;

export interface Condition {
  key: string;
  kind: ConditionKind;
  negate: boolean;
  attribute: RuleAttribute;
  op: MatchOp;
  value: string;
  gte: string;
  lte: string;
  /** reportsTo: the manager's email (or, for a stored rule whose user has no known email, their id). */
  email: string;
  userId: string;
  depth: "direct" | "all";
  manager: "true" | "false";
  combinator: "all" | "any";
  children: Condition[];
}
export interface RuleModel { combinator: "all" | "any"; conditions: Condition[] }

let counter = 0;
export function condition(kind: ConditionKind = "match", patch: Partial<Condition> = {}): Condition {
  return { key: "c" + ++counter, kind, negate: false, attribute: "department", op: "eq", value: "", gte: "", lte: "",
    email: "", userId: "", depth: "direct", manager: "true", combinator: "all", children: kind === "group" ? [condition("match")] : [], ...patch };
}
export const emptyModel = (): RuleModel => ({ combinator: "all", conditions: [condition("match")] });

/** Builder model → rule JSON. Throws with a message a person can act on when a field is missing. */
export function toRule(model: RuleModel): unknown {
  const node = (c: Condition, depth: number): unknown => {
    let out: unknown;
    if (c.kind === "group") {
      if (depth > 1) throw Error("Groups of conditions nest one level");
      if (!c.children.length) throw Error("A group needs at least one condition");
      out = { [c.combinator]: c.children.map(child => node(child, depth + 1)) };
    } else if (c.kind === "match") {
      if (c.op === "exists") out = { match: { attribute: c.attribute, op: "exists" } };
      else if (c.op === "in") {
        const values = c.value.split(",").map(v => v.trim()).filter(Boolean);
        if (!values.length) throw Error(RULE_ATTRIBUTES[c.attribute] + ": give one or more values, separated by commas");
        out = { match: { attribute: c.attribute, op: "in", value: values } };
      } else {
        if (!c.value.trim()) throw Error(RULE_ATTRIBUTES[c.attribute] + ": give a value");
        out = { match: { attribute: c.attribute, op: c.op, value: c.value.trim() } };
      }
    } else if (c.kind === "level") {
      const level: Record<string, string> = {};
      if (c.gte.trim()) level.gte = c.gte.trim();
      if (c.lte.trim()) level.lte = c.lte.trim();
      if (!Object.keys(level).length) throw Error("Level range: give a lowest level, a highest level or both");
      out = { level };
    } else if (c.kind === "reportsTo") {
      const email = c.email.trim();
      if (!email) throw Error("Reports to: give the manager's email");
      out = { reportsTo: email.includes("@") ? { email, depth: c.depth } : { user: c.userId || email, depth: c.depth } };
    } else out = { isManager: c.manager === "true" };
    return c.negate ? { not: out } : out;
  };
  if (!model.conditions.length) throw Error("Add at least one condition");
  return { [model.combinator]: model.conditions.map(c => node(c, 1)) };
}

/**
 * Rule JSON → builder model, or null when the rule is deeper than the builder shows. `refs` maps
 * user ids in reportsTo to emails (the detail payload's ruleRefs).
 */
export function fromRule(rule: unknown, refs: Record<string, string> = {}): RuleModel | null {
  const isObj = (v: unknown): v is Record<string, any> => Boolean(v) && typeof v === "object" && !Array.isArray(v);
  const simple = (n: unknown, depth: number): Condition | null => {
    if (!isObj(n)) return null;
    if (isObj(n.not)) { const inner = simple(n.not, depth); return inner && !inner.negate ? { ...inner, negate: true } : null; }
    if (Array.isArray(n.all) || Array.isArray(n.any)) {
      if (depth > 1) return null;
      const children = (n.all ?? n.any).map((c: unknown) => simple(c, depth + 1));
      return children.every(Boolean) ? condition("group", { combinator: n.all ? "all" : "any", children: children as Condition[] }) : null;
    }
    if (isObj(n.match) && n.match.attribute in RULE_ATTRIBUTES && n.match.op in MATCH_OPS)
      return condition("match", { attribute: n.match.attribute, op: n.match.op,
        value: Array.isArray(n.match.value) ? n.match.value.join(", ") : typeof n.match.value === "string" ? n.match.value : "" });
    if (isObj(n.level)) return condition("level", { gte: n.level.gte ?? "", lte: n.level.lte ?? "" });
    if (isObj(n.reportsTo)) {
      const id = typeof n.reportsTo.user === "string" ? n.reportsTo.user : "";
      const email = typeof n.reportsTo.email === "string" ? n.reportsTo.email : refs[id] ?? id;
      return condition("reportsTo", { email, userId: id, depth: n.reportsTo.depth === "all" ? "all" : "direct" });
    }
    if (typeof n.isManager === "boolean") return condition("isManager", { manager: n.isManager ? "true" : "false" });
    return null;
  };
  if (!isObj(rule)) return null;
  if (Array.isArray(rule.all) || Array.isArray(rule.any)) {
    const conditions = (rule.all ?? rule.any).map((c: unknown) => simple(c, 1));
    return conditions.every(Boolean) ? { combinator: rule.all ? "all" : "any", conditions: conditions as Condition[] } : null;
  }
  const one = simple(rule, 1);
  return one ? { combinator: "all", conditions: [one] } : null;
}
