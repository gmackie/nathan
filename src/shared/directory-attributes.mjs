/**
 * NATH-61: directory attributes (HR data) that dynamic groups match on.
 *
 * One catalog for every source adapter (SCIM today; HRIS and SIS later) and for Studio's fallback
 * edits. Pure functions over plain values, shared by the SCIM Durable Object, D1 reconciliation and
 * the Studio API.
 *
 * Attribute values are personal data: they never go into logs, tokens, the RBAC change feed or audit
 * targets (audit rows name the keys that changed, never the values).
 *
 * SCIM sources:
 * - enterprise extension (RFC 7643 §4.3): manager, costCenter, department, division, organization,
 *   employeeNumber;
 * - core User: title, userType (stored as employeeType);
 * - Nathan extension urn:nathan:scim:1.0:User: level, isManager, startDate (YYYY-MM-DD; NATH-67).
 * `manager` from SCIM is the manager's SCIM id within the same connection (an object {value} or,
 * as Entra sends in PATCH, a bare string); it is resolved to a Nathan user through the link in D1.
 */

export const ENTERPRISE_URN = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
export const NATHAN_URN = "urn:nathan:scim:1.0:User";

/** Canonical keys, in display order. */
export const ATTRIBUTE_KEYS = Object.freeze(["manager", "costCenter", "department", "division", "organization",
  "employeeNumber", "title", "employeeType", "level", "isManager", "startDate"]);
const KEYS = new Set(ATTRIBUTE_KEYS);
export const ATTRIBUTE_LABELS = Object.freeze({
  manager: "Manager", costCenter: "Cost center", department: "Department", division: "Division", organization: "Organization",
  employeeNumber: "Employee number", title: "Title", employeeType: "Employee type", level: "Level", isManager: "Manager or IC", startDate: "Start date"
});
/** Sub-attributes per SCIM schema, lowercase → canonical key. */
const ENTERPRISE_KEYS = { manager: "manager", costcenter: "costCenter", department: "department", division: "division",
  organization: "organization", employeenumber: "employeeNumber" };
const NATHAN_KEYS = { level: "level", ismanager: "isManager", startdate: "startDate" };
const CORE_KEYS = { title: "title", usertype: "employeeType" };

export const MAX_ATTRIBUTE_LENGTH = 128;
const SCIM_ID = /^[0-9a-f-]{36}$/i;
const CONTROL = /[\x00-\x1f\x7f]/;

export class AttributeError extends Error {}

/** True for a real calendar date written YYYY-MM-DD (years 1900–2999). @param {unknown} text */
export function isCalendarDate(text) {
  if (typeof text !== "string" || !/^(19|2\d)\d\d-\d\d-\d\d$/.test(text)) return false;
  const date = new Date(text + "T00:00:00Z");
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === text;
}

/** True when `key` is a catalog key. @param {unknown} key */
export const isAttributeKey = key => typeof key === "string" && KEYS.has(key);

/**
 * A validated, normalized attribute value, or null to clear the attribute. Empty strings clear
 * (directories send "" for a blank field). @param {string} key @param {unknown} value
 */
export function attributeValue(key, value) {
  if (!isAttributeKey(key)) throw new AttributeError("Unknown directory attribute");
  if (value === null || value === undefined) return null;
  if (key === "isManager") {
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "string" && /^(true|false)$/i.test(value)) return value.toLowerCase();
    if (value === "") return null;
    throw new AttributeError("isManager must be a boolean");
  }
  if (key === "startDate") {
    if (value === "") return null;
    // A calendar date; a full timestamp (some HR systems send one) keeps only its date part.
    const text = typeof value === "string" ? value.trim().slice(0, 10) : "";
    if (!isCalendarDate(text)) throw new AttributeError("startDate must be a date (YYYY-MM-DD)");
    return text;
  }
  if (key === "manager" && value && typeof value === "object" && !Array.isArray(value)) {
    const inner = /** @type {any} */ (value).value;
    return inner === undefined || inner === null ? null : attributeValue("manager", inner);
  }
  if (typeof value === "number" && Number.isFinite(value) && key !== "manager") value = String(value);
  if (typeof value !== "string") throw new AttributeError("Invalid value for " + key);
  const text = value.trim();
  if (!text) return null;
  if (text.length > MAX_ATTRIBUTE_LENGTH || CONTROL.test(text)) throw new AttributeError("Invalid value for " + key);
  return text;
}

/**
 * A SCIM value for `key`, or `undefined` when the directory sent something Nathan cannot store
 * (too long, control characters, wrong type, a manager that is not a SCIM id of this connection).
 * SCIM never fails a request over a directory attribute: deprovisioning (`active`) in the same
 * request must always apply (independent review, NATH-61). The caller records the key, never the value.
 * @param {string} key @param {unknown} value @returns {string|null|undefined}
 */
function scimValue(key, value) {
  try {
    const next = attributeValue(key, value);
    if (key !== "manager" || next === null) return next;
    return SCIM_ID.test(next) ? next.toLowerCase() : undefined;
  } catch { return undefined; }
}
/** An extension object, or null when absent; `undefined` when it is not an object. @param {unknown} value */
const extension = value => value === undefined || value === null ? null : typeof value === "object" && !Array.isArray(value) ? value : undefined;

/** Sorted copy without cleared keys, so equal attribute sets serialize identically. @param {Record<string, string|null|undefined>} attrs */
export function normalizeAttributes(attrs) {
  /** @type {Record<string,string>} */
  const out = {};
  for (const key of ATTRIBUTE_KEYS) if (typeof attrs[key] === "string") out[key] = attrs[key];
  return out;
}
/** @param {Record<string,string>} a @param {Record<string,string>} b */
export const sameAttributes = (a, b) => JSON.stringify(normalizeAttributes(a)) === JSON.stringify(normalizeAttributes(b));

/** Case-insensitive own property lookup (schema URNs and attribute names are case-insensitive). @param {any} obj @param {string} name */
function prop(obj, name) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return undefined;
  const lower = name.toLowerCase();
  for (const key of Object.keys(obj)) if (key.toLowerCase() === lower) return obj[key];
  return undefined;
}

/**
 * Attributes carried by a full SCIM User (POST or PUT). Anything absent is cleared, because a PUT
 * replaces the resource. Invalid values are left out and their keys listed in `rejected`.
 * @param {any} body @returns {{ attributes: Record<string,string>, rejected: string[] }}
 */
export function scimUserAttributes(body) {
  /** @type {Record<string, string|null|undefined>} */
  const attrs = {};
  /** @type {string[]} */
  const rejected = [];
  /** @param {Record<string,string>} keys @param {unknown} source */
  const read = (keys, source) => {
    for (const [name, key] of Object.entries(keys)) {
      const value = scimValue(key, prop(source, name));
      if (value === undefined) rejected.push(key);
      else attrs[key] = value;
    }
  };
  read(CORE_KEYS, body);
  for (const [urn, keys] of /** @type {[string, Record<string,string>][]} */ ([[ENTERPRISE_URN, ENTERPRISE_KEYS], [NATHAN_URN, NATHAN_KEYS]])) {
    const ext = extension(prop(body, urn));
    if (ext === undefined) rejected.push(...Object.values(keys));
    else read(keys, ext);
  }
  return { attributes: normalizeAttributes(attrs), rejected: [...new Set(rejected)].sort() };
}

/**
 * The attribute a (lowercased) SCIM PATCH path addresses: `{key}` for one attribute, `{schema}` for a
 * whole extension object, `{ignored: true}` for a sub-attribute Nathan does not store, or null when
 * the path is not an attribute path at all. @param {string} path
 */
export function scimAttributePath(path) {
  const lower = path.toLowerCase();
  if (Object.hasOwn(CORE_KEYS, lower)) return { key: CORE_KEYS[/** @type {keyof typeof CORE_KEYS} */ (lower)] };
  for (const [urn, keys] of /** @type {[string, Record<string,string>][]} */ ([[ENTERPRISE_URN, ENTERPRISE_KEYS], [NATHAN_URN, NATHAN_KEYS]])) {
    const base = urn.toLowerCase();
    if (lower === base) return { schema: urn };
    if (!lower.startsWith(base + ":")) continue;
    const sub = lower.slice(base.length + 1);
    if (urn === ENTERPRISE_URN && sub === "manager.value") return { key: "manager" };
    return Object.hasOwn(keys, sub) ? { key: keys[sub] } : { ignored: true };
  }
  return null;
}

/**
 * Applies one PATCH operation on an attribute path to `attrs` (mutated). Returns false when the path
 * is not an attribute path, so the caller can handle it. Adding or replacing a whole extension object
 * merges the sub-attributes it carries; removing it clears every attribute of that schema. An invalid
 * value leaves that attribute unchanged and its key is pushed to `rejected`; it never throws.
 * @param {Record<string,string>} attrs @param {string} op @param {string} path @param {unknown} value @param {string[]} [rejected]
 */
export function patchScimAttribute(attrs, op, path, value, rejected = []) {
  const target = scimAttributePath(path);
  if (!target) return false;
  if ("ignored" in target) return true;
  /** @param {string} key @param {unknown} item */
  const set = (key, item) => {
    const next = scimValue(key, item);
    if (next === undefined) rejected.push(key);
    else if (next === null) delete attrs[key];
    else attrs[key] = next;
  };
  if ("key" in target) {
    if (op === "remove") delete attrs[target.key];
    else set(target.key, value);
    return true;
  }
  const keys = target.schema === ENTERPRISE_URN ? ENTERPRISE_KEYS : NATHAN_KEYS;
  if (op === "remove") { for (const key of Object.values(keys)) delete attrs[key]; return true; }
  if (!value || typeof value !== "object" || Array.isArray(value)) { rejected.push(...Object.values(keys)); return true; }
  for (const [name, key] of Object.entries(keys)) {
    const item = prop(value, name);
    if (item !== undefined) set(key, item);
  }
  return true;
}

/** The SCIM representation of stored attributes (core and extension members, plus schema URNs). @param {Record<string,string>} attrs */
export function scimAttributeMembers(attrs) {
  /** @type {Record<string, unknown>} */
  const out = {}, schemas = [];
  if (attrs.title) out.title = attrs.title;
  if (attrs.employeeType) out.userType = attrs.employeeType;
  /** @type {Record<string, unknown>} */
  const enterprise = {};
  for (const [name, key] of Object.entries({ costCenter: "costCenter", department: "department", division: "division",
    organization: "organization", employeeNumber: "employeeNumber" })) if (attrs[key]) enterprise[name] = attrs[key];
  if (attrs.manager) enterprise.manager = { value: attrs.manager };
  if (Object.keys(enterprise).length) { out[ENTERPRISE_URN] = enterprise; schemas.push(ENTERPRISE_URN); }
  /** @type {Record<string, unknown>} */
  const nathan = {};
  if (attrs.level) nathan.level = attrs.level;
  if (attrs.isManager) nathan.isManager = attrs.isManager === "true";
  if (attrs.startDate) nathan.startDate = attrs.startDate;
  if (Object.keys(nathan).length) { out[NATHAN_URN] = nathan; schemas.push(NATHAN_URN); }
  return { members: out, schemas };
}
