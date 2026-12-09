/**
 * Remote MCP tool catalogs, pure and runtime independent (the companion of mcp-scopes.mjs).
 *
 * Nathan is the authorization server of an application's MCP endpoint, and the Nathan SDK inside
 * the application is the gate in front of the application's tools. The tool catalog stored in
 * Nathan is authoritative: which tools exist, which scopes each one requires, and whether it is
 * switched on. An administrator edits it in Identity Studio; `nathan mcp sync` can import it from a
 * manifest in the application's repository.
 *
 * Rules:
 * - A tool is allowed for a token when it is switched on, requires at least one scope, and every
 *   scope it requires still exists in the server's catalog and is in the token's effective scopes.
 * - A tool with no scope, or with a scope that no longer exists, is never allowed. Deleting a scope
 *   therefore never leaves a tool callable without it: the requirement stays on the tool.
 * - Enforcement is a per-server switch. While it is off the gate does not interfere. While it is
 *   on, a tool that is not in the catalog is denied.
 * - Tool names are the exact names the application serves: 1-128 ASCII letters, digits, `_`, `-`
 *   and `.` (the MCP naming rule). Titles and descriptions refuse control, invisible and
 *   direction-changing characters, like client names (mcp-scopes.mjs parseRegistration).
 * - Provider is `app`. `nathan` is reserved for Nathan's own identity tools and refused for now.
 * - Names the gate saw the application serve are untrusted display data: same name rule, bounded
 *   count, and they grant nothing.
 * No I/O here; src/auth/mcp-oauth.ts and scripts/lib/mcp-sync.mjs read D1 and call these.
 */
import { isPermissionKey } from "./policy.mjs";
import { isReservedScope } from "./mcp-scopes.mjs";
import { auditStatement } from "./rbac-store.mjs";
import { memberTool } from "../mcp/member-tools.mjs";

export const MAX_TOOLS = 200;
export const MAX_TOOL_NAME = 128;
export const MAX_TOOL_TITLE = 80;
export const MAX_TOOL_DESCRIPTION = 500;
export const MAX_TOOL_SCOPES = 20;
/** Names kept per server of what the gate saw the application serve. */
export const MAX_OBSERVED_TOOLS = 200;
/** Names accepted from one report of the gate. */
export const MAX_OBSERVED_REPORT = 100;
export const TOOL_EFFECTS = Object.freeze(["read", "write", "destructive"]);
export const TOOL_PROVIDERS = Object.freeze(["app"]);
/** Reserved for Nathan's own member tools, and only permitted when Studio manages a mounted site. */
export const RESERVED_TOOL_PROVIDERS = Object.freeze(["nathan"]);
export const TOOL_SOURCES = Object.freeze(["studio", "manifest"]);
/** The gate's check-in is stored at most this often per server, never per request. */
export const MCP_GATE_CHECKIN_SECONDS = 600;
/** A check-in older than this no longer counts as evidence that a gate is in front of the tools. */
export const MCP_GATE_STALE_SECONDS = 7 * 24 * 3600;

const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
/** The test parseRegistration applies to client names: control, format, private-use, unassigned and
 *  surrogate code points, line and paragraph separators, default-ignorables, and a leading combining mark. */
const UNSAFE_TEXT = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]|^\p{M}/u;
const TOOL_FIELDS = ["name", "title", "description", "effect", "provider", "scopes", "enabled"];
const MANIFEST_FIELDS = ["title", "description", "effect", "provider", "scopes", "enabled"];

/** @typedef {import("./rbac-store.mjs").Statement} Statement */
/**
 * @typedef {{ name: string, title: string, description: string, effect: "read"|"write"|"destructive", provider: "app"|"nathan",
 *   scopes: string[], enabled: boolean }} Tool
 * @typedef {Tool & { source: "studio"|"manifest", createdAt?: number, updatedAt?: number }} StoredTool
 * @typedef {{ name: string, title: string, description: string, effect: "read"|"write"|"destructive", scopes: string[], enabled?: boolean }} ManifestTool
 * @typedef {{ op: "tool.create"|"tool.update"|"tool.delete", name: string, title?: string, description?: string, effect?: string,
 *   scopes?: string[], enabled?: boolean, changes?: string[] }} ToolSyncOp
 * @typedef {{ name: string, field: string, catalog?: unknown, manifest?: unknown, reason: string }} ToolDifference
 */

const plain = value => Boolean(value) && typeof value === "object" && !Array.isArray(value);
const unique = values => new Set(values).size === values.length;
const sorted = values => [...values].sort();
const sameList = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const asSet = value => value instanceof Set ? value : new Set(value);

/** @param {unknown} value */
export const isToolName = value => typeof value === "string" && TOOL_NAME.test(value);

/**
 * Display text an administrator or a repository supplies: NFC, whitespace collapsed, bounded, and
 * free of characters that could make it read as something else.
 * @param {unknown} value @param {number} max @param {string} what @returns {string}
 */
export function toolText(value, max, what) {
  if (value === undefined || value === null) return "";
  if (typeof value !== "string" || value.length > max) throw Error("Invalid " + what + " (at most " + max + " characters)");
  // Tabs and line breaks are control characters too: a title or description is one line.
  if (UNSAFE_TEXT.test(value)) throw Error("Invalid " + what + " (invisible, control or direction-changing characters are not allowed)");
  const text = value.normalize("NFC").replace(/\s+/gu, " ").trim();
  if (text.length > max) throw Error("Invalid " + what + " (at most " + max + " characters)");
  return text;
}

/** The required scopes of a tool: catalog scope names only (no alias, no Full access marker).
 * @param {unknown} value @param {string} name @param {Set<string>} known @param {Set<string>} keep @returns {string[]} */
function requiredScopes(value, name, known, keep) {
  const scopes = value ?? [];
  if (!Array.isArray(scopes) || scopes.length > MAX_TOOL_SCOPES || !unique(scopes))
    throw Error("Invalid scopes for tool " + name + " (at most " + MAX_TOOL_SCOPES + ", each once)");
  for (const scope of scopes) {
    if (!isPermissionKey(scope) || isReservedScope(scope)) throw Error("Invalid scope for tool " + name);
    if (!known.has(scope) && !keep.has(scope)) throw Error("Unknown scope " + scope + ": add it to the server's scopes first");
  }
  return sorted(scopes);
}

/**
 * Validates one tool record. Every required scope must be a scope of the server's catalog now; a
 * scope the stored tool already requires may stay after it left the catalog (`keep`), where it
 * keeps the tool blocked.
 * @param {any} input @param {Iterable<string>} catalogScopes @param {{ keep?: Iterable<string>, site?: boolean }} [options]
 * @returns {Tool}
 */
export function validateTool(input, catalogScopes, { keep = [], site = false } = {}) {
  if (!plain(input)) throw Error("Invalid tool");
  for (const key of Object.keys(input)) if (!TOOL_FIELDS.includes(key)) throw Error("Invalid tool: unsupported field " + String(key).slice(0, 40));
  if (!isToolName(input.name)) throw Error("Invalid tool name: use 1-" + MAX_TOOL_NAME + " letters, digits, _ - or .");
  const member = site ? memberTool(input.name) : null;
  const effect = input.effect ?? member?.effect ?? "read";
  if (!TOOL_EFFECTS.includes(effect)) throw Error("Invalid effect: use read, write or destructive");
  const provider = input.provider ?? (member ? "nathan" : "app");
  if (provider === "nathan" && !member)
    throw Error("Invalid provider: nathan is reserved for Nathan's own identity tools on a mounted site");
  if (member && (provider !== "nathan" || effect !== member.effect))
    throw Error("Invalid tool: use the provider and effect of this Nathan member tool");
  if (provider !== "app" && provider !== "nathan") throw Error("Invalid provider: use app");
  if (input.enabled !== undefined && typeof input.enabled !== "boolean") throw Error("Invalid enabled flag for tool " + input.name);
  return {
    name: input.name,
    title: toolText(input.title, MAX_TOOL_TITLE, "title"),
    description: toolText(input.description, MAX_TOOL_DESCRIPTION, "description"),
    effect, provider,
    scopes: requiredScopes(input.scopes, input.name, asSet(catalogScopes), asSet(keep)),
    enabled: input.enabled !== false
  };
}

/**
 * A stored row as a tool. Anything unreadable fails closed: unknown scopes JSON becomes no scopes
 * (never allowed), an unknown provider or effect keeps the tool out of every allowed list.
 * @param {any} row @returns {StoredTool}
 */
export function toolFromRow(row) {
  let scopes = [];
  try {
    const parsed = JSON.parse(row?.scopes ?? "[]");
    if (Array.isArray(parsed) && parsed.length <= MAX_TOOL_SCOPES && parsed.every(s => typeof s === "string")) scopes = sorted(new Set(parsed));
  } catch { scopes = []; }
  return {
    name: String(row?.name ?? ""), title: String(row?.title ?? ""), description: String(row?.description ?? ""),
    effect: TOOL_EFFECTS.includes(row?.effect) ? row.effect : "destructive",
    provider: row?.provider, scopes, enabled: row?.enabled === 1 || row?.enabled === true,
    source: row?.source === "manifest" ? "manifest" : "studio",
    ...(row?.created_at !== undefined ? { createdAt: row.created_at } : {}),
    ...(row?.updated_at !== undefined ? { updatedAt: row.updated_at } : {})
  };
}

/**
 * Why a tool can or cannot be called at all, before any token is considered.
 * `state` is the first reason that applies: off, unmapped, missing_scope, unavailable, else ok.
 * @param {{ scopes: string[], enabled: boolean, provider?: unknown, name?: unknown }} tool @param {Iterable<string>} catalogScopes
 * @returns {{ state: "ok"|"off"|"unmapped"|"missing_scope"|"unavailable", callable: boolean, missingScopes: string[] }}
 */
export function toolState(tool, catalogScopes) {
  const known = asSet(catalogScopes);
  const scopes = Array.isArray(tool?.scopes) ? tool.scopes : [];
  const missingScopes = scopes.filter(s => !known.has(s));
  const knownProvider = tool.provider === "app" || (tool.provider === "nathan" && Boolean(memberTool(tool.name)));
  const state = tool?.enabled !== true ? "off" : !scopes.length ? "unmapped" : missingScopes.length ? "missing_scope"
    : !knownProvider || !isToolName(tool.name) ? "unavailable" : "ok";
  // Callable needs every condition, not only the first one reported.
  const callable = tool?.enabled === true && scopes.length > 0 && !missingScopes.length &&
    knownProvider && isToolName(tool.name);
  return { state, callable, missingScopes };
}

/**
 * The tools a token may call now, and the tools it could call with more scopes.
 * `needScopes` names only tools that are on and fully mapped to existing scopes, so a challenge
 * never asks for a scope that cannot be granted.
 * @param {Iterable<{ name: string, scopes: string[], enabled: boolean, provider?: unknown }>} tools
 * @param {Iterable<string>} catalogScopes the scopes of the server's catalog now
 * @param {Iterable<string>} effectiveScopes the token's effective scopes now
 * @returns {{ allowed: string[], needScopes: Record<string, string[]> }}
 */
export function toolAccess(tools, catalogScopes, effectiveScopes) {
  const known = asSet(catalogScopes), held = asSet(effectiveScopes);
  const allowed = [];
  /** @type {Record<string, string[]>} */
  const needScopes = {};
  for (const tool of tools) {
    if (!toolState(tool, known).callable) continue;
    if (tool.scopes.every(s => held.has(s))) allowed.push(tool.name);
    else needScopes[tool.name] = [...tool.scopes];
  }
  return { allowed: allowed.sort(), needScopes };
}

/**
 * Whether tool rules are in force for a server, for Studio.
 * - off: enforcement is switched off; the gate does not interfere.
 * - enforced: on, and an SDK with the gate checked in recently.
 * - unverified: on, but no gate checked in (or not for a week): the application may run an SDK
 *   without the gate, or serve its tools outside mcp.handle. The check-in is reported by the SDK.
 * @param {{ enforcement: boolean, gateSeenAt: number|null|undefined, now: number }} input
 */
export function enforcementState({ enforcement, gateSeenAt, now }) {
  const seen = typeof gateSeenAt === "number" && Number.isFinite(gateSeenAt) ? gateSeenAt : null;
  const gate = seen === null ? "never" : now - seen > MCP_GATE_STALE_SECONDS ? "stale" : "recent";
  return { enabled: enforcement, gate, gateSeenAt: seen, state: !enforcement ? "off" : gate === "recent" ? "enforced" : "unverified" };
}

// ---- names the gate saw the application serve -----------------------------------------------------

/**
 * Tool names out of an untrusted report (an array, or names separated by spaces). Anything that is
 * not a valid tool name is dropped; the result is bounded and has each name once.
 * @param {unknown} value @param {number} [max] @returns {string[]}
 */
export function sanitizeObservedTools(value, max = MAX_OBSERVED_REPORT) {
  const list = typeof value === "string" ? (value.length <= max * (MAX_TOOL_NAME + 1) ? value.split(" ") : []) : Array.isArray(value) ? value : [];
  const out = new Set();
  for (const name of list.slice(0, max * 4)) {
    if (out.size >= max) break;
    if (isToolName(name)) out.add(name);
  }
  return sorted(out);
}

/** The stored list (a JSON array). Unreadable storage reads as empty. @param {unknown} stored @returns {string[]} */
export function parseObservedTools(stored) {
  try { return sanitizeObservedTools(JSON.parse(typeof stored === "string" ? stored : "[]"), MAX_OBSERVED_TOOLS); }
  catch { return []; }
}

/**
 * Adds reported names to the stored ones. The list only grows (an administrator clears it), so a
 * write is needed only when a name is new; once it is full, further names are ignored.
 * @param {string[]} stored @param {string[]} reported @returns {{ names: string[], changed: boolean }}
 */
export function mergeObservedTools(stored, reported) {
  const names = new Set(stored);
  let changed = false;
  for (const name of reported) {
    if (names.size >= MAX_OBSERVED_TOOLS) break;
    if (isToolName(name) && !names.has(name)) { names.add(name); changed = true; }
  }
  return { names: sorted(names), changed };
}

// ---- manifest import ------------------------------------------------------------------------------

/** @param {string} message @returns {never} */
const invalid = message => { throw Error("Invalid MCP tool manifest: " + message); };

/**
 * The `tools` of one `mcp` entry of an application manifest:
 *
 *   "mcp": [{ "identifier": "https://notes.example.com/mcp", "name": "Notes", "scopes": { ... }, "full": null,
 *             "aliases": {}, "enabled": true,
 *             "tools": {
 *               "notes_list":   { "title": "List notes",  "effect": "read",  "scopes": ["notes:read"] },
 *               "notes_delete": { "title": "Delete a note", "description": "Removes one note for good.",
 *                                 "effect": "destructive", "scopes": ["notes:write"], "enabled": false }
 *             } }]
 *
 * Only syntax is checked here; planToolSync checks the scopes against the server's catalog.
 * @param {unknown} value @returns {ManifestTool[]}
 */
export function validateToolManifest(value) {
  if (!plain(value)) invalid("tools must map tool names to {title, description, effect, scopes, enabled}");
  const entries = Object.entries(/** @type {Record<string, any>} */ (value));
  if (entries.length > MAX_TOOLS) invalid("at most " + MAX_TOOLS + " tools");
  return entries.map(([name, raw]) => {
    if (!isToolName(name)) invalid("tool name " + JSON.stringify(String(name).slice(0, 40)) + " must be 1-" + MAX_TOOL_NAME + " letters, digits, _ - or .");
    if (!plain(raw)) invalid("tool " + name + " must be an object");
    for (const key of Object.keys(raw)) if (!MANIFEST_FIELDS.includes(key)) invalid("unsupported field " + String(key).slice(0, 40) + " on tool " + name);
    let tool;
    try {
      const scopes = raw.scopes ?? [];
      // Syntax only: every named scope counts as known here.
      tool = validateTool({ name, ...raw }, Array.isArray(scopes) ? scopes.filter(s => typeof s === "string") : []);
    } catch (error) { invalid(error instanceof Error ? error.message.replace(/^Invalid /, "invalid ") : "tool " + name); }
    return { name: tool.name, title: tool.title, description: tool.description, effect: tool.effect, scopes: tool.scopes,
      ...(raw.enabled !== undefined ? { enabled: tool.enabled } : {}) };
  }).sort((a, b) => a.name < b.name ? -1 : 1);
}

/**
 * Plans a manifest import. Identity Studio stays the source of truth:
 * - a tool that is missing from the catalog is added as declared (the manifest's `enabled` is the
 *   state it starts in);
 * - a tool the import created (source `manifest`) gets the manifest's title, description and
 *   effect, and gains required scopes the manifest adds;
 * - a required scope is removed only with `removeScopes`, a tool that is off is switched on only
 *   with `enable`, and a tool the manifest no longer lists is deleted only with `prune`
 *   (import-created tools only). An import never switches a tool off: that switch is Studio's;
 * - a tool created or taken over in Studio is never changed.
 * Everything the import leaves alone is listed in `differences`.
 * @param {StoredTool[]} current @param {ManifestTool[]} manifest @param {Iterable<string>} catalogScopes
 * @param {{ prune?: boolean, removeScopes?: boolean, enable?: boolean }} [options]
 * @returns {{ ops: ToolSyncOp[], differences: ToolDifference[] }}
 */
export function planToolSync(current, manifest, catalogScopes, { prune = false, removeScopes = false, enable = false } = {}) {
  const known = asSet(catalogScopes);
  const have = new Map(current.map(t => [t.name, t]));
  /** @type {ToolSyncOp[]} */
  const ops = [];
  /** @type {ToolDifference[]} */
  const differences = [];
  for (const want of manifest) {
    for (const scope of want.scopes)
      if (!known.has(scope)) throw Error("Unknown scope " + scope + " required by tool " + want.name + ": add it to the server's scopes first");
    const tool = have.get(want.name);
    if (!tool) {
      ops.push({ op: "tool.create", name: want.name, title: want.title, description: want.description, effect: want.effect,
        scopes: want.scopes, enabled: want.enabled !== false });
      continue;
    }
    const extra = tool.scopes.filter(s => !want.scopes.includes(s));
    const missing = want.scopes.filter(s => !tool.scopes.includes(s));
    if (tool.source !== "manifest") {
      for (const field of /** @type {const} */ (["title", "description", "effect"]))
        if (tool[field] !== want[field]) differences.push({ name: tool.name, field, catalog: tool[field], manifest: want[field], reason: "managed in Identity Studio" });
      if (extra.length || missing.length) differences.push({ name: tool.name, field: "scopes", catalog: tool.scopes, manifest: want.scopes, reason: "managed in Identity Studio" });
      if (want.enabled !== undefined && want.enabled !== tool.enabled)
        differences.push({ name: tool.name, field: "enabled", catalog: tool.enabled, manifest: want.enabled, reason: "managed in Identity Studio" });
      continue;
    }
    const changes = [];
    for (const field of /** @type {const} */ (["title", "description", "effect"])) if (tool[field] !== want[field]) changes.push(field);
    let scopes = sorted(new Set([...tool.scopes, ...want.scopes]));
    for (const scope of missing) changes.push("scope+" + scope);
    if (extra.length) {
      if (removeScopes) { scopes = [...want.scopes]; for (const scope of extra) changes.push("scope-" + scope); }
      else differences.push({ name: tool.name, field: "scopes", catalog: tool.scopes, manifest: want.scopes,
        reason: "the catalog requires " + extra.join(", ") + "; a required scope is removed only with --remove-scopes" });
    }
    if (scopes.length > MAX_TOOL_SCOPES)
      throw Error("Too many required scopes for tool " + tool.name + ": at most " + MAX_TOOL_SCOPES);
    let enabled = tool.enabled;
    if (want.enabled === false && tool.enabled)
      differences.push({ name: tool.name, field: "enabled", catalog: true, manifest: false, reason: "switched on in Identity Studio; the manifest's switch applies only when a tool is created" });
    else if (want.enabled !== false && !tool.enabled) {
      if (enable) { enabled = true; changes.push("on"); }
      else differences.push({ name: tool.name, field: "enabled", catalog: false, manifest: true, reason: "switched off; a tool is switched on only with --enable" });
    }
    if (changes.length) ops.push({ op: "tool.update", name: tool.name, title: want.title, description: want.description, effect: want.effect, scopes, enabled, changes });
  }
  const wanted = new Set(manifest.map(t => t.name));
  for (const tool of current) {
    if (wanted.has(tool.name)) continue;
    if (tool.source === "manifest" && prune) ops.push({ op: "tool.delete", name: tool.name });
    else differences.push({ name: tool.name, field: "presence", catalog: true, manifest: false,
      reason: tool.source === "manifest" ? "not in the manifest; deleted only with --prune" : "created in Identity Studio" });
  }
  const total = current.length + ops.filter(o => o.op === "tool.create").length - ops.filter(o => o.op === "tool.delete").length;
  if (total > MAX_TOOLS) throw Error("Too many tools: a server holds at most " + MAX_TOOLS);
  return { ops, differences };
}

/** Whether a plan loosens anything: needs the administrator's explicit confirmation. @param {ToolSyncOp[]} ops */
export const syncRelaxes = ops => ops.some(o => o.op === "tool.update" && (o.changes ?? []).some(c => c === "on" || c.startsWith("scope-")));
/** @param {ToolSyncOp[]} ops */
export const syncPrunes = ops => ops.some(o => o.op === "tool.delete");
/** Typed confirmations of an import. @param {string} identifier */
export const toolPruneConfirmation = identifier => "CONFIRM PRUNE MCP TOOLS " + identifier;
/** @param {string} identifier */
export const toolRelaxConfirmation = identifier => "CONFIRM RELAX MCP TOOLS " + identifier;

/** Canonical stored form of a tool's required scopes. @param {string[]} scopes */
export const storedScopes = scopes => JSON.stringify(sorted(new Set(scopes)));

/** Fail the whole atomic mutation when its guarded operation no longer matches the catalog. */
export const requireToolChange = () => ({
  sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
    "SELECT lower(hex(randomblob(16))),'system','mcp_tool_conflict','-',NULL WHERE changes()<>1",
  params: []
});

/**
 * Statements of a planned import, ending with its audit row. Each one changes a tool only while
 * the import still owns it and (for updates) its scopes are the ones the plan was made against, so
 * a change made in Studio meanwhile is never overwritten. At most 10 parameters each (D1 REST).
 * @param {string} identifier @param {ToolSyncOp[]} ops @param {StoredTool[]} current @param {string} actor @returns {Statement[]}
 */
export function toolSyncStatements(identifier, ops, current, actor) {
  if (!ops.length) return [];
  const have = new Map(current.map(t => [t.name, t]));
  /** @type {Statement[]} */
  const statements = [];
  const counts = { created: 0, updated: 0, deleted: 0 };
  const ordered = [...ops.filter(op => op.op === "tool.delete"), ...ops.filter(op => op.op !== "tool.delete")];
  for (const op of ordered) {
    if (op.op === "tool.create") {
      counts.created++;
      statements.push({
        sql: "INSERT INTO nathan_mcp_tools(resource,name,title,description,effect,provider,scopes,enabled,source,created_by) " +
          "VALUES (?,?,?,?,?,'app',?,?,'manifest',?) ON CONFLICT(resource,name) DO NOTHING",
        params: [identifier, op.name, op.title ?? "", op.description ?? "", op.effect ?? "read", storedScopes(op.scopes ?? []), op.enabled === false ? 0 : 1, actor]
      });
    } else if (op.op === "tool.update") {
      counts.updated++;
      // The switch is written only when the plan changes it, so a tool switched off in Studio after
      // the plan was made is never switched back on by an update that did not ask for it.
      const enabled = (op.changes ?? []).includes("on") ? ",enabled=1" : "";
      statements.push({
        sql: "UPDATE nathan_mcp_tools SET title=?,description=?,effect=?,scopes=?" + enabled + ",updated_at=unixepoch() " +
          "WHERE resource=? AND name=? AND source='manifest' AND scopes=?",
        params: [op.title ?? "", op.description ?? "", op.effect ?? "read", storedScopes(op.scopes ?? []),
          identifier, op.name, storedScopes(have.get(op.name)?.scopes ?? [])]
      });
    } else if (op.op === "tool.delete") {
      counts.deleted++;
      statements.push({ sql: "DELETE FROM nathan_mcp_tools WHERE resource=? AND name=? AND source='manifest'", params: [identifier, op.name] });
    } else throw Error("Unknown MCP tool sync operation");
    statements.push(requireToolChange());
  }
  statements.push(auditStatement(actor, "mcp_tools_sync",
    identifier + " created=" + counts.created + " updated=" + counts.updated + " deleted=" + counts.deleted, "succeeded"));
  return statements;
}
