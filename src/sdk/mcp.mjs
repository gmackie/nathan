/**
 * Nathan remote MCP SDK for Workers (NATH-14), and the gate in front of an application's tools.
 *
 *   let mcp;
 *   export default { fetch: (request, env) => {
 *     mcp ??= nathanMcp(env, { resource: "https://notes.example.com/mcp", scopes: ["notes:read", "notes:write"] });
 *     return mcp.handle(request, async user => {
 *       const denied = user.require("notes:write"); if (denied) return denied;
 *       ...
 *     });
 *   } };
 *
 * - Serves RFC 9728 protected-resource metadata at `/.well-known/oauth-protected-resource` and at the
 *   path-specific URL for the resource, naming Nathan's MCP authorization server.
 * - Answers requests without a usable token with an RFC 6750 401 challenge carrying `resource_metadata`,
 *   and `require(scope)` with a 403 `insufficient_scope` challenge.
 * - `user.can(scope)` reads the effective scopes Nathan reports for this token now: the token's scopes ∩
 *   the live grant (which the user may edit or revoke) ∩ the user's current permissions on the app.
 *
 * The gate. An application's MCP server is at `<application root>/mcp`; Nathan is its authorization
 * server and is not in the request path. This SDK, inside the application, is the gate: the server's
 * tool catalog in Nathan (which tools exist, which scopes each requires, whether each is switched on)
 * is authoritative, and `handle()` enforces it at the protocol level, whatever the handler checks:
 * - While the server's enforcement switch in Identity Studio is off, the gate does not interfere.
 * - While it is on, a `tools/call` for a tool the token may not call is refused before the handler
 *   runs (a JSON-RPC error; a 403 `insufficient_scope` challenge when a missing scope is the reason;
 *   a batch that contains such a call is refused whole), and `tools/list` results are filtered to
 *   the allowed tools, in JSON and in event-stream responses. A list the gate cannot read is
 *   replaced by an error, never passed on unfiltered. The call check is the security boundary;
 *   filtering the list is a courtesy to clients.
 * - Every other request passes through untouched, including streaming responses.
 * - `user.canCall(name)` and `user.tools` give the same answer to code that wants it.
 * Limits: the gate sees only what goes through `handle()`. Tools served from another route, or
 * `tools/list` results delivered on a separate GET stream, are outside it. Token scopes remain the
 * hard limit: Nathan issues and checks them whether or not a gate is deployed.
 *
 * The gate also tells Nathan, with the grant check it already makes, that it is there and which
 * tool names it saw the application serve, so Identity Studio can show whether tool rules are
 * enforced and offer those names for the catalog. Nothing is sent per request.
 *
 * Revocation and grant edits reach the Worker within 60 s: every token is checked with Nathan, and an
 * answer is cached for at most 30 s per token. Access tokens themselves live 300 s. The check uses the
 * `NATHAN` service binding (entrypoint `NathanVerifier`) when present, otherwise
 * `POST <issuer origin>/mcp-oauth/grant` authenticated with the token itself. If Nathan cannot be
 * reached (including its key set: timeouts, invalid or non-200 JWKS, network errors) the request
 * fails closed with 503; only problems with the token itself answer 401.
 */
import { isText, isRecord } from "../shared/security.mjs";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { fetchNoRedirect } from "../shared/security.mjs";

const MAX_CACHE_SECONDS = 30;
const MAX_CACHE_ENTRIES = 1000;
const ALGORITHMS = ["EdDSA", "ES256", "RS256"];

/** The gate protocol this SDK speaks; sent with grant checks made from handle(). */
const GATE_VERSION = 1;

/** The catalog's tool-name rule (src/shared/mcp-tools.mjs): names outside it cannot be in a catalog. */
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;

/** Request bodies the gate inspects while enforcement is on. Larger ones are refused, not passed uninspected. */
const DEFAULT_INSPECT_BYTES = 1024 * 1024;
const MAX_INSPECT_BYTES = 8 * 1024 * 1024;

/** While enforcement is off the gate only looks for tools/list requests, which are small. */
const OBSERVE_REQUEST_BYTES = 4096;

/** A tools/list response, or one event of an event-stream response, the gate will read. */
const MAX_LIST_BYTES = 4 * 1024 * 1024;

/** Tool names remembered per server and isolate, and sent to Nathan with one grant check. */
const MAX_SERVED_NAMES = 200;
const MAX_REPORT_NAMES = 50;
const MAX_REPORT_CHARS = 900;

/** JSON-RPC codes of the gate's refusals: an unknown tool (MCP), and a tool the token lacks a scope for. */
const RPC_UNKNOWN_TOOL = -32602;
const RPC_INSUFFICIENT_SCOPE = -32003;
const RPC_INVALID_REQUEST = -32600;
const RPC_PARSE_ERROR = -32700;
const RPC_INTERNAL = -32603;
/**
 * jose error codes that mean the token itself is unusable (401). Anything else while verifying,
 * such as ERR_JWKS_TIMEOUT, ERR_JWKS_INVALID, a non-200 key set (ERR_JOSE_GENERIC) or a network
 * error, means Nathan's keys could not be read: the request fails closed with 503 so clients retry
 * instead of discarding a good token.
 */
const TOKEN_PROBLEMS = new Set([
  "ERR_JWT_INVALID", "ERR_JWT_EXPIRED", "ERR_JWT_CLAIM_VALIDATION_FAILED", "ERR_JWS_INVALID", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
  "ERR_JOSE_ALG_NOT_ALLOWED", "ERR_JOSE_NOT_SUPPORTED", "ERR_JWKS_NO_MATCHING_KEY", "ERR_JWKS_MULTIPLE_MATCHING_KEYS"
]);
/** @type {Map<string, ReturnType<typeof createRemoteJWKSet>>} */
const keySets = new Map();

/**
 * What the gate saw each server's application serve, per isolate: `served` are tool names from
 * tools/list responses, `reported` those Nathan already has. Kept outside nathanMcp() so it
 * survives a Worker that builds its nathanMcp() per request.
 * @type {Map<string, { served: Set<string>, reported: Set<string> }>}
 */
const gateStates = new Map();

/** What the gate needs beyond the public user object. @type {WeakMap<object, { enforced: boolean, allowed: Set<string>, needScopes: Record<string, string[]> }>} */
const gateRules = new WeakMap();

/**
 * @typedef {{ enforced?: boolean, allowed?: string[], needScopes?: Record<string, string[]> }} GrantTools
 * @typedef {{ active: boolean, sub?: string, clientId?: string, grantId?: string, scopes?: string[], exp?: number, tools?: GrantTools }} GrantStatus
 * @typedef {{ mcpGrant(input: { token: string, resource: string, gate?: number, seen?: string[] }): Promise<GrantStatus> }} NathanMcpBinding
 * @typedef {{ NATHAN_ISSUER?: string, NATHAN?: Partial<NathanMcpBinding> }} NathanMcpEnv
 * @typedef {{ resource: string, scopes?: string[], resourceName?: string, authorizationServer?: string, cacheSeconds?: number,
 *   documentation?: string, maxInspectBytes?: number }} NathanMcpOptions
 * @typedef {{
 *   authenticated: boolean, sub: string|null, clientId: string|null, grantId: string|null,
 *   scopes: readonly string[], principalKind: "agent"|null,
 *   can(scope: string): boolean, require(scope: string): Response|null,
 *   tools: Readonly<{ enforced: boolean, allowed: readonly string[] }>, canCall(name: string): boolean
 * }} NathanMcpUser
 */

/** @param {unknown} value */
function exactHttpsUrl(value) {
  if (typeof value !== "string" || /[\s#?%]/.test(value)) throw Error("nathanMcp: resource must be an exact https URL");
  let url;
  try { url = new URL(value); } catch { throw Error("nathanMcp: resource must be an exact https URL"); }
  if (url.protocol !== "https:" || url.username || url.password || (url.href !== value && url.href !== value + "/"))
    throw Error("nathanMcp: resource must be an exact https URL");
  return url;
}
const quote = value => '"' + String(value).replace(/[\\"]/g, "") + '"';
async function digest(value) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}


// ---- the gate: reading bodies, JSON-RPC messages and event streams ----------------------------------

/** A body up to `max` bytes, or null when it is larger (the rest is cancelled, never buffered).
 * @param {ReadableStream<Uint8Array>|null} body @param {number} max @returns {Promise<Uint8Array|null>} */
async function readBounded(body, max) {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks = [];
  let total = 0;

  for (;;) {
    const { done, value } = await reader.read();

    if (done) break;
    total += value.byteLength;

    // Not awaited: the body may be one branch of a clone, whose cancel settles only once the other
    // branch is cancelled too.
    if (total > max) {
      reader.cancel().catch(() => {});

      return null;
    }

    chunks.push(value);
  }

  const all = new Uint8Array(total);
  let at = 0;

  for (const chunk of chunks) { all.set(chunk, at); at += chunk.byteLength; }

  return all;
}

/** UTF-8 as request.text() decodes it (invalid sequences replaced), so the gate and the handler read the same text. */
const decodeText = bytes => new TextDecoder().decode(bytes);
const isObject = value => isRecord(value);

/** The JSON-RPC method of a message, as loosely as a careless dispatcher might read it. @param {any} message */
const methodOf = message => isObject(message) && isText(message.method) ? message.method.trim().toLowerCase() : null;

/** A JSON-RPC id that may be echoed, or null. @param {any} message */
const idOf = message => isObject(message) && ((isText(message.id) && message.id.length <= 200) || (Number.isFinite(message.id)))
  ? message.id : null;

const hasId = message => isObject(message) && message.id !== undefined && message.id !== null;
const rpcError = (id, code, message, data) => ({ jsonrpc: "2.0", id, error: { code, message, ...(data && { data }) } });

/** Tool names in tools/list results (`result.tools[].name`) of one message or a batch. @param {any} parsed @param {(name: string) => void} add */
function toolNamesIn(parsed, add) {
  for (const message of Array.isArray(parsed) ? parsed : [parsed]) {
    const tools = isObject(message) && isObject(message.result) ? message.result.tools : null;

    if (!Array.isArray(tools)) continue;

    for (const tool of tools) if (isObject(tool) && isText(tool.name)) add(tool.name);
  }
}

/** Removes tools that are not allowed from every tools/list result; true when something was removed.
 * @param {any} parsed @param {Set<string>} allowed */
function filterToolLists(parsed, allowed) {
  let changed = false;

  for (const message of Array.isArray(parsed) ? parsed : [parsed]) {
    const result = isObject(message) && isObject(message.result) ? message.result : null;

    if (!result || !Array.isArray(result.tools)) continue;
    const kept = result.tools.filter(tool => isObject(tool) && isText(tool.name) && allowed.has(tool.name));

    if (kept.length !== result.tools.length) { result.tools = kept; changed = true; }
  }

  return changed;
}

/**
 * Splits event-stream text into complete events (their raw text, including the blank line that
 * ends them). Lines end with CRLF, LF or CR; a CR at the end of a chunk waits for a possible LF.
 */
function eventSplitter() {
  let buffer = "", scanned = 0, lineStart = 0;

  return {
    /** @param {string} text @param {boolean} [final] @returns {string[]} */
    push(text, final = false) {
      buffer += text;
      const events = [];
      let i = scanned;

      while (i < buffer.length) {
        const code = buffer.charCodeAt(i);

        if (code !== 10 && code !== 13) { i++; continue; }

        let next = i + 1;

        if (code === 13) {
          if (next >= buffer.length && !final) break;

          if (buffer.charCodeAt(next) === 10) next++;
        }

        if (i === lineStart) {
          events.push(buffer.slice(0, next));
          buffer = buffer.slice(next);
          i = 0; lineStart = 0;
          continue;
        }

        lineStart = next; i = next;
      }

      scanned = i;

      return events;
    },
    /** Characters of an event that has not ended yet. */
    get pending() { return buffer.length; }
  };
}

/** The `data` of one event, and its other lines. @param {string} raw */
function eventData(raw) {
  const data = [], other = [];

  for (const line of raw.split(/\r\n|\n|\r/)) {
    if (line === "data") data.push("");
    else if (line.startsWith("data:")) data.push(line.charCodeAt(5) === 32 ? line.slice(6) : line.slice(5));
    else if (line !== "") other.push(line);
  }

  return { data: data.join("\n"), other, hasData: data.length > 0 };
}

/**
 * @param {NathanMcpEnv} env
 * @param {NathanMcpOptions} options
 */
export function nathanMcp(env, options) {
  const resourceUrl = exactHttpsUrl(options?.resource);
  const resource = /** @type {string} */ (options.resource);
  if (!env?.NATHAN_ISSUER) throw Error("nathanMcp: set NATHAN_ISSUER (https://<nathan host>/api/auth)");
  const issuer = new URL(env.NATHAN_ISSUER);
  if (issuer.protocol !== "https:") throw Error("nathanMcp: NATHAN_ISSUER must be https");
  const tokenIssuer = issuer.origin + issuer.pathname.replace(/\/$/, "");
  const authorizationServer = options.authorizationServer ?? issuer.origin + "/mcp-oauth";
  const cacheSeconds = Math.max(0, Math.min(MAX_CACHE_SECONDS, Number.isFinite(options.cacheSeconds) ? Number(options.cacheSeconds) : MAX_CACHE_SECONDS));
  const scopes = Array.isArray(options.scopes) ? options.scopes.filter(s => typeof s === "string" && /^[a-z][a-z0-9_.:-]{0,127}$/.test(s)) : [];
  const path = resourceUrl.pathname.replace(/\/$/, "");
  const metadataPaths = new Set(["/.well-known/oauth-protected-resource", ...(path ? ["/.well-known/oauth-protected-resource" + path] : [])]);
  const metadataUrl = resourceUrl.origin + "/.well-known/oauth-protected-resource" + path;
  /** @type {Map<string, { until: number, status: GrantStatus }>} */
  const cache = new Map();
  const maxInspectBytes = Math.max(1024, Math.min(MAX_INSPECT_BYTES, Number.isFinite(options.maxInspectBytes) ? Number(options.maxInspectBytes) : DEFAULT_INSPECT_BYTES));
  const gateKey = tokenIssuer + " " + resource;
  let gateState = gateStates.get(gateKey);

  if (!gateState) { gateState = { served: new Set(), reported: new Set() }; gateStates.set(gateKey, gateState); }

  const metadata = () => ({
    resource, authorization_servers: [authorizationServer], bearer_methods_supported: ["header"],
    ...(scopes.length ? { scopes_supported: scopes } : {}),
    ...(options.resourceName ? { resource_name: options.resourceName } : {}),
    ...(options.documentation ? { resource_documentation: options.documentation } : {})
  });
  const headers = { "Cache-Control": "no-store", "Content-Type": "application/json" };
  const challenge = (error, description) => new Response(JSON.stringify({ error: error ?? "unauthorized" }), {
    status: 401,
    headers: { ...headers, "WWW-Authenticate": "Bearer " + [
      ...(error ? ["error=" + quote(error), "error_description=" + quote(description ?? "")] : []),
      "resource_metadata=" + quote(metadataUrl), ...(scopes.length ? ["scope=" + quote(scopes.join(" "))] : [])
    ].join(", ") }
  });
  const insufficient = scope => new Response(JSON.stringify({ error: "insufficient_scope", scope }), {
    status: 403,
    headers: { ...headers, "WWW-Authenticate": "Bearer error=\"insufficient_scope\", scope=" + quote(scope) + ", resource_metadata=" + quote(metadataUrl) }
  });

  /** @param {GrantStatus|null} status @returns {Readonly<NathanMcpUser>} */
  function makeUser(status) {
    const active = status?.active === true;
    const granted = Object.freeze(active && Array.isArray(status?.scopes) ? status.scopes.filter(s => typeof s === "string") : []);
    // Tool rules as Nathan reports them. A Nathan without tool catalogs reports none: not enforced.
    const rules = active && isObject(status?.tools) ? /** @type {GrantTools} */ (status.tools) : null;
    const enforced = rules?.enforced === true;
    const allowedTools = Object.freeze(Array.isArray(rules?.allowed) ? rules.allowed.filter(name => isText(name)) : []);
    /** @type {Record<string, string[]>} */
    const needScopes = {};

    if (isObject(rules?.needScopes))
      for (const [name, needed] of Object.entries(/** @type {object} */ (rules.needScopes)))
        if (Array.isArray(needed) && needed.length && needed.every(s => isText(s) && /^[a-z][a-z0-9_.:-]{0,127}$/.test(s))) needScopes[name] = needed;

    const user = Object.freeze({
      authenticated: active, sub: active ? status?.sub ?? null : null, clientId: active ? status?.clientId ?? null : null,
      grantId: active ? status?.grantId ?? null : null, scopes: granted, principalKind: active ? "agent" : null,
      can: scope => granted.includes(scope),
      require: scope => granted.includes(scope) ? null : active ? insufficient(scope) : challenge("invalid_token", "Sign in again"),
      /** Whether the server's tool catalog is enforced, and the tools the catalog allows this token now. */
      tools: Object.freeze({ enforced, allowed: allowedTools }),
      /** What the gate does with a call of this tool: true while enforcement is off (the gate does not interfere), else whether the catalog allows it. */
      canCall: name => active && (!enforced || allowedTools.includes(name))
    });

    gateRules.set(user, { enforced, allowed: new Set(allowedTools), needScopes });

    return user;
  }

  /** Tool names the gate saw served and has not told Nathan about, within one report's bounds. */
  function unreported() {
    const names = [];
    let chars = 0;

    for (const name of gateState.served) {
      if (gateState.reported.has(name)) continue;

      if (names.length >= MAX_REPORT_NAMES || chars + name.length + 1 > MAX_REPORT_CHARS) break;
      names.push(name);
      chars += name.length + 1;
    }

    return names;
  }

  /** @param {string} name */
  function sawServed(name) {
    if (gateState.served.size < MAX_SERVED_NAMES && TOOL_NAME.test(name)) gateState.served.add(name);
  }

  /**
   * The authoritative check with Nathan; throws when Nathan is unreachable. From handle() it also
   * carries the gate's check-in: its version, and tool names it saw the application serve.
   * @param {string} token @param {boolean} checkIn
   */
  async function check(token, checkIn) {
    const seen = checkIn ? unreported() : [];

    const told = status => {
      if (status?.active === true) for (const name of seen) gateState.reported.add(name);

      return status;
    };

    // Only installations without a binding may use HTTPS. Keep the RPC receiver
    // intact, including for callable Worker stubs without Function.prototype.
    if (env.NATHAN !== undefined) {
      if (!env.NATHAN?.mcpGrant) throw Error("NathanVerifier is unavailable");

      return told(await env.NATHAN.mcpGrant({ token, resource, ...(checkIn && { gate: GATE_VERSION, ...(seen.length > 0 && { seen }) }) }));
    }
    // Without a binding, verify locally first so garbage never costs a round trip.
    let set = keySets.get(tokenIssuer);
    if (!set) { set = createRemoteJWKSet(new URL(tokenIssuer + "/jwks")); keySets.set(tokenIssuer, set); }
    try {
      const { payload } = await jwtVerify(token, set, { issuer: tokenIssuer, audience: resource, typ: "at+jwt", algorithms: ALGORITHMS, clockTolerance: 5 });
      if (payload.principal_kind !== "agent" || typeof payload.nathan_grant !== "string" || payload.cnf !== undefined) return { active: false };
    } catch (error) {
      if (error && typeof error === "object" && "code" in error && TOKEN_PROBLEMS.has(String(error.code))) return { active: false };
      throw error;
    }

    const response = await fetchNoRedirect(issuer.origin + "/mcp-oauth/grant", {
      method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ resource, ...(checkIn && { gate: String(GATE_VERSION), ...(seen.length > 0 && { seen: seen.join(" ") }) }) }).toString()
    });

    if (!response.ok) throw Error("Nathan grant check failed with " + response.status);

    return told(await response.json());
  }

  /**
   * @param {Request} request @param {boolean} [checkIn] internal: the check is made by the gate
   * @returns {Promise<Readonly<NathanMcpUser> | Response>} a user, or a 503 when Nathan cannot answer
   */
  async function authenticate(request, checkIn = false) {
    const authorization = request.headers.get("Authorization");
    if (!authorization?.startsWith("Bearer ")) return makeUser(null);
    const token = authorization.slice(7).trim();
    if (token.length < 32 || token.length > 16000 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return makeUser(null);
    const key = await digest(token);
    const hit = cache.get(key);

    if (hit && hit.until > Date.now()) return makeUser(hit.status);
    const started = Date.now();
    let status;

    try {
      status = await check(token, checkIn === true);

      if (status?.active && Date.now() - started >= MAX_CACHE_SECONDS * 1000)
        throw Error("The MCP grant check is stale");
    }
    catch { return new Response(JSON.stringify({ error: "temporarily_unavailable" }), { status: 503, headers: { ...headers, "Retry-After": "5" } }); }

    const until = Math.min(started + cacheSeconds * 1000, (status?.exp ?? 0) * 1000);

    if (until > Date.now()) {
      if (cache.size >= MAX_CACHE_ENTRIES) cache.delete(/** @type {string} */ (cache.keys().next().value));
      cache.set(key, { until, status });
    }
    return makeUser(status);
  }

  // ---- the gate ------------------------------------------------------------------------------------

  const rpcResponse = (body, status = 200, extra = {}) => new Response(JSON.stringify(body), { status, headers: { ...headers, ...extra } });
  /** A request the gate will not pass on while enforcement is on. */
  const refuseRequest = (status, code, message) => rpcResponse(rpcError(null, code, "Nathan gate: " + message), status);
  /** A name to show in an error: only names that could be in a catalog are echoed. */
  const shown = name => isText(name) && TOOL_NAME.test(name) ? name : "(invalid name)";

  /**
   * Refuses a request that contains a tools/call the token may not make. One call: its own error.
   * A batch: an error for every request in it, so nothing of it runs. 403 with an
   * insufficient_scope challenge when a missing scope is the only reason; 200 otherwise.
   * @param {any[]} messages @param {boolean} batch @param {{ message: any, name: unknown, need: string[]|null }[]} denied
   */
  function refuseCalls(messages, batch, denied) {
    const reasons = new Map(denied.map(d => [d.message, d]));

    const errorFor = message => {
      const reason = reasons.get(message);

      if (!reason) return rpcError(idOf(message), RPC_INVALID_REQUEST, "Refused: this batch contains a tool call that is not allowed");

      if (reason.need) return rpcError(idOf(message), RPC_INSUFFICIENT_SCOPE, "Insufficient scope for tool " + shown(reason.name),
        { error: "insufficient_scope", scope: reason.need.join(" ") });

      return rpcError(idOf(message), RPC_UNKNOWN_TOOL, "Tool not available: " + shown(reason.name));
    };

    const answers = messages.filter(hasId).map(errorFor);
    const body = batch ? (answers.length ? answers : [errorFor(denied[0].message)]) : errorFor(denied[0].message);

    if (!denied.every(d => d.need)) return rpcResponse(body);
    const needed = [...new Set(denied.flatMap(d => d.need ?? []))].sort().join(" ");

    return rpcResponse(body, 403, { "WWW-Authenticate": "Bearer error=\"insufficient_scope\", error_description=" +
      quote("The tool needs scopes this connection does not hold") + ", scope=" + quote(needed) + ", resource_metadata=" + quote(metadataUrl) });
  }

  /**
   * The request's JSON-RPC messages, without using up the body the handler reads.
   * `skip`: nothing to inspect (or, while enforcement is off, nothing worth inspecting).
   * @param {Request} request @param {boolean} enforced
   * @returns {Promise<{ skip: true } | { refuse: Response } | { messages: any[], batch: boolean }>}
   */
  async function inspect(request, enforced) {
    const limit = enforced ? maxInspectBytes : OBSERVE_REQUEST_BYTES;
    const tooLarge = () => enforced ? { refuse: refuseRequest(413, RPC_INVALID_REQUEST, "the request is larger than the gate inspects (" + limit + " bytes)") } : { skip: /** @type {const} */ (true) };

    if (!request.body) return { skip: true };

    if (request.bodyUsed)
      return enforced ? { refuse: refuseRequest(500, RPC_INTERNAL, "the request body was read before mcp.handle(), so it cannot be inspected") } : { skip: true };
    const declared = request.headers.get("Content-Length");
    const length = declared !== null && /^\d+$/.test(declared.trim()) ? Number(declared) : null;

    if (length !== null && length > limit) return tooLarge();

    // While enforcement is off the gate only looks, and only at what can be an MCP request: a JSON
    // body, of which it reads at most a few kilobytes.
    if (!enforced && (request.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase() !== "application/json") return { skip: true };
    let bytes;

    try { bytes = await readBounded(request.clone().body, limit); }
    catch { return enforced ? { refuse: refuseRequest(400, RPC_INVALID_REQUEST, "the request body could not be read") } : { skip: true }; }

    if (bytes === null) return tooLarge();

    if (!bytes.byteLength) return { skip: true };
    let parsed;

    try { parsed = JSON.parse(decodeText(bytes)); }
    // A body the gate cannot read is not passed on to a handler that might read it differently.
    catch { return enforced ? { refuse: refuseRequest(400, RPC_PARSE_ERROR, "the request body is not JSON") } : { skip: true }; }

    const messages = Array.isArray(parsed) ? parsed : [parsed];

    // JSON-RPC messages are objects. Anything else is refused, not left to a lenient handler.
    if (enforced && (!messages.length || !messages.every(isObject)))
      return { refuse: refuseRequest(400, RPC_INVALID_REQUEST, "the request is not a JSON-RPC message or a batch of them") };

    return { messages, batch: Array.isArray(parsed) };
  }

  /** What replaces a tools/list answer the gate cannot read or filter. Never the unfiltered list. */
  const withheldError = id => rpcError(id, RPC_INTERNAL, "Nathan gate: the tools/list response could not be filtered, so it is withheld");

  function unfilterable(response, id) {
    response.body?.cancel().catch(() => {});

    return rpcResponse(withheldError(id), 502);
  }

  function filteredHeaders(response) {
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "private, no-store");

    for (const name of ["Content-Length", "ETag", "Last-Modified", "Digest", "Content-Digest", "Repr-Digest", "Content-MD5"]) headers.delete(name);

    return headers;
  }

  /**
   * An event-stream response to a tools/list request. Enforced: every event is read, tool lists are
   * filtered and the event is written again; an event that is not JSON or is too large ends the
   * stream with an error. Not enforced: the bytes pass through unchanged and are only looked at.
   * @param {Response} response @param {boolean} enforced @param {Set<string>} allowed @param {string|number|null} id
   */
  function eventStream(response, enforced, allowed, id) {
    const decoder = new TextDecoder(), encoder = new TextEncoder(), split = eventSplitter();
    let watching = true, withheld = false;

    /** Ends an enforced stream with the error instead of a list the gate could not vet. */
    const withhold = controller => {
      withheld = true;
      controller.enqueue(encoder.encode("data: " + JSON.stringify(withheldError(id)) + "\n\n"));
      controller.terminate();
    };

    /** @param {string} raw @returns {string|null} the event to write, or null when it cannot be vetted */
    const vet = raw => {
      if (raw.length > MAX_LIST_BYTES || encoder.encode(raw).byteLength > MAX_LIST_BYTES) return null;
      const event = eventData(raw);

      if (!event.hasData || !event.data.trim()) return raw;
      let parsed;

      try { parsed = JSON.parse(event.data); } catch { return null; }

      toolNamesIn(parsed, sawServed);

      if (!enforced || !filterToolLists(parsed, allowed)) return raw;

      return [...event.other, "data: " + JSON.stringify(parsed), "", ""].join("\n");
    };

    /** @param {string} text @param {boolean} final @param {TransformStreamDefaultController<Uint8Array>} controller */
    const feed = (text, final, controller) => {
      for (const raw of split.push(text, final)) {
        const out = vet(raw);

        if (!enforced) continue;

        if (out === null) throw Error("Nathan gate: an event of the tools/list response is not JSON");
        controller.enqueue(encoder.encode(out));
      }

      if (split.pending > MAX_LIST_BYTES) throw Error("Nathan gate: an event of the tools/list response is too large");
    };

    const through = new TransformStream({
      transform(chunk, controller) {
        if (!enforced) {
          controller.enqueue(chunk);

          if (watching) try { feed(decoder.decode(chunk, { stream: true }), false, controller); } catch { watching = false; }

          return;
        }

        if (withheld) return;

        try { feed(decoder.decode(chunk, { stream: true }), false, controller); }
        catch { withhold(controller); }
      },
      flush(controller) {
        if (withheld) return;

        // An event without its closing blank line is incomplete: clients discard it, and so does the gate.
        try { feed(decoder.decode(), true, controller); }
        catch { if (enforced) withhold(controller); }
      }
    });

    const responseHeaders = enforced ? filteredHeaders(response) : response.headers;

    return new Response(/** @type {ReadableStream<Uint8Array>} */ (response.body).pipeThrough(through),
      { status: response.status, statusText: response.statusText, headers: responseHeaders });
  }

  /**
   * The handler's answer to a request that asked for tools/list.
   * @param {Response} response @param {boolean} enforced @param {Set<string>} allowed @param {string|number|null} id
   */
  async function listResponse(response, enforced, allowed, id) {
    if (!response.body) return response;
    const type = (response.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
    const encoding = (response.headers.get("Content-Encoding") ?? "identity").trim().toLowerCase();
    const readable = encoding === "identity" || encoding === "";

    if (!enforced) {
      // Looking only: whatever happens here, the handler's response goes out as it is.
      if (!readable) return response;

      if (type === "text/event-stream") { try { return eventStream(response, false, allowed, id); } catch { return response; } }

      if (type === "application/json") {
        try {
          const bytes = await readBounded(response.clone().body, MAX_LIST_BYTES);

          if (bytes) toolNamesIn(JSON.parse(decodeText(bytes)), sawServed);
        } catch { /* not a list the gate can read */ }
      }

      return response;
    }

    if (!readable) return unfilterable(response, id);

    if (type === "text/event-stream") return eventStream(response, true, allowed, id);

    if (type !== "application/json") return unfilterable(response, id);
    let bytes, parsed;

    try { bytes = await readBounded(response.body, MAX_LIST_BYTES); } catch { bytes = null; }

    if (bytes === null) return rpcResponse(withheldError(id), 502);

    try { parsed = JSON.parse(decodeText(bytes)); }
    catch { return rpcResponse(withheldError(id), 502); }

    toolNamesIn(parsed, sawServed);
    const changed = filterToolLists(parsed, allowed);
    const responseHeaders = filteredHeaders(response);

    return new Response(changed ? JSON.stringify(parsed) : bytes, { status: response.status, statusText: response.statusText, headers: responseHeaders });
  }

  /**
   * @param {Request} request @param {Readonly<NathanMcpUser>} user
   * @param {(user: Readonly<NathanMcpUser>) => Response | Promise<Response>} handler
   */
  async function gated(request, user, handler) {
    const rules = gateRules.get(user) ?? { enforced: true, allowed: new Set(), needScopes: {} };
    // A request without a body carries no JSON-RPC call. A GET can still resume a tool listing.
    // Any request with one is inspected, whatever its method.
    const inspected = await inspect(request, rules.enforced);

    if ("refuse" in inspected) return inspected.refuse;

    if ("skip" in inspected) {
      const response = await handler(user);
      const sameEndpoint = new URL(request.url).pathname === resourceUrl.pathname;
      const stream = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() === "text/event-stream";

      return rules.enforced && sameEndpoint && request.method === "GET" && stream
        ? listResponse(response, true, rules.allowed, null)
        : response;
    }

    const { messages, batch } = inspected;

    if (rules.enforced) {
      const denied = [];

      for (const message of messages) {
        if (methodOf(message) !== "tools/call") continue;
        const name = isObject(message.params) ? message.params.name : undefined;

        if (isText(name) && rules.allowed.has(name)) continue;
        denied.push({ message, name, need: isText(name) && Object.hasOwn(rules.needScopes, name) ? rules.needScopes[name] : null });
      }

      // Refused before the application's handler runs.
      if (denied.length) return refuseCalls(messages, batch, denied);
    }

    const lists = messages.filter(message => methodOf(message) === "tools/list");
    const response = await handler(user);

    if (!lists.length || !(response instanceof Response)) return response;

    return listResponse(response, rules.enforced, rules.allowed, batch ? null : idOf(lists[0]));
  }

  return Object.freeze({
    resource, metadataUrl, authorizationServer, metadata,
    /** @param {Request} request */
    isMetadataRequest: request => (request.method === "GET" || request.method === "HEAD") && metadataPaths.has(new URL(request.url).pathname),
    metadataResponse: () => Response.json(metadata(), { headers: { "Cache-Control": "public, max-age=300" } }),
    /** @param {Request} request */
    authenticate: request => authenticate(request),
    challenge: () => challenge(),
    /**
     * Serves metadata, rejects requests without an active grant (401), applies the gate, and otherwise
     * calls `handler`. `{ gate: false }` skips the gate for a route that does not serve MCP (the
     * handler's own checks are then all there is).
     * @param {Request} request @param {(user: Readonly<NathanMcpUser>) => Response | Promise<Response>} handler
     * @param {{ gate?: boolean }} [route]
     */
    async handle(request, handler, route = {}) {
      if ((request.method === "GET" || request.method === "HEAD") && metadataPaths.has(new URL(request.url).pathname))
        return Response.json(metadata(), { headers: { "Cache-Control": "public, max-age=300" } });
      const gate = route?.gate !== false;
      const user = await authenticate(request, gate);

      if (user instanceof Response) return user;

      if (!user.authenticated)
        return request.headers.has("Authorization") ? challenge("invalid_token", "The access token is invalid, expired or revoked") : challenge();

      return gate ? gated(request, user, handler) : handler(user);
    }
  });
}
