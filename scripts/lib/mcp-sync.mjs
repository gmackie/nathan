/**
 * `nathan mcp plan|sync <manifest.json>`: imports the tool catalog of an application's MCP servers
 * from a manifest kept in the application's repository into Nathan's D1 database.
 *
 * The manifest is the per-application manifest (`id`, `hostname`, `rbac`, `mcp`), of which this
 * command reads only the `mcp` entries' `identifier` and `tools`:
 *
 *   {
 *     "id": "notes",
 *     "mcp": [{
 *       "identifier": "https://notes.example.com/mcp", "name": "Notes", "scopes": { ... }, "full": null, "aliases": {}, "enabled": true,
 *       "tools": {
 *         "notes_list":   { "title": "List notes", "effect": "read", "scopes": ["notes:read"] },
 *         "notes_delete": { "title": "Delete a note", "description": "Removes one note for good.",
 *                           "effect": "destructive", "scopes": ["notes:write"], "enabled": false }
 *       }
 *     }]
 *   }
 *
 * The server must already be registered, and every scope a tool names must already be one of its
 * scopes: this command never registers a server, creates a scope or grants anything.
 *
 * Identity Studio stays the source of truth (src/shared/mcp-tools.mjs planToolSync, the same plan
 * and statements as Studio's own import): a missing tool is added; a tool the import created gets
 * the manifest's title, description and effect and gains scopes the manifest adds; a required scope
 * is removed only with --remove-scopes, a tool is switched on only with --enable, and a tool is
 * deleted only with --prune. `plan` lists the changes and everything that differs and stays.
 *
 * Writes are audited as cli:<accountId>: "attempted" before the first change, then "succeeded" in
 * the batch that makes the changes, or "failed".
 */
import { isRecord } from "../../src/shared/security.mjs";
import { readFile } from "node:fs/promises";
import { loadConfig } from "./config.mjs";
import { CloudflareClient } from "./cloudflare.mjs";
import { ask, yesNo } from "./prompts.mjs";
import { isAppId, isPermissionKey } from "../../src/shared/policy.mjs";
import { isReservedScope } from "../../src/shared/mcp-scopes.mjs";
import { validateAudience } from "../../src/shared/token-claims.mjs";
import { auditStatement } from "../../src/shared/rbac-store.mjs";
import { validateToolManifest, planToolSync, toolSyncStatements, toolFromRow, syncRelaxes, syncPrunes, MAX_TOOLS } from "../../src/shared/mcp-tools.mjs";

const MANIFEST_FIELDS = ["$schema", "id", "hostname", "enabled", "rbac", "mcp"];
const SERVER_FIELDS = ["identifier", "name", "full", "aliases", "scopes", "enabled", "tools"];
const MAX_SERVERS = 20;
const plainObject = value => isRecord(value);
const invalid = message => { throw Error("Invalid MCP manifest: " + message); };

/**
 * The servers of a manifest that declare tools, validated. Fields this command does not apply
 * (`rbac`, a server's `scopes`, `aliases`, `full`, `name`, `enabled`) are allowed and left alone.
 * @param {unknown} value @param {string} issuerOrigin Nathan's origin, e.g. https://login.example.com
 * @returns {{ app: string|null, servers: { identifier: string, tools: import("../../src/shared/mcp-tools.mjs").ManifestTool[] }[], skipped: string[] }}
 */
export function validateMcpManifest(value, issuerOrigin) {
  if (!plainObject(value)) invalid("expected an object with an mcp list");
  const manifest = /** @type {Record<string, any>} */ (value);

  for (const key of Object.keys(manifest)) {
    if (key === "grants") invalid("grants are never part of a manifest; they are made in Identity Studio");

    if (!MANIFEST_FIELDS.includes(key)) invalid("unsupported field " + String(key).slice(0, 40));
  }

  if (manifest.id !== undefined && !isAppId(manifest.id)) invalid("id must be a lowercase application slug");

  if (!Array.isArray(manifest.mcp) || !manifest.mcp.length || manifest.mcp.length > MAX_SERVERS) invalid("mcp must list 1-" + MAX_SERVERS + " servers");
  const seen = new Set(), servers = [], skipped = [];

  for (const server of manifest.mcp) {
    if (!plainObject(server)) invalid("each mcp server must be an object");

    for (const key of Object.keys(server)) if (!SERVER_FIELDS.includes(key)) invalid("unsupported mcp field " + String(key).slice(0, 40));
    let identifier;

    try { identifier = validateAudience(server.identifier, issuerOrigin); }
    catch (error) { invalid("identifier: " + (error instanceof Error ? error.message : "invalid")); }

    if (seen.has(identifier)) invalid("duplicate mcp server " + identifier);
    seen.add(identifier);

    if (server.tools === undefined) { skipped.push(identifier); continue; }

    servers.push({ identifier, tools: validateToolManifest(server.tools) });
  }

  return { app: manifest.id ?? null, servers, skipped };
}

/**
 * Plans (and with apply, applies) the tool catalogs of a manifest through a D1 query API.
 * A plan only reads. An apply needs `confirm(plans)` to return true; it runs one atomic batch per
 * server, so a server's catalog is imported completely or not at all.
 * @param {{ api: { queryDatabase(id: string, sql: string, params?: unknown[]): Promise<any[]>, batchDatabase(id: string, statements: { sql: string, params: unknown[] }[]): Promise<any[][]> },
 *   databaseId: string, manifest: unknown, issuerOrigin: string, actor: string, apply: boolean,
 *   prune?: boolean, removeScopes?: boolean, enable?: boolean, confirm?: (plans: any[]) => Promise<boolean> }} input
 */
export async function syncMcpTools({ api, databaseId, manifest, issuerOrigin, actor, apply, prune = false, removeScopes = false, enable = false, confirm }) {
  const { app, servers, skipped } = validateMcpManifest(manifest, issuerOrigin);
  const read = (sql, params) => api.queryDatabase(databaseId, sql, params);
  const plans = [];

  for (const server of servers) {
    const registered = (await read("SELECT app_id FROM nathan_mcp_resources WHERE identifier=? LIMIT 1", [server.identifier]))[0];

    if (!registered) throw Error("MCP server " + server.identifier + " is not registered in Nathan; register it in Identity Studio first");

    if (app !== null && registered.app_id !== app)
      throw Error("MCP server " + server.identifier + " belongs to application " + registered.app_id + ", not " + app);

    const scopes = (await read("SELECT key FROM nathan_rbac_permissions WHERE app_id=? ORDER BY key LIMIT 500", [registered.app_id]))
      .map(row => row.key).filter(key => isPermissionKey(key) && !isReservedScope(key));

    const current = (await read("SELECT name, title, description, effect, provider, scopes, enabled, source FROM nathan_mcp_tools WHERE resource=? ORDER BY name LIMIT ?",
      [server.identifier, MAX_TOOLS])).map(toolFromRow);

    plans.push({ identifier: server.identifier, app: registered.app_id, current, ...planToolSync(current, server.tools, scopes, { prune, removeScopes, enable }) });
  }

  const report = plans.map(({ current, ...plan }) => plan);
  const changes = plans.filter(plan => plan.ops.length);

  if (!apply || !changes.length) return { applied: false, servers: report, skipped };

  if (!confirm || !await confirm(report)) throw Error("Cancelled");
  const write = statement => api.queryDatabase(databaseId, statement.sql, statement.params);

  for (const plan of changes) {
    await write(auditStatement(actor, "mcp_tools_sync", plan.identifier, "attempted"));

    try { await api.batchDatabase(databaseId, toolSyncStatements(plan.identifier, plan.ops, plan.current, actor)); }
    catch (error) {
      await write(auditStatement(actor, "mcp_tools_sync", plan.identifier, "failed")).catch(() => {});
      throw error;
    }
  }

  return { applied: true, servers: report, skipped };
}

/** The typed words an operator gives before an apply that deletes or loosens. @param {{ ops: any[] }[]} plans */
export function requiredWords(plans) {
  return [...(plans.some(plan => syncPrunes(plan.ops)) ? ["PRUNE"] : []), ...(plans.some(plan => syncRelaxes(plan.ops)) ? ["RELAX"] : [])];
}

/** `plan|sync <manifest.json> [--config <idp config>] [--prune] [--remove-scopes] [--enable]`. @param {string[]} args */
export function parseMcpArguments(args) {
  const [sub, ...rest] = args.filter(arg => arg !== "--apply");
  const at = rest.indexOf("--config");
  const config = at >= 0 ? rest[at + 1] : "nathan.config.json";
  const positional = rest.filter((arg, index) => !arg.startsWith("--") && !(at >= 0 && index === at + 1));
  const known = ["--config", "--prune", "--remove-scopes", "--enable"];
  const unknown = rest.filter(arg => arg.startsWith("--") && !known.includes(arg));

  if (!["plan", "sync"].includes(sub) || positional.length !== 1 || unknown.length || (at >= 0 && !config)) return null;

  return { sub, manifest: positional[0], config, prune: rest.includes("--prune"), removeScopes: rest.includes("--remove-scopes"), enable: rest.includes("--enable") };
}

export const MCP_USAGE = "Usage: nathan mcp plan <manifest.json> [--config nathan.config.json]\n" +
  "       nathan mcp sync <manifest.json> --apply [--prune] [--remove-scopes] [--enable] [--config nathan.config.json]\n" +
  "Imports the tools of the manifest's mcp servers into Nathan's tool catalog. Identity Studio stays the source of truth:\n" +
  "a missing tool is added, a tool the import created follows the manifest's title, description and effect, and nothing\n" +
  "is loosened without a flag (--remove-scopes removes required scopes, --enable switches tools on, --prune deletes tools).";

/** @param {string[]} args the arguments after `mcp` @param {boolean} apply */
export async function mcpCommand(args, apply) {
  const parsed = parseMcpArguments(args);

  if (!parsed) {
    console.log(MCP_USAGE);

    return;
  }

  let manifest;

  try { manifest = JSON.parse(await readFile(parsed.manifest, "utf8")); }
  catch (error) { throw Error("Cannot read manifest " + parsed.manifest + ": " + (error instanceof SyntaxError ? "invalid JSON" : error.code ?? "error")); }

  const cfg = await loadConfig(parsed.config);

  if (!cfg.accountId) throw Error("accountId required");
  const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, cfg.accountId);
  const database = await api.databaseNamed(cfg.database.name);

  if (!database) throw Error("Nathan D1 database not found");
  const applying = parsed.sub === "sync" && apply;

  const result = await syncMcpTools({
    api, databaseId: database.uuid || database.id, manifest, issuerOrigin: "https://" + cfg.hostname, actor: "cli:" + cfg.accountId,
    apply: applying, prune: parsed.prune, removeScopes: parsed.removeScopes, enable: parsed.enable,
    confirm: async plans => {
      console.log(JSON.stringify(plans, null, 2));

      for (const word of requiredWords(plans)) {
        const what = word === "PRUNE" ? "Pruning deletes tools from the catalog" : "This removes required scopes or switches tools on";

        if (await ask(what + ". Type " + word + " to confirm") !== word) return false;
      }

      return yesNo("Apply these tool catalog changes to Nathan (audited as the account-token CLI)?");
    }
  });

  console.log(JSON.stringify(result, null, 2));

  if (!applying) console.log("Plan only. Run `nathan mcp sync " + parsed.manifest + " --apply` to apply.");
}
