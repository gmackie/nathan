/**
 * What every MCP server of an application must do, in the same batch, when one of the
 * application's permissions is deleted, or is created (or written) under a name that may have
 * meant something else before.
 *
 * An application permission is a scope of every MCP server of the application, so the change
 * reaches all of them. The statements are set-based over the application's servers, with no
 * per-server list or limit, so the batch stays the same size however many servers there are.
 *
 * The clean-up runs whenever the permission does not exist at the moment the statement runs
 * (guarded in SQL, not decided from an earlier read): after a delete, and before a create. It is
 * a no-op on clean data, and it repairs what an interrupted run (the CLI executes statements one
 * at a time) or code before this clean-up existed left behind. It:
 * - drops the name from stored grants (a permission created later under it is never granted
 *   unseen), audited per server only when a grant held it, with a revoke row for each grant left
 *   with nothing;
 * - strips the name from every scope's `requires` and from every alias, so a stale prerequisite or
 *   alias member cannot come back to life when the name is created again;
 * - resets the name's own consent texts, group and prerequisites on every server, so a permission
 *   created later never shows an earlier meaning's text. Protection is kept, and made uniform: if
 *   any server had the name sensitive (or administrator-only), every server of the application has;
 * - ends pending consent pages and unredeemed codes.
 *
 * Before a create it first refuses (fails the batch) a name that any MCP server of the application
 * uses as its Full access marker or an alias name.
 *
 * This module has no imports on purpose: the RBAC manifest sync (shared by the server and the
 * CLI), rbac.ts and mcp-management.ts all use it, and mcp-oauth.ts already imports rbac.ts.
 */

/**
 * A SQL statement and its parameters, prepared by the caller.
 * @typedef {{ sql: string, params: unknown[] }} PermissionChangeStatement
 * Whether the permission is going away (statements run after the delete) or arriving (statements
 * run before the write).
 * @typedef {"deleted" | "created"} PermissionChange
 */

/** The identifiers of every MCP server of application ?1. */
const SERVERS = "(SELECT identifier FROM nathan_mcp_resources WHERE app_id=?1)";

/** The permission ?2 of application ?1 does not exist (now, as the statement runs). */
const ABSENT = "NOT EXISTS (SELECT 1 FROM nathan_rbac_permissions WHERE app_id=?1 AND key=?2)";

/** A stored grant scope string that holds token ?2 as a whole word. */
const HOLDS = "instr(' '||scope||' ', ' '||?2||' ')>0";

/** Live pending consent pages and codes of the application's servers. */
const PENDING = "FROM nathan_mcp_artifacts WHERE kind IN ('code','consent') AND expires_at>unixepoch() AND json_valid(data) " +
  "AND json_extract(data,'$.resource') IN " + SERVERS;

/** A scope row of ?2 holding anything but the defaults for its texts, group and prerequisites. */
const STALE_TEXT = "(label<>'' OR description<>'' OR group_key<>'general' OR requires NOT IN ('[]',''))";

/** Server rows of the application whose aliases name ?2 as a member. */
const ALIAS_MEMBER = "EXISTS (SELECT 1 FROM json_each(aliases) a, json_each(a.value) m WHERE m.value=?2)";

/** @param {string} action @param {string} target */
const auditRow = (action, target) => "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
  "SELECT lower(hex(randomblob(16))),?3,'" + action + "'," + target + ",'succeeded' ";

/** Name ?2 is the Full access marker or an alias name of an MCP server of application ?1. */
export const RESERVED_MCP_NAME = "EXISTS (SELECT 1 FROM nathan_mcp_resources WHERE app_id=?1 " +
  "AND (full_scope IS ?2 OR (json_valid(aliases) AND EXISTS (SELECT 1 FROM json_each(aliases) WHERE key=?2))))";

/**
 * Fails the batch, or the statement on the CLI (outcome NULL breaks the NOT NULL constraint), while
 * permission ?2 does not exist and its name is an MCP server's Full access marker or alias name.
 * It runs before the write; the guarded write itself (permissionUpsert) refuses such a name in the same
 * statement, and permissionWrittenGuard after it turns any refusal into a failure.
 * @param {string} app @param {string} key @returns {PermissionChangeStatement}
 */
export function reservedNameGuard(app, key) {
  return {
    sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),'system','mcp_scope_conflict'," +
      "?1||':'||?2,NULL WHERE " + ABSENT + " AND " + RESERVED_MCP_NAME,
    params: [app, key]
  };
}

/**
 * Fails the batch, or the statement on the CLI, unless permission ?2 of application ?1 exists now.
 * It follows the guarded write (permissionUpsert): whatever made the write refuse the name (a Full
 * access marker or alias, even one removed again since), a refused write always fails the run.
 * @param {string} app @param {string} key @returns {PermissionChangeStatement}
 */
export function permissionWrittenGuard(app, key) {
  return {
    sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT lower(hex(randomblob(16))),'system','mcp_scope_conflict'," +
      "?1||':'||?2,NULL WHERE " + ABSENT,
    params: [app, key]
  };
}

/** @param {string} app @param {string} key @param {string} actor @param {string} reason @returns {PermissionChangeStatement[]} */
function pendingPurge(app, key, actor, reason) {
  return [
    { sql: auditRow("mcp_pending_revoke", "json_extract(data,'$.resource')||' codes='||sum(kind='code')||' consents='||sum(kind='consent')||' reason='||?4") +
      PENDING + " AND " + ABSENT + " GROUP BY json_extract(data,'$.resource')",
    params: [app, key, actor, reason] },
    { sql: "DELETE " + PENDING + " AND " + ABSENT, params: [app, key] }
  ];
}

/** @param {string} app @param {string} key @param {string} actor @returns {PermissionChangeStatement[]} */
function grantDrop(app, key, actor) {
  const holding = "FROM nathan_mcp_grants WHERE resource IN " + SERVERS + " AND " + HOLDS + " AND " + ABSENT;
  const empty = "FROM nathan_mcp_grants WHERE resource IN " + SERVERS + " AND trim(scope)='' AND " + ABSENT;

  return [
    { sql: auditRow("mcp_grant_normalize", "resource||' dropped='||?2||' grants='||group_concat(id, ',')") + holding + " GROUP BY resource",
      params: [app, key, actor] },
    { sql: "UPDATE nathan_mcp_grants SET scope=trim(replace(' '||scope||' ', ' '||?2||' ', ' ')), updated_at=unixepoch() " +
      holding.replace(/^FROM nathan_mcp_grants /, ""), params: [app, key] },
    { sql: auditRow("mcp_grant_revoke", "id||' client='||client_id||' resource='||resource||' reason=normalized_empty'") + empty,
      params: [app, key, actor] },
    { sql: "DELETE " + empty, params: [app, key] }
  ];
}

/** @param {string} app @param {string} key @param {string} actor @returns {PermissionChangeStatement[]} */
function requiresStrip(app, key, actor) {
  const naming = "FROM nathan_mcp_scopes WHERE resource IN " + SERVERS + " AND EXISTS (SELECT 1 FROM json_each(requires) WHERE value=?2) AND " + ABSENT;

  return [
    { sql: auditRow("mcp_scope_requires_strip", "resource||' removed='||?2||' scopes='||group_concat(scope, ',')") + naming + " GROUP BY resource",
      params: [app, key, actor] },
    { sql: "UPDATE nathan_mcp_scopes SET requires=(SELECT json_group_array(value) FROM json_each(requires) WHERE value<>?2) " +
      naming.replace(/^FROM nathan_mcp_scopes /, ""), params: [app, key] }
  ];
}

/** @param {string} app @param {string} key @param {string} actor @returns {PermissionChangeStatement[]} */
function aliasStrip(app, key, actor) {
  const members = "(SELECT coalesce(json_group_object(a.key, json((SELECT json_group_array(m.value) FROM json_each(a.value) m WHERE m.value<>?2))), '{}') " +
    "FROM json_each(nathan_mcp_resources.aliases) a WHERE EXISTS (SELECT 1 FROM json_each(a.value) m WHERE m.value<>?2))";

  const naming = "WHERE app_id=?1 AND json_valid(aliases) AND " + ALIAS_MEMBER + " AND " + ABSENT;

  return [
    { sql: auditRow("mcp_alias_strip", "identifier||' removed='||?2") + "FROM nathan_mcp_resources " + naming, params: [app, key, actor] },
    // An alias left with no member goes: requesting it would grant nothing.
    { sql: "UPDATE nathan_mcp_resources SET aliases=" + members + ", updated_at=unixepoch() " + naming, params: [app, key] }
  ];
}

/** @param {string} app @param {string} key @param {string} actor @returns {PermissionChangeStatement[]} */
function metadataReset(app, key, actor) {
  const stale = "FROM nathan_mcp_scopes WHERE resource IN " + SERVERS + " AND scope=?2 AND " + STALE_TEXT + " AND " + ABSENT;
  const protectedSomewhere = "EXISTS (SELECT 1 FROM nathan_mcp_scopes WHERE resource IN " + SERVERS + " AND scope=?2 AND sensitive=1)";
  const adminSomewhere = "coalesce((SELECT max(admin_only) FROM nathan_mcp_scopes WHERE resource IN " + SERVERS + " AND scope=?2),0)";

  const tightened = "FROM nathan_mcp_resources r WHERE r.app_id=?1 AND " + protectedSomewhere + " AND " + ABSENT +
    " AND NOT EXISTS (SELECT 1 FROM nathan_mcp_scopes s WHERE s.resource=r.identifier AND s.scope=?2 AND s.sensitive=1 AND s.admin_only>=" + adminSomewhere + ")";

  return [
    { sql: auditRow("mcp_scope_metadata_reset", "resource||' scope='||?2") + stale, params: [app, key, actor] },
    { sql: "UPDATE nathan_mcp_scopes SET label='', description='', group_key='general', requires='[]' " + stale.replace(/^FROM nathan_mcp_scopes /, ""),
      params: [app, key] },
    // Protection is kept and made uniform across the application's servers: it only ever tightens.
    // Each server whose row is about to be written or tightened is audited first.
    { sql: auditRow("mcp_scope_protection_uniform", "r.identifier||' scope='||?2") + tightened, params: [app, key, actor] },
    { sql: "INSERT INTO nathan_mcp_scopes(resource,scope,sensitive,admin_only) SELECT identifier,?2,1," + adminSomewhere +
      " FROM nathan_mcp_resources WHERE app_id=?1 AND " + protectedSomewhere + " AND " + ABSENT +
      " ON CONFLICT(resource,scope) DO UPDATE SET sensitive=1, admin_only=max(admin_only, excluded.admin_only)",
    params: [app, key] }
  ];
}

/**
 * Statements for every MCP server of `app` when permission `key` is deleted or written. Run them in
 * the batch that deletes the permission, after the delete, or that writes it, before the write.
 * Every statement is guarded on the permission not existing when it runs, so a write of a permission
 * that already exists (a description change) touches nothing, and the decision is never taken from
 * an earlier read. `reason` names the cause in the pending revoke audit rows.
 * @param {string} app @param {string} key @param {PermissionChange} change @param {string} actor @param {string} [reason]
 * @returns {PermissionChangeStatement[]}
 */
export function appPermissionChangeStatements(app, key, change, actor, reason = change === "created" ? "permission_created" : "permission_deleted") {
  const cleanup = [...grantDrop(app, key, actor), ...requiresStrip(app, key, actor), ...aliasStrip(app, key, actor),
    ...metadataReset(app, key, actor), ...pendingPurge(app, key, actor, reason)];

  return change === "created" ? [reservedNameGuard(app, key), ...cleanup] : cleanup;
}
