/**
 * Migration 0066 in SQL: whether an /mcp-oauth client may use a remote MCP server. A disabled client
 * never may. An administrator-registered client may use only the server it was registered for. A
 * server with registered_clients_only accepts only clients registered for it. Keep in step with
 * clientMayUse in src/auth/mcp-oauth.ts.
 */

/** For client alias c and resource alias r. */
export const CLIENT_MAY_USE_SQL = "(c.disabled=0 AND ((c.registered=1 AND c.registered_resource=r.identifier) " +
  "OR (c.registered=0 AND r.registered_clients_only=0)))";

/**
 * The client (?1) may use the resource (?2) right now. The code and refresh batches guard the
 * statement that uses up the code or refresh token with it, so a switch during the request creates
 * no grant and uses nothing up.
 */
export const CLIENT_MAY_USE_NOW = "EXISTS (SELECT 1 FROM nathan_mcp_clients c JOIN nathan_mcp_resources r ON r.identifier=?2 " +
  "WHERE c.client_id=?1 AND " + CLIENT_MAY_USE_SQL + ")";

/**
 * Permissions of the app that a server's MCP catalog never contains (migration 0066,
 * nathan_mcp_resources.excluded_scopes, a JSON array). Appended to a query over
 * nathan_rbac_permissions (column `key`) with one parameter, the resource identifier. A permission
 * left out of the catalog is never offered, consented, requested or issued, for anyone, and no
 * alias or Full access marker can reach it, because those only ever cover catalog entries.
 */
export const NOT_EXCLUDED_FROM_MCP = " AND key NOT IN (SELECT value FROM json_each(COALESCE(" +
  "(SELECT excluded_scopes FROM nathan_mcp_resources WHERE identifier=?), '[]')))";

/** Most permissions a server may exclude. */
export const MAX_EXCLUDED_SCOPES = 64;
