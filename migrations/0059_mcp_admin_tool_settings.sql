-- MCP server management: a per-tool switch for Nathan's own admin MCP server (src/auth/mcp.ts).
--
-- A row switches one tool off: it is not listed, not callable and reported unavailable in the
-- inventory. There is no row that switches a tool on, so this table can never make a tool
-- available that the deployment disables (NATHAN_MCP_WRITE_ENABLED, NATHAN_MCP_TASKS_ENABLED and
-- NATHAN_MCP_EVENTS_ENABLED stay the ceiling). Deleting the row returns the tool to that ceiling.
CREATE TABLE nathan_mcp_admin_tool_settings (
  name TEXT PRIMARY KEY NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
  off INTEGER NOT NULL DEFAULT 1 CHECK(off=1),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
