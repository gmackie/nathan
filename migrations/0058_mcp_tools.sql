-- MCP server management: the tool catalog of a remote MCP server, authoritative in Nathan.
--
-- Nathan is the authorization server of an application's MCP endpoint (<app root>/mcp), and the
-- Nathan SDK inside the application is the gate in front of the application's tools. A tool is
-- allowed for a token when it is switched on, requires at least one scope, and every scope it
-- requires still exists in the server's catalog and is in the token's effective scopes.
--
-- Nothing deployed changes behavior: tool_enforcement is 0 for every existing server, and while it
-- is 0 the gate does not interfere.
ALTER TABLE nathan_mcp_resources ADD COLUMN tool_enforcement INTEGER NOT NULL DEFAULT 0 CHECK(tool_enforcement IN (0,1));
-- When an SDK with the gate last asked for this server's grant check. Written at most once per
-- ten minutes, never per request. Reported by the SDK, so it is a hint for Studio, not proof.
ALTER TABLE nathan_mcp_resources ADD COLUMN gate_seen_at INTEGER;
-- Tool names the gate saw the application serve (JSON array of names, bounded). Untrusted display
-- data: it grants nothing and is written only when a new name appears.
ALTER TABLE nathan_mcp_resources ADD COLUMN observed_tools TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(observed_tools));
ALTER TABLE nathan_mcp_resources ADD COLUMN observed_at INTEGER;

CREATE TABLE nathan_mcp_tools (
  resource TEXT NOT NULL REFERENCES nathan_mcp_resources(identifier) ON DELETE CASCADE,
  -- The exact name the application serves in tools/list and accepts in tools/call.
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
  title TEXT NOT NULL DEFAULT '' CHECK(length(title)<=80),
  description TEXT NOT NULL DEFAULT '' CHECK(length(description)<=500),
  effect TEXT NOT NULL DEFAULT 'read' CHECK(effect IN ('read','write','destructive')),
  -- 'app': a tool of the application itself. 'nathan' is reserved for Nathan's own identity tools
  -- offered next to the application's; the service refuses it until that exists.
  provider TEXT NOT NULL DEFAULT 'app' CHECK(provider IN ('app','nathan')),
  -- JSON array of the scopes the tool requires. A scope is kept here after it is deleted from the
  -- catalog, so deleting a scope never leaves a tool callable without it.
  scopes TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(scopes) AND length(scopes)<=4096),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  -- 'manifest': created by `nathan mcp sync`, which keeps its title, description and effect up to
  -- date. 'studio': created or edited in Identity Studio; a sync only reports where it differs.
  source TEXT NOT NULL DEFAULT 'studio' CHECK(source IN ('studio','manifest')),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(resource, name)
);
