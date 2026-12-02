-- NATH-57: OIDC clients registered through the admin MCP server (src/auth/mcp-clients.ts).
-- Unmerged NATH-27 and NATH-23 branches also add 0033+; whichever lands second renumbers.
--
-- One row per app and stage makes nathan_client_register idempotent: the row is claimed with a
-- fresh claim_token before the client is created (client_id NULL), then linked by that token.
-- Only clients listed here can have their redirect URIs changed, their secret rotated or be
-- deleted through MCP. studio_enable_required is set when a redirect change or rotation hits a
-- live client: the client is disabled and only Identity Studio may enable it again.
CREATE TABLE nathan_mcp_client_registrations (
  registration_key TEXT PRIMARY KEY,
  client_id TEXT UNIQUE,
  claim_token TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  claimed_at INTEGER NOT NULL DEFAULT (unixepoch()),
  linked_at INTEGER,
  studio_enable_required INTEGER NOT NULL DEFAULT 0 CHECK (studio_enable_required IN (0,1))
);

-- Sealed one-time secret handoffs. `sealed` is a compact JWE encrypted to the caller's one-time
-- P-256 key (thumbprint `key_thumbprint`); Nathan cannot decrypt it. Pickup deletes the row.
CREATE TABLE nathan_mcp_secret_handoffs (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  key_thumbprint TEXT NOT NULL,
  sealed TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX nathan_mcp_secret_handoffs_expiry ON nathan_mcp_secret_handoffs(expires_at);
