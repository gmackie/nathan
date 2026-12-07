-- NATH-68: nathan_client_register can register a public client for Nathan's own admin MCP server
-- (/mcp), such as T3 Code. `purpose` records which kind a registration is: 'sign-in' (an app's OIDC
-- client, NATH-57) or 'admin-mcp' (linked to the <issuer origin>/mcp resource, scopes nathan:read,
-- nathan:admin and offline_access, consent forced at every authorization, enabled only in Identity
-- Studio). The MCP management tools accept the /mcp resource link only on 'admin-mcp' rows.
ALTER TABLE nathan_mcp_client_registrations ADD COLUMN purpose TEXT NOT NULL DEFAULT 'sign-in'
  CHECK (purpose IN ('sign-in','admin-mcp'));
