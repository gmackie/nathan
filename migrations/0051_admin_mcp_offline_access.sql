-- NATH-68: the admin MCP resource (<issuer origin>/mcp) allows offline_access, so a refresh token
-- issued for /mcp keeps that scope through Better Auth's resource scope intersection and rotates on
-- each refresh. src/auth/instance.ts configures it for new deployments; Better Auth seeds configured
-- resources insert-only, so rows seeded before this change are updated here. Only the row still
-- holding exactly the old seeded value is touched (remote MCP servers are never oauthResource rows).
UPDATE "oauthResource" SET "allowedScopes"='["nathan:read","nathan:admin","offline_access"]'
  WHERE "allowedScopes"='["nathan:read","nathan:admin"]' AND "identifier" LIKE 'https://%/mcp';
