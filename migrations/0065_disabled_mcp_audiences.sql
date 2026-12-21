-- The Better Auth admin API writes its OAuth resource before Nathan saves the
-- application binding. Check both insert orders inside SQLite, even if both
-- requests have already passed their separate availability checks.
CREATE TRIGGER nathan_disabled_mcp_requires_unused_audience
BEFORE INSERT ON nathan_mcp_resources
WHEN NEW.enabled = 0 AND EXISTS (
  SELECT 1 FROM "oauthResource" WHERE identifier = NEW.identifier
)
BEGIN
  SELECT RAISE(ABORT, 'Identifier is already a token audience');
END;

CREATE TRIGGER nathan_plain_audience_excludes_mcp
BEFORE INSERT ON "oauthResource"
WHEN EXISTS (
  SELECT 1 FROM nathan_mcp_resources WHERE identifier = NEW.identifier
)
-- Leaving mounted-site mode restores the issuer's own /mcp beside /admin/mcp.
-- Only the built-in seed from instance.ts has this policy. Plain audiences
-- use the API policy and never qualify, even for an identical path.
AND NOT (
  NEW.accessTokenTtl IS 300
  AND NEW.allowedScopes IS '["nathan:read","nathan:admin","offline_access","nathan:member","nathan:groups.manage"]'
  AND substr(NEW.identifier, -4) = '/mcp'
  AND EXISTS (
    SELECT 1 FROM "oauthResource"
    WHERE identifier = substr(NEW.identifier, 1, length(NEW.identifier) - 4) || '/admin/mcp'
    AND allowedScopes = '["nathan:read","nathan:admin","offline_access"]'
  )
)
BEGIN
  SELECT RAISE(ABORT, 'Identifier is already an MCP server');
END;
