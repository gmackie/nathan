-- An application may add tools in Studio or through a manifest, including concurrently.
-- Keep every stored tool visible to the bounded catalog reads.
CREATE TRIGGER nathan_mcp_tool_catalog_limit
BEFORE INSERT ON nathan_mcp_tools
WHEN NOT EXISTS(SELECT 1 FROM nathan_mcp_tools WHERE resource=NEW.resource AND name=NEW.name)
 AND EXISTS(SELECT 1 FROM nathan_mcp_tools WHERE resource=NEW.resource LIMIT 1 OFFSET 199)
BEGIN
  SELECT RAISE(ABORT, 'nathan_mcp_tool_limit');
END;
