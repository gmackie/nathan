-- A mounted site's group write permission is bound to the session that approved it.
-- Ending that session clears the binding and leaves the connection's other permissions intact.
ALTER TABLE nathan_mcp_grants ADD COLUMN member_session_id TEXT REFERENCES "session"("id") ON DELETE SET NULL;
