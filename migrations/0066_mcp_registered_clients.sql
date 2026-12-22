-- Remote MCP servers that accept only administrator-registered clients. Follows 0063_fleet_owner_start.
--
-- nathan_mcp_resources.registered_clients_only (default 0): when 1, /mcp-oauth refuses every client
-- of the server that registered itself with RFC 7591 dynamic registration, at authorize, consent,
-- token (code and refresh) and the grant check, so tokens issued before the switch stop working too.
-- Every other server keeps dynamic registration exactly as before.
--
-- nathan_mcp_clients.registered (default 0): 1 for a client an administrator registered over admin
-- MCP for exactly one server (registered_resource). Such a client:
-- - is usable only for registered_resource, never for another server, whatever its setting;
-- - starts disabled and is enabled only through a passkey approval (nathan_oauth_client_approvals,
--   the NATH-68 flow, with a fingerprint that covers the bound server);
-- - is never pruned: it has no expiry and is not counted as an unused dynamic registration.
-- registered_resource is not a foreign key on purpose: deleting the server must leave the client
-- unusable, never turn it into an unbound client.
ALTER TABLE nathan_mcp_resources ADD COLUMN registered_clients_only INTEGER NOT NULL DEFAULT 0 CHECK(registered_clients_only IN (0,1));
ALTER TABLE nathan_mcp_clients ADD COLUMN registered INTEGER NOT NULL DEFAULT 0 CHECK(registered IN (0,1));
ALTER TABLE nathan_mcp_clients ADD COLUMN registered_resource TEXT;
ALTER TABLE nathan_mcp_clients ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1));
ALTER TABLE nathan_mcp_clients ADD COLUMN registered_by TEXT;
CREATE INDEX IF NOT EXISTS nathan_mcp_clients_registered ON nathan_mcp_clients(registered_resource) WHERE registered=1;

-- A pending approval for a registered client is void as soon as anything it was checked against
-- changes, in the same transaction as the change (as 0054/0055 do for Better Auth clients).
CREATE TRIGGER nathan_mcp_client_approval_void_update
AFTER UPDATE OF client_name, redirect_uris, scope, registered, registered_resource, expires_at ON nathan_mcp_clients
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN (OLD.client_id, NEW.client_id); END;
CREATE TRIGGER nathan_mcp_client_approval_void_delete AFTER DELETE ON nathan_mcp_clients
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id=OLD.client_id; END;
CREATE TRIGGER nathan_mcp_resource_approval_void_update
AFTER UPDATE OF identifier, app_id, enabled, registered_clients_only ON nathan_mcp_resources
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN
  (SELECT client_id FROM nathan_mcp_clients WHERE registered=1 AND registered_resource IN (OLD.identifier, NEW.identifier)); END;
CREATE TRIGGER nathan_mcp_resource_approval_void_delete AFTER DELETE ON nathan_mcp_resources
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN
  (SELECT client_id FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=OLD.identifier); END;

-- An enabled registered client was approved for a server that belonged to one application. Moving
-- the server to another application (which already ends its connections) disables every client
-- registered for it, in the same transaction, so each needs a fresh passkey approval.
CREATE TRIGGER nathan_mcp_resource_app_move_disables_clients
AFTER UPDATE OF app_id ON nathan_mcp_resources WHEN OLD.app_id IS NOT NEW.app_id
BEGIN
  INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
    SELECT lower(hex(randomblob(16))), 'system:mcp-resource-move', 'mcp_registered_client_disable',
      client_id || ' resource=' || NEW.identifier || ' app=' || OLD.app_id || '->' || NEW.app_id, 'succeeded_app_move'
    FROM nathan_mcp_clients WHERE registered=1 AND registered_resource=NEW.identifier AND disabled=0;
  UPDATE nathan_mcp_clients SET disabled=1 WHERE registered=1 AND registered_resource=NEW.identifier AND disabled=0;
END;

-- At most one registered client of a name per server: the name is how a person recognises the
-- client on the approval page. The per-server count is checked inside the INSERT itself.
CREATE UNIQUE INDEX IF NOT EXISTS nathan_mcp_clients_registered_name
  ON nathan_mcp_clients(registered_resource, client_name) WHERE registered=1;

-- Permissions of the application that this server's MCP catalog never contains (a JSON array of
-- permission keys, set with resource.register / nathan_mcp_resource_register). They are never offered,
-- consented, requested or issued to any MCP client, administrators included, and no alias or Full
-- access marker can reach them. Commons uses it to keep wiki:manage away from agents.
ALTER TABLE nathan_mcp_resources ADD COLUMN excluded_scopes TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(excluded_scopes) AND json_type(excluded_scopes)='array');

-- Switching registered_clients_only, either way, is a person's passkey approval
-- (nathan_oauth_client_approvals, with approval_key as its client_id). One key per server; `next` is
-- the requested value. Turning it on also deletes the server's self-registered connections in the
-- approval's transaction, so turning it off later revives none.
CREATE TABLE IF NOT EXISTS nathan_mcp_setting_approvals (
  approval_key TEXT PRIMARY KEY NOT NULL CHECK(approval_key GLOB 'mcpset_*' AND length(approval_key)=50),
  identifier TEXT NOT NULL UNIQUE,
  next INTEGER NOT NULL CHECK(next IN (0,1))
);

-- Any change to the server, the setting included, voids a pending setting approval in the same
-- transaction; so does deleting the server.
CREATE TRIGGER nathan_mcp_setting_approval_void_update
AFTER UPDATE OF identifier, app_id, enabled, registered_clients_only ON nathan_mcp_resources
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN
  (SELECT approval_key FROM nathan_mcp_setting_approvals WHERE identifier IN (OLD.identifier, NEW.identifier)); END;
CREATE TRIGGER nathan_mcp_setting_approval_void_delete AFTER DELETE ON nathan_mcp_resources
BEGIN
  DELETE FROM nathan_oauth_client_approvals WHERE client_id IN (SELECT approval_key FROM nathan_mcp_setting_approvals WHERE identifier=OLD.identifier);
  DELETE FROM nathan_mcp_setting_approvals WHERE identifier=OLD.identifier;
END;
