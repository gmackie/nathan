-- New MCP service credentials stay disabled through handoff. Studio clients and
-- credentials issued before this migration keep their existing lifecycle.
CREATE TABLE nathan_mcp_service_clients (
  client_id TEXT PRIMARY KEY REFERENCES "oauthClient"("clientId") ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('machine','directory')),
  sealed INTEGER NOT NULL DEFAULT 0 CHECK (sealed IN (0,1)),
  enable_plan TEXT REFERENCES nathan_agent_plans(id) ON DELETE SET NULL
);

-- Better Auth cannot set disabled itself when creating an OAuth client.
-- Confirm the server-owned reservation before tagging it as an MCP client.
CREATE TRIGGER nathan_mcp_service_insert AFTER INSERT ON "oauthClient"
WHEN EXISTS (
  SELECT 1 FROM nathan_client_registrations r
  WHERE r.registration_id = CASE WHEN json_valid(NEW.metadata) THEN json_extract(NEW.metadata,'$.nathan_client_registration') END
    AND r.requested_by=NEW.userId AND r.client_id IS NULL
    AND (r.registration_id GLOB 'directory:*' OR r.registration_id GLOB 'mcp-machine:*')
)
BEGIN
  INSERT INTO nathan_mcp_service_clients(client_id,kind)
    VALUES (NEW.clientId, CASE WHEN json_extract(NEW.metadata,'$.nathan_client_registration') GLOB 'directory:*' THEN 'directory' ELSE 'machine' END);
  UPDATE "oauthClient" SET disabled=1 WHERE id=NEW.id;
END;

-- A revision covers changes to the entire client and its resource links.
-- Transaction guards compare this public marker without rebinding a stored
-- credential, JWK or arbitrary client metadata as a SQL parameter.
CREATE TABLE nathan_agent_client_revisions (
  client_id TEXT PRIMARY KEY REFERENCES "oauthClient"("clientId") ON DELETE CASCADE ON UPDATE CASCADE,
  revision TEXT NOT NULL DEFAULT (hex(randomblob(16)))
);
INSERT INTO nathan_agent_client_revisions(client_id) SELECT clientId FROM "oauthClient";

CREATE TRIGGER nathan_mcp_oidc_insert AFTER INSERT ON "oauthClient"
BEGIN
  INSERT INTO nathan_agent_client_revisions(client_id) VALUES (NEW.clientId);
  UPDATE "oauthClient" SET disabled=1 WHERE id=NEW.id AND EXISTS (
    SELECT 1 FROM nathan_mcp_client_registrations r
    WHERE r.registration_key = CASE WHEN json_valid(NEW.metadata) THEN json_extract(NEW.metadata,'$.nathan_mcp_registration') END
      AND r.requested_by=NEW.userId AND r.client_id IS NULL
  );
END;

CREATE TRIGGER nathan_mcp_service_sealed AFTER INSERT ON nathan_mcp_secret_handoffs
BEGIN
  UPDATE nathan_mcp_service_clients SET sealed=1 WHERE client_id=NEW.client_id;
END;

-- Only a running, approved step can set enable_plan. It is consumed by the
-- same atomic batch, even when other code paths write oauthClient directly.
CREATE TRIGGER nathan_mcp_service_guard BEFORE UPDATE OF disabled ON "oauthClient"
WHEN OLD.disabled IS 1 AND NEW.disabled IS NOT 1
  AND EXISTS (SELECT 1 FROM nathan_mcp_service_clients WHERE client_id=OLD.clientId AND enable_plan IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'Enabling an MCP service client requires an approved plan');
END;

-- Catch drift between fingerprinting and the guarded write, including an
-- enable followed by a disable, and changes to the client's audience links.
CREATE TRIGGER nathan_mcp_service_revision AFTER UPDATE ON "oauthClient"
BEGIN
  UPDATE nathan_agent_client_revisions SET revision=hex(randomblob(16)) WHERE client_id=NEW.clientId;
  UPDATE nathan_mcp_service_clients SET enable_plan=NULL WHERE client_id=OLD.clientId;
END;
CREATE TRIGGER nathan_mcp_service_link_insert AFTER INSERT ON "oauthClientResource"
BEGIN
  UPDATE nathan_agent_client_revisions SET revision=hex(randomblob(16)) WHERE client_id=NEW.clientId;
END;
CREATE TRIGGER nathan_mcp_service_link_update AFTER UPDATE ON "oauthClientResource"
BEGIN
  UPDATE nathan_agent_client_revisions SET revision=hex(randomblob(16)) WHERE client_id IN (NEW.clientId, OLD.clientId);
END;
CREATE TRIGGER nathan_mcp_service_link_delete AFTER DELETE ON "oauthClientResource"
BEGIN
  UPDATE nathan_agent_client_revisions SET revision=hex(randomblob(16)) WHERE client_id=OLD.clientId;
END;

-- Mounting a site can also happen *after* the issuer seeded its reserved
-- /mcp and /admin/mcp audiences. Mirror the exact reverse-order exception
-- from the plain-audience trigger. Ordinary API audiences still fail closed.
DROP TRIGGER nathan_disabled_mcp_requires_unused_audience;
CREATE TRIGGER nathan_disabled_mcp_requires_unused_audience
BEFORE INSERT ON nathan_mcp_resources
WHEN NEW.enabled = 0 AND EXISTS (
  SELECT 1 FROM "oauthResource" r WHERE r.identifier = NEW.identifier
  AND NOT (
    r.accessTokenTtl IS 300
    AND r.allowedScopes IS '["nathan:read","nathan:admin","offline_access","nathan:member","nathan:groups.manage"]'
    AND substr(r.identifier, -4) = '/mcp'
    AND EXISTS (
      SELECT 1 FROM "oauthResource" a
      WHERE a.identifier = substr(r.identifier, 1, length(r.identifier) - 4) || '/admin/mcp'
      AND a.accessTokenTtl IS 300
      AND a.allowedScopes IS '["nathan:read","nathan:admin","offline_access"]'
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'Identifier is already a token audience');
END;
