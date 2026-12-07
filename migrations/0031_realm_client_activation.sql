-- Better Auth's admin create endpoint cannot persist a disabled flag.
-- A managed registration carries its reservation through the client insert.
ALTER TABLE nathan_realm_clients ADD COLUMN registration_id TEXT;
CREATE UNIQUE INDEX nathan_realm_registration_id ON nathan_realm_clients(registration_id)
  WHERE registration_id IS NOT NULL;

CREATE TRIGGER nathan_realm_client_starts_disabled AFTER INSERT ON "oauthClient"
WHEN EXISTS (
  SELECT 1 FROM nathan_realm_clients
  WHERE registration_id = CASE WHEN json_valid(NEW."metadata") THEN json_extract(NEW."metadata", '$.nathan_realm_registration') END
    AND status = 'creating' AND requested_by = NEW."userId" AND NEW."redirectUris" = json_array(callback_uri)
)
BEGIN
  UPDATE "oauthClient" SET "disabled" = 1 WHERE "id" = NEW."id";
END;

-- An older Worker may still finish linking a reservation during the upgrade.
CREATE TRIGGER nathan_realm_client_link_disabled AFTER UPDATE OF oauth_client_id ON nathan_realm_clients
WHEN NEW.status = 'disabled' AND NEW.oauth_client_id IS NOT NULL
BEGIN
  UPDATE "oauthClient" SET "disabled" = 1 WHERE "clientId" = NEW.oauth_client_id AND "disabled" IS NOT 1;
END;

-- Only an explicit link and disabled inventory state establish a prior disable.
INSERT INTO nathan_security_audit(id, actor, action, target, outcome)
  SELECT lower(hex(randomblob(16))), 'migration:0031', 'realm_client_activation_reconciled', c."clientId", 'succeeded'
  FROM "oauthClient" c JOIN nathan_realm_clients r ON r.oauth_client_id = c."clientId"
  WHERE r.status = 'disabled' AND c."disabled" IS NOT 1;
UPDATE "oauthClient" SET "disabled" = 1
  WHERE "disabled" IS NOT 1 AND "clientId" IN (
    SELECT oauth_client_id FROM nathan_realm_clients WHERE status = 'disabled'
  );

-- An interrupted legacy registration can also match an independent client.
-- Record candidates for review without changing their status or linking them.
INSERT INTO nathan_security_audit(id, actor, action, target, outcome)
  SELECT lower(hex(randomblob(16))), 'migration:0031', 'realm_client_review_required', c."clientId", 'pending'
  FROM "oauthClient" c JOIN nathan_realm_clients r
    ON r.requested_by = c."userId" AND c."redirectUris" = json_array(r.callback_uri)
  WHERE r.status = 'creating' AND r.oauth_client_id IS NULL
    AND NOT EXISTS (SELECT 1 FROM nathan_realm_clients linked WHERE linked.oauth_client_id = c."clientId")
    AND coalesce(CASE WHEN typeof(c."createdAt") IN ('integer','real') THEN
          CASE WHEN c."createdAt" > 9999999999 THEN c."createdAt" / 1000 ELSE c."createdAt" END
        ELSE unixepoch(c."createdAt") END, r.created_at) >= r.created_at;
