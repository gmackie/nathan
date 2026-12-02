-- NATH-23: an administrator can register an ordinary OIDC client that starts disabled, the
-- domain-wide SSO default for an app on the issuer's own domain. Better Auth's admin create
-- endpoint cannot persist a disabled flag, so the reservation travels through the insert, as
-- in 0031 for realm clients. Enabling stays an explicit, audited status change.
CREATE TABLE nathan_client_registrations (
  registration_id TEXT PRIMARY KEY,
  requested_by TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  client_id TEXT UNIQUE,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TRIGGER nathan_client_starts_disabled AFTER INSERT ON "oauthClient"
WHEN EXISTS (
  SELECT 1 FROM nathan_client_registrations
  WHERE registration_id = CASE WHEN json_valid(NEW."metadata") THEN json_extract(NEW."metadata", '$.nathan_client_registration') END
    AND client_id IS NULL AND requested_by = NEW."userId" AND NEW."redirectUris" = json_array(redirect_uri)
)
BEGIN
  UPDATE "oauthClient" SET "disabled" = 1 WHERE "id" = NEW."id";
END;
