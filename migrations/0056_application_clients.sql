-- Applications (IAM suite, Phase 3): an explicit link from an OAuth client to a Nathan application.
--
-- Until now a client was tied to an application only indirectly, through an application-bound token
-- audience or a gateway hostname, so most clients belonged to no application. A link is a row an
-- administrator creates in Identity Studio (src/auth/client-lifecycle.ts), audited as
-- client_app_link and client_app_unlink. Nothing creates one from a hostname, a suffix or a redirect
-- URI, and nothing reads it for an access decision: it says which application page a client is
-- listed on. A client has at most one application. The row goes with the client or the application.
CREATE TABLE nathan_application_clients (
  client_id TEXT PRIMARY KEY NOT NULL REFERENCES "oauthClient"("clientId") ON DELETE CASCADE,
  app_id TEXT NOT NULL REFERENCES nathan_applications(id) ON DELETE CASCADE,
  linked_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX nathan_application_clients_app ON nathan_application_clients(app_id);

-- A name to show for an application. Its id stays the key everywhere. NULL: show the id.
ALTER TABLE nathan_applications ADD COLUMN display_name TEXT
  CHECK (display_name IS NULL OR (length(display_name) BETWEEN 1 AND 100));

-- Studio can now create a client with up to five redirect URIs. The start-disabled reservation
-- (0037) matched one URI only, so a client with several would have been created enabled. A
-- reservation for several URIs stores them as a JSON array in redirect_uri; one URI is stored as
-- before. The trigger is otherwise unchanged. The CASE keeps json() away from a value that is not
-- JSON (a single URI), whatever order the terms are evaluated in.
DROP TRIGGER nathan_client_starts_disabled;
CREATE TRIGGER nathan_client_starts_disabled AFTER INSERT ON "oauthClient"
WHEN EXISTS (
  SELECT 1 FROM nathan_client_registrations
  WHERE registration_id = CASE WHEN json_valid(NEW."metadata") THEN json_extract(NEW."metadata", '$.nathan_client_registration') END
    AND client_id IS NULL AND requested_by = NEW."userId"
    AND (NEW."redirectUris" = json_array(redirect_uri)
      OR CASE WHEN json_valid(redirect_uri) AND json_valid(NEW."redirectUris")
           THEN json_type(redirect_uri) = 'array' AND json(NEW."redirectUris") = json(redirect_uri)
           ELSE 0 END)
)
BEGIN
  UPDATE "oauthClient" SET "disabled" = 1 WHERE "id" = NEW."id";
END;
