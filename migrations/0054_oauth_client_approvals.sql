-- NATH-68: passkey approval for enabling a Studio-only OAuth client requested over admin MCP.
-- Follows 0053_mcp_work.
--
-- nathan_client_set_disabled {disabled:false} on a client that only a person may enable (admin MCP
-- clients, clients linked to <origin>/mcp, nathan-mcp, studio_enable_required) creates one of these
-- rows instead of enabling it. An allowlisted administrator approves it at
-- /approve/oauth-client/<token> after a fresh passkey verification (src/auth/client-approval.ts).
--
-- - Only the SHA-256 of the random token is stored; the token itself is returned once to the caller.
-- - `fingerprint` is the SHA-256 of the client's redirect URIs, scopes, grant types, authentication
--   method, secret hash, consent and PKCE settings and resource links when the approval was requested.
--   The page recomputes it and fails closed on any difference.
-- - One pending approval per client: a new request replaces the old one.
-- - The triggers below also drop pending approvals whenever any of those facts change, in the same
--   transaction as the change, so an approval can't be applied to a client changed after the check.
CREATE TABLE nathan_oauth_client_approvals (
  token_digest TEXT PRIMARY KEY NOT NULL CHECK(length(token_digest)=64),
  client_id TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
  requested_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK(expires_at>created_at)
);
CREATE INDEX nathan_oauth_client_approvals_expiry ON nathan_oauth_client_approvals(expires_at);

CREATE TRIGGER nathan_oauth_client_approval_void_update
AFTER UPDATE OF "clientId","redirectUris","postLogoutRedirectUris","scopes","grantTypes","responseTypes",
  "tokenEndpointAuthMethod","clientSecret","skipConsent","requirePKCE","applicationType" ON "oauthClient"
WHEN OLD."clientId" IS NOT NEW."clientId" OR OLD."redirectUris" IS NOT NEW."redirectUris"
  OR OLD."postLogoutRedirectUris" IS NOT NEW."postLogoutRedirectUris" OR OLD."scopes" IS NOT NEW."scopes"
  OR OLD."grantTypes" IS NOT NEW."grantTypes" OR OLD."responseTypes" IS NOT NEW."responseTypes"
  OR OLD."tokenEndpointAuthMethod" IS NOT NEW."tokenEndpointAuthMethod" OR OLD."clientSecret" IS NOT NEW."clientSecret"
  OR OLD."skipConsent" IS NOT NEW."skipConsent" OR OLD."requirePKCE" IS NOT NEW."requirePKCE"
  OR OLD."applicationType" IS NOT NEW."applicationType"
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN (OLD."clientId", NEW."clientId"); END;
CREATE TRIGGER nathan_oauth_client_approval_void_delete AFTER DELETE ON "oauthClient"
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id=OLD."clientId"; END;
CREATE TRIGGER nathan_oauth_client_approval_void_resource_insert AFTER INSERT ON "oauthClientResource"
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id=NEW."clientId"; END;
CREATE TRIGGER nathan_oauth_client_approval_void_resource_delete AFTER DELETE ON "oauthClientResource"
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id=OLD."clientId"; END;
CREATE TRIGGER nathan_oauth_client_approval_void_resource_update AFTER UPDATE ON "oauthClientResource"
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN (OLD."clientId", NEW."clientId"); END;
