-- NATH-68 security review of 0054 (S1, S2, S3). Follows 0054_oauth_client_approvals, which staging
-- may already have applied, so 0054 is left as it was.
--
-- S1: one passkey tap decides one approval. A decision on /approve/oauth-client/<token> needs a
-- passkey verification (nathan_admin_assurance, shared with Studio's step-up and left untouched)
-- made at or after the approval's created_at, and records that verification here in the same
-- transaction as the decision. A verification recorded here can't decide another approval; the
-- administrator taps their passkey again. Rows older than the 15-minute freshness window are useless
-- and are pruned when approvals are requested.
CREATE TABLE nathan_oauth_client_approval_evidence_uses (
  session_id TEXT NOT NULL,
  verified_at INTEGER NOT NULL,
  token_digest TEXT NOT NULL CHECK(length(token_digest)=64),
  used_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (session_id, verified_at)
);

-- S3: what the administrator is shown.
-- - requester_client_id: the MCP OAuth client whose token asked.
-- - reasons: space-separated codes for why the client needs a person (admin_mcp, redirects_changed,
--   secret_rotated, disabled_live, changed_or_disabled_live for marks made before this migration).
-- - previous_redirect_uris: the redirect URIs (JSON) the client had before the first redirect change
--   made over MCP while it was locked or live, when that is a reason.
-- Pending approvals from 0054 carry none of this and a v1 fingerprint that no longer matches, so
-- they are dropped (they expire within 10 minutes anyway).
DELETE FROM nathan_oauth_client_approvals;
ALTER TABLE nathan_oauth_client_approvals ADD COLUMN requester_client_id TEXT;
ALTER TABLE nathan_oauth_client_approvals ADD COLUMN reasons TEXT NOT NULL DEFAULT '';
ALTER TABLE nathan_oauth_client_approvals ADD COLUMN previous_redirect_uris TEXT;

-- Why a registration is marked studio_enable_required, kept until a person enables the client.
ALTER TABLE nathan_mcp_client_registrations ADD COLUMN studio_enable_reasons TEXT;
ALTER TABLE nathan_mcp_client_registrations ADD COLUMN studio_enable_previous_redirects TEXT;

-- S2: any change to any "oauthClient" column except "disabled", "createdAt" and "updatedAt" voids
-- pending approvals in the same transaction. The fingerprint (src/auth/client-approval.ts) covers the
-- same columns by reading the whole row. tests/client-approval-coverage.test.mjs fails when the table
-- gains a column this trigger doesn't compare. 0054's DELETE and "oauthClientResource" triggers stay.
DROP TRIGGER IF EXISTS nathan_oauth_client_approval_void_update;
CREATE TRIGGER nathan_oauth_client_approval_void_update AFTER UPDATE ON "oauthClient"
WHEN OLD."id" IS NOT NEW."id" OR OLD."clientId" IS NOT NEW."clientId" OR OLD."clientSecret" IS NOT NEW."clientSecret"
  OR OLD."clientDiscoveryId" IS NOT NEW."clientDiscoveryId" OR OLD."skipConsent" IS NOT NEW."skipConsent"
  OR OLD."enableEndSession" IS NOT NEW."enableEndSession" OR OLD."subjectType" IS NOT NEW."subjectType"
  OR OLD."scopes" IS NOT NEW."scopes" OR OLD."clientCredentialsScopes" IS NOT NEW."clientCredentialsScopes"
  OR OLD."userId" IS NOT NEW."userId" OR OLD."name" IS NOT NEW."name" OR OLD."uri" IS NOT NEW."uri"
  OR OLD."icon" IS NOT NEW."icon" OR OLD."contacts" IS NOT NEW."contacts" OR OLD."tos" IS NOT NEW."tos"
  OR OLD."policy" IS NOT NEW."policy" OR OLD."softwareId" IS NOT NEW."softwareId"
  OR OLD."softwareVersion" IS NOT NEW."softwareVersion" OR OLD."softwareStatement" IS NOT NEW."softwareStatement"
  OR OLD."redirectUris" IS NOT NEW."redirectUris" OR OLD."postLogoutRedirectUris" IS NOT NEW."postLogoutRedirectUris"
  OR OLD."backchannelLogoutUri" IS NOT NEW."backchannelLogoutUri"
  OR OLD."backchannelLogoutSessionRequired" IS NOT NEW."backchannelLogoutSessionRequired"
  OR OLD."tokenEndpointAuthMethod" IS NOT NEW."tokenEndpointAuthMethod" OR OLD."applicationType" IS NOT NEW."applicationType"
  OR OLD."jwks" IS NOT NEW."jwks" OR OLD."jwksUri" IS NOT NEW."jwksUri" OR OLD."grantTypes" IS NOT NEW."grantTypes"
  OR OLD."responseTypes" IS NOT NEW."responseTypes" OR OLD."requirePKCE" IS NOT NEW."requirePKCE"
  OR OLD."dpopBoundAccessTokens" IS NOT NEW."dpopBoundAccessTokens" OR OLD."referenceId" IS NOT NEW."referenceId"
  OR OLD."metadata" IS NOT NEW."metadata"
BEGIN DELETE FROM nathan_oauth_client_approvals WHERE client_id IN (OLD."clientId", NEW."clientId"); END;
