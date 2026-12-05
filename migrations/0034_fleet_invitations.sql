-- Parent-local enrollment offers. A pending offer grants no child access.
CREATE TABLE nathan_fleet_invitations (
  id TEXT PRIMARY KEY,
  parent_issuer TEXT NOT NULL,
  child_issuer TEXT NOT NULL CHECK(child_issuer <> parent_issuer),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  expires_at INTEGER NOT NULL,
  public_jwk TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  sealed_private_key TEXT,
  code_digest TEXT UNIQUE,
  closed_at INTEGER,
  CHECK ((closed_at IS NULL AND code_digest IS NOT NULL AND sealed_private_key IS NOT NULL) OR
         (closed_at IS NOT NULL AND code_digest IS NULL AND sealed_private_key IS NULL))
);
CREATE UNIQUE INDEX nathan_fleet_pending_pair ON nathan_fleet_invitations(parent_issuer,child_issuer) WHERE closed_at IS NULL;
