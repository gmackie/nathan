-- Local owner consent only. This record cannot authorize a parent operation.
CREATE TABLE nathan_fleet_child_consents (
  invitation_id TEXT PRIMARY KEY,
  parent_issuer TEXT NOT NULL,
  child_issuer TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  public_jwk TEXT NOT NULL,
  capabilities TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  withdrawn_at INTEGER
);
