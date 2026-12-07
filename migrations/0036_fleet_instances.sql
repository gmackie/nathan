-- NATH-23: the parent's registry of child Nathan instances. A row records where a child was
-- provisioned. It grants nothing: management still needs the child owner's local consent.
CREATE TABLE nathan_fleet_instances (
  child_issuer TEXT PRIMARY KEY CHECK(child_issuer LIKE 'https://%/api/auth'),
  parent_issuer TEXT NOT NULL CHECK(child_issuer <> parent_issuer),
  app TEXT NOT NULL CHECK(length(app) BETWEEN 1 AND 40),
  stage TEXT NOT NULL CHECK(length(stage) BETWEEN 1 AND 16),
  hostname TEXT NOT NULL UNIQUE CHECK(child_issuer = 'https://' || hostname || '/api/auth'),
  ownership TEXT NOT NULL CHECK(ownership IN ('owned','customer')),
  account_id TEXT CHECK(account_id IS NULL OR length(account_id) = 32),
  worker_name TEXT,
  database_id TEXT,
  state TEXT NOT NULL DEFAULT 'provisioned' CHECK(state IN ('provisioned','retired')),
  registered_by TEXT NOT NULL,
  registered_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(parent_issuer, app, stage)
);
