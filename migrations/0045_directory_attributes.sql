-- NATH-61: directory attributes (HR data) that dynamic groups match on (NATH-60).
-- Each source adapter (SCIM connection; later HRIS and SIS) writes only its own raw values; Studio
-- edits are the 'studio' source and win per key. nathan_user_profiles holds the resolved values,
-- recomputed in the same D1 batch as every change to a user's values (src/shared/directory-profile.mjs).
-- Values are personal data: they never go to the RBAC change feed, tokens or audit targets.

-- Adapter priority among non-Studio sources (lower wins; a source without a row has priority 100).
CREATE TABLE IF NOT EXISTS nathan_attribute_sources (
  source_kind TEXT NOT NULL CHECK(source_kind IN ('scim','hris','sis')),
  source_id TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100 CHECK(priority BETWEEN 1 AND 1000),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(source_kind,source_id)
);

-- Raw values. 'manager' holds the manager's SCIM id within the connection for 'scim', and a Nathan
-- user id for 'studio'. isManager is 'true' or 'false'.
CREATE TABLE IF NOT EXISTS nathan_user_attribute_values (
  user_id TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  key TEXT NOT NULL CHECK(key IN ('manager','costCenter','department','division','organization','employeeNumber','title','employeeType','level','isManager')),
  source_kind TEXT NOT NULL CHECK(source_kind IN ('studio','scim','hris','sis')),
  source_id TEXT NOT NULL,
  value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 128),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(user_id,key,source_kind,source_id)
);
-- Finds the reports that reference a manager by source reference (re-resolved when the manager links).
CREATE INDEX IF NOT EXISTS nathan_user_attribute_values_ref ON nathan_user_attribute_values(source_kind,source_id,key,value);

-- Admin-defined order of levels (IC1 < IC2 < ... ), so rules can match ranges.
CREATE TABLE IF NOT EXISTS nathan_level_ladder (
  level TEXT PRIMARY KEY NOT NULL COLLATE NOCASE CHECK(length(level) BETWEEN 1 AND 128),
  rank INTEGER NOT NULL UNIQUE CHECK(rank BETWEEN 0 AND 10000),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Resolved values per user. is_manager_flag is only the explicit flag; "has at least one direct
-- report" is derived at query time so it never goes stale.
CREATE TABLE IF NOT EXISTS nathan_user_profiles (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  manager_user_id TEXT REFERENCES "user"("id") ON DELETE SET NULL,
  cost_center TEXT,
  department TEXT,
  division TEXT,
  organization TEXT,
  employee_number TEXT,
  title TEXT,
  employee_type TEXT,
  level TEXT,
  level_rank INTEGER,
  is_manager_flag INTEGER CHECK(is_manager_flag IS NULL OR is_manager_flag IN (0,1)),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK(manager_user_id IS NULL OR manager_user_id <> user_id)
);
CREATE INDEX IF NOT EXISTS nathan_user_profiles_manager ON nathan_user_profiles(manager_user_id);
CREATE INDEX IF NOT EXISTS nathan_user_profiles_cost_center ON nathan_user_profiles(cost_center);
CREATE INDEX IF NOT EXISTS nathan_user_profiles_level ON nathan_user_profiles(level_rank);
