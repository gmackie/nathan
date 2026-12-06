-- NATH-62..64: dynamic groups (rules over directory attributes), owners, overrides, the 25% freeze,
-- quarterly attestation and generators. Groups still grant nothing by themselves: membership is
-- materialized in nathan_group_members, so the one access evaluator (src/shared/policy.mjs) and the
-- Gatekeeper feed are unchanged. Owner decisions 2026-12-06 (docs/plans/2026-12-06-dynamic-groups.html).

-- kind: static (hand-managed or SCIM-mapped), rule (membership from rule_json), generated (a rule
-- group a generator maintains). eval_seq is the compare-and-set guard every membership batch starts with.
ALTER TABLE nathan_groups ADD COLUMN kind TEXT NOT NULL DEFAULT 'static' CHECK(kind IN ('static','rule','generated'));
ALTER TABLE nathan_groups ADD COLUMN state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','frozen'));
ALTER TABLE nathan_groups ADD COLUMN frozen_reason TEXT CHECK(frozen_reason IS NULL OR frozen_reason IN ('change','attestation'));
ALTER TABLE nathan_groups ADD COLUMN frozen_at INTEGER;
ALTER TABLE nathan_groups ADD COLUMN rule_json TEXT;
ALTER TABLE nathan_groups ADD COLUMN rule_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nathan_groups ADD COLUMN generator_id TEXT;
ALTER TABLE nathan_groups ADD COLUMN generator_key TEXT;
ALTER TABLE nathan_groups ADD COLUMN orphaned INTEGER NOT NULL DEFAULT 0 CHECK(orphaned IN (0,1));
ALTER TABLE nathan_groups ADD COLUMN populated INTEGER NOT NULL DEFAULT 0 CHECK(populated IN (0,1));
-- Set when the primary owner (or an administrator) unfreezes: the approved change applies, across
-- several invocations if large, without freezing again; cleared once membership matches.
ALTER TABLE nathan_groups ADD COLUMN approved_change INTEGER NOT NULL DEFAULT 0 CHECK(approved_change IN (0,1));
ALTER TABLE nathan_groups ADD COLUMN eval_seq INTEGER NOT NULL DEFAULT 0 CHECK(eval_seq >= 0);
-- The 25% freeze counts changes over a 24-hour window against membership at the window's start, so a
-- directory that moves people one SCIM request at a time cannot slip a large change past it.
ALTER TABLE nathan_groups ADD COLUMN window_start INTEGER;
ALTER TABLE nathan_groups ADD COLUMN window_base INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nathan_groups ADD COLUMN window_changes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nathan_groups ADD COLUMN evaluated_at INTEGER;
ALTER TABLE nathan_groups ADD COLUMN attested_at INTEGER;
ALTER TABLE nathan_groups ADD COLUMN attested_by TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS nathan_groups_generated ON nathan_groups(generator_id,generator_key) WHERE generator_id IS NOT NULL;

-- Why a member is in a group. 'rule' and 'override' rows belong to the evaluator; 'manual' to owners
-- and administrators of static groups; 'scim' to a SCIM mapping.
ALTER TABLE nathan_group_members ADD COLUMN reason TEXT NOT NULL DEFAULT 'manual' CHECK(reason IN ('manual','scim','rule','override','legacy'));
UPDATE nathan_group_members SET reason='scim' WHERE added_by GLOB 'scim:*';
UPDATE nathan_group_members SET reason='legacy' WHERE added_by='migration:0011';

-- One primary owner per group, any number of secondaries.
CREATE TABLE IF NOT EXISTS nathan_group_owners (
  group_id TEXT NOT NULL REFERENCES nathan_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('primary','secondary')),
  added_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(group_id,user_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS nathan_group_owners_primary ON nathan_group_owners(group_id) WHERE role='primary';
CREATE INDEX IF NOT EXISTS nathan_group_owners_user ON nathan_group_owners(user_id);

-- Include or exclude one person regardless of the rule, until expires_at (NULL: permanent).
CREATE TABLE IF NOT EXISTS nathan_group_overrides (
  group_id TEXT NOT NULL REFERENCES nathan_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  effect TEXT NOT NULL CHECK(effect IN ('include','exclude')),
  expires_at INTEGER,
  reason TEXT NOT NULL DEFAULT '' CHECK(length(reason) <= 200),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(group_id,user_id)
);
CREATE INDEX IF NOT EXISTS nathan_group_overrides_expiry ON nathan_group_overrides(expires_at) WHERE expires_at IS NOT NULL;

-- The change a freeze held back (user ids), recomputed on every evaluation while frozen.
CREATE TABLE IF NOT EXISTS nathan_group_pending (
  group_id TEXT PRIMARY KEY NOT NULL REFERENCES nathan_groups(id) ON DELETE CASCADE,
  adds_json TEXT NOT NULL DEFAULT '[]',
  removes_json TEXT NOT NULL DEFAULT '[]',
  current_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS nathan_group_attestations (
  id TEXT PRIMARY KEY NOT NULL,
  group_id TEXT NOT NULL REFERENCES nathan_groups(id) ON DELETE CASCADE,
  attested_by TEXT NOT NULL,
  member_count INTEGER NOT NULL,
  members_sha256 TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '' CHECK(length(note) <= 500),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS nathan_group_attestations_group ON nathan_group_attestations(group_id,created_at);

-- Generators: one rule group per distinct attribute value, or per manager (direct reports or whole
-- organization), each optionally narrowed by a filter rule.
CREATE TABLE IF NOT EXISTS nathan_group_generators (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 100),
  kind TEXT NOT NULL CHECK(kind IN ('attribute','manager')),
  attribute TEXT CHECK(attribute IS NULL OR attribute IN ('costCenter','department','division','organization','title','employeeType','level')),
  scope TEXT CHECK(scope IS NULL OR scope IN ('direct','all')),
  filter_json TEXT,
  owner_id TEXT REFERENCES "user"("id") ON DELETE SET NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK((kind='attribute' AND attribute IS NOT NULL AND scope IS NULL) OR (kind='manager' AND scope IS NOT NULL AND attribute IS NULL))
);

-- Groups waiting for evaluation, and a flag that every dynamic group needs it (profiles or account
-- states changed). Triggers keep the flag, so every write path (SCIM, Studio, SQL) is covered.
CREATE TABLE IF NOT EXISTS nathan_group_eval_queue (
  group_id TEXT PRIMARY KEY NOT NULL REFERENCES nathan_groups(id) ON DELETE CASCADE,
  queued_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS nathan_group_eval_state (
  id TEXT PRIMARY KEY NOT NULL DEFAULT 'primary' CHECK(id='primary'),
  dirty INTEGER NOT NULL DEFAULT 1 CHECK(dirty IN (0,1)),
  generators_dirty INTEGER NOT NULL DEFAULT 1 CHECK(generators_dirty IN (0,1)),
  maintenance_at INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO nathan_group_eval_state(id) VALUES ('primary');
CREATE TRIGGER IF NOT EXISTS nathan_group_dirty_profile_insert AFTER INSERT ON nathan_user_profiles
BEGIN UPDATE nathan_group_eval_state SET dirty=1, generators_dirty=1 WHERE dirty=0 OR generators_dirty=0; END;
CREATE TRIGGER IF NOT EXISTS nathan_group_dirty_profile_update AFTER UPDATE ON nathan_user_profiles
  WHEN OLD.manager_user_id IS NOT NEW.manager_user_id OR OLD.cost_center IS NOT NEW.cost_center OR OLD.department IS NOT NEW.department
    OR OLD.division IS NOT NEW.division OR OLD.organization IS NOT NEW.organization OR OLD.employee_number IS NOT NEW.employee_number
    OR OLD.title IS NOT NEW.title OR OLD.employee_type IS NOT NEW.employee_type OR OLD.level IS NOT NEW.level
    OR OLD.level_rank IS NOT NEW.level_rank OR OLD.is_manager_flag IS NOT NEW.is_manager_flag
BEGIN UPDATE nathan_group_eval_state SET dirty=1, generators_dirty=1 WHERE dirty=0 OR generators_dirty=0; END;
CREATE TRIGGER IF NOT EXISTS nathan_group_dirty_profile_delete AFTER DELETE ON nathan_user_profiles
BEGIN UPDATE nathan_group_eval_state SET dirty=1, generators_dirty=1 WHERE dirty=0 OR generators_dirty=0; END;
-- Blocked accounts are not members of dynamic groups; unblocking makes them eligible again.
CREATE TRIGGER IF NOT EXISTS nathan_group_dirty_user_ban AFTER UPDATE OF "banned" ON "user"
  WHEN ifnull(OLD."banned" IN (1,'1'),0) <> ifnull(NEW."banned" IN (1,'1'),0)
BEGIN UPDATE nathan_group_eval_state SET dirty=1 WHERE dirty=0; END;
