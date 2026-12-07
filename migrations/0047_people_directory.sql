-- NATH-67: the people directory (/people): org chart, profiles, status, time off and celebrations.
--
-- HR data stays in the NATH-61 attribute tables. This migration adds the HR-owned start date and
-- the tables members edit themselves (sources never write them). Everything here is personal data:
-- values never go to logs, tokens, audit targets or the RBAC change feed.

-- startDate is a new attribute key. SQLite cannot change a CHECK constraint, so the raw values table
-- is rebuilt with the wider key list (nothing references it; its one index is recreated).
CREATE TABLE nathan_user_attribute_values_next (
  user_id TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  key TEXT NOT NULL CHECK(key IN ('manager','costCenter','department','division','organization','employeeNumber','title','employeeType','level','isManager','startDate')),
  source_kind TEXT NOT NULL CHECK(source_kind IN ('studio','scim','hris','sis')),
  source_id TEXT NOT NULL,
  value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 128),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(user_id,key,source_kind,source_id)
);
INSERT INTO nathan_user_attribute_values_next(user_id,key,source_kind,source_id,value,updated_by,updated_at)
  SELECT user_id,key,source_kind,source_id,value,updated_by,updated_at FROM nathan_user_attribute_values;
DROP TABLE nathan_user_attribute_values;
ALTER TABLE nathan_user_attribute_values_next RENAME TO nathan_user_attribute_values;
CREATE INDEX IF NOT EXISTS nathan_user_attribute_values_ref ON nathan_user_attribute_values(source_kind,source_id,key,value);

-- Resolved start date (YYYY-MM-DD), for anniversaries and new hires.
ALTER TABLE nathan_user_profiles ADD COLUMN start_date TEXT CHECK(start_date IS NULL OR start_date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]');

-- Fields a member edits about themselves. birthday is 'MM-DD' and present only when the member
-- chose to share it. status_until is a unix time; an expired status is not shown.
CREATE TABLE IF NOT EXISTS nathan_people_profiles (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  pronouns TEXT CHECK(pronouns IS NULL OR length(pronouns) BETWEEN 1 AND 40),
  phone TEXT CHECK(phone IS NULL OR length(phone) BETWEEN 1 AND 40),
  location TEXT CHECK(location IS NULL OR length(location) BETWEEN 1 AND 80),
  timezone TEXT CHECK(timezone IS NULL OR length(timezone) BETWEEN 1 AND 64),
  bio TEXT CHECK(bio IS NULL OR length(bio) BETWEEN 1 AND 600),
  skills_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(skills_json) AND json_type(skills_json)='array' AND length(skills_json) <= 1200),
  birthday TEXT CHECK(birthday IS NULL OR birthday GLOB '[0-1][0-9]-[0-3][0-9]'),
  status_emoji TEXT CHECK(status_emoji IS NULL OR length(status_emoji) BETWEEN 1 AND 16),
  status_text TEXT CHECK(status_text IS NULL OR length(status_text) BETWEEN 1 AND 80),
  status_until INTEGER,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS nathan_people_profiles_location ON nathan_people_profiles(location);

-- One square photo per member, resized in the browser. Only JPEG, PNG and WebP, checked by magic
-- bytes on upload; never SVG.
CREATE TABLE IF NOT EXISTS nathan_people_photos (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  content_type TEXT NOT NULL CHECK(content_type IN ('image/jpeg','image/png','image/webp')),
  bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 16 AND 98304),
  etag TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Time off and away days. Only the kind is shown, never a reason. Dates are YYYY-MM-DD, inclusive.
CREATE TABLE IF NOT EXISTS nathan_people_time_off (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('out','vacation','remote','travel')),
  starts_on TEXT NOT NULL CHECK(starts_on GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'),
  ends_on TEXT NOT NULL CHECK(ends_on GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK(ends_on >= starts_on)
);
CREATE INDEX IF NOT EXISTS nathan_people_time_off_user ON nathan_people_time_off(user_id, ends_on);
CREATE INDEX IF NOT EXISTS nathan_people_time_off_dates ON nathan_people_time_off(starts_on, ends_on);

-- Instance settings (one row). population: 'directory' = people with HR directory data (default);
-- 'everyone' = every active account. visible_json lists the optional fields members may see.
CREATE TABLE IF NOT EXISTS nathan_people_settings (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  population TEXT NOT NULL DEFAULT 'directory' CHECK(population IN ('directory','everyone')),
  visible_json TEXT NOT NULL DEFAULT '["pronouns","location","timezone","bio","skills","level","division","organization","employeeType","startDate"]'
    CHECK(json_valid(visible_json) AND json_type(visible_json)='array'),
  birthdays INTEGER NOT NULL DEFAULT 1 CHECK(birthdays IN (0,1)),
  anniversaries INTEGER NOT NULL DEFAULT 1 CHECK(anniversaries IN (0,1)),
  new_hire_days INTEGER NOT NULL DEFAULT 30 CHECK(new_hire_days BETWEEN 0 AND 365),
  updated_by TEXT NOT NULL DEFAULT 'system',
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
INSERT OR IGNORE INTO nathan_people_settings(id) VALUES (1);
