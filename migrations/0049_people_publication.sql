-- Machine-visible records are explicit publications, never a projection of all HR attributes.
CREATE TABLE nathan_people_publications (
  kind TEXT NOT NULL CHECK(kind IN ('person','group')),
  subject TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision > 0),
  published INTEGER NOT NULL CHECK(published IN (0,1)),
  profile_json TEXT NOT NULL CHECK(json_valid(profile_json) AND length(profile_json) <= 8192),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(kind,subject)
);
CREATE INDEX nathan_people_publications_list ON nathan_people_publications(kind,published,subject);
CREATE TABLE nathan_people_changes (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN ('person','group')),
  subject TEXT NOT NULL,
  revision INTEGER NOT NULL,
  operation TEXT NOT NULL CHECK(operation IN ('upsert','delete')),
  occurred_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE nathan_people_commands (
  idempotency_key TEXT PRIMARY KEY NOT NULL,
  request_digest TEXT NOT NULL,
  actor TEXT NOT NULL,
  result_json TEXT NOT NULL CHECK(json_valid(result_json)),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
-- A failing guard aborts the entire D1 batch before any publication, receipt or audit is committed.
CREATE TABLE nathan_people_command_guards (
  id TEXT PRIMARY KEY NOT NULL,
  valid INTEGER NOT NULL CHECK(valid=1)
);
-- The feed names a subject only once it has been published: an unpublished insert stays out of it.
CREATE TRIGGER nathan_people_insert AFTER INSERT ON nathan_people_publications
  WHEN NEW.published=1
BEGIN
  INSERT INTO nathan_people_changes(kind,subject,revision,operation)
    VALUES(NEW.kind,NEW.subject,NEW.revision,CASE NEW.published WHEN 1 THEN 'upsert' ELSE 'delete' END);
END;
CREATE TRIGGER nathan_people_update AFTER UPDATE ON nathan_people_publications
  WHEN NEW.published=1 OR OLD.published=1
BEGIN
  INSERT INTO nathan_people_changes(kind,subject,revision,operation)
    VALUES(NEW.kind,NEW.subject,NEW.revision,CASE NEW.published WHEN 1 THEN 'upsert' ELSE 'delete' END);
END;
CREATE TRIGGER nathan_people_blocked AFTER UPDATE OF "banned" ON "user"
  WHEN NEW."banned" IN (1,'1') AND NOT ifnull(OLD."banned" IN (1,'1'),0)
BEGIN
  UPDATE nathan_people_publications SET published=0,profile_json='{}',revision=revision+1,
    updated_by='system:account-blocked',updated_at=unixepoch()
    WHERE kind='person' AND subject=NEW."id" AND published=1;
END;
CREATE TRIGGER nathan_people_user_deleted BEFORE DELETE ON "user"
BEGIN
  UPDATE nathan_people_publications SET published=0,profile_json='{}',revision=revision+1,
    updated_by='system:account-deleted',updated_at=unixepoch()
    WHERE kind='person' AND subject=OLD."id" AND published=1;
END;
CREATE TRIGGER nathan_people_group_deleted BEFORE DELETE ON nathan_groups
BEGIN
  UPDATE nathan_people_publications SET published=0,profile_json='{}',revision=revision+1,
    updated_by='system:group-deleted',updated_at=unixepoch()
    WHERE kind='group' AND subject=OLD.id AND published=1;
END;
-- Match the existing employee-directory lifecycle boundary even if an account's banned flag
-- is cleared independently. A lifecycle override must be explicitly recorded by Nathan.
CREATE TRIGGER nathan_people_scim_deprovisioned_insert AFTER INSERT ON nathan_scim_users
  WHEN NEW.link_state='deprovisioned' AND NEW.override_cause IS NULL
BEGIN
  UPDATE nathan_people_publications SET published=0,profile_json='{}',revision=revision+1,
    updated_by='system:account-deprovisioned',updated_at=unixepoch()
    WHERE kind='person' AND subject=NEW.user_id AND published=1;
END;
CREATE TRIGGER nathan_people_scim_deprovisioned_update AFTER UPDATE OF user_id,link_state,override_cause ON nathan_scim_users
  WHEN NEW.link_state='deprovisioned' AND NEW.override_cause IS NULL
BEGIN
  UPDATE nathan_people_publications SET published=0,profile_json='{}',revision=revision+1,
    updated_by='system:account-deprovisioned',updated_at=unixepoch()
    WHERE kind='person' AND subject=NEW.user_id AND published=1;
END;
