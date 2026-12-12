-- An upstream Nathan session can enroll credentials for ordinary local users. Keep a durable
-- record of that reach so unlinking the provider cannot make those credentials app-admin proof.
CREATE TABLE nathan_upstream_users (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"("id") ON DELETE CASCADE
);
INSERT INTO nathan_upstream_users(user_id)
  SELECT "userId" FROM "account" WHERE "providerId"='nathan'
  UNION SELECT user_id FROM nathan_upstream_sessions;
CREATE TRIGGER nathan_record_upstream_account AFTER INSERT ON "account"
WHEN NEW."providerId"='nathan'
BEGIN
  INSERT OR IGNORE INTO nathan_upstream_users(user_id) VALUES (NEW."userId");
END;
CREATE TRIGGER nathan_record_upstream_account_update AFTER UPDATE OF "providerId","userId" ON "account"
WHEN NEW."providerId"='nathan'
BEGIN
  INSERT OR IGNORE INTO nathan_upstream_users(user_id) VALUES (NEW."userId");
END;
CREATE TRIGGER nathan_record_upstream_session AFTER INSERT ON nathan_upstream_sessions
BEGIN
  INSERT OR IGNORE INTO nathan_upstream_users(user_id) VALUES (NEW.user_id);
END;
CREATE TRIGGER nathan_app_revision_upstream_user AFTER INSERT ON nathan_upstream_users
BEGIN
  UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1;
END;
