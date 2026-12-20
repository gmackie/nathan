-- A local operator with the child's Cloudflare authority arms one browser start.
-- No HTTP endpoint issues these. The digest covers an independent random proof
-- and the OAuth PKCE challenge. Neither the parent nor an MCP token is sufficient.
CREATE TABLE nathan_fleet_owner_start (
  id TEXT PRIMARY KEY CHECK(id='primary'),
  digest TEXT NOT NULL CHECK(length(digest)=64),
  issuer TEXT NOT NULL,
  parent TEXT NOT NULL,
  parent_subject TEXT NOT NULL CHECK(length(parent_subject) BETWEEN 1 AND 256),
  owner TEXT NOT NULL,
  seed TEXT NOT NULL,
  expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at<=created_at+600),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TRIGGER nathan_fleet_owner_armed AFTER INSERT ON nathan_fleet_owner_start
BEGIN
  INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
  VALUES(lower(hex(randomblob(16))),NEW.seed,'fleet_owner_start',NEW.issuer,'armed');
END;
