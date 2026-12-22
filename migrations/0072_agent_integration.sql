-- Private integration references are retained independently of short-lived links.
ALTER TABLE nathan_agents ADD COLUMN stable_generation INTEGER;
ALTER TABLE nathan_agent_plans ADD COLUMN approval_provider TEXT NOT NULL DEFAULT 'local';
ALTER TABLE nathan_agent_plans ADD COLUMN approval_ref TEXT;
ALTER TABLE nathan_agent_plans ADD COLUMN approval_snapshot TEXT;
ALTER TABLE nathan_agent_plans ADD COLUMN claim_id TEXT;
-- The signed gate subject keeps its original expires_at. A passkey vote can
-- only shorten the deadline for the remaining quorum.
ALTER TABLE nathan_agent_plans ADD COLUMN quorum_expires_at INTEGER CHECK(quorum_expires_at<=expires_at);

CREATE TABLE nathan_agent_push (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK(platform IN ('ios','android')),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX nathan_agent_push_user ON nathan_agent_push(user_id);
