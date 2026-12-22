-- An assertion authorizes exactly one decision. It never refreshes the session's
-- general administrator step-up window. Keep evidence when links are consumed.
CREATE TABLE nathan_agent_decisions (
  token_digest TEXT NOT NULL CHECK (length(token_digest)=64),
  request_digest TEXT NOT NULL CHECK (length(request_digest)=64),
  plan_id TEXT,
  agent_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve','deny')),
  credential_id TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  assertion TEXT NOT NULL,
  stable_expected_generation INTEGER,
  decided_at INTEGER NOT NULL DEFAULT (unixepoch()),
  channel TEXT NOT NULL DEFAULT 'browser' CHECK(channel IN ('browser','native')),
  PRIMARY KEY(token_digest, user_id),
  UNIQUE(plan_id, user_id)
);

-- New approvals and tokens cannot survive suspension, including when the
-- initiating request is interrupted before it can return its response.
CREATE TRIGGER nathan_agent_cutoff AFTER UPDATE OF suspended_at ON nathan_agents
WHEN NEW.state IN ('suspended','denied') AND NEW.suspended_by IS NOT NULL
BEGIN
  DELETE FROM nathan_agent_tokens WHERE agent_id=NEW.id;
  DELETE FROM nathan_agent_approvals WHERE agent_id=NEW.id;
  UPDATE nathan_agent_plans SET state='voided',decided_at=unixepoch(),decided_by=NEW.suspended_by
    WHERE agent_id=NEW.id AND state='pending';
  INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
    VALUES (lower(hex(randomblob(16))),NEW.suspended_by,'agent_suspend',NEW.id,'succeeded');
END;
