-- The request is part of the signed enrollment. A fresh request replaces the
-- approval link. The decision keeps the same bytes after the link is consumed.
ALTER TABLE nathan_agent_approvals ADD COLUMN initial_grant TEXT
  CHECK(initial_grant IS NULL OR (kind='enroll' AND json_valid(initial_grant)
    AND length(initial_grant)<=4096 AND json_type(initial_grant)='object'));
ALTER TABLE nathan_agent_decisions ADD COLUMN initial_grant TEXT
  CHECK(initial_grant IS NULL OR (plan_id IS NULL AND json_valid(initial_grant)
    AND length(initial_grant)<=4096 AND json_type(initial_grant)='object'));

CREATE TRIGGER nathan_agent_initial_grant_approval BEFORE UPDATE OF initial_grant ON nathan_agent_approvals
WHEN OLD.initial_grant IS NOT NEW.initial_grant
BEGIN
  SELECT RAISE(ABORT,'The signed enrollment grant request is immutable');
END;
CREATE TRIGGER nathan_agent_initial_grant_decision BEFORE UPDATE OF initial_grant ON nathan_agent_decisions
WHEN OLD.initial_grant IS NOT NEW.initial_grant
BEGIN
  SELECT RAISE(ABORT,'The decided enrollment grant request is immutable');
END;

-- Fence token issuance while Steward validates a requested initial grant.
ALTER TABLE nathan_agents ADD COLUMN pending_grant_ref TEXT;
