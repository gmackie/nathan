-- The decision row is the durable audit record for emergency browser use.
-- A follow-up review can neither add a vote nor change the original decision.
ALTER TABLE nathan_agent_decisions ADD COLUMN emergency_reason TEXT
  CHECK (emergency_reason IS NULL OR (channel='browser' AND decision='approve'
    AND length(trim(emergency_reason)) BETWEEN 1 AND 300));
ALTER TABLE nathan_agent_decisions ADD COLUMN emergency_reviewer TEXT
  CHECK (emergency_reviewer IS NULL OR (emergency_reason IS NOT NULL AND emergency_reviewer<>user_id));
ALTER TABLE nathan_agent_decisions ADD COLUMN emergency_reviewed_at INTEGER;
ALTER TABLE nathan_agent_decisions ADD COLUMN emergency_review_evidence TEXT
  CHECK ((emergency_reviewer IS NULL AND emergency_reviewed_at IS NULL AND emergency_review_evidence IS NULL)
    OR (emergency_reviewer IS NOT NULL AND emergency_reviewed_at IS NOT NULL AND emergency_review_evidence IS NOT NULL
      AND json_valid(emergency_review_evidence)));
CREATE INDEX nathan_agent_pending_reviews ON nathan_agent_decisions(decided_at)
  WHERE emergency_reason IS NOT NULL AND emergency_reviewer IS NULL;
