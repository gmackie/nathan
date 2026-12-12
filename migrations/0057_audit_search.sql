-- Plan Phase 4 (People, sessions and audit): indexes for the audit-log search, its facets and the
-- "activity for this record" read (src/auth/audit-log.ts). Each pairs an exact filter with the
-- time, so a filtered page is one index range read backwards (newest first); SQLite appends the
-- rowid to every index, which is the cursor's tie-breaker. The target index also serves the prefix ranges a
-- record's activity uses (`<id>`, `<id>:...`, `<id> ...`). No table or trigger changes.
CREATE INDEX IF NOT EXISTS nathan_security_audit_actor_idx ON nathan_security_audit(actor, created_at);
CREATE INDEX IF NOT EXISTS nathan_security_audit_action_idx ON nathan_security_audit(action, created_at);
CREATE INDEX IF NOT EXISTS nathan_security_audit_target_idx ON nathan_security_audit(target, created_at);
CREATE INDEX IF NOT EXISTS nathan_security_audit_outcome_idx ON nathan_security_audit(outcome, created_at);
