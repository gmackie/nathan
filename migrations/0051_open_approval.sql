-- Narrow Open Approval bridge. Nathan retains execution and one-time receipt authority.
-- Follows 0050_admin_mcp_offline_access. Re-sequence on rebase if parallel migrations land first.

-- Membership and ownership can change without an evaluator pass. Fence those facts separately
-- from eval_seq, including direct writes and deprovision removals.
ALTER TABLE nathan_groups ADD COLUMN approval_seq INTEGER NOT NULL DEFAULT 0 CHECK(approval_seq >= 0);
CREATE TRIGGER nathan_group_approval_member_insert AFTER INSERT ON nathan_group_members
BEGIN UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=NEW.group_id; END;
CREATE TRIGGER nathan_group_approval_member_delete AFTER DELETE ON nathan_group_members
BEGIN UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=OLD.group_id; END;
CREATE TRIGGER nathan_group_approval_member_update AFTER UPDATE ON nathan_group_members
BEGIN
  UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=OLD.group_id;
  UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=NEW.group_id AND NEW.group_id<>OLD.group_id;
END;
CREATE TRIGGER nathan_group_approval_owner_insert AFTER INSERT ON nathan_group_owners
BEGIN UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=NEW.group_id; END;
CREATE TRIGGER nathan_group_approval_owner_delete AFTER DELETE ON nathan_group_owners
BEGIN UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=OLD.group_id; END;
CREATE TRIGGER nathan_group_approval_owner_update AFTER UPDATE ON nathan_group_owners
BEGIN
  UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=OLD.group_id;
  UPDATE nathan_groups SET approval_seq=approval_seq+1 WHERE id=NEW.group_id AND NEW.group_id<>OLD.group_id;
END;

-- A failed assertion aborts the entire D1 batch, even if its target group was concurrently deleted.
-- Successful operations delete their guard row in the same transaction.
CREATE TABLE nathan_group_operation_assertions (
  id TEXT PRIMARY KEY NOT NULL,
  valid INTEGER NOT NULL CHECK(valid=1)
);

CREATE TABLE nathan_open_approval_requests (
  request_id TEXT PRIMARY KEY NOT NULL,
  submission_id TEXT NOT NULL UNIQUE,
  group_id TEXT NOT NULL,
  action_digest TEXT NOT NULL CHECK(length(action_digest)=64),
  snapshot_json TEXT NOT NULL CHECK(json_valid(snapshot_json)),
  requester_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  remote_json TEXT CHECK(remote_json IS NULL OR json_valid(remote_json)),
  closed_at INTEGER,
  closed_reason TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX nathan_open_approval_requests_group ON nathan_open_approval_requests(group_id,created_at);
CREATE TABLE nathan_open_approval_groups (
  group_id TEXT PRIMARY KEY NOT NULL,
  request_id TEXT NOT NULL REFERENCES nathan_open_approval_requests(request_id),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE nathan_open_approval_receipts (
  permit_id TEXT PRIMARY KEY NOT NULL,
  request_id TEXT NOT NULL UNIQUE REFERENCES nathan_open_approval_requests(request_id),
  group_id TEXT NOT NULL,
  action_digest TEXT NOT NULL CHECK(length(action_digest)=64),
  approver_id TEXT NOT NULL,
  executor_id TEXT NOT NULL,
  result_json TEXT NOT NULL CHECK(json_valid(result_json)),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
