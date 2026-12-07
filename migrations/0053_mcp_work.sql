-- Optional MCP observation work. These rows authorize neither approval nor native execution.
-- Times are integer epoch milliseconds; task expiry is enforced on every read.
CREATE TABLE nathan_mcp_tasks (
  id TEXT PRIMARY KEY NOT NULL,
  actor TEXT NOT NULL,
  client_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  action_digest TEXT NOT NULL CHECK(length(action_digest)=64),
  status TEXT NOT NULL CHECK(status IN ('working','completed','failed','cancelled')),
  revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
  approval_state TEXT,
  approval_revision INTEGER,
  status_message TEXT NOT NULL CHECK(length(status_message)<=500),
  review_url TEXT NOT NULL CHECK(length(review_url)<=2048),
  observation_json TEXT NOT NULL CHECK(json_valid(observation_json) AND length(observation_json)<=16384),
  result_json TEXT CHECK(result_json IS NULL OR (json_valid(result_json) AND length(result_json)<=16384)),
  error_json TEXT CHECK(error_json IS NULL OR (json_valid(error_json) AND length(error_json)<=16384)),
  CHECK((status='completed' AND result_json IS NOT NULL) OR (status<>'completed' AND result_json IS NULL)),
  CHECK((status='failed' AND error_json IS NOT NULL) OR (status<>'failed' AND error_json IS NULL))
);
CREATE INDEX nathan_mcp_tasks_owner ON nathan_mcp_tasks(actor,client_id,created_at DESC,id);
CREATE INDEX nathan_mcp_tasks_expiry ON nathan_mcp_tasks(expires_at);
CREATE UNIQUE INDEX nathan_mcp_tasks_active_watch ON nathan_mcp_tasks(actor,client_id,group_id,request_id,action_digest) WHERE status='working';

-- A transactionally appended transition feed, independent of task expiry. Never a source of authority.
CREATE TABLE nathan_mcp_task_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  client_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  status TEXT NOT NULL,
  approval_state TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX nathan_mcp_task_events_owner ON nathan_mcp_task_events(actor,client_id,seq);
CREATE INDEX nathan_mcp_task_events_expiry ON nathan_mcp_task_events(created_at);
-- Scope existing directory-feed polls without scanning unrelated principals' history.
CREATE INDEX nathan_mcp_directory_event_principal ON nathan_rbac_changes(principal_type,principal_id,seq);
CREATE TABLE nathan_mcp_event_retention (
  id INTEGER PRIMARY KEY CHECK(id=1),
  pruned_through INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nathan_mcp_event_retention(id,pruned_through) VALUES (1,0);

-- The cursor key is generated once by the Worker and never returned. A cursor is not a credential:
-- each poll still requires current authentication and the same person/client/normalized arguments.
CREATE TABLE nathan_mcp_work_keys (
  id TEXT PRIMARY KEY CHECK(id='event-cursor-v1'),
  secret TEXT NOT NULL CHECK(length(secret)=64)
);

CREATE TRIGGER nathan_mcp_task_created AFTER INSERT ON nathan_mcp_tasks
BEGIN
  INSERT INTO nathan_mcp_task_events(actor,client_id,task_id,group_id,request_id,revision,status,approval_state,created_at)
  VALUES (NEW.actor,NEW.client_id,NEW.id,NEW.group_id,NEW.request_id,NEW.revision,NEW.status,NEW.approval_state,NEW.updated_at);
END;
CREATE TRIGGER nathan_mcp_task_changed AFTER UPDATE OF revision ON nathan_mcp_tasks
WHEN NEW.revision>OLD.revision
BEGIN
  INSERT INTO nathan_mcp_task_events(actor,client_id,task_id,group_id,request_id,revision,status,approval_state,created_at)
  VALUES (NEW.actor,NEW.client_id,NEW.id,NEW.group_id,NEW.request_id,NEW.revision,NEW.status,NEW.approval_state,NEW.updated_at);
END;
