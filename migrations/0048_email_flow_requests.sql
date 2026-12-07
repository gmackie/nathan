-- The address and signed authorization of each accepted hosted email request, keyed by the
-- browser-bound flow id, written before the neutral 202. Until the request's waitUntil publishes
-- the flow, verify reads it only to check whether a submitted App Review code matches a live
-- review login (a holder of a matching code may wait for publication; nobody else waits).
CREATE TABLE nathan_email_flow_requests (
  id TEXT PRIMARY KEY NOT NULL,
  email TEXT NOT NULL,
  oauth_query TEXT,
  expires_at INTEGER NOT NULL
);
CREATE INDEX nathan_email_flow_requests_expiry ON nathan_email_flow_requests(expires_at);
