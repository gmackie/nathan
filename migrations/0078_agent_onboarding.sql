-- A deferred approval belongs to one newly created sign-in client. Its
-- activation is an atomic plan write. Existing client approvals cannot be
-- used to bypass the independent delivery and deployment checks.
ALTER TABLE nathan_agent_plans ADD COLUMN submission_digest TEXT;
ALTER TABLE nathan_agent_plans ADD COLUMN registration_digest TEXT;
ALTER TABLE nathan_agent_plans ADD COLUMN activation_claim TEXT;
ALTER TABLE nathan_agent_plans ADD COLUMN observation_pending INTEGER NOT NULL DEFAULT 0 CHECK(observation_pending IN (0,1));
ALTER TABLE nathan_agent_decisions ADD COLUMN credential_key TEXT;
CREATE TABLE nathan_agent_onboarding (
  plan_id TEXT PRIMARY KEY REFERENCES nathan_agent_plans(id),
  client_id TEXT UNIQUE NOT NULL,
  app_id TEXT NOT NULL,
  revision TEXT NOT NULL,
  picked_up_at INTEGER,
  release_authorization TEXT UNIQUE,
  handoff_id TEXT UNIQUE NOT NULL,
  delivery_id TEXT UNIQUE,
  deployment_id TEXT,
  readiness_digest TEXT
);

CREATE TRIGGER nathan_onboarding_activation BEFORE UPDATE OF disabled ON oauthClient
WHEN OLD.disabled=1 AND NEW.disabled IS NOT 1 AND EXISTS (
  SELECT 1 FROM nathan_agent_onboarding o JOIN nathan_agent_plans p ON p.id=o.plan_id
  WHERE o.client_id=OLD.clientId AND o.readiness_digest IS NULL
)
BEGIN
  SELECT RAISE(ABORT, 'Pending onboarding requires verified delivery and deployment');
END;

-- Neither another plan nor a session write may race a pending release.
CREATE TRIGGER nathan_onboarding_application BEFORE UPDATE OF enabled ON nathan_applications
WHEN OLD.enabled=0 AND NEW.enabled=1 AND EXISTS (
  SELECT 1 FROM nathan_agent_onboarding o JOIN nathan_agent_plans p ON p.id=o.plan_id
  WHERE o.app_id=OLD.id AND o.readiness_digest IS NULL AND p.state='running' AND p.expires_at>unixepoch()
)
BEGIN
  SELECT RAISE(ABORT, 'Pending onboarding requires verified delivery and deployment');
END;

CREATE TRIGGER nathan_onboarding_cutoff AFTER UPDATE OF state ON nathan_agents
WHEN NEW.state<>'active'
BEGIN
  UPDATE nathan_agent_plans SET state='voided'
  WHERE agent_id=NEW.id AND state='running' AND submission_digest IS NOT NULL;
END;

-- Reserve the original request before OpenApproval can accept "ensure".
-- Keep the key after expiry so it cannot mint a fresh approval window.
-- No browser token, approval link or credentials are stored here.
CREATE TABLE nathan_agent_submissions (
  plan_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES nathan_agents(id) ON DELETE CASCADE,
  submission_digest TEXT NOT NULL CHECK(length(submission_digest)=64),
  plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64),
  subject_digest TEXT CHECK(length(subject_digest)=64),
  expires_at INTEGER NOT NULL
);
CREATE INDEX nathan_agent_submissions_live ON nathan_agent_submissions(agent_id,expires_at);
