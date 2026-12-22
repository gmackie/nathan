-- Agent principals and plans approved on a phone (docs/agents.md, plan 2026-12-20, phase 1).
--
-- An agent is its own principal with a device-bound P-256 key. It enrolls itself (pending, grants
-- nothing), and becomes active only when an allowlisted administrator approves the enrollment with a
-- fresh passkey; that administrator becomes its owner. An active agent can submit a plan: ordered
-- admin MCP write steps, each bound to a fingerprint of its target's state. An administrator approves
-- the plan with a fresh passkey, and Nathan runs it right then in that administrator's verified
-- session, rechecking each step's fingerprint and stopping on the first mismatch. Agents never hold
-- write authority and can never approve.
--
-- Approval tokens are stored as SHA-256 only. Each vote uses a fresh assertion recorded
-- in nathan_agent_decisions (0069), separate from session step-up.

CREATE TABLE nathan_agents (
  id TEXT PRIMARY KEY CHECK (id GLOB 'agt_*' AND length(id) BETWEEN 20 AND 64),
  -- NULL while pending: the administrator who approves the enrollment becomes the owner.
  owner_user_id TEXT REFERENCES "user"("id") ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  host TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 120),
  -- RFC 7638 thumbprint of public_jwk; one agent per key.
  jkt TEXT NOT NULL UNIQUE CHECK (length(jkt) = 43),
  public_jwk TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'suspended', 'denied')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  decided_at INTEGER,
  decided_by TEXT,
  suspended_at INTEGER,
  suspended_by TEXT,
  stable_issuer TEXT,
  stable_approval_ref TEXT CHECK(stable_approval_ref IS NULL OR length(stable_approval_ref)=64),
  CHECK (state = 'pending' OR state = 'denied' OR owner_user_id IS NOT NULL)
);
CREATE INDEX nathan_agents_owner ON nathan_agents(owner_user_id, state);

-- Opaque DPoP-bound access tokens (5 minutes), stored as SHA-256.
CREATE TABLE nathan_agent_tokens (
  token_digest TEXT PRIMARY KEY CHECK (length(token_digest) = 64),
  agent_id TEXT NOT NULL REFERENCES nathan_agents(id) ON DELETE CASCADE,
  jkt TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX nathan_agent_tokens_agent ON nathan_agent_tokens(agent_id);

-- Replay protection for enrollment proofs, client assertions and DPoP proofs.
CREATE TABLE nathan_agent_proof_jtis (
  jti TEXT PRIMARY KEY CHECK (length(jti) BETWEEN 16 AND 128),
  expires_at INTEGER NOT NULL
);

CREATE TABLE nathan_agent_plans (
  id TEXT PRIMARY KEY CHECK (id GLOB 'pln_*' AND length(id) BETWEEN 20 AND 64),
  agent_id TEXT NOT NULL REFERENCES nathan_agents(id) ON DELETE CASCADE,
  summary TEXT NOT NULL CHECK (length(summary) BETWEEN 1 AND 300),
  -- JSON: [{tool, arguments, target, fingerprint, tier, description}]
  steps TEXT NOT NULL,
  digest TEXT NOT NULL CHECK (length(digest) = 64),
  tier TEXT NOT NULL CHECK (tier IN ('low', 'high', 'critical')),
  state TEXT NOT NULL CHECK (state IN ('pending', 'denied', 'expired', 'voided', 'running', 'completed', 'stopped', 'failed')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  decided_by TEXT,
  -- JSON: [{index, outcome, result?|error?}]. Never holds a secret (tools return sealed handoffs only).
  result TEXT
);
CREATE INDEX nathan_agent_plans_agent ON nathan_agent_plans(agent_id, state);

-- One pending approval link per enrollment or plan.
CREATE TABLE nathan_agent_approvals (
  token_digest TEXT PRIMARY KEY CHECK (length(token_digest) = 64),
  kind TEXT NOT NULL CHECK (kind IN ('enroll', 'plan')),
  agent_id TEXT NOT NULL REFERENCES nathan_agents(id) ON DELETE CASCADE,
  plan_id TEXT REFERENCES nathan_agent_plans(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  stable_expected_generation INTEGER CHECK (stable_expected_generation IS NULL OR
    (kind='enroll' AND stable_expected_generation>0)),
  CHECK ((kind = 'plan') = (plan_id IS NOT NULL))
);
CREATE UNIQUE INDEX nathan_agent_approvals_enroll ON nathan_agent_approvals(agent_id) WHERE kind = 'enroll';
CREATE UNIQUE INDEX nathan_agent_approvals_plan ON nathan_agent_approvals(plan_id) WHERE kind = 'plan';
