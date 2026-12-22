-- Llavero holds the only encrypted envelope. A receipt only locates it.
CREATE TABLE nathan_agent_handoffs (
  handoff_id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL UNIQUE REFERENCES "oauthClient"("clientId") ON DELETE CASCADE,
  plan_id TEXT NOT NULL REFERENCES nathan_agent_plans(id) ON DELETE CASCADE,
  step_index INTEGER NOT NULL,
  digest TEXT NOT NULL,
  agent_id TEXT NOT NULL REFERENCES nathan_agents(id) ON DELETE CASCADE,
  generation INTEGER NOT NULL,
  owner_user_id TEXT NOT NULL,
  jkt TEXT NOT NULL,
  host TEXT NOT NULL,
  stable_generation INTEGER,
  issuer TEXT NOT NULL,
  tenant TEXT NOT NULL,
  receipt_id TEXT NOT NULL UNIQUE,
  key_thumbprint TEXT NOT NULL,
  envelope_digest TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  claimed_at INTEGER
);
CREATE INDEX nathan_agent_handoff_expiry ON nathan_agent_handoffs(expires_at);

-- A genuine activation may precede pickup. A replacement credential, new
-- redirect target or revocation permanently cancels any outstanding pickup.
CREATE TRIGGER nathan_agent_handoff_revoked AFTER UPDATE ON "oauthClient"
WHEN OLD."clientSecret" IS NOT NEW."clientSecret" OR OLD."userId" IS NOT NEW."userId"
  OR OLD."redirectUris" IS NOT NEW."redirectUris"
  OR (OLD.disabled IS NOT 1 AND NEW.disabled IS 1)
BEGIN
  DELETE FROM nathan_agent_handoffs WHERE client_id=OLD.clientId;
END;
