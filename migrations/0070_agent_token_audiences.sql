-- A restored agent has the same stable identity but a new authorization lifetime.
ALTER TABLE nathan_agents ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nathan_agent_plans ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nathan_agent_tokens ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nathan_agent_tokens ADD COLUMN resource TEXT;
ALTER TABLE nathan_agent_tokens ADD COLUMN owner_user_id TEXT;

-- Older five-minute tokens with no resource or owner fail the exact-match read.
CREATE TRIGGER nathan_agent_activation_generation
AFTER UPDATE OF state ON nathan_agents
WHEN NEW.state = 'active' AND OLD.state <> 'active'
BEGIN
  UPDATE nathan_agents SET generation = OLD.generation + 1 WHERE id = NEW.id;
END;
