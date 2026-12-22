-- The pending reference is cleared on receipt. Keep the issuing enrollment's
-- exact reference and namespace until the next activation. Older enrollments
-- without this binding cannot claim a standing grant.
ALTER TABLE nathan_agents ADD COLUMN grant_ref TEXT;
ALTER TABLE nathan_agents ADD COLUMN grant_tenant TEXT;
ALTER TABLE nathan_agents ADD COLUMN grant_issuer TEXT;
