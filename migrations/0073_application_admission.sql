-- No policy row preserves the installation's existing admission and RBAC behavior.
CREATE TABLE nathan_app_admission (
  app_id TEXT PRIMARY KEY REFERENCES nathan_applications(id) ON DELETE CASCADE,
  mode TEXT NOT NULL CHECK(mode IN ('open','invite','approved-domains')),
  domains TEXT NOT NULL CHECK(json_valid(domains) AND json_type(domains)='array'
    AND (mode='approved-domains')=(json_array_length(domains)>0)),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE nathan_app_invitations (
  id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL REFERENCES nathan_app_admission(app_id) ON DELETE CASCADE,
  email TEXT NOT NULL CHECK(email=lower(trim(email))),
  created_by TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  user_id TEXT REFERENCES "user"(id) ON DELETE CASCADE,
  revoked_at INTEGER
);
CREATE UNIQUE INDEX nathan_app_invitation_live ON nathan_app_invitations(app_id,email) WHERE revoked_at IS NULL;

-- Claim once, only after both factors exist. An accepted membership outlives the
-- initial invitation window but always requires the same account, address and factors.
CREATE VIEW nathan_app_candidates AS
SELECT u.id,lower(u.email) AS email FROM "user" u WHERE u.emailVerified=1
  AND EXISTS(SELECT 1 FROM passkey k WHERE k.userId=u.id)
  AND NOT EXISTS(SELECT 1 FROM "user" other WHERE other.email=u.email COLLATE NOCASE AND other.id<>u.id);
CREATE TRIGGER nathan_app_accept_on_passkey AFTER INSERT ON passkey
BEGIN
  UPDATE nathan_app_invitations SET user_id=NEW.userId WHERE user_id IS NULL AND revoked_at IS NULL
    AND expires_at>unixepoch() AND email=(SELECT email FROM nathan_app_candidates WHERE id=NEW.userId);
END;
CREATE TRIGGER nathan_app_accept_on_verification AFTER UPDATE OF email,emailVerified ON "user"
BEGIN
  UPDATE nathan_app_invitations SET user_id=NEW.id WHERE user_id IS NULL AND revoked_at IS NULL
    AND expires_at>unixepoch() AND email=(SELECT email FROM nathan_app_candidates WHERE id=NEW.id);
END;

CREATE VIEW nathan_app_admitted AS
SELECT a.app_id, c.id AS user_id FROM nathan_app_admission a JOIN nathan_app_candidates c
  ON a.mode='open'
    OR (a.mode='approved-domains' AND substr(c.email,instr(c.email,'@')+1) IN (SELECT value FROM json_each(a.domains)))
    OR (a.mode='invite' AND EXISTS(SELECT 1 FROM nathan_app_invitations i WHERE i.app_id=a.app_id AND i.email=c.email
        AND i.user_id=c.id AND i.revoked_at IS NULL));

-- Tenant writes authorize against nathan_app_admitted before the mutation batch.
-- Invalidate that decision on policy, invitation or passkey ownership changes.
-- Updating only a passkey counter does not change membership.
CREATE TRIGGER nathan_app_revision_app_admission_insert AFTER INSERT ON nathan_app_admission
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_app_admission_update AFTER UPDATE ON nathan_app_admission
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_app_admission_delete AFTER DELETE ON nathan_app_admission
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_app_invitation_insert AFTER INSERT ON nathan_app_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_app_invitation_update AFTER UPDATE ON nathan_app_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_app_invitation_delete AFTER DELETE ON nathan_app_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_passkey_insert AFTER INSERT ON passkey
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_passkey_update AFTER UPDATE OF "userId" ON passkey
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_passkey_delete AFTER DELETE ON passkey
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

ALTER TABLE nathan_rbac_roles ADD COLUMN privileged INTEGER NOT NULL DEFAULT 0 CHECK(privileged IN (0,1));

-- A profile can confer administrator powers independently of the optional
-- privileged flag. Use the effective policy for grants and owner delegation.
CREATE VIEW nathan_agent_role_policy AS
SELECT r.app_id,r.key,r.scope,(r.privileged=1 OR r.key='platform_admin' OR EXISTS (
  SELECT 1 FROM nathan_app_claim_profiles p WHERE p.app_id=r.app_id AND p.admin_role=r.key
)) AS requires_quorum FROM nathan_rbac_roles r;

CREATE TABLE nathan_provision_requests (
  token_digest TEXT PRIMARY KEY,
  nonce TEXT UNIQUE NOT NULL,
  app_id TEXT NOT NULL REFERENCES nathan_applications(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  external_id_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  roles TEXT NOT NULL CHECK(json_valid(roles) AND json_type(roles)='array'),
  request_digest TEXT NOT NULL,
  quorum INTEGER NOT NULL CHECK(quorum IN (1,2)),
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','approved','denied')),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  expires_at INTEGER NOT NULL,
  UNIQUE(app_id,user_id,revision)
);
CREATE INDEX nathan_provision_expiry ON nathan_provision_requests(expires_at);
CREATE TABLE nathan_provision_votes (
  token_digest TEXT REFERENCES nathan_provision_requests(token_digest) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  key_digest TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  decision TEXT NOT NULL CHECK(decision IN ('approve','deny')),
  verified_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY(token_digest,user_id)
);

-- Both the recorded approval and source-owned grants roll back if a concurrent
-- writer or a trigger prevents the exact revision from being applied.
CREATE TRIGGER nathan_apply_provision_decision AFTER UPDATE OF state ON nathan_provision_requests
WHEN OLD.state='pending' AND NEW.state='approved'
BEGIN
  UPDATE nathan_app_provisions SET grant_revision=NEW.revision,desired_roles=NEW.roles
    WHERE app_id=NEW.app_id AND user_id=NEW.user_id AND external_id_hash=NEW.external_id_hash
      AND erased_revision IS NULL AND grant_revision<NEW.revision AND NEW.expires_at>unixepoch()
      AND (SELECT count(*) FROM nathan_provision_votes WHERE token_digest=NEW.token_digest AND decision='approve')>=NEW.quorum;
  SELECT RAISE(ABORT,'provision revision changed') WHERE changes()<>1;
END;
