-- App-wide roles and workspace roles use different grant tables.
ALTER TABLE nathan_rbac_roles ADD COLUMN scope TEXT NOT NULL DEFAULT 'app' CHECK(scope IN ('app','tenant'));

CREATE TABLE nathan_app_claim_profiles (
  app_id TEXT PRIMARY KEY NOT NULL REFERENCES nathan_applications(id) ON DELETE CASCADE,
  claim_name TEXT NOT NULL,
  tenants_field TEXT NOT NULL,
  admin_role TEXT NOT NULL,
  tenant_role_order TEXT NOT NULL CHECK(json_valid(tenant_role_order)),
  tenant_creation TEXT NOT NULL DEFAULT 'admins' CHECK(tenant_creation IN ('admins','any_user')),
  account_invitations INTEGER NOT NULL DEFAULT 0 CHECK(account_invitations IN (0,1))
);

CREATE TABLE nathan_client_apps (
  client_id TEXT PRIMARY KEY NOT NULL REFERENCES "oauthClient"("clientId") ON DELETE CASCADE,
  app_id TEXT NOT NULL REFERENCES nathan_app_claim_profiles(app_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('oidc','machine')),
  bound_by TEXT NOT NULL
);
CREATE INDEX nathan_client_apps_app ON nathan_client_apps(app_id);

CREATE TABLE nathan_app_tenants (
  app_id TEXT NOT NULL REFERENCES nathan_app_claim_profiles(app_id) ON DELETE CASCADE,
  key TEXT NOT NULL CHECK(length(key) BETWEEN 1 AND 48 AND key GLOB '[a-z0-9]*' AND key NOT GLOB '*[^a-z0-9-]*'),
  name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 100),
  disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
  created_by TEXT NOT NULL,
  PRIMARY KEY(app_id,key)
);

CREATE TABLE nathan_rbac_tenant_grants (
  app_id TEXT NOT NULL,
  tenant_key TEXT NOT NULL,
  role_key TEXT NOT NULL,
  principal_type TEXT NOT NULL CHECK(principal_type IN ('user','group')),
  principal_id TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('app','studio')),
  created_by TEXT NOT NULL,
  PRIMARY KEY(app_id,tenant_key,principal_type,principal_id,source,role_key),
  FOREIGN KEY(app_id,tenant_key) REFERENCES nathan_app_tenants(app_id,key) ON DELETE CASCADE,
  FOREIGN KEY(app_id,role_key) REFERENCES nathan_rbac_roles(app_id,key) ON DELETE CASCADE,
  CHECK(source='studio' OR principal_type='user')
);
CREATE UNIQUE INDEX nathan_tenant_app_grant ON nathan_rbac_tenant_grants(app_id,tenant_key,principal_id) WHERE source='app';
CREATE INDEX nathan_tenant_grants_principal ON nathan_rbac_tenant_grants(principal_type,principal_id,app_id);

ALTER TABLE nathan_invitations ADD COLUMN tenant_managed INTEGER NOT NULL DEFAULT 0 CHECK(tenant_managed IN (0,1));

CREATE TABLE nathan_app_tenant_invitations (
  app_id TEXT NOT NULL,
  tenant_key TEXT NOT NULL,
  email TEXT NOT NULL CHECK(email=lower(trim(email)) AND length(email) BETWEEN 3 AND 254),
  role_key TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  admission_id TEXT REFERENCES nathan_invitations(id) ON DELETE SET NULL,
  created_by TEXT NOT NULL,
  PRIMARY KEY(app_id,tenant_key,email),
  FOREIGN KEY(app_id,tenant_key) REFERENCES nathan_app_tenants(app_id,key) ON DELETE CASCADE,
  FOREIGN KEY(app_id,role_key) REFERENCES nathan_rbac_roles(app_id,key) ON DELETE CASCADE
);
CREATE INDEX nathan_tenant_invitations_email ON nathan_app_tenant_invitations(email,app_id);

CREATE VIEW nathan_effective_tenant_grants AS
  SELECT g.app_id,g.tenant_key,g.role_key,g.source,g.principal_type,g.principal_id,g.principal_id AS user_id
  FROM nathan_rbac_tenant_grants g JOIN nathan_app_tenants t ON t.app_id=g.app_id AND t.key=g.tenant_key
  WHERE g.principal_type='user' AND t.disabled=0
  UNION ALL
  SELECT g.app_id,g.tenant_key,g.role_key,g.source,g.principal_type,g.principal_id,m.user_id
  FROM nathan_rbac_tenant_grants g JOIN nathan_app_tenants t ON t.app_id=g.app_id AND t.key=g.tenant_key
  JOIN nathan_group_members m ON m.group_id=g.principal_id
  WHERE g.principal_type='group' AND t.disabled=0;

CREATE TRIGGER nathan_app_grant_scope_insert BEFORE INSERT ON nathan_rbac_grants
WHEN EXISTS (SELECT 1 FROM nathan_rbac_roles WHERE app_id=NEW.app_id AND key=NEW.role_key AND scope<>'app')
BEGIN SELECT RAISE(ABORT,'app role required'); END;
CREATE TRIGGER nathan_app_grant_scope_update BEFORE UPDATE OF app_id,role_key ON nathan_rbac_grants
WHEN EXISTS (SELECT 1 FROM nathan_rbac_roles WHERE app_id=NEW.app_id AND key=NEW.role_key AND scope<>'app')
BEGIN SELECT RAISE(ABORT,'app role required'); END;
CREATE TRIGGER nathan_tenant_role_scope BEFORE UPDATE OF scope ON nathan_rbac_roles
WHEN OLD.scope<>NEW.scope AND (
  EXISTS (SELECT 1 FROM nathan_rbac_grants WHERE app_id=OLD.app_id AND role_key=OLD.key)
  OR EXISTS (SELECT 1 FROM nathan_rbac_tenant_grants WHERE app_id=OLD.app_id AND role_key=OLD.key)
  OR EXISTS (SELECT 1 FROM nathan_app_tenant_invitations WHERE app_id=OLD.app_id AND role_key=OLD.key))
BEGIN SELECT RAISE(ABORT,'role scope in use'); END;
CREATE TRIGGER nathan_tenant_grant_scope_insert BEFORE INSERT ON nathan_rbac_tenant_grants
WHEN NOT EXISTS (SELECT 1 FROM nathan_rbac_roles WHERE app_id=NEW.app_id AND key=NEW.role_key AND scope='tenant')
BEGIN SELECT RAISE(ABORT,'tenant role required'); END;
CREATE TRIGGER nathan_tenant_grant_scope_update BEFORE UPDATE OF app_id,role_key ON nathan_rbac_tenant_grants
WHEN NOT EXISTS (SELECT 1 FROM nathan_rbac_roles WHERE app_id=NEW.app_id AND key=NEW.role_key AND scope='tenant')
BEGIN SELECT RAISE(ABORT,'tenant role required'); END;

CREATE TRIGGER nathan_tenant_remove_user BEFORE DELETE ON "user"
BEGIN
  INSERT INTO nathan_rbac_changes(kind,app_id,principal_type,principal_id,detail,actor)
  SELECT 'tenant_grant.revoked',app_id,'user',OLD.id,json_object('key',tenant_key,'role',role_key,'cause','user.deleted'),'system:user-state'
    FROM nathan_rbac_tenant_grants WHERE principal_type='user' AND principal_id=OLD.id;
  DELETE FROM nathan_rbac_tenant_grants WHERE principal_type='user' AND principal_id=OLD.id;
END;
CREATE TRIGGER nathan_tenant_remove_group BEFORE DELETE ON nathan_groups
BEGIN
  INSERT INTO nathan_rbac_changes(kind,app_id,principal_type,principal_id,detail,actor)
  SELECT 'tenant_grant.revoked',app_id,'group',OLD.id,json_object('key',tenant_key,'role',role_key,'cause','group.deleted'),'system:group-state'
    FROM nathan_rbac_tenant_grants WHERE principal_type='group' AND principal_id=OLD.id;
  DELETE FROM nathan_rbac_tenant_grants WHERE principal_type='group' AND principal_id=OLD.id;
END;

-- An app-issued account admission must stop when its last active workspace invitation goes away.
CREATE VIEW nathan_live_tenant_admissions AS
SELECT DISTINCT i.admission_id AS id
FROM nathan_app_tenant_invitations i
JOIN nathan_app_tenants t ON t.app_id=i.app_id AND t.key=i.tenant_key AND t.disabled=0
JOIN nathan_applications a ON a.id=i.app_id AND a.enabled=1
JOIN nathan_app_claim_profiles p ON p.app_id=i.app_id AND p.account_invitations=1
WHERE i.admission_id IS NOT NULL AND i.expires_at>unixepoch();

CREATE TRIGGER nathan_revoke_orphan_tenant_admission AFTER DELETE ON nathan_app_tenant_invitations
WHEN OLD.admission_id IS NOT NULL
BEGIN
  UPDATE nathan_invitations SET revoked_at=unixepoch(),revoked_by='system:tenant-invitation'
  WHERE id=OLD.admission_id AND uses=0 AND revoked_at IS NULL AND tenant_managed=1
    AND NOT EXISTS (SELECT 1 FROM nathan_live_tenant_admissions live WHERE live.id=OLD.admission_id);
END;
CREATE TRIGGER nathan_revoke_disabled_tenant_invitations AFTER UPDATE OF disabled ON nathan_app_tenants
WHEN OLD.disabled=0 AND NEW.disabled=1
BEGIN
  DELETE FROM nathan_app_tenant_invitations WHERE app_id=NEW.app_id AND tenant_key=NEW.key;
END;
CREATE TRIGGER nathan_revoke_disabled_app_invitations AFTER UPDATE OF enabled ON nathan_applications
WHEN OLD.enabled=1 AND NEW.enabled=0
BEGIN
  DELETE FROM nathan_app_tenant_invitations WHERE app_id=NEW.id;
END;
CREATE TRIGGER nathan_revoke_disabled_admission_policy AFTER UPDATE OF account_invitations ON nathan_app_claim_profiles
WHEN OLD.account_invitations=1 AND NEW.account_invitations=0
BEGIN
  UPDATE nathan_invitations SET revoked_at=unixepoch(),revoked_by='system:tenant-invitation'
  WHERE tenant_managed=1 AND uses=0 AND revoked_at IS NULL
    AND id IN (SELECT admission_id FROM nathan_app_tenant_invitations WHERE app_id=NEW.app_id)
    AND id NOT IN (SELECT id FROM nathan_live_tenant_admissions);
END;

CREATE TRIGGER nathan_limit_app_tenants BEFORE INSERT ON nathan_app_tenants
WHEN NOT EXISTS (SELECT 1 FROM nathan_app_tenants WHERE app_id=NEW.app_id AND key=NEW.key)
AND (SELECT count(*) FROM nathan_app_tenants WHERE app_id=NEW.app_id)>=1000
BEGIN SELECT RAISE(ABORT,'too many tenants'); END;

CREATE TABLE nathan_app_api_limits (
  client_id TEXT PRIMARY KEY NOT NULL REFERENCES "oauthClient"("clientId") ON DELETE CASCADE,
  minute INTEGER NOT NULL,
  reads INTEGER NOT NULL,
  writes INTEGER NOT NULL
);

-- Fence privileged writes against concurrent changes to the authority they read. The
-- handler reads this revision before authorization and checks it inside the mutation batch.
CREATE TABLE nathan_app_authz_revision (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL);
INSERT INTO nathan_app_authz_revision VALUES (1,0);
CREATE TABLE nathan_app_authz_guard (valid INTEGER NOT NULL CONSTRAINT app_authority_changed CHECK(valid=1));

CREATE TRIGGER nathan_app_revision_app_update AFTER UPDATE ON nathan_applications
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_app_delete AFTER DELETE ON nathan_applications
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_profile_insert AFTER INSERT ON nathan_app_claim_profiles
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_profile_update AFTER UPDATE ON nathan_app_claim_profiles
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_profile_delete AFTER DELETE ON nathan_app_claim_profiles
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_binding_insert AFTER INSERT ON nathan_client_apps
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_binding_update AFTER UPDATE ON nathan_client_apps
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_binding_delete AFTER DELETE ON nathan_client_apps
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_client_update AFTER UPDATE ON "oauthClient"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_client_delete AFTER DELETE ON "oauthClient"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_user_insert AFTER INSERT ON "user"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_user_update AFTER UPDATE OF "banned","email","emailVerified","role" ON "user"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_user_delete AFTER DELETE ON "user"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_assurance_insert AFTER INSERT ON nathan_admin_assurance
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_assurance_update AFTER UPDATE ON nathan_admin_assurance
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_assurance_delete AFTER DELETE ON nathan_admin_assurance
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_session_update AFTER UPDATE OF "userId","expiresAt" ON "session"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_session_delete AFTER DELETE ON "session"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_provision_insert AFTER INSERT ON nathan_app_provisions
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_provision_update AFTER UPDATE ON nathan_app_provisions
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_provision_delete AFTER DELETE ON nathan_app_provisions
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_roles_insert AFTER INSERT ON nathan_rbac_roles
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_roles_update AFTER UPDATE ON nathan_rbac_roles
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_roles_delete AFTER DELETE ON nathan_rbac_roles
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_grants_insert AFTER INSERT ON nathan_rbac_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_grants_update AFTER UPDATE ON nathan_rbac_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_grants_delete AFTER DELETE ON nathan_rbac_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_groups_insert AFTER INSERT ON nathan_group_members
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_groups_update AFTER UPDATE ON nathan_group_members
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_groups_delete AFTER DELETE ON nathan_group_members
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_tenant_insert AFTER INSERT ON nathan_app_tenants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_tenant_update AFTER UPDATE ON nathan_app_tenants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_tenant_delete AFTER DELETE ON nathan_app_tenants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_tenant_grant_insert AFTER INSERT ON nathan_rbac_tenant_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_tenant_grant_update AFTER UPDATE ON nathan_rbac_tenant_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_tenant_grant_delete AFTER DELETE ON nathan_rbac_tenant_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_invitation_insert AFTER INSERT ON nathan_app_tenant_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_invitation_update AFTER UPDATE ON nathan_app_tenant_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_invitation_delete AFTER DELETE ON nathan_app_tenant_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admission_insert AFTER INSERT ON nathan_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admission_update AFTER UPDATE ON nathan_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admission_delete AFTER DELETE ON nathan_invitations
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admission_mode_insert AFTER INSERT ON nathan_admission_settings
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admission_mode_update AFTER UPDATE ON nathan_admission_settings
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admission_mode_delete AFTER DELETE ON nathan_admission_settings
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_role_permission_insert AFTER INSERT ON nathan_rbac_role_permissions
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_role_permission_update AFTER UPDATE ON nathan_rbac_role_permissions
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_role_permission_delete AFTER DELETE ON nathan_rbac_role_permissions
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admin_grant_insert AFTER INSERT ON nathan_admin_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admin_grant_update AFTER UPDATE ON nathan_admin_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_admin_grant_delete AFTER DELETE ON nathan_admin_grants
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_bootstrap_insert AFTER INSERT ON nathan_bootstrap_status
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_bootstrap_update AFTER UPDATE ON nathan_bootstrap_status
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_bootstrap_delete AFTER DELETE ON nathan_bootstrap_status
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_scim_user_insert AFTER INSERT ON nathan_scim_users
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_scim_user_update AFTER UPDATE ON nathan_scim_users
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_scim_user_delete AFTER DELETE ON nathan_scim_users
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;
