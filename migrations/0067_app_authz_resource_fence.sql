-- The /apps/v1 handler authenticates a machine client through its link to the app's
-- /entitlements resource ("oauthClientResource") and that resource's "disabled" flag
-- ("oauthResource"). Bump the authz revision when either changes, so a write that raced an
-- unlink or a disable fails its fence (409 state_changed) instead of committing.
CREATE TRIGGER nathan_app_revision_resource_update AFTER UPDATE ON "oauthResource"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_resource_delete AFTER DELETE ON "oauthResource"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_client_resource_insert AFTER INSERT ON "oauthClientResource"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_client_resource_update AFTER UPDATE ON "oauthClientResource"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;

CREATE TRIGGER nathan_app_revision_client_resource_delete AFTER DELETE ON "oauthClientResource"
BEGIN UPDATE nathan_app_authz_revision SET revision=revision+1 WHERE id=1; END;
