-- The account operator reserves an email before the first sign-in. Repeating an
-- existing reservation leaves both the owner and the original audit row intact.
CREATE TRIGGER nathan_cli_owner_initialized AFTER INSERT ON nathan_bootstrap_status
WHEN NEW.state = 'pending' AND substr(NEW.cloudflare_user_id, 1, 4) = 'cli:'
BEGIN
  INSERT INTO nathan_security_audit(id, actor, action, target, outcome)
  VALUES (lower(hex(randomblob(16))), NEW.cloudflare_user_id, 'admin_bootstrap_init', 'primary', 'succeeded');
END;
