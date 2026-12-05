-- NATH-51 (security review S1): the database, not only the request gate, refuses a first factor while an
-- operator enrollment code (migration 0040) is outstanding. `child promote` and an administrator grant
-- delete the user's factors and issue the code in one D1 batch, but a passkey registration or TOTP
-- verification that passed the request gate (src/auth/bootstrap.ts firstFactorGate) just before that
-- batch would otherwise insert its factor just after it and survive the wipe.
--
-- While the user's code row is unredeemed (used_at IS NULL: outstanding, expired or voided), no passkey and
-- no authenticator app may be added to, moved to or verified for that user. Redeeming the code on /security
-- sets used_at (and binds session_id) before the redeeming session enrolls, so the legitimate path passes;
-- the request gate still allows that enrollment only from the redeeming session. A voided or expired code
-- keeps refusing until the operator issues a new one (`nathan child promote` again, or a new grant).
CREATE TRIGGER nathan_enrollment_code_guard_passkey BEFORE INSERT ON passkey
WHEN EXISTS(SELECT 1 FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'ENROLLMENT_CODE_REQUIRED: redeem the operator enrollment code before enrolling a first factor');
END;
CREATE TRIGGER nathan_enrollment_code_guard_passkey_move BEFORE UPDATE OF userId ON passkey
WHEN NEW.userId IS NOT OLD.userId
  AND EXISTS(SELECT 1 FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'ENROLLMENT_CODE_REQUIRED: redeem the operator enrollment code before enrolling a first factor');
END;
CREATE TRIGGER nathan_enrollment_code_guard_totp BEFORE INSERT ON twoFactor
WHEN EXISTS(SELECT 1 FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'ENROLLMENT_CODE_REQUIRED: redeem the operator enrollment code before enrolling a first factor');
END;
CREATE TRIGGER nathan_enrollment_code_guard_totp_verify BEFORE UPDATE OF verified, userId ON twoFactor
WHEN (NEW.verified IS 1 OR NEW.userId IS NOT OLD.userId)
  AND EXISTS(SELECT 1 FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'ENROLLMENT_CODE_REQUIRED: redeem the operator enrollment code before enrolling a first factor');
END;

-- Review nit 3: a redeemed code is spent once the first factor exists. Delete its row, so a stale
-- `issued` row can't demand a code later (for example after the upstream is removed and the user is
-- granted again). An unverified authenticator app (the first step of /two-factor/enable) doesn't count.
CREATE TRIGGER nathan_enrollment_code_spent_passkey AFTER INSERT ON passkey
BEGIN
  DELETE FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NOT NULL;
END;
CREATE TRIGGER nathan_enrollment_code_spent_totp AFTER INSERT ON twoFactor
WHEN NEW.verified IS 1
BEGIN
  DELETE FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NOT NULL;
END;
CREATE TRIGGER nathan_enrollment_code_spent_totp_verify AFTER UPDATE OF verified ON twoFactor
WHEN NEW.verified IS 1
BEGIN
  DELETE FROM nathan_enrollment_codes WHERE user_id=NEW.userId AND used_at IS NOT NULL;
END;
