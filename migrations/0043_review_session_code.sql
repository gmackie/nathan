-- The review-login code digest a review session was completed with. A review session counts only
-- while this still equals nathan_review_logins.code_hash, so rotating or re-adding a code ends every
-- session created with an earlier one, including a redemption that raced the change. Sessions from
-- before this column (NULL) never count again.
ALTER TABLE nathan_email_otp_sessions ADD COLUMN review_code_hash TEXT CHECK(review_code_hash IS NULL OR (method='review_code' AND length(review_code_hash)=43));

-- Ending a review session (sign-out, revoke, rotate, prune, expiry or a ban) revokes every OAuth
-- token issued under it before the session row and its review marker disappear, so no grant can
-- outlive the review session that authorized it.
CREATE TRIGGER nathan_review_session_end BEFORE DELETE ON "session"
WHEN EXISTS(SELECT 1 FROM nathan_email_otp_sessions WHERE session_id=OLD.id AND method='review_code')
BEGIN
  UPDATE oauthRefreshToken SET revoked=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE revoked IS NULL AND sessionId=OLD.id;
  UPDATE oauthAccessToken SET revoked=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE revoked IS NULL AND sessionId=OLD.id;
END;
