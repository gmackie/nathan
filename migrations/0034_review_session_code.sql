-- The review-login code digest a review session was completed with. A review session counts only
-- while this still equals nathan_review_logins.code_hash, so rotating or re-adding a code ends every
-- session created with an earlier one, including a redemption that raced the change. Sessions from
-- before this column (NULL) never count again.
ALTER TABLE nathan_email_otp_sessions ADD COLUMN review_code_hash TEXT CHECK(review_code_hash IS NULL OR (method='review_code' AND length(review_code_hash)=43));
