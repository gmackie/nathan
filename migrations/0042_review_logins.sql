-- App Review sign-in codes. An operator-issued, reusable substitute for the emailed digits,
-- accepted only on a hosted email flow whose issuer-signed OIDC query names this exact client
-- and whose normalized address is this exact email. Only a SHA-256 digest of a 256-bit random
-- code (domain-separated by version, client and email) is stored. One row per (client, email);
-- rotate replaces the digest in place and revoke keeps the row for audit.
CREATE TABLE nathan_review_logins (
  client_id TEXT NOT NULL,
  email TEXT NOT NULL CHECK(email=lower(trim(email)) AND length(email)<=254),
  code_hash TEXT NOT NULL CHECK(length(code_hash)=43),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  rotated_at INTEGER,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  last_used_at INTEGER,
  use_count INTEGER NOT NULL DEFAULT 0 CHECK(use_count>=0),
  PRIMARY KEY (client_id, email),
  CHECK (expires_at>created_at)
);

-- The method that completed a hosted email-flow session. Review sessions stay in this
-- table so every email-session restriction (no Studio, no admin step-up, no credential
-- management) applies to them unchanged; token evidence reports them as review_code.
ALTER TABLE nathan_email_otp_sessions ADD COLUMN method TEXT NOT NULL DEFAULT 'email' CHECK(method IN ('email','review_code'));
-- The signed OIDC client a review session was completed for, so revoking one review login ends
-- exactly the sessions (and their tokens) that it created.
ALTER TABLE nathan_email_otp_sessions ADD COLUMN review_client_id TEXT CHECK(review_client_id IS NULL OR method='review_code');
