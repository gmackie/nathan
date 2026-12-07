-- NATH-51 (security review B1): the operator, not the parent, vouches for an administrator's first factor.
-- `nathan child promote` (and an administrator grant to an account the parent can reach) deletes the
-- user's passkeys and authenticator apps and issues a one-time enrollment code in the same D1 batch.
-- Only the SHA-256 digest of the code is stored. The owner pastes the code on /security, which
-- consumes it (used_at) and binds it to that one session (session_id); only that session may then
-- enroll the first factor, for 30 minutes (src/auth/bootstrap.ts firstFactorGate). One row per user:
-- a new issuance replaces the previous one. The code itself is never stored, logged or audited.
CREATE TABLE IF NOT EXISTS nathan_enrollment_codes (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  code_digest TEXT NOT NULL CHECK(length(code_digest) = 64),
  issued_by TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  session_id TEXT,
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(failed_attempts >= 0),
  CHECK(expires_at > created_at AND expires_at <= created_at + 3600),
  CHECK((used_at IS NULL) = (session_id IS NULL))
);

-- Review S4: sessions issued by the `nathan` callback before migration 0039 recorded them carry no
-- marker, so the parent-session guard can't see them. End every session of an account linked to the
-- parent; those users sign in again (and their new parent sessions are recorded).
DELETE FROM "session" WHERE "userId" IN (SELECT "userId" FROM "account" WHERE "providerId" = 'nathan');
