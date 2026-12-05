-- NATH-51: sessions created by "Sign in with Nathan" (provider `nathan`, the parent instance).
-- A trusted parent can assert any verified address, so an administrator's session from the parent
-- must never enroll or change administrator credentials (src/auth/bootstrap.ts). Written by the
-- session.create hook in the same request as the session; removed with the session.
CREATE TABLE IF NOT EXISTS nathan_upstream_sessions (
  session_id TEXT PRIMARY KEY NOT NULL REFERENCES "session"("id") ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES "user"("id") ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK(provider = 'nathan'),
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
