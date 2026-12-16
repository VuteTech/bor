-- Single-use tokens that were used, kept until they expire. In memory, a
-- token could be used once on every server and again after a restart.
CREATE TABLE used_tokens (
    id TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_used_tokens_expires ON used_tokens(expires_at);

-- The server that relays a remote access session when several run on this
-- database; empty for a server that runs alone.
ALTER TABLE remote_shell_sessions ADD COLUMN server_id TEXT NOT NULL DEFAULT '';
