-- Second-administrator approval: with the setting on, another
-- administrator has to approve an access request before it goes any
-- further. admin_state is '' where no such approval is required.
ALTER TABLE remote_shell_requests
    ADD COLUMN admin_state TEXT NOT NULL DEFAULT '',
    ADD COLUMN admin_approver TEXT NOT NULL DEFAULT '',
    ADD COLUMN admin_note TEXT NOT NULL DEFAULT '',
    ADD COLUMN admin_decided_at TIMESTAMPTZ;

-- Session recording: the terminal output of a session, encrypted with
-- the server's key-encryption key. What is typed is not kept.
ALTER TABLE remote_shell_sessions ADD COLUMN recorded BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE remote_shell_recordings (
    session_id TEXT PRIMARY KEY REFERENCES remote_shell_sessions(id) ON DELETE CASCADE,
    wrapped_dek BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    kek_id TEXT NOT NULL,
    -- Size of the recording before encryption, and whether it was cut
    -- off at the size limit.
    bytes BIGINT NOT NULL,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_remote_shell_recordings_created ON remote_shell_recordings(created_at);
CREATE INDEX idx_remote_shell_sessions_created ON remote_shell_sessions(created_at DESC);
CREATE INDEX idx_remote_shell_requests_created ON remote_shell_requests(created_at DESC);

-- remote_shell:approve lets a second administrator approve the access
-- requests of other operators.
INSERT INTO permissions (resource, action) VALUES ('remote_shell', 'approve')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'remote_shell' AND p.action = 'approve'
  WHERE r.name = 'Super Admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO agent_settings (key, value) VALUES
    ('remote_shell.four_eyes', 'false'),
    ('remote_shell.recording', 'false'),
    ('remote_shell.recording_retention_days', '90')
ON CONFLICT (key) DO NOTHING;
