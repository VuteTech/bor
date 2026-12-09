-- Remote shell: an operator opens a terminal on a node from its page.
-- Every session is recorded here from the request to its end; the row is
-- what the history on the node page and the one-session-per-node rule
-- read. The terminal contents are not stored.
CREATE TABLE remote_shell_sessions (
    id TEXT PRIMARY KEY,
    node_id UUID REFERENCES nodes(id) ON DELETE SET NULL,
    node_name TEXT NOT NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    username TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    -- The consent the server asked for and the one the node applied.
    consent TEXT NOT NULL,
    applied_consent TEXT NOT NULL DEFAULT '',
    -- starting, active, ended
    state TEXT NOT NULL,
    end_reason TEXT NOT NULL DEFAULT '',
    end_message TEXT NOT NULL DEFAULT '',
    shell TEXT NOT NULL DEFAULT '',
    bytes_in BIGINT NOT NULL DEFAULT 0,
    bytes_out BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ
);

CREATE INDEX idx_remote_shell_sessions_node ON remote_shell_sessions(node_id, created_at DESC);
CREATE INDEX idx_remote_shell_sessions_open ON remote_shell_sessions(state) WHERE state <> 'ended';

-- remote_shell:connect opens a terminal as root on a node and
-- remote_shell:audit shows the sessions of every operator. Both are
-- granted to Super Admin only; every other role needs an explicit grant.
INSERT INTO permissions (resource, action) VALUES
    ('remote_shell', 'connect'),
    ('remote_shell', 'audit')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'remote_shell'
  WHERE r.name = 'Super Admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- The feature is off until an administrator switches it on, and asks the
-- user of the node for approval unless told otherwise.
INSERT INTO agent_settings (key, value) VALUES
    ('remote_shell.enabled', 'false'),
    ('remote_shell.consent', 'approval'),
    ('remote_shell.max_session_seconds', '3600'),
    ('remote_shell.idle_timeout_seconds', '900')
ON CONFLICT (key) DO NOTHING;
