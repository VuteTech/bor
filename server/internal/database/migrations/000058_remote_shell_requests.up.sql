-- Remote shell access requests: in the modes that ask the user of the
-- node, an operator files a request and connects once a user allowed it.
-- A request can wait for hours (the node is off, nobody is logged in), so
-- it lives here and not in the memory of a server process.
CREATE TABLE remote_shell_requests (
    id TEXT PRIMARY KEY,
    node_id UUID REFERENCES nodes(id) ON DELETE SET NULL,
    node_name TEXT NOT NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    username TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    consent TEXT NOT NULL,
    -- pending, approved, denied, cancelled, expired, withdrawn
    state TEXT NOT NULL,
    -- The login name of the user of the node who answered.
    approver TEXT NOT NULL DEFAULT '',
    -- Why a pending request has no answer yet, as the agent reported it:
    -- waiting_for_user, cannot_ask, shown; and the user concerned.
    waiting TEXT NOT NULL DEFAULT '',
    waiting_user TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- When an unanswered request lapses.
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    -- Until when an approved request can be used to connect.
    grant_until TIMESTAMPTZ
);

CREATE INDEX idx_remote_shell_requests_node ON remote_shell_requests(node_id, created_at DESC);
CREATE INDEX idx_remote_shell_requests_user ON remote_shell_requests(user_id, created_at DESC);
CREATE INDEX idx_remote_shell_requests_open ON remote_shell_requests(state)
    WHERE state IN ('pending', 'approved');

ALTER TABLE remote_shell_sessions ADD COLUMN request_id TEXT NOT NULL DEFAULT '';

-- A node group can ask for another mode than the server-wide one, for
-- example nothing shown on kiosks. A node in several such groups gets
-- the most restrictive of their modes.
CREATE TABLE remote_shell_group_consent (
    node_group_id UUID PRIMARY KEY REFERENCES node_groups(id) ON DELETE CASCADE,
    consent TEXT NOT NULL
);

INSERT INTO agent_settings (key, value) VALUES
    ('remote_shell.request_lifetime_seconds', '86400'),
    ('remote_shell.grant_window_seconds', '14400')
ON CONFLICT (key) DO NOTHING;
