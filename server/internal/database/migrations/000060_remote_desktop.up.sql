-- Desktop assistance: an operator sees the screen of the user who is
-- logged in to a node, after that user allowed it. Requests and
-- sessions live in the tables of the remote shell and are told apart
-- by their kind: 'shell' or 'desktop'. The picture is not stored.
ALTER TABLE remote_shell_requests ADD COLUMN kind TEXT NOT NULL DEFAULT 'shell';
ALTER TABLE remote_shell_sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'shell';

-- remote_desktop:view asks to see the screen of a node. It is granted
-- to Super Admin only; every other role needs an explicit grant.
-- remote_shell:audit and remote_shell:approve cover both kinds.
INSERT INTO permissions (resource, action) VALUES ('remote_desktop', 'view')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'remote_desktop' AND p.action = 'view'
  WHERE r.name = 'Super Admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- The feature is off until an administrator switches it on.
INSERT INTO agent_settings (key, value) VALUES
    ('remote_desktop.enabled', 'false'),
    ('remote_desktop.max_session_seconds', '3600'),
    ('remote_desktop.max_fps', '15'),
    ('remote_desktop.quality', '70')
ON CONFLICT (key) DO NOTHING;
