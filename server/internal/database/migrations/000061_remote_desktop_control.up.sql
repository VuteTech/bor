-- Desktop assistance with control: the operator drives the pointer and
-- the keyboard of the screen they are shown. A request records whether
-- it asked for control, a session whether the user of the node gave it.
ALTER TABLE remote_shell_requests ADD COLUMN control BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE remote_shell_sessions ADD COLUMN control BOOLEAN NOT NULL DEFAULT FALSE;

-- remote_desktop:control asks for control on top of remote_desktop:view.
-- It is granted to Super Admin only; every other role needs an explicit
-- grant.
INSERT INTO permissions (resource, action) VALUES ('remote_desktop', 'control')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'remote_desktop' AND p.action = 'control'
  WHERE r.name = 'Super Admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

INSERT INTO agent_settings (key, value) VALUES ('remote_desktop.allow_control', 'true')
ON CONFLICT (key) DO NOTHING;
