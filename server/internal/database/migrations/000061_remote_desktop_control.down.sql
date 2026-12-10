DELETE FROM agent_settings WHERE key = 'remote_desktop.allow_control';

DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'remote_desktop' AND action = 'control');
DELETE FROM permissions WHERE resource = 'remote_desktop' AND action = 'control';

ALTER TABLE remote_shell_sessions DROP COLUMN control;
ALTER TABLE remote_shell_requests DROP COLUMN control;
