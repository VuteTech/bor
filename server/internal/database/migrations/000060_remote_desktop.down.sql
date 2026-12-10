DELETE FROM agent_settings WHERE key LIKE 'remote_desktop.%';

DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'remote_desktop');
DELETE FROM permissions WHERE resource = 'remote_desktop';

DELETE FROM remote_shell_sessions WHERE kind = 'desktop';
DELETE FROM remote_shell_requests WHERE kind = 'desktop';
ALTER TABLE remote_shell_sessions DROP COLUMN kind;
ALTER TABLE remote_shell_requests DROP COLUMN kind;
