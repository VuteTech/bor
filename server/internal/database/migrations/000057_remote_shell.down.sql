DELETE FROM agent_settings WHERE key LIKE 'remote_shell.%';
DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'remote_shell');
DELETE FROM permissions WHERE resource = 'remote_shell';
DROP TABLE IF EXISTS remote_shell_sessions;
