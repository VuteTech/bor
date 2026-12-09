DELETE FROM agent_settings WHERE key IN
  ('remote_shell.request_lifetime_seconds', 'remote_shell.grant_window_seconds');
DROP TABLE IF EXISTS remote_shell_group_consent;
ALTER TABLE remote_shell_sessions DROP COLUMN IF EXISTS request_id;
DROP TABLE IF EXISTS remote_shell_requests;
