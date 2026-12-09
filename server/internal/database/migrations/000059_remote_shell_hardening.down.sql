DELETE FROM agent_settings WHERE key IN
  ('remote_shell.four_eyes', 'remote_shell.recording', 'remote_shell.recording_retention_days');
DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'remote_shell' AND action = 'approve');
DELETE FROM permissions WHERE resource = 'remote_shell' AND action = 'approve';
DROP INDEX IF EXISTS idx_remote_shell_requests_created;
DROP INDEX IF EXISTS idx_remote_shell_sessions_created;
DROP TABLE IF EXISTS remote_shell_recordings;
ALTER TABLE remote_shell_sessions DROP COLUMN IF EXISTS recorded;
ALTER TABLE remote_shell_requests
    DROP COLUMN IF EXISTS admin_state,
    DROP COLUMN IF EXISTS admin_approver,
    DROP COLUMN IF EXISTS admin_note,
    DROP COLUMN IF EXISTS admin_decided_at;
