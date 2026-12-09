DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'disk_encryption' AND action = 'approve_reveal');
DELETE FROM permissions WHERE resource = 'disk_encryption' AND action = 'approve_reveal';

ALTER TABLE luks_volumes
  DROP COLUMN IF EXISTS manual_unlock_at,
  DROP COLUMN IF EXISTS manual_unlock_boot_id,
  DROP COLUMN IF EXISTS manual_unlock_recovery;

DROP TABLE IF EXISTS luks_reveal_requests;
