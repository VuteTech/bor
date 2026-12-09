-- Disk encryption: reveal requests that a second person approves, and the
-- record of a volume unlocked by hand at boot.
-- See doc/policy-types/disk-encryption.md.

-- One row per request to reveal a recovery key. With approval required, a
-- reveal consumes an approved request of the same user for the same volume.
CREATE TABLE luks_reveal_requests (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  volume_id       UUID NOT NULL REFERENCES luks_volumes(id) ON DELETE CASCADE,
  escrow_id       UUID,                               -- NULL: the active key
  requester_id    TEXT NOT NULL,
  requester_name  TEXT NOT NULL,
  reason          TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('pending','approved','denied','cancelled','expired','used')),
  approver_id     TEXT,
  approver_name   TEXT,
  decision_note   TEXT NOT NULL DEFAULT '',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  decided_at      TIMESTAMPTZ,
  expires_at      TIMESTAMPTZ NOT NULL,               -- of the pending request, then of the approval
  used_at         TIMESTAMPTZ
);
CREATE INDEX idx_luks_reveal_requests_status ON luks_reveal_requests (status, expires_at);
CREATE INDEX idx_luks_reveal_requests_volume ON luks_reveal_requests (volume_id, created_at DESC);
-- One open request per person and volume.
CREATE UNIQUE INDEX ux_luks_reveal_requests_open ON luks_reveal_requests (volume_id, requester_id)
  WHERE status IN ('pending','approved');

-- The last boot in which somebody typed a passphrase or recovery key.
ALTER TABLE luks_volumes
  ADD COLUMN manual_unlock_at       TIMESTAMPTZ,
  ADD COLUMN manual_unlock_boot_id  TEXT,
  ADD COLUMN manual_unlock_recovery BOOLEAN NOT NULL DEFAULT false;  -- only the recovery key can be typed

-- Approving a reveal is its own permission: Super Admin only by default.
INSERT INTO permissions (resource, action) VALUES ('disk_encryption','approve_reveal')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'disk_encryption' AND p.action = 'approve_reveal'
  WHERE r.name = 'Super Admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;
