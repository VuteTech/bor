-- A node reported lost, and the window in which a restored node may enroll
-- again into the same record. See doc/policy-types/disk-encryption.md.
ALTER TABLE nodes ADD COLUMN lost_at TIMESTAMPTZ;
ALTER TABLE nodes ADD COLUMN reenroll_until TIMESTAMPTZ;
