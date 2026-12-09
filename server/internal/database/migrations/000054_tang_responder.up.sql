-- The built-in Tang responder: the server's advertisement signing keys and
-- one exchange key per node. Private scalars are envelope-encrypted with
-- the escrow key-encryption key, like recovery keys.
-- See doc/policy-types/disk-encryption.md.

CREATE TABLE tang_signing_keys (
  id          UUID PRIMARY KEY,
  thumbprint  TEXT NOT NULL UNIQUE,            -- RFC 7638 S256, what agents pin
  public_jwk  JSONB NOT NULL,
  kek_id      TEXT NOT NULL,
  wrapped_dek BYTEA NOT NULL,
  ciphertext  BYTEA NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A node's exchange key. Deleting the node deletes the key, which ends its
-- network unlock; disabling it does the same and keeps the record.
CREATE TABLE tang_node_keys (
  id              UUID PRIMARY KEY,
  node_id         UUID NOT NULL UNIQUE REFERENCES nodes(id) ON DELETE CASCADE,
  thumbprint      TEXT NOT NULL UNIQUE,        -- the kid of /rec/{kid}
  public_jwk      JSONB NOT NULL,
  kek_id          TEXT NOT NULL,
  wrapped_dek     BYTEA NOT NULL,
  ciphertext      BYTEA NOT NULL,
  status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  disabled_reason TEXT NOT NULL DEFAULT '',
  disabled_at     TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at    TIMESTAMPTZ,
  use_count       BIGINT NOT NULL DEFAULT 0
);

-- Marking a node as lost is its own permission: Super Admin only by default.
INSERT INTO permissions (resource, action) VALUES ('node','mark_lost')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'node' AND p.action = 'mark_lost'
  WHERE r.name = 'Super Admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;
