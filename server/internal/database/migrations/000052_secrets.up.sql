-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- Secrets the server keeps for policies and for itself. A value is
-- write-only: it is stored encrypted (or in an external secret store)
-- and never returned by the API. Policies refer to a secret by its id.
CREATE TABLE secrets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'generic',
    description TEXT NOT NULL DEFAULT '',
    -- builtin: wrapped_dek + ciphertext; vault-transit: ciphertext;
    -- vault-kv: external_ref names the path in the external store.
    backend TEXT NOT NULL,
    wrapped_dek BYTEA,
    ciphertext BYTEA,
    kek_id TEXT NOT NULL DEFAULT '',
    external_ref TEXT NOT NULL DEFAULT '',
    -- external: the value is maintained outside Bor, which only reads it.
    external BOOLEAN NOT NULL DEFAULT false,
    version INTEGER NOT NULL DEFAULT 1,
    -- scoped: the secret belongs to the node groups in secret_scopes and
    -- is delivered to their nodes only. A scoped secret without groups
    -- is delivered nowhere.
    scoped BOOLEAN NOT NULL DEFAULT false,
    created_by TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX idx_secrets_name ON secrets (lower(name));

CREATE TABLE secret_scopes (
    secret_id UUID NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    node_group_id UUID NOT NULL REFERENCES node_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (secret_id, node_group_id)
);
CREATE INDEX idx_secret_scopes_group ON secret_scopes (node_group_id);

-- secret:view lists secrets (never their values) and lets a policy
-- author select one; secret:manage creates, replaces and deletes them.
INSERT INTO permissions (resource, action) VALUES ('secret', 'view'), ('secret', 'manage')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r
  JOIN permissions p ON p.resource = 'secret'
  WHERE r.name IN ('Super Admin', 'Org Admin')
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- Whoever may edit policies may select a secret for them.
INSERT INTO role_permissions (role_id, permission_id)
  SELECT DISTINCT rp.role_id, sp.id FROM role_permissions rp
  JOIN permissions pp ON pp.id = rp.permission_id AND pp.resource = 'policy' AND pp.action = 'edit'
  JOIN permissions sp ON sp.resource = 'secret' AND sp.action = 'view'
ON CONFLICT (role_id, permission_id) DO NOTHING;
