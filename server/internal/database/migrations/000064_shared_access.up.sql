-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- User groups, their role assignments and roles that another server shares
-- with this one. managed_by (shared_by for user groups, where managed_by is
-- who provisions the members) names who keeps the object up to date.
--
-- central stays when the object is no longer managed: what such a role or
-- group gives is subject to the setting "central_sensitive_access".
ALTER TABLE roles ADD COLUMN managed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE roles ADD COLUMN central BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE user_groups ADD COLUMN shared_by TEXT NOT NULL DEFAULT '';
ALTER TABLE user_groups ADD COLUMN central BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE user_group_role_bindings ADD COLUMN managed_by TEXT NOT NULL DEFAULT '';

-- Groups of a directory (LDAP or an identity provider) whose members join
-- the user group when they sign in, if the connection allows that.
ALTER TABLE user_groups ADD COLUMN directory_groups TEXT[] NOT NULL DEFAULT '{}';

-- Hashes of external identities whose accounts are disabled at the central
-- server. disabled_by marks accounts that were disabled for that.
CREATE TABLE blocked_identities (
    identity_hash TEXT NOT NULL,
    managed_by    TEXT NOT NULL,
    PRIMARY KEY (managed_by, identity_hash)
);
ALTER TABLE users ADD COLUMN disabled_by TEXT NOT NULL DEFAULT '';
