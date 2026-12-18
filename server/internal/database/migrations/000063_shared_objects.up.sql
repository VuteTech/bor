-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- Policies, node groups and bindings that another server shares with this
-- one. managed_by names who keeps the object up to date; it cannot be
-- changed here while it is set.
ALTER TABLE policies ADD COLUMN managed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE node_groups ADD COLUMN managed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE policy_bindings ADD COLUMN managed_by TEXT NOT NULL DEFAULT '';

-- A central binding goes before every other one, whatever their
-- priorities. It stays so when the binding is no longer managed.
ALTER TABLE policy_bindings ADD COLUMN central BOOLEAN NOT NULL DEFAULT FALSE;

-- A local node group can become the shared one of the same name, which has
-- another id: what refers to the group follows.
ALTER TABLE node_group_members DROP CONSTRAINT node_group_members_node_group_id_fkey,
    ADD CONSTRAINT node_group_members_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE policy_bindings DROP CONSTRAINT policy_bindings_group_id_fkey,
    ADD CONSTRAINT policy_bindings_group_id_fkey
    FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE enrollment_tokens DROP CONSTRAINT enrollment_tokens_node_group_id_fkey,
    ADD CONSTRAINT enrollment_tokens_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE secret_scopes DROP CONSTRAINT secret_scopes_node_group_id_fkey,
    ADD CONSTRAINT secret_scopes_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE remote_shell_group_consent DROP CONSTRAINT remote_shell_group_consent_node_group_id_fkey,
    ADD CONSTRAINT remote_shell_group_consent_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE user_role_bindings DROP CONSTRAINT user_role_bindings_scope_node_group_fk,
    ADD CONSTRAINT user_role_bindings_scope_node_group_fk
    FOREIGN KEY (scope_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE user_group_role_bindings DROP CONSTRAINT user_group_role_bindings_scope_node_group_fk,
    ADD CONSTRAINT user_group_role_bindings_scope_node_group_fk
    FOREIGN KEY (scope_id) REFERENCES node_groups(id) ON DELETE CASCADE ON UPDATE CASCADE;
