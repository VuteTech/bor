-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

ALTER TABLE node_group_members DROP CONSTRAINT node_group_members_node_group_id_fkey,
    ADD CONSTRAINT node_group_members_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE;
ALTER TABLE policy_bindings DROP CONSTRAINT policy_bindings_group_id_fkey,
    ADD CONSTRAINT policy_bindings_group_id_fkey
    FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE CASCADE;
ALTER TABLE enrollment_tokens DROP CONSTRAINT enrollment_tokens_node_group_id_fkey,
    ADD CONSTRAINT enrollment_tokens_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE;
ALTER TABLE secret_scopes DROP CONSTRAINT secret_scopes_node_group_id_fkey,
    ADD CONSTRAINT secret_scopes_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE;
ALTER TABLE remote_shell_group_consent DROP CONSTRAINT remote_shell_group_consent_node_group_id_fkey,
    ADD CONSTRAINT remote_shell_group_consent_node_group_id_fkey
    FOREIGN KEY (node_group_id) REFERENCES node_groups(id) ON DELETE CASCADE;
ALTER TABLE user_role_bindings DROP CONSTRAINT user_role_bindings_scope_node_group_fk,
    ADD CONSTRAINT user_role_bindings_scope_node_group_fk
    FOREIGN KEY (scope_id) REFERENCES node_groups(id) ON DELETE CASCADE;
ALTER TABLE user_group_role_bindings DROP CONSTRAINT user_group_role_bindings_scope_node_group_fk,
    ADD CONSTRAINT user_group_role_bindings_scope_node_group_fk
    FOREIGN KEY (scope_id) REFERENCES node_groups(id) ON DELETE CASCADE;

ALTER TABLE policy_bindings DROP COLUMN central;
ALTER TABLE policy_bindings DROP COLUMN managed_by;
ALTER TABLE node_groups DROP COLUMN managed_by;
ALTER TABLE policies DROP COLUMN managed_by;
