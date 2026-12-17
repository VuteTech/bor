-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

-- Without the columns, shared roles and groups would give sensitive access
-- without restriction, so what they assign goes.
DELETE FROM user_group_role_bindings b USING user_groups g WHERE g.id = b.group_id AND g.central;
DELETE FROM user_group_role_bindings b USING roles r WHERE r.id = b.role_id AND r.central;
DELETE FROM user_role_bindings b USING roles r WHERE r.id = b.role_id AND r.central;
DELETE FROM agent_settings WHERE key = 'central_sensitive_access';
ALTER TABLE users DROP COLUMN disabled_by;
DROP TABLE blocked_identities;
ALTER TABLE user_groups DROP COLUMN directory_groups;
ALTER TABLE user_group_role_bindings DROP COLUMN managed_by;
ALTER TABLE user_groups DROP COLUMN central;
ALTER TABLE user_groups DROP COLUMN shared_by;
ALTER TABLE roles DROP COLUMN central;
ALTER TABLE roles DROP COLUMN managed_by;
