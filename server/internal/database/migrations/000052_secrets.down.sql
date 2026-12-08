-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 Vute Tech LTD

DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'secret');
DELETE FROM permissions WHERE resource = 'secret';
DROP TABLE IF EXISTS secret_scopes;
DROP TABLE IF EXISTS secrets;
