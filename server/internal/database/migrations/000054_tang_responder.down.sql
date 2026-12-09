DELETE FROM role_permissions WHERE permission_id IN
  (SELECT id FROM permissions WHERE resource = 'node' AND action = 'mark_lost');
DELETE FROM permissions WHERE resource = 'node' AND action = 'mark_lost';
DROP TABLE IF EXISTS tang_node_keys;
DROP TABLE IF EXISTS tang_signing_keys;
