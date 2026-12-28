// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// From the UI package the products share, under the path used here.
export {
  fetchRoles,
  fetchRole,
  createRole,
  updateRole,
  deleteRole,
  fetchAllPermissions,
  fetchRolePermissions,
  setRolePermissions,
} from "@vutetech/bor-platform-ui";
export type {
  Role,
  Permission,
  CreateRoleRequest,
  UpdateRoleRequest,
} from "@vutetech/bor-platform-ui";
