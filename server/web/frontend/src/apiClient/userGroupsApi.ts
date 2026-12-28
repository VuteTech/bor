// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// From the UI package the products share, under the path used here.
export {
  fetchUserGroups,
  fetchUserGroup,
  createUserGroup,
  updateUserGroup,
  deleteUserGroup,
  fetchGroupMembers,
  addGroupMember,
  removeGroupMember,
  fetchGroupRoleBindings,
  addGroupRoleBinding,
  removeGroupRoleBinding,
} from "@vutetech/bor-platform-ui";
export type {
  UserGroup,
  CreateUserGroupRequest,
  UpdateUserGroupRequest,
  UserGroupMember,
  UserGroupRoleBinding,
} from "@vutetech/bor-platform-ui";
