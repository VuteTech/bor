// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// From the UI package the products share, under the path used here.
export {
  fetchUsers,
  fetchUser,
  createUser,
  updateUser,
  adminSetUserPassword,
  deleteUser,
  fetchUserBindings,
  createBinding,
  deleteBinding,
  allowSSOLink,
} from "@vutetech/bor-platform-ui";
export type {
  User,
  CreateUserRequest,
  UpdateUserRequest,
  UserRoleBinding,
  CreateBindingRequest,
  SSOLinkApproval,
} from "@vutetech/bor-platform-ui";
