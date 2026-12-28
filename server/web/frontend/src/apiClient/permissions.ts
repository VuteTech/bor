// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// From the UI package the products share, under the path used here.
export {
  setPermissions,
  clearPermissions,
  hasFeature,
  hasPermission,
  hasGlobalPermission,
} from "@vutetech/bor-platform-ui";
export type {
  PermissionScope,
} from "@vutetech/bor-platform-ui";

// In Bor the groups of a scope are node groups.
declare module "@vutetech/bor-platform-ui" {
  interface PermissionScope {
    node_group_ids: string[];
  }
}

/** Optional server features, as reported by /api/v1/auth/me. */
export const FEATURE_NODE_GROUP_SCOPED_RBAC = "node_group_scoped_rbac";
/** Point-in-time compliance reports (the Reports page and its API). */
export const FEATURE_COMPLIANCE_REPORTS = "reports";
