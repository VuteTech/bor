// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// What the shared UI needs to know about this product. Imported for its
// effect, before anything renders.

import { configureProduct } from "@vutetech/bor-platform-ui";

import { fetchNodeGroups } from "./apiClient/nodeGroupsApi";
import { FEATURE_NODE_GROUP_SCOPED_RBAC } from "./apiClient/permissions";
import logo from "./assets/logo.svg";

configureProduct({
  id: "bor",
  name: "Bor",
  logo,
  tagline: "Enterprise Linux Desktop Policy Manager",
  link: { href: "https://github.com/VuteTech/Bor", label: "Bor on GitHub" },
  scopes: {
    type: "node_group",
    feature: FEATURE_NODE_GROUP_SCOPED_RBAC,
    label: "Node group",
    help:
      "A node-group scope grants the role's permissions on nodes, node groups, " +
      "policies, policy bindings and compliance for that group only. Permissions on " +
      "users, roles, settings, audit logs and disk encryption always need a global " +
      "assignment.",
    loadGroups: fetchNodeGroups,
  },
  secrets: {
    groupsField: "node_group_ids",
    loadGroups: fetchNodeGroups,
    terms: { group: "node group", groups: "node groups", member: "node", members: "nodes", referrer: "policy", referrers: "policies" },
    referrerPath: (id) => `/policies/${id}/edit`,
  },
});
