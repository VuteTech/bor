// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The application of Bor in the shell of the shared platform: its pages,
// its navigation and what it adds to the masthead.

import React from "react";
import { Route, Navigate } from "react-router";
import { NavList, NavGroup } from "@patternfly/react-core";
import { AppShell } from "@vutetech/bor-platform-ui";
import type { ShellNav, ShellRouteTitle, ShellScreen } from "@vutetech/bor-platform-ui";

import { hasPermission, hasFeature, FEATURE_COMPLIANCE_REPORTS } from "./apiClient/permissions";
import { DeployAgentProvider, DeployAgentMastheadButton } from "./components/DeployAgentModal";
import { RemoteAccessIndicator } from "./components/RemoteAccessIndicator";
import { DashboardPage } from "./views/Dashboard";
import { PoliciesPage, PolicyEditorPage, PolicyCreateWizard } from "./views/Policies";
import { NodesPage, NodeDetailPage } from "./views/Nodes";
import { NodeGroupsPage } from "./views/NodeGroups";
import { PolicyBindingsPage } from "./views/PolicyBindings";
import { SettingsPage } from "./views/Settings";
import { AuditLogsPage } from "./views/AuditLogs";
import { RemoteAccessPage, PendingApprovalBadge } from "./views/RemoteAccess";
import { CompliancePage } from "./views/Compliance";
import { ReportsPage, ReportDetailPage, EditionNotice } from "./views/Reports";
import { DiskEncryptionPage, PendingRevealBadge } from "./views/DiskEncryption";
import { CryptographyPage } from "./views/Cryptography";
import logoWhite from "./assets/logo-white.svg";

// The pages of the navigation. Dashboard is the index route ("/").
const SCREENS: ShellScreen[] = [
  {
    key: "dashboard",
    path: "/",
    title: "Dashboard",
    subtitle: "Overview of fleet health and policy compliance.",
  },
  {
    key: "policies",
    path: "/policies",
    title: "Policies",
    subtitle: "Manage desktop policies for your Linux fleet. Each update creates a new version.",
  },
  {
    key: "nodes",
    path: "/nodes",
    title: "Nodes",
    subtitle: "Manage and monitor connected desktop agents.",
  },
  {
    key: "node-groups",
    path: "/node-groups",
    title: "Node Groups",
    subtitle: "Manage node groups and generate enrollment tokens for agent registration.",
  },
  {
    key: "policy-bindings",
    path: "/policy-bindings",
    title: "Policy Bindings",
    subtitle: "Bind policies to node groups. Nodes inherit policies through group membership.",
  },
  {
    key: "compliance",
    path: "/compliance",
    title: "Compliance",
    subtitle: "Track policy enforcement status across your fleet.",
  },
  {
    key: "reports",
    path: "/reports",
    title: "Reports",
    subtitle: "Point-in-time compliance reports: immutable evidence of what the fleet looked like when they were generated.",
  },
  {
    key: "disk-encryption",
    path: "/disk-encryption",
    title: "Disk Encryption",
    subtitle: "The fleet's LUKS volumes and escrowed recovery keys - reveal or rotate a key when a device needs recovery.",
  },
  {
    key: "cryptography",
    path: "/cryptography",
    title: "Quantum Readiness",
    subtitle: "The cryptography in use across the fleet, classified against CNSA 2.0: what is post-quantum, what is not, and where.",
  },
  {
    key: "remote-access",
    path: "/remote-access",
    title: "Remote Access",
    subtitle: "Remote shell sessions and access requests across the fleet: approve, end, and replay.",
  },
  {
    key: "audit-logs",
    path: "/audit-logs",
    title: "Audit Logs",
    subtitle: "Track system changes and security events.",
  },
  {
    key: "settings",
    path: "/settings",
    title: "Settings",
    subtitle: "Manage users, roles, and system configuration.",
  },
];

// Routes that keep their parent's nav highlight but carry their own page
// title/subtitle (the shell renders the single page <h1>).
const ROUTE_TITLES: ShellRouteTitle[] = [
  {
    path: "/policies/new",
    title: "Create a policy",
    subtitle: "Choose a type, give it a name, configure it, review, and create it as a draft.",
  },
];

const navigation = (nav: ShellNav) => (
  <>
    <NavList>
      {nav.item("dashboard")}
    </NavList>
    <NavGroup title="Fleet">
      {nav.item("nodes")}
      {nav.item("node-groups")}
      {nav.item("compliance")}
      {hasFeature(FEATURE_COMPLIANCE_REPORTS) && hasPermission("report:view") && nav.item("reports")}
      {hasPermission("disk_encryption:view") && nav.item("disk-encryption", <PendingRevealBadge />)}
      {hasFeature(FEATURE_COMPLIANCE_REPORTS) && hasPermission("node:view") && nav.item("cryptography")}
    </NavGroup>
    <NavGroup title="Policy">
      {nav.item("policies")}
      {nav.item("policy-bindings")}
    </NavGroup>
    {(hasPermission("audit_log:view") ||
      hasPermission("remote_shell:audit") ||
      hasPermission("remote_shell:approve") ||
      hasPermission("user:view") ||
      hasPermission("role:view") ||
      hasPermission("user_group:view") ||
      hasPermission("settings:manage") ||
      hasPermission("secret:view") ||
      hasPermission("flatpak_repo:view") ||
      nav.hasExtPanels) && (
      <NavGroup title="System">
        {(hasPermission("remote_shell:audit") || hasPermission("remote_shell:approve")) &&
          nav.item("remote-access", <PendingApprovalBadge />)}
        {hasPermission("audit_log:view") && nav.item("audit-logs")}
        {(hasPermission("user:view") || hasPermission("role:view") || hasPermission("user_group:view") ||
          hasPermission("settings:manage") || hasPermission("flatpak_repo:view") || hasPermission("secret:view") ||
          nav.hasExtPanels) &&
          nav.item("settings")}
      </NavGroup>
    )}
  </>
);

const routes = () => (
  <>
    <Route index element={<DashboardPage />} />
    <Route path="/policies" element={<PoliciesPage />} />
    <Route path="/policies/new" element={<PolicyCreateWizard />} />
    <Route path="/policies/:policyId/edit" element={<PolicyEditorPage />} />
    <Route path="/nodes" element={<NodesPage />} />
    <Route path="/nodes/:nodeId" element={<NodeDetailPage />} />
    <Route path="/node-groups" element={<NodeGroupsPage />} />
    <Route path="/policy-bindings" element={<PolicyBindingsPage />} />
    <Route path="/compliance" element={<CompliancePage />} />
    <Route path="/reports" element={hasFeature(FEATURE_COMPLIANCE_REPORTS) ? <ReportsPage /> : <EditionNotice />} />
    <Route path="/reports/:id" element={hasFeature(FEATURE_COMPLIANCE_REPORTS) ? <ReportDetailPage /> : <EditionNotice />} />
    <Route path="/disk-encryption" element={<DiskEncryptionPage />} />
    <Route path="/cryptography" element={hasFeature(FEATURE_COMPLIANCE_REPORTS) ? <CryptographyPage /> : <EditionNotice />} />
    <Route path="/remote-access" element={<RemoteAccessPage />} />
    <Route path="/audit-logs" element={<AuditLogsPage />} />
    <Route path="/settings" element={<SettingsPage />} />
    {/* Unknown paths fall back to the dashboard. */}
    <Route path="*" element={<Navigate to="/" replace />} />
  </>
);

const mastheadTools = () => (
  <>
    {(hasPermission("remote_shell:connect") || hasPermission("remote_desktop:view")) && <RemoteAccessIndicator />}
    <DeployAgentMastheadButton />
  </>
);

export const Shell: React.FC = () => (
  <AppShell
    screens={SCREENS}
    routeTitles={ROUTE_TITLES}
    logo={logoWhite}
    navigation={navigation}
    routes={routes}
    mastheadTools={mastheadTools}
    provider={DeployAgentProvider}
    site={{ href: "https://getbor.dev", label: "getbor.dev" }}
  />
);
