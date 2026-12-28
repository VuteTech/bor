// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { SettingsPage as PlatformSettingsPage } from "@vutetech/bor-platform-ui";
import type { SettingsTab } from "@vutetech/bor-platform-ui";

import { hasPermission } from "../../apiClient/permissions";
import { UsersTab } from "./UsersTab";
import { RolesTab } from "./RolesTab";
import { UserGroupsTab } from "./UserGroupsTab";
import { AgentNotificationsTab } from "./AgentNotificationsTab";
import { RemoteAccessTab } from "./RemoteAccessTab";
import { MFAPolicyTab } from "./MFAPolicyTab";
import { FlatpakRepositoriesTab } from "./FlatpakRepositoriesTab";
import { TangServersTab } from "./TangServersTab";
import { SecretsTab } from "./SecretsTab";

// The Settings page of the shared platform with the tabs of Bor, in their
// order. The panels of server extensions follow them.
export const SettingsPage: React.FC = () => {
  const canSettings = hasPermission("settings:manage");
  const tabs: SettingsTab[] = [
    { key: "users", title: "Users", visible: hasPermission("user:view"), content: <UsersTab /> },
    { key: "roles", title: "Roles", visible: hasPermission("role:view"), content: <RolesTab /> },
    { key: "user-groups", title: "User Groups", visible: hasPermission("user_group:view"), content: <UserGroupsTab /> },
    { key: "agent-notifications", title: "Agent Notifications", visible: canSettings, content: <AgentNotificationsTab /> },
    { key: "remote-access", title: "Remote Access", visible: canSettings, content: <RemoteAccessTab /> },
    {
      key: "mfa-settings",
      title: <><abbr title="Multi-Factor Authentication">MFA</abbr> Policy</>,
      visible: canSettings,
      content: <MFAPolicyTab />,
    },
    { key: "flatpak-repos", title: "Flatpak Repositories", visible: hasPermission("flatpak_repo:view"), content: <FlatpakRepositoriesTab /> },
    { key: "tang-servers", title: "Tang Servers", visible: hasPermission("tang_server:view"), content: <TangServersTab /> },
    { key: "secrets", title: "Secrets", visible: hasPermission("secret:view"), content: <SecretsTab /> },
  ];
  return <PlatformSettingsPage tabs={tabs} />;
};
