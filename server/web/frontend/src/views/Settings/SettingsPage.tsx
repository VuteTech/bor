// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import {
  PageSection,
  Spinner,
  Title,
  Tabs,
  Tab,
  TabTitleText,
} from "@patternfly/react-core";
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
import { ExtensionPanelTab } from "./ExtensionPanelTab";
import { ExtSettingsPanel, fetchExtPanels } from "../../apiClient/extPanelsApi";

export const SettingsPage: React.FC = () => {
  const canUsers = hasPermission("user:view");
  const canRoles = hasPermission("role:view");
  const canUserGroups = hasPermission("user_group:view");
  const canSettings = hasPermission("settings:manage");
  const canFlatpak = hasPermission("flatpak_repo:view");
  const canTang = hasPermission("tang_server:view");
  const canSecrets = hasPermission("secret:view");

  // Settings pages contributed by server extensions (e.g. single sign-on).
  // Each needs a permission of its own; the server lists those of the user.
  const [extPanels, setExtPanels] = useState<ExtSettingsPanel[] | null>(null);
  useEffect(() => {
    fetchExtPanels()
      .then(setExtPanels)
      .catch(() => setExtPanels([]));
  }, []);
  const canCore = canUsers || canRoles || canUserGroups || canSettings || canFlatpak || canTang || canSecrets;

  // Active tab is kept in the URL (?tab=) so it survives refresh, is
  // bookmarkable, and works with the browser Back button.
  const [searchParams, setSearchParams] = useSearchParams();
  const defaultTab = canUsers
    ? "users"
    : canRoles
    ? "roles"
    : canUserGroups
    ? "user-groups"
    : canSettings
    ? "agent-notifications"
    : canFlatpak
    ? "flatpak-repos"
    : canTang
    ? "tang-servers"
    : canSecrets || !extPanels?.length
    ? "secrets"
    : `ext-${extPanels[0].id}`;
  const activeTab = searchParams.get("tab") ?? defaultTab;
  const setActiveTab = (key: string) =>
    setSearchParams((prev) => {
      prev.set("tab", key);
      return prev;
    }, { replace: true });

  if (!canCore && extPanels === null) {
    return (
      <PageSection>
        <Spinner aria-label="Loading" />
      </PageSection>
    );
  }
  if (!canCore && !extPanels?.length) {
    return (
      <PageSection>
        <Title headingLevel="h1">Access Denied</Title>
        <p>You do not have permission to access Settings.</p>
      </PageSection>
    );
  }

  return (
    <PageSection>
      <Tabs
        activeKey={activeTab}
        onSelect={(_ev, key) => setActiveTab(key as string)}
      >
        {[
          canUsers && (
            <Tab key="users" eventKey="users" title={<TabTitleText>Users</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <UsersTab />
              </div>
            </Tab>
          ),
          canRoles && (
            <Tab key="roles" eventKey="roles" title={<TabTitleText>Roles</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <RolesTab />
              </div>
            </Tab>
          ),
          canUserGroups && (
            <Tab key="user-groups" eventKey="user-groups" title={<TabTitleText>User Groups</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <UserGroupsTab />
              </div>
            </Tab>
          ),
          canSettings && (
            <Tab key="agent-notifications" eventKey="agent-notifications" title={<TabTitleText>Agent Notifications</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <AgentNotificationsTab />
              </div>
            </Tab>
          ),
          canSettings && (
            <Tab key="remote-access" eventKey="remote-access" title={<TabTitleText>Remote Access</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <RemoteAccessTab />
              </div>
            </Tab>
          ),
          canSettings && (
            <Tab key="mfa-settings" eventKey="mfa-settings" title={<TabTitleText><abbr title="Multi-Factor Authentication">MFA</abbr> Policy</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <MFAPolicyTab />
              </div>
            </Tab>
          ),
          canFlatpak && (
            <Tab key="flatpak-repos" eventKey="flatpak-repos" title={<TabTitleText>Flatpak Repositories</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <FlatpakRepositoriesTab />
              </div>
            </Tab>
          ),
          canTang && (
            <Tab key="tang-servers" eventKey="tang-servers" title={<TabTitleText>Tang Servers</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <TangServersTab />
              </div>
            </Tab>
          ),
          canSecrets && (
            <Tab key="secrets" eventKey="secrets" title={<TabTitleText>Secrets</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <SecretsTab />
              </div>
            </Tab>
          ),
          ...(extPanels ?? []).map((p) => (
            <Tab key={p.id} eventKey={`ext-${p.id}`} title={<TabTitleText>{p.title}</TabTitleText>}>
              <div style={{ paddingTop: 16 }}>
                <ExtensionPanelTab dataUrl={p.data_url} />
              </div>
            </Tab>
          )),
        ]}
      </Tabs>
    </PageSection>
  );
};
