// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState, useEffect, useCallback } from "react";
import { Routes, Route, Navigate, useLocation, useNavigate } from "react-router";
import {
  Page,
  Masthead,
  MastheadMain,
  MastheadBrand,
  MastheadLogo,
  MastheadContent,
  MastheadToggle,
  PageSidebar,
  PageSidebarBody,
  PageSection,
  Nav,
  NavList,
  NavItem,
  NavGroup,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
  MenuToggle,
  MenuToggleElement,
  Dropdown,
  DropdownItem,
  DropdownList,
  PageToggleButton,
  Button,
  Spinner,
  Tooltip,
  AlertActionLink,
} from "@patternfly/react-core";
import UserIcon from "@patternfly/react-icons/dist/esm/icons/user-icon";
import BarsIcon from "@patternfly/react-icons/dist/esm/icons/bars-icon";
import SunIcon from "@patternfly/react-icons/dist/esm/icons/sun-icon";
import MoonIcon from "@patternfly/react-icons/dist/esm/icons/moon-icon";
import DesktopIcon from "@patternfly/react-icons/dist/esm/icons/desktop-icon";
import AdjustIcon from "@patternfly/react-icons/dist/esm/icons/adjust-icon";

import { checkSession, logout, getMFAStatus, getPublicConfig, EditionNoticeInfo, UserInfo } from "./apiClient/authApi";
import { SESSION_CHANGED_EVENT } from "./apiClient/extPanelsApi";
import { LiveAlert } from "./components/LiveAlert";
import { getServerVersion } from "./apiClient/systemApi";
import { fetchExtPanels } from "./apiClient/extPanelsApi";
import { setPermissions, clearPermissions, hasPermission, hasFeature, FEATURE_COMPLIANCE_REPORTS } from "./apiClient/permissions";
import { onSessionExpired } from "./apiClient/session";
import { PageHeader } from "./components/PageHeader";
import { DeployAgentProvider, DeployAgentMastheadButton } from "./components/DeployAgentModal";
import { RemoteAccessIndicator } from "./components/RemoteAccessIndicator";
import { LoginPage } from "./views/LoginPage";
import { AccountModal } from "./views/Settings/AccountModal";
import { MFARequiredGate } from "./views/MFARequiredGate";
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

type ScreenKey = "dashboard" | "policies" | "nodes" | "node-groups" | "policy-bindings" | "compliance" | "reports" | "disk-encryption" | "cryptography" | "remote-access" | "audit-logs" | "settings";
type ThemeMode = "light" | "dark" | "system";

const PAGE_NAMES: Record<ScreenKey, string> = {
  dashboard:         "Dashboard",
  policies:          "Policies",
  nodes:             "Nodes",
  "node-groups":     "Node Groups",
  "policy-bindings": "Policy Bindings",
  compliance:        "Compliance",
  reports:           "Reports",
  "disk-encryption": "Disk Encryption",
  cryptography:      "Quantum Readiness",
  "remote-access":   "Remote Access",
  "audit-logs":      "Audit Logs",
  settings:          "Settings",
};

const PAGE_SUBTITLES: Record<ScreenKey, string> = {
  dashboard:          "Overview of fleet health and policy compliance.",
  policies:           "Manage desktop policies for your Linux fleet. Each update creates a new version.",
  nodes:              "Manage and monitor connected desktop agents.",
  "node-groups":      "Manage node groups and generate enrollment tokens for agent registration.",
  "policy-bindings":  "Bind policies to node groups. Nodes inherit policies through group membership.",
  compliance:         "Track policy enforcement status across your fleet.",
  reports:            "Point-in-time compliance reports: immutable evidence of what the fleet looked like when they were generated.",
  "disk-encryption":  "The fleet's LUKS volumes and escrowed recovery keys - reveal or rotate a key when a device needs recovery.",
  cryptography:       "The cryptography in use across the fleet, classified against CNSA 2.0: what is post-quantum, what is not, and where.",
  "remote-access":    "Remote shell sessions and access requests across the fleet: approve, end, and replay.",
  "audit-logs":       "Track system changes and security events.",
  settings:           "Manage users, roles, and system configuration.",
};

// Path <-> screen mapping. Dashboard is the index route ("/").
const SCREEN_PATH: Record<ScreenKey, string> = {
  dashboard:         "/",
  policies:          "/policies",
  nodes:             "/nodes",
  "node-groups":     "/node-groups",
  "policy-bindings": "/policy-bindings",
  compliance:        "/compliance",
  reports:           "/reports",
  "disk-encryption": "/disk-encryption",
  cryptography:      "/cryptography",
  "remote-access":   "/remote-access",
  "audit-logs":      "/audit-logs",
  settings:          "/settings",
};

// Routes that keep their parent's nav highlight but carry their own page
// title/subtitle (the Shell renders the single page <h1>).
const ROUTE_TITLES: { path: string; title: string; subtitle: string }[] = [
  {
    path: "/policies/new",
    title: "Create a policy",
    subtitle: "Choose a type, give it a name, configure it, review, and create it as a draft.",
  },
];

function screenForPath(pathname: string): ScreenKey {
  const exact = (Object.keys(SCREEN_PATH) as ScreenKey[]).find((k) => SCREEN_PATH[k] === pathname);
  if (exact) return exact;
  const prefix = (Object.keys(SCREEN_PATH) as ScreenKey[]).find(
    (k) => SCREEN_PATH[k] !== "/" && pathname.startsWith(SCREEN_PATH[k]),
  );
  return prefix ?? "dashboard";
}

export const Shell: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const activeScreen = screenForPath(location.pathname);
  const routeTitle = ROUTE_TITLES.find((r) => r.path === location.pathname);

  /* ── Theme state ── */
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => {
    return (localStorage.getItem("bor-theme") as ThemeMode) || "system";
  });

  useEffect(() => {
    const root = document.documentElement;
    const applyDark = (dark: boolean) => root.classList.toggle("pf-v6-theme-dark", dark);

    if (themeMode === "dark") {
      applyDark(true);
      return;
    }
    if (themeMode === "light") {
      applyDark(false);
      return;
    }
    // system: follow prefers-color-scheme
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    applyDark(mq.matches);
    const handler = (e: MediaQueryListEvent) => applyDark(e.matches);
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, [themeMode]);

  const cycleTheme = () => {
    const next: ThemeMode =
      themeMode === "light" ? "dark" : themeMode === "dark" ? "system" : "light";
    localStorage.setItem("bor-theme", next);
    setThemeMode(next);
  };

  /* ── High contrast state ── */
  const [isHighContrast, setIsHighContrast] = useState(
    () => localStorage.getItem("bor-hc") === "true"
  );

  useEffect(() => {
    document.documentElement.classList.toggle("bor-theme-hc", isHighContrast);
    localStorage.setItem("bor-hc", String(isHighContrast));
  }, [isHighContrast]);

  /* ── Public server config ── */
  const [privacyPolicyURL, setPrivacyPolicyURL] = useState<string>("");
  const [serverVersion, setServerVersion] = useState<string>("");

  useEffect(() => {
    getPublicConfig().then(cfg => setPrivacyPolicyURL(cfg.privacy_policy_url)).catch(() => {});
    getServerVersion().then(v => setServerVersion(v.version)).catch(() => {});
  }, []);

  /* ── Auth state ── */
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [currentUser, setCurrentUser] = useState<string>("");
  const [currentUserSource, setCurrentUserSource] = useState<string>("local");
  const [editionNotice, setEditionNotice] = useState<EditionNoticeInfo | null>(null);
  // Bumped when permissions or features are re-read: they live outside React
  // state, so the navigation would otherwise not re-render.
  const [, setSessionVersion] = useState(0);
  const [authChecked, setAuthChecked] = useState(false);

  // Somebody without any other settings permission may still have that of a
  // page which a server extension adds.
  const [hasExtPanels, setHasExtPanels] = useState(false);
  useEffect(() => {
    if (!isLoggedIn) {
      setHasExtPanels(false);
      return;
    }
    fetchExtPanels()
      .then((panels) => setHasExtPanels(panels.length > 0))
      .catch(() => setHasExtPanels(false));
  }, [isLoggedIn]);

  /* ── Update document title on screen change (WCAG 2.4.2) ── */
  useEffect(() => {
    document.title = `${routeTitle?.title ?? PAGE_NAMES[activeScreen]} | Bor`;
  }, [activeScreen, routeTitle]);

  const [isUserMenuOpen, setIsUserMenuOpen] = useState(false);
  const [isAccountModalOpen, setIsAccountModalOpen] = useState(false);
  // Tracks the element that opened AccountModal so focus returns on close (WCAG 2.1.1)
  const accountModalTriggerRef = React.useRef<HTMLElement | null>(null);
  const [mfaGateActive, setMfaGateActive] = useState(false);

  /* ── After session is established, check if MFA setup is required ── */
  const applySession = useCallback(async (user: UserInfo) => {
    setPermissions(user.permissions || [], user.permission_scopes, user.features);
    setEditionNotice(user.edition_notice ?? null);
    setCurrentUser(user.full_name || user.username);
    setCurrentUserSource(user.source || "local");
    setIsLoggedIn(true);
    // Check whether MFA is enforced but not yet set up for this user.
    // A failure here is non-fatal — we simply don't show the gate.
    try {
      const mfa = await getMFAStatus();
      setMfaGateActive(mfa.mfa_required && !mfa.enabled);
    } catch {
      setMfaGateActive(false);
    }
  }, []);

  /* ── Re-read permissions, features and the edition notice when an action
        may have changed them (e.g. a license was installed) ── */
  useEffect(() => {
    const refresh = () => {
      checkSession()
        .then((user: UserInfo) => {
          setPermissions(user.permissions || [], user.permission_scopes, user.features);
          setEditionNotice(user.edition_notice ?? null);
          setSessionVersion((v) => v + 1);
        })
        .catch(() => {
          /* the session layer handles expiry */
        });
    };
    window.addEventListener(SESSION_CHANGED_EVENT, refresh);
    return () => window.removeEventListener(SESSION_CHANGED_EVENT, refresh);
  }, []);

  /* ── Validate existing session on mount ── */
  useEffect(() => {
    checkSession()
      .then((user: UserInfo) => applySession(user))
      .catch(() => {
        clearPermissions();
      })
      .finally(() => setAuthChecked(true));
  }, [applySession]);

  const handleLoggedIn = useCallback(
    (_token: string, user: { username: string; full_name: string }) => {
      checkSession()
        .then((me: UserInfo) => applySession(me))
        .catch(() => {
          // If /me fails, still allow login without the MFA gate check
          setPermissions([]);
          setIsLoggedIn(true);
          setCurrentUser(user.full_name || user.username);
        });
    },
    [applySession]
  );

  const performLogout = useCallback(() => {
    clearPermissions();
    logout()
      .then((res) => {
        // Single logout: also end the identity provider session.
        if (res.redirect_url && res.redirect_url.startsWith("/api/v1/ext/")) {
          window.location.assign(res.redirect_url);
        }
      })
      .catch(() => { /* best-effort server notification */ });
    setIsLoggedIn(false);
    setCurrentUser("");
    setMfaGateActive(false);
  }, []);

  /* ── Global session-expiry: drop to login but keep the URL so re-login
        returns the user to the same page (WCAG-friendly, no lost context). ── */
  useEffect(() => {
    return onSessionExpired(() => {
      clearPermissions();
      setIsLoggedIn(false);
      setCurrentUser("");
      setMfaGateActive(false);
    });
  }, []);

  /* ── Show login page if not signed in ── */
  if (!authChecked) {
    return (
      <PageSection>
        <div style={{ textAlign: "center", marginTop: 120 }}>
          <Spinner size="xl" aria-label="Loading" />
        </div>
      </PageSection>
    );
  }

  if (!isLoggedIn) {
    return <LoginPage onLoggedIn={handleLoggedIn} />;
  }

  if (mfaGateActive) {
    return (
      <MFARequiredGate
        onMFAConfigured={() => setMfaGateActive(false)}
        onLogout={performLogout}
      />
    );
  }

  /* ── User dropdown items ── */
  const userDropdownItems = (
    <>
      <DropdownItem
        key="security"
        onClick={() => {
          accountModalTriggerRef.current = document.activeElement as HTMLElement;
          setIsUserMenuOpen(false);
          setIsAccountModalOpen(true);
        }}
      >
        Account security
      </DropdownItem>
      <DropdownItem
        key="logout"
        onClick={() => {
          setIsUserMenuOpen(false);
          performLogout();
        }}
      >
        Log out
      </DropdownItem>
    </>
  );

  /* ── Header / Masthead ── */
  const mastheadBlock = (
    <Masthead>
      <MastheadMain>
        <MastheadToggle>
          <PageToggleButton variant="plain" aria-label="Global navigation">
            <BarsIcon />
          </PageToggleButton>
        </MastheadToggle>
        <MastheadBrand>
          <MastheadLogo>
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <img src={logoWhite} alt="Bor" style={{ height: "36px" }} />
              <span
                style={{
                  fontFamily: "RedHatDisplay, Overpass, Arial, sans-serif",
                  fontSize: "1.125rem",
                  fontWeight: 600,
                  color: "var(--bor--masthead--text)",
                  letterSpacing: "0.02em",
                }}
              >
                Bor
              </span>
            </div>
          </MastheadLogo>
        </MastheadBrand>
      </MastheadMain>
      <MastheadContent>
        <Toolbar id="masthead-toolbar" isFullHeight isStatic>
          <ToolbarContent>
            <ToolbarItem align={{ default: "alignEnd" }} style={{ display: "flex", alignItems: "center", gap: "0.25rem" }}>
              {(hasPermission("remote_shell:connect") || hasPermission("remote_desktop:view")) && <RemoteAccessIndicator />}
              <DeployAgentMastheadButton />
              <Tooltip
                content={isHighContrast ? "High contrast on (click to disable)" : "High contrast off (click to enable)"}
                position="bottom"
              >
                <Button
                  variant="plain"
                  aria-label={isHighContrast ? "Disable high contrast" : "Enable high contrast"}
                  aria-pressed={isHighContrast}
                  onClick={() => setIsHighContrast(v => !v)}
                  style={{
                    color: "var(--bor--masthead--text)",
                    padding: "0.375rem",
                    ...(isHighContrast && {
                      backgroundColor: "rgba(255,255,255,0.2)",
                      borderRadius: "3px",
                      outline: "2px solid #fff",
                    }),
                  }}
                >
                  <AdjustIcon />
                </Button>
              </Tooltip>
              <Tooltip
                content={
                  themeMode === "light"
                    ? "Light theme (click for dark)"
                    : themeMode === "dark"
                    ? "Dark theme (click for system)"
                    : "System theme (click for light)"
                }
                position="bottom"
              >
                <Button
                  variant="plain"
                  aria-label={
                    themeMode === "light"
                      ? "Switch to dark theme"
                      : themeMode === "dark"
                      ? "Switch to system theme"
                      : "Switch to light theme"
                  }
                  onClick={cycleTheme}
                  style={{ color: "var(--bor--masthead--text)", padding: "0.375rem" }}
                >
                  {themeMode === "light" ? (
                    <SunIcon />
                  ) : themeMode === "dark" ? (
                    <MoonIcon />
                  ) : (
                    <DesktopIcon />
                  )}
                </Button>
              </Tooltip>
              <Dropdown
                isOpen={isUserMenuOpen}
                onSelect={() => setIsUserMenuOpen(false)}
                onOpenChange={(isOpen: boolean) => setIsUserMenuOpen(isOpen)}
                toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
                  <MenuToggle
                    ref={toggleRef}
                    onClick={() => setIsUserMenuOpen(!isUserMenuOpen)}
                    isExpanded={isUserMenuOpen}
                    icon={<UserIcon />}
                  >
                    {currentUser || "User"}
                  </MenuToggle>
                )}
              >
                <DropdownList>{userDropdownItems}</DropdownList>
              </Dropdown>
            </ToolbarItem>
          </ToolbarContent>
        </Toolbar>
      </MastheadContent>
    </Masthead>
  );

  /* ── Sidebar ── */
  // NavItem renders a real <a href> (bookmarkable, opens in a new tab), while
  // preventDefault + Nav onSelect intercept normal clicks for SPA navigation.
  const navItem = (key: ScreenKey, label: string, extra?: React.ReactNode) => (
    <NavItem
      itemId={key}
      isActive={activeScreen === key}
      to={SCREEN_PATH[key]}
      preventDefault
    >
      {label}
      {extra}
    </NavItem>
  );

  const sideNavBlock = (
    <PageSidebar>
      <PageSidebarBody>
        <Nav
          aria-label="Primary navigation"
          onSelect={(_ev, result) => {
            if (typeof result.to === "string") navigate(result.to);
          }}
        >
          <NavList>
            {navItem("dashboard", "Dashboard")}
          </NavList>
          <NavGroup title="Fleet">
            {navItem("nodes", "Nodes")}
            {navItem("node-groups", "Node Groups")}
            {navItem("compliance", "Compliance")}
            {hasFeature(FEATURE_COMPLIANCE_REPORTS) && hasPermission("report:view") && navItem("reports", "Reports")}
            {hasPermission("disk_encryption:view") && navItem("disk-encryption", "Disk Encryption", <PendingRevealBadge />)}
            {hasFeature(FEATURE_COMPLIANCE_REPORTS) && hasPermission("node:view") && navItem("cryptography", "Quantum Readiness")}
          </NavGroup>
          <NavGroup title="Policy">
            {navItem("policies", "Policies")}
            {navItem("policy-bindings", "Policy Bindings")}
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
            hasExtPanels) && (
            <NavGroup title="System">
              {(hasPermission("remote_shell:audit") || hasPermission("remote_shell:approve")) &&
                navItem("remote-access", "Remote Access", <PendingApprovalBadge />)}
              {hasPermission("audit_log:view") && navItem("audit-logs", "Audit Logs")}
              {(hasPermission("user:view") || hasPermission("role:view") || hasPermission("user_group:view") ||
                hasPermission("settings:manage") || hasPermission("flatpak_repo:view") || hasPermission("secret:view") ||
                hasExtPanels) &&
                navItem("settings", "Settings")}
            </NavGroup>
          )}
        </Nav>
        <div
          style={{
            marginTop: "auto",
            padding: "1rem",
            borderTop: "1px solid var(--pf-t--global--border--color--default)",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: "0.75rem",
          }}
        >
          {serverVersion && (
            <div
              style={{
                fontSize: "0.75rem",
                color: "var(--bor--sidebar--text--muted)",
                textAlign: "center",
                fontFamily: "monospace",
              }}
              aria-label={`Server version ${serverVersion}`}
            >
              v{serverVersion}
            </div>
          )}
          <div
            style={{
              fontSize: "0.75rem",
              color: "var(--bor--sidebar--text--muted)",
              textAlign: "center",
              lineHeight: "1.4",
            }}
          >
            &copy; {new Date().getFullYear()} Bor. All rights reserved.{" "}
            <a
              href="https://getbor.dev"
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: "var(--bor--sidebar--text)", textDecoration: "underline" }}
            >
              getbor.dev
            </a>
            {privacyPolicyURL && (
              <>
                {" · "}
                <a
                  href={privacyPolicyURL}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ color: "var(--bor--sidebar--text)", textDecoration: "underline" }}
                >
                  Privacy Policy
                </a>
              </>
            )}
          </div>
        </div>
      </PageSidebarBody>
    </PageSidebar>
  );

  return (
    <DeployAgentProvider>
      {/* Skip navigation — first focusable element, visible on focus (WCAG 2.4.1) */}
      <a href="#bor-main-content" className="bor-skip-nav">
        Skip to main content
      </a>
      <Page
        masthead={mastheadBlock}
        sidebar={sideNavBlock}
        isManagedSidebar
        defaultManagedSidebarIsOpen={true}
        mainContainerId="bor-main-content"
      >
        {editionNotice && (
          <PageSection padding={{ default: "noPadding" }} style={{ padding: "var(--pf-t--global--spacer--md) var(--pf-t--global--spacer--lg) 0" }}>
            <LiveAlert
              variant={editionNotice.severity}
              isInline
              message={editionNotice.message}
              actionLinks={
                editionNotice.link?.startsWith("/") ? (
                  <AlertActionLink onClick={() => navigate(editionNotice.link as string)}>
                    {editionNotice.link_text || "Details"}
                  </AlertActionLink>
                ) : undefined
              }
            />
          </PageSection>
        )}
        <PageHeader title={routeTitle?.title ?? PAGE_NAMES[activeScreen]} subtitle={routeTitle?.subtitle ?? PAGE_SUBTITLES[activeScreen]} />
        <Routes>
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
        </Routes>
      </Page>
      <AccountModal
        isOpen={isAccountModalOpen}
        userSource={currentUserSource}
        onClose={() => {
          setIsAccountModalOpen(false);
          setTimeout(() => accountModalTriggerRef.current?.focus(), 0);
        }}
      />
    </DeployAgentProvider>
  );
};
