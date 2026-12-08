// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * Model of a `Portals` (Desktop portals) policy. Content is protojson
 * (camelCase, enum names) of bor.policy.v1.PortalsPolicy. The checks mirror
 * the server's (server/pkg/portalrules); the server stays authoritative.
 */

export type PortalPermissionName =
  | "PORTAL_PERMISSION_CAMERA"
  | "PORTAL_PERMISSION_LOCATION"
  | "PORTAL_PERMISSION_BACKGROUND"
  | "PORTAL_PERMISSION_NOTIFICATIONS"
  | "PORTAL_PERMISSION_SCREENSHOT"
  | "PORTAL_PERMISSION_WALLPAPER"
  | "PORTAL_PERMISSION_USB";

export type PortalDecisionName = "PORTAL_DECISION_DENY" | "PORTAL_DECISION_ALLOW" | "PORTAL_DECISION_ASK";

export interface PortalRule {
  appIds: string[];
  permission: PortalPermissionName;
  decision: PortalDecisionName;
  includeHostApps: boolean;
}

export interface PortalLockdown {
  disableCamera: boolean;
  disableLocation: boolean;
  disablePrinting: boolean;
  disableSaveToDisk: boolean;
  disableApplicationHandlers: boolean;
}

export interface PortalOverride {
  appIds: string[];
  denyFilesystems: string[];
  denyDevices: string[];
  denySockets: string[];
  denyShared: string[];
  denyTalkNames: string[];
  denySystemTalkNames: string[];
}

export interface PortalsContent {
  rules: PortalRule[];
  lockdown: PortalLockdown;
  disabledPortals: string[];
  pinPortalConfig: boolean;
  overrides: PortalOverride[];
  enforceUserOverrides: boolean;
  notifyUsersOnRestore: boolean;
}

export const PORTAL_PERMISSIONS: { value: PortalPermissionName; label: string; help: string; ask: boolean }[] = [
  { value: "PORTAL_PERMISSION_CAMERA", label: "Camera", help: "Access to cameras through the camera portal", ask: true },
  { value: "PORTAL_PERMISSION_LOCATION", label: "Location", help: "The position of the device", ask: false },
  { value: "PORTAL_PERMISSION_BACKGROUND", label: "Background and autostart", help: "Running without a window and starting at login; a denied application is stopped when its last window closes", ask: true },
  { value: "PORTAL_PERMISSION_NOTIFICATIONS", label: "Notifications", help: "Showing desktop notifications", ask: false },
  { value: "PORTAL_PERMISSION_SCREENSHOT", label: "Screenshots", help: "Taking a screenshot without the interactive dialog", ask: true },
  { value: "PORTAL_PERMISSION_WALLPAPER", label: "Wallpaper", help: "Changing the desktop wallpaper", ask: true },
  { value: "PORTAL_PERMISSION_USB", label: "USB devices", help: "Access to USB devices through the USB portal", ask: false },
];

export const PORTAL_DECISIONS: { value: PortalDecisionName; label: string }[] = [
  { value: "PORTAL_DECISION_DENY", label: "Deny" },
  { value: "PORTAL_DECISION_ALLOW", label: "Allow without asking" },
  { value: "PORTAL_DECISION_ASK", label: "Ask every time" },
];

export const PORTAL_LOCKDOWN_SWITCHES: { key: keyof PortalLockdown; label: string; help: string }[] = [
  { key: "disableCamera", label: "Disable the camera", help: "No application gets a camera through the portal" },
  { key: "disableLocation", label: "Disable location services", help: "No application gets the position of the device" },
  { key: "disablePrinting", label: "Disable printing", help: "Print dialogs are refused" },
  { key: "disableSaveToDisk", label: "Disable saving files", help: "Save dialogs are refused" },
  { key: "disableApplicationHandlers", label: "Disable opening files and links in other applications", help: "Applications cannot hand a file or a link to another application" },
];

/** Portals that need a desktop backend and can therefore be switched off. */
export const PORTAL_INTERFACES: { value: string; label: string; warning?: string }[] = [
  { value: "Screenshot", label: "Screenshots and color picker" },
  { value: "ScreenCast", label: "Screen sharing and recording", warning: "Video calls can no longer share the screen" },
  { value: "RemoteDesktop", label: "Remote desktop (remote input)" },
  { value: "InputCapture", label: "Input capture" },
  { value: "GlobalShortcuts", label: "Global shortcuts" },
  { value: "Clipboard", label: "Clipboard for remote sessions" },
  { value: "Background", label: "Background and autostart" },
  { value: "Wallpaper", label: "Wallpaper" },
  { value: "Usb", label: "USB devices" },
  { value: "Print", label: "Printing", warning: "Sandboxed applications can no longer print" },
  { value: "FileChooser", label: "File dialogs", warning: "Sandboxed applications can no longer open or save files chosen by the user" },
  { value: "AppChooser", label: "Open with another application" },
  { value: "Notification", label: "Notifications" },
  { value: "Inhibit", label: "Keeping the session awake" },
  { value: "Email", label: "Compose e-mail" },
  { value: "Account", label: "User account information" },
  { value: "DynamicLauncher", label: "Installing launchers" },
  { value: "Secret", label: "Secret storage", warning: "Applications may lose access to stored passwords" },
];

export const OVERRIDE_DEVICES = ["all", "dri", "input", "kvm", "shm", "usb"];
export const OVERRIDE_SOCKETS = ["x11", "wayland", "fallback-x11", "pulseaudio", "session-bus", "system-bus", "ssh-auth", "pcsc", "cups", "gpg-agent", "inherit-wayland-socket"];
export const OVERRIDE_SHARED = ["network", "ipc"];

const APP_ID_RE = /^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$/;
const BUS_NAME_RE = /^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)+(\.\*)?$/;
const FILESYSTEM_RE = /^(home|host|host-os|host-etc|host-root|xdg-[a-z]+(-[a-z]+)?|~|)(\/[A-Za-z0-9._+@%-]+)*$/;

export const emptyLockdown = (): PortalLockdown => ({
  disableCamera: false,
  disableLocation: false,
  disablePrinting: false,
  disableSaveToDisk: false,
  disableApplicationHandlers: false,
});

export const emptyPortalsContent = (): PortalsContent => ({
  rules: [],
  lockdown: emptyLockdown(),
  disabledPortals: [],
  pinPortalConfig: false,
  overrides: [],
  enforceUserOverrides: false,
  notifyUsersOnRestore: false,
});

export const newPortalRule = (): PortalRule => ({
  appIds: [],
  permission: "PORTAL_PERMISSION_CAMERA",
  decision: "PORTAL_DECISION_DENY",
  includeHostApps: false,
});

export const newPortalOverride = (): PortalOverride => ({
  appIds: [],
  denyFilesystems: [],
  denyDevices: [],
  denySockets: [],
  denyShared: [],
  denyTalkNames: [],
  denySystemTalkNames: [],
});

type Raw = Record<string, unknown>;

const pick = (o: Raw, camel: string, snake: string): unknown => (camel in o ? o[camel] : o[snake]);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const bool = (v: unknown): boolean => v === true;

/** Parses stored content; unknown or malformed parts become defaults. */
export function parsePortalsContent(raw: string): PortalsContent {
  let o: Raw;
  try {
    const parsed: unknown = JSON.parse(raw || "{}");
    o = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Raw) : {};
  } catch {
    o = {};
  }
  const lockRaw = (o.lockdown && typeof o.lockdown === "object" ? o.lockdown : {}) as Raw;
  const rulesRaw = Array.isArray(o.rules) ? (o.rules as Raw[]) : [];
  const overridesRaw = Array.isArray(o.overrides) ? (o.overrides as Raw[]) : [];
  return {
    rules: rulesRaw.filter((r) => r && typeof r === "object").map((r) => ({
      appIds: strings(pick(r, "appIds", "app_ids")),
      permission: (PORTAL_PERMISSIONS.find((p) => p.value === r.permission)?.value ?? "PORTAL_PERMISSION_CAMERA"),
      decision: (PORTAL_DECISIONS.find((d) => d.value === r.decision)?.value ?? "PORTAL_DECISION_DENY"),
      includeHostApps: bool(pick(r, "includeHostApps", "include_host_apps")),
    })),
    lockdown: {
      disableCamera: bool(pick(lockRaw, "disableCamera", "disable_camera")),
      disableLocation: bool(pick(lockRaw, "disableLocation", "disable_location")),
      disablePrinting: bool(pick(lockRaw, "disablePrinting", "disable_printing")),
      disableSaveToDisk: bool(pick(lockRaw, "disableSaveToDisk", "disable_save_to_disk")),
      disableApplicationHandlers: bool(pick(lockRaw, "disableApplicationHandlers", "disable_application_handlers")),
    },
    disabledPortals: strings(pick(o, "disabledPortals", "disabled_portals")),
    pinPortalConfig: bool(pick(o, "pinPortalConfig", "pin_portal_config")),
    overrides: overridesRaw.filter((r) => r && typeof r === "object").map((r) => ({
      appIds: strings(pick(r, "appIds", "app_ids")),
      denyFilesystems: strings(pick(r, "denyFilesystems", "deny_filesystems")),
      denyDevices: strings(pick(r, "denyDevices", "deny_devices")),
      denySockets: strings(pick(r, "denySockets", "deny_sockets")),
      denyShared: strings(pick(r, "denyShared", "deny_shared")),
      denyTalkNames: strings(pick(r, "denyTalkNames", "deny_talk_names")),
      denySystemTalkNames: strings(pick(r, "denySystemTalkNames", "deny_system_talk_names")),
    })),
    enforceUserOverrides: bool(pick(o, "enforceUserOverrides", "enforce_user_overrides")),
    notifyUsersOnRestore: bool(pick(o, "notifyUsersOnRestore", "notify_users_on_restore")),
  };
}

export const lockdownAny = (l: PortalLockdown): boolean => Object.values(l).some(Boolean);

/** Serializes without defaults, so an untouched policy stays "{}". */
export function serializePortalsContent(m: PortalsContent): string {
  const out: Raw = {};
  if (m.rules.length) {
    out.rules = m.rules.map((r) => ({
      ...(r.appIds.length ? { appIds: r.appIds } : {}),
      permission: r.permission,
      decision: r.decision,
      ...(r.includeHostApps ? { includeHostApps: true } : {}),
    }));
  }
  if (lockdownAny(m.lockdown)) {
    out.lockdown = Object.fromEntries(Object.entries(m.lockdown).filter(([, v]) => v));
  }
  if (m.disabledPortals.length) out.disabledPortals = m.disabledPortals;
  if (m.pinPortalConfig) out.pinPortalConfig = true;
  if (m.overrides.length) {
    out.overrides = m.overrides.map((o) => Object.fromEntries(Object.entries(o).filter(([, v]) => (v as string[]).length > 0)));
  }
  if (m.enforceUserOverrides) out.enforceUserOverrides = true;
  if (m.notifyUsersOnRestore) out.notifyUsersOnRestore = true;
  return JSON.stringify(out, null, 2);
}

/** Splits a comma- or space-separated field into entries. */
export const splitList = (v: string): string[] => v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
export const joinList = (v: string[]): string => v.join(", ");

export const appIdsProblem = (ids: string[]): string | null => {
  const bad = ids.find((id) => !APP_ID_RE.test(id) || id.includes("..") || id.length > 255);
  return bad ? `"${bad}" is not an application ID (for example org.mozilla.firefox)` : null;
};

export const permissionLabel = (p: PortalPermissionName): string => PORTAL_PERMISSIONS.find((x) => x.value === p)?.label ?? p;
export const decisionLabel = (d: PortalDecisionName): string => PORTAL_DECISIONS.find((x) => x.value === d)?.label ?? d;
export const portalLabel = (name: string): string => PORTAL_INTERFACES.find((x) => x.value === name)?.label ?? name;

export function ruleProblem(r: PortalRule): string | null {
  const apps = appIdsProblem(r.appIds);
  if (apps) return apps;
  if (r.decision === "PORTAL_DECISION_ASK" && !PORTAL_PERMISSIONS.find((p) => p.value === r.permission)?.ask) {
    return `${permissionLabel(r.permission)} cannot be set to "Ask every time"; choose Deny or Allow`;
  }
  return null;
}

const listProblem = (what: string, vals: string[], ok: (v: string) => boolean): string | null => {
  const bad = vals.find((v) => !ok(v));
  return bad ? `"${bad}" is not a valid ${what}` : null;
};

export function overrideProblem(o: PortalOverride): string | null {
  const apps = appIdsProblem(o.appIds);
  if (apps) return apps;
  const all = [o.denyFilesystems, o.denyDevices, o.denySockets, o.denyShared, o.denyTalkNames, o.denySystemTalkNames];
  if (all.every((l) => l.length === 0)) return "Choose at least one permission to take away";
  return (
    listProblem("filesystem location", o.denyFilesystems, (v) => v.length <= 255 && !v.includes("..") && FILESYSTEM_RE.test(v)) ??
    listProblem("device", o.denyDevices, (v) => OVERRIDE_DEVICES.includes(v)) ??
    listProblem("socket", o.denySockets, (v) => OVERRIDE_SOCKETS.includes(v)) ??
    listProblem("shared subsystem", o.denyShared, (v) => OVERRIDE_SHARED.includes(v)) ??
    listProblem("session bus name", o.denyTalkNames, (v) => BUS_NAME_RE.test(v)) ??
    listProblem("system bus name", o.denySystemTalkNames, (v) => BUS_NAME_RE.test(v))
  );
}

/** The first problem that keeps the policy from being saved, or null. */
export function validatePortalsContent(m: PortalsContent): string | null {
  if (!m.rules.length && !lockdownAny(m.lockdown) && !m.disabledPortals.length && !m.overrides.length && !m.pinPortalConfig) {
    return "Add at least one application rule, lockdown switch, disabled portal or sandbox override";
  }
  const seen = new Map<string, PortalDecisionName>();
  for (let i = 0; i < m.rules.length; i++) {
    const r = m.rules[i];
    const p = ruleProblem(r);
    if (p) return `Application rule ${i + 1}: ${p}`;
    for (const app of r.appIds.length ? r.appIds : ["*"]) {
      const key = `${app}|${r.permission}`;
      const prev = seen.get(key);
      if (prev && prev !== r.decision) {
        return `Application rule ${i + 1}: ${permissionLabel(r.permission)} for ${app === "*" ? "all applications" : app} is decided twice with different results`;
      }
      seen.set(key, r.decision);
    }
  }
  for (let i = 0; i < m.overrides.length; i++) {
    const p = overrideProblem(m.overrides[i]);
    if (p) return `Sandbox override ${i + 1}: ${p}`;
  }
  if (m.enforceUserOverrides && !m.overrides.length) {
    return "Countering personal overrides needs at least one sandbox override";
  }
  return null;
}
