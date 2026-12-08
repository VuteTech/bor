// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * The single frontend registry of policy types.
 *
 * `Policy.type` is a free string on the wire; the server accepts unknown types
 * for forward compatibility. Everything the UI knows *about* a type - label,
 * category, copy for the create wizard, icon, default content and the
 * "has at least one setting" rule - lives here so the wizard, the policies
 * list, the filters, the editor and the dashboard cannot drift apart.
 *
 * Field definitions (which keys a Firefox policy has, etc.) are NOT here: they
 * are generated from the protos (`generated/proto/*_ui.ts`). This file is the
 * hand-written "which types exist" list, which is deliberately kept manual.
 */

import { CRYPTO_REPORT_TYPE, CRYPTO_REPORT_TYPE_LABEL } from "../apiClient/cryptoInventoryApi";
import type { ComponentType } from "react";
import type { SVGIconProps } from "@patternfly/react-icons/dist/esm/createIcon";
import EdgeIcon from "@patternfly/react-icons/dist/esm/icons/edge-icon";
import SlidersHIcon from "@patternfly/react-icons/dist/esm/icons/sliders-h-icon";
import KeyIcon from "@patternfly/react-icons/dist/esm/icons/key-icon";
import LockIcon from "@patternfly/react-icons/dist/esm/icons/lock-icon";
import ShieldAltIcon from "@patternfly/react-icons/dist/esm/icons/shield-alt-icon";
import FingerprintIcon from "@patternfly/react-icons/dist/esm/icons/fingerprint-icon";
import SyncAltIcon from "@patternfly/react-icons/dist/esm/icons/sync-alt-icon";
import UserClockIcon from "@patternfly/react-icons/dist/esm/icons/user-clock-icon";
import CubesIcon from "@patternfly/react-icons/dist/esm/icons/cubes-icon";
import CertificateIcon from "@patternfly/react-icons/dist/esm/icons/certificate-icon";
import TerminalIcon from "@patternfly/react-icons/dist/esm/icons/terminal-icon";
import NetworkIcon from "@patternfly/react-icons/dist/esm/icons/network-icon";
import CogIcon from "@patternfly/react-icons/dist/esm/icons/cog-icon";
import StopwatchIcon from "@patternfly/react-icons/dist/esm/icons/stopwatch-icon";
import DoorOpenIcon from "@patternfly/react-icons/dist/esm/icons/door-open-icon";

import { validateNetworkContent } from "../views/Policies/networkModel";
import { FirefoxMarkIcon } from "../icons/policyTypes/FirefoxMarkIcon";
import { ThunderbirdMarkIcon } from "../icons/policyTypes/ThunderbirdMarkIcon";
import { ChromeMarkIcon } from "../icons/policyTypes/ChromeMarkIcon";
import { KdeMarkIcon } from "../icons/policyTypes/KdeMarkIcon";
import { FlatpakMarkIcon } from "../icons/policyTypes/FlatpakMarkIcon";
import { hasAnyKConfigContent, parseKConfigContent } from "../views/Policies/editors/kconfigModel";
import { parseSystemdContent, validateSystemdContent } from "../views/Policies/systemdModel";
import { parseSelinuxContent, validateSelinuxContent } from "../views/Policies/selinuxModel";
import { parseApparmorContent, validateApparmorContent } from "../views/Policies/apparmorModel";
import { parseUpdatesContent, validateUpdatesContent } from "../views/Policies/updatesModel";
import { parsePortalsContent, validatePortalsContent } from "../views/Policies/portalsModel";

export type PolicyTypeId =
  | "Firefox"
  | "Thunderbird"
  | "Chrome"
  | "Edge"
  | "Kconfig"
  | "Dconf"
  | "Polkit"
  | "Firewalld"
  | "Systemd"
  | "Selinux"
  | "CryptoPolicy"
  | "SshServer"
  | "Network"
  | "Apparmor"
  | "Updates"
  | "SessionAccess"
  | "Package"
  | "Flatpak"
  | "Portals"
  | "DiskEncryption";

export type PolicyTypeCategory = "browsers" | "desktop" | "system";

export interface PolicyTypeDef {
  /** Wire value stored in `Policy.type`. Never shown alone when a label exists. */
  id: PolicyTypeId;
  /** Human label ("KDE Plasma"). */
  label: string;
  /** Technical name shown as a subtitle when it differs from the label ("Kconfig"). */
  technicalName?: string;
  category: PolicyTypeCategory;
  /** One line for the tile body (≤ 60 characters). */
  tagline: string;
  /** Two or three sentences for the description panel. */
  description: string;
  /** What the agent writes or controls on the node. */
  manages: string[];
  /** Which desktops / applications the type applies to. */
  appliesTo: string[];
  /** Two or three example uses. */
  examples: string[];
  /** User documentation, when it exists. */
  docsHref?: string;
  /** Flat single-colour icon, PatternFly-icon compatible. */
  Icon: ComponentType<SVGIconProps>;
  /** Empty content a freshly-created policy of this type starts from. */
  defaultContent: () => string;
  /**
   * Returns null when the content is complete enough to be saved, otherwise the
   * message to show. Mirrors the server's structural checks so the admin sees
   * the problem before a round trip. "At least one setting" is the rule for
   * every type: the server never accepts an empty policy.
   */
  validateContent: (content: string) => string | null;
}

export const POLICY_TYPE_CATEGORIES: { id: PolicyTypeCategory; label: string }[] = [
  { id: "browsers", label: "Browsers & mail" },
  { id: "desktop", label: "Desktop environment" },
  { id: "system", label: "System & security" },
];

const DOCS_BASE = "https://github.com/VuteTech/Bor/blob/master/doc/policy-types";

const pretty = (v: unknown) => JSON.stringify(v, null, 2);

function parseObject(content: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(content || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** "At least one key" rule shared by the browser policy types. */
const requireAnyKey =
  (product: string) =>
  (content: string): string | null => {
    const parsed = parseObject(content);
    if (!parsed) return `${product} policy content is not valid JSON`;
    if (Object.keys(parsed).length === 0) {
      return `At least one ${product} policy setting must be selected and configured before saving`;
    }
    return null;
  };

/** "At least one element in `field`" rule for the rule/entry-based types. */
const requireNonEmptyList =
  (product: string, field: string, message: string) =>
  (content: string): string | null => {
    const parsed = parseObject(content);
    if (!parsed) return `${product} policy content is not valid JSON`;
    const list = parsed[field];
    if (!Array.isArray(list) || list.length === 0) return message;
    return null;
  };

function validateCryptoPolicy(content: string): string | null {
  const parsed = parseObject(content);
  if (!parsed) return "Crypto policy content is not valid JSON";
  const name = /^[A-Z0-9][A-Z0-9_-]{0,63}$/;
  const profile = parsed.profile;
  if (typeof profile !== "string" || profile === "") return "Choose a profile before saving";
  if (!name.test(profile)) return `Profile "${profile}": use capital letters, digits, - and _`;
  if (profile === "FIPS") return "The FIPS profile is not managed here";
  const seen = new Set<string>();
  for (const field of ["subpolicies", "optionalSubpolicies"]) {
    const list = parsed[field];
    if (list === undefined) continue;
    if (!Array.isArray(list)) return "Subpolicies must be a list";
    for (const sub of list) {
      if (typeof sub !== "string" || !name.test(sub)) return `Subpolicy "${String(sub)}": use capital letters, digits, - and _`;
      if (seen.has(sub)) return `Subpolicy "${sub}" is listed more than once`;
      seen.add(sub);
    }
  }
  return null;
}

const SSH_PUBLIC_KEY_RE =
  /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{32,}={0,2}( [A-Za-z0-9@._:+-]{1,128})?$/;

function validateSshServer(content: string): string | null {
  const parsed = parseObject(content);
  if (!parsed) return "SSH server policy content is not valid JSON";
  const name = /^[a-z0-9][a-z0-9@._+-]{0,79}$/;
  let set = false;
  for (const field of ["kexAlgorithms", "ciphers", "macs", "hostKeyAlgorithms", "pubkeyAcceptedAlgorithms"]) {
    const list = parsed[field];
    if (list === undefined) continue;
    if (!Array.isArray(list)) return "Algorithm lists must be lists";
    const seen = new Set<string>();
    for (const alg of list) {
      if (typeof alg !== "string" || !name.test(alg)) return `"${String(alg)}" is not an algorithm name`;
      if (seen.has(alg)) return `"${alg}" is listed more than once`;
      seen.add(alg);
    }
    set = set || list.length > 0;
  }
  const size = parsed.requiredRsaSize;
  if (size !== undefined && size !== 0) {
    if (typeof size !== "number" || size < 2048 || size > 16384) return "The smallest RSA key size must be between 2048 and 16384 bits";
    set = true;
  }
  const choices: [string, string[]][] = [
    ["permitRootLogin", ["yes", "prohibit-password", "forced-commands-only", "no"]],
    ["allowTcpForwarding", ["yes", "local", "remote", "no"]],
    ["logLevel", ["QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG"]],
    ["authorizedKeysLocation", ["home", "system", "none"]],
  ];
  for (const [field, allowed] of choices) {
    const v = parsed[field];
    if (v === undefined || v === "") continue;
    if (typeof v !== "string" || !allowed.includes(v)) return `${field} has an unknown value`;
    set = true;
  }
  if (parsed.banner !== undefined && parsed.banner !== "") {
    if (typeof parsed.banner !== "string" || parsed.banner.length > 4096) return "The banner is too long (at most 4096 characters)";
    set = true;
  }
  if (parsed.replaceWeakHostKeys === true) set = true;
  for (const field of [
    "pubkeyAuthentication",
    "passwordAuthentication",
    "kbdInteractiveAuthentication",
    "gssapiAuthentication",
    "permitEmptyPasswords",
    "allowAgentForwarding",
    "x11Forwarding",
    "permitTunnel",
  ]) {
    if (parsed[field] === undefined) continue;
    if (typeof parsed[field] !== "boolean") return `${field} must be true or false`;
    set = true;
  }
  if (parsed.permitEmptyPasswords === true) return "Empty passwords cannot be allowed by policy";
  const method = "(publickey|password|keyboard-interactive|gssapi-with-mic|hostbased)";
  const methods = new RegExp(`^${method}(,${method})*$`);
  const lists: [string, RegExp, string][] = [
    ["authenticationMethods", methods, "is not a combination of authentication methods"],
    ["allowGroups", /^[A-Za-z0-9_][A-Za-z0-9_.@$-]{0,63}$/, "is not a group name"],
    ["trustedUserCaKeys", SSH_PUBLIC_KEY_RE, "is not a public key (type, key and an optional comment without spaces)"],
    ["revokedKeys", SSH_PUBLIC_KEY_RE, "is not a public key (type, key and an optional comment without spaces)"],
  ];
  for (const [field, pattern, message] of lists) {
    const list = parsed[field];
    if (list === undefined) continue;
    if (!Array.isArray(list)) return `${field} must be a list`;
    for (const item of list) {
      if (typeof item !== "string" || !pattern.test(item)) return `"${String(item)}" ${message}`;
    }
    set = set || list.length > 0;
  }
  const limits: [string, number, number, string][] = [
    ["maxAuthTries", 1, 100, "Authentication attempts must be between 1 and 100"],
    ["loginGraceTimeSeconds", 10, 3600, "The time allowed to log in must be between 10 and 3600 seconds"],
    ["clientAliveIntervalSeconds", 15, 3600, "The idle probe interval must be between 15 and 3600 seconds"],
    ["clientAliveCountMax", 1, 10, "Unanswered probes must be between 1 and 10"],
    ["maxSessions", 1, 100, "Sessions per connection must be between 1 and 100"],
  ];
  for (const [field, min, max, message] of limits) {
    const n = parsed[field];
    if (n === undefined || n === 0) continue;
    if (typeof n !== "number" || n < min || n > max) return message;
    set = true;
  }
  return set ? null : "Set at least one setting before saving";
}

function validateSessionAccess(content: string): string | null {
  type SaWin = { days?: string[]; start?: string; end?: string };
  type SaRule = { users?: string[]; groups?: string[]; windows?: SaWin[] };
  const parsed = parseObject(content) as { rules?: SaRule[] } | null;
  if (!parsed) return "Session access policy content is not valid JSON";
  if (!Array.isArray(parsed.rules) || parsed.rules.length === 0) return "Add at least one rule before saving";
  for (const [i, rule] of parsed.rules.entries()) {
    const targets = [...(rule.users ?? []), ...(rule.groups ?? [])].filter((t) => t.trim() !== "");
    if (targets.length === 0) return `Rule ${i + 1}: add at least one user or group`;
    const windows = rule.windows ?? [];
    if (windows.length === 0) return `Rule ${i + 1}: add at least one allowed period`;
    for (const [w, win] of windows.entries()) {
      if (!win.days || win.days.length === 0) return `Rule ${i + 1}, period ${w + 1}: select at least one day`;
      if (!win.start || !win.end) return `Rule ${i + 1}, period ${w + 1}: set both a start and an end time`;
    }
  }
  return null;
}

export const POLICY_TYPES: Record<PolicyTypeId, PolicyTypeDef> = {
  Firefox: {
    id: "Firefox",
    label: "Firefox",
    category: "browsers",
    tagline: "Browser policies: updates, privacy, security, restrictions",
    description:
      "Enterprise policies for Firefox ESR, delivered as policies.json. Control updates, privacy and telemetry, security settings, extensions and what users are allowed to change.",
    manages: [
      "/etc/firefox/policies/policies.json",
      "Flatpak Firefox system-config extension (org.mozilla.firefox.systemconfig)",
    ],
    appliesTo: ["Firefox ESR from distribution packages or Flatpak"],
    examples: [
      "Disable telemetry and Firefox Studies",
      "Pin the update channel and block manual updates",
      "Block or force-install extensions",
    ],
    Icon: FirefoxMarkIcon,
    defaultContent: () => "{}",
    validateContent: requireAnyKey("Firefox"),
  },
  Thunderbird: {
    id: "Thunderbird",
    label: "Thunderbird",
    category: "browsers",
    tagline: "Mail client policies: updates, privacy, security",
    description:
      "Enterprise policies for Thunderbird, using the same policies.json mechanism as Firefox. Control updates, privacy, security and which features users may change.",
    manages: [
      "/etc/thunderbird/policies/policies.json",
      "Flatpak Thunderbird system-config extension (net.thunderbird.Thunderbird.systemconfig)",
    ],
    appliesTo: ["Thunderbird from distribution packages or Flatpak"],
    examples: [
      "Disable telemetry and data reporting",
      "Lock the update channel",
      "Restrict add-on installation",
    ],
    Icon: ThunderbirdMarkIcon,
    defaultContent: () => "{}",
    validateContent: requireAnyKey("Thunderbird"),
  },
  Chrome: {
    id: "Chrome",
    label: "Chrome",
    technicalName: "Chrome and Chromium",
    category: "browsers",
    tagline: "Browser policies for Google Chrome and Chromium",
    description:
      "Managed policies for Google Chrome and Chromium on Linux. Control sign-in and sync, extensions, URL block and allow lists, updates, privacy and security.",
    manages: [
      "/etc/opt/chrome/policies/managed",
      "/etc/chromium/policies/managed and /etc/chromium-browser/policies/managed",
      "Flatpak Chromium system-policies extension",
    ],
    appliesTo: ["Google Chrome and Chromium from packages or Flatpak"],
    examples: [
      "Block URLs and set the home and start pages",
      "Force-install or block extensions",
      "Turn off password saving and browser sync",
    ],
    Icon: ChromeMarkIcon,
    defaultContent: () => "{}",
    validateContent: requireAnyKey("Chrome"),
  },
  Edge: {
    id: "Edge",
    label: "Microsoft Edge",
    category: "browsers",
    tagline: "Browser policies for Microsoft Edge on Linux",
    description:
      "Managed policies for Microsoft Edge on Linux. The catalogue contains the settings that apply to Linux; Windows-only groups are left out.",
    manages: ["/etc/opt/edge/policies/managed"],
    appliesTo: ["Microsoft Edge for Linux"],
    examples: [
      "Block URLs and set the home page",
      "Control extensions and sign-in",
      "Disable telemetry and personalisation",
    ],
    Icon: EdgeIcon,
    defaultContent: () => "{}",
    validateContent: requireAnyKey("Edge"),
  },
  Kconfig: {
    id: "Kconfig",
    label: "KDE Plasma",
    technicalName: "Kconfig",
    category: "desktop",
    tagline: "Kiosk restrictions, System Settings lockdown, any KDE setting",
    description:
      "KDE Plasma and KDE application configuration written as system-wide defaults or immutable settings. Pick from a catalogue of Kiosk restrictions, screen lock, session, power, appearance, privacy and application settings, hide System Settings modules, restrict KIO URL schemes, or write any KConfig key.",
    manages: [
      "System-wide KDE configuration under /etc/bor/xdg (immutable [$i] entries)",
      "/etc/xdg/plasma-workspace/env/zz-bor.sh and /etc/profile.d/99-bor.sh, which put that directory first in XDG_CONFIG_DIRS",
    ],
    appliesTo: ["KDE Plasma 5 and 6"],
    examples: [
      "Hide System Settings modules from users",
      "Disable the run command and terminal access",
      "Enforce screen locking after inactivity",
    ],
    Icon: KdeMarkIcon,
    defaultContent: () => "{}",
    validateContent: (content) => {
      const parsed = parseObject(content);
      if (!parsed) return "KConfig policy content is not valid JSON";
      if (!hasAnyKConfigContent(parseKConfigContent(content).content)) {
        return "At least one KDE setting, System Settings module or URL rule must be configured before saving";
      }
      return null;
    },
  },
  Dconf: {
    id: "Dconf",
    label: "Dconf",
    category: "desktop",
    tagline: "Mandatory GSettings keys for GNOME and other dconf desktops",
    description:
      "System-wide dconf settings with optional locks, for GNOME and every other desktop or application that keeps its configuration in GSettings. Keys are picked from the schemas installed on the server.",
    manages: ["/etc/dconf/db/<database>.d/ keyfiles and locks", "dconf database update after each change"],
    appliesTo: ["GNOME and other GSettings-based desktops and applications"],
    examples: [
      "Set and lock the desktop background and lock screen",
      "Disable user switching or removable-media automount",
      "Pre-configure GNOME Shell favourites",
    ],
    docsHref: `${DOCS_BASE}/dconf.md`,
    Icon: SlidersHIcon,
    defaultContent: () => pretty({ entries: [], db_name: "local" }),
    validateContent: requireNonEmptyList(
      "Dconf",
      "entries",
      "At least one dconf entry must be configured before saving",
    ),
  },
  Polkit: {
    id: "Polkit",
    label: "Polkit",
    category: "system",
    tagline: "Who may run privileged actions",
    description:
      "PolicyKit authorization rules: decide which users and groups may run privileged actions such as mounting drives, managing services or installing packages. Rules are evaluated in order and the first match wins.",
    manages: ["/etc/polkit-1/rules.d/ JavaScript rules"],
    appliesTo: ["Any desktop that uses polkit (GNOME, KDE Plasma and most others)"],
    examples: [
      "Let a helpdesk group manage network connections",
      "Deny package installation for standard users",
      "Require administrator authentication for power actions",
    ],
    docsHref: `${DOCS_BASE}/polkit.md`,
    Icon: KeyIcon,
    defaultContent: () => pretty({ rules: [] }),
    validateContent: requireNonEmptyList(
      "Polkit",
      "rules",
      "At least one polkit rule must be configured before saving",
    ),
  },
  Firewalld: {
    id: "Firewalld",
    label: "Firewall",
    technicalName: "firewalld",
    category: "system",
    tagline: "Zone services, ports, rich rules and target",
    description:
      "Permanent firewalld zone configuration: allowed services and ports, rich rules and the zone target. Policies bound to the same node are merged into one zone definition.",
    manages: ["/etc/firewalld/zones/<zone>.xml", "firewalld reload after each change"],
    appliesTo: ["Nodes running firewalld"],
    examples: [
      "Allow SSH and a remote-support port",
      "Block everything except the corporate VPN",
      "Open a printer port only on the office zone",
    ],
    Icon: ShieldAltIcon,
    defaultContent: () => "{}",
    validateContent: (content) => {
      const parsed = parseObject(content);
      if (!parsed) return "Firewalld policy content is not valid JSON";
      if (Object.keys(parsed).length === 0) {
        return "Configure at least one firewall setting (service, port, or rich rule) before saving";
      }
      return null;
    },
  },
  Systemd: {
    id: "Systemd",
    label: "Services & timers",
    technicalName: "systemd",
    category: "system",
    tagline: "Service state, timer schedules and scheduled tasks",
    description:
      "Enable, disable or mask systemd services and timers, keep them running or stopped, override timer schedules and service settings with drop-ins that survive package updates, and deploy scheduled tasks (a script with a timer or boot trigger). Policies bound to the same node are merged per unit by binding priority.",
    manages: [
      "Unit enablement and running state through systemd",
      "/etc/systemd/system/<unit>.d/90-bor.conf drop-ins",
      "/etc/systemd/system/bor-<task>.service and .timer with /etc/bor/systemd/<task>.sh",
      "/etc/systemd/system-preset/10-bor.preset (optional)",
      "/var/lib/bor/agent/systemd-state.json (original states, restored on removal)",
    ],
    appliesTo: ["Every node with systemd as the init system"],
    examples: [
      "Mask avahi-daemon and disable Bluetooth on office desktops",
      "Move the weekly fstrim and update timers into a maintenance window",
      "Run a nightly cache cleanup script on lab machines and see failed runs on the compliance page",
    ],
    docsHref: `${DOCS_BASE}/systemd.md`,
    Icon: StopwatchIcon,
    defaultContent: () => pretty({ units: [] }),
    validateContent: (content) => {
      if (!parseObject(content)) return "Systemd policy content is not valid JSON";
      return validateSystemdContent(parseSystemdContent(content));
    },
  },
  CryptoPolicy: {
    id: "CryptoPolicy",
    label: "System crypto policy",
    technicalName: "crypto-policies",
    category: "system",
    tagline: "The system-wide cryptography profile",
    description:
      "Set the system-wide cryptographic policy that OpenSSL, GnuTLS, NSS, OpenSSH and other libraries follow: a base profile such as DEFAULT or FUTURE, with subpolicies on top, for example the post-quantum one. A node has one crypto policy, so the policy with the highest binding priority applies. Nodes without crypto-policies report the policy as inapplicable.",
    manages: [
      "The active policy, through update-crypto-policies --set",
      "/etc/crypto-policies/config",
      "/var/lib/bor/agent/crypto-policy-state.json (the previous policy, restored on removal)",
    ],
    appliesTo: ["Nodes that ship crypto-policies (Fedora, RHEL, Rocky, AlmaLinux, openSUSE)"],
    examples: [
      "Turn on post-quantum key exchange on every desktop that offers it",
      "Move a department to the FUTURE profile ahead of the rest of the fleet",
      "Stop anyone from switching a workstation to LEGACY",
    ],
    docsHref: `${DOCS_BASE}/crypto-policy.md`,
    Icon: CertificateIcon,
    defaultContent: () => pretty({ profile: "DEFAULT", optionalSubpolicies: ["PQ"] }),
    validateContent: validateCryptoPolicy,
  },
  Network: {
    id: "Network",
    label: "Network",
    technicalName: "NetworkManager",
    category: "system",
    tagline: "Wi-Fi, wired, VPN, WireGuard and MACsec profiles, device certificates and NetworkManager settings",
    description:
      "Deliver network connection profiles to the nodes: personal and enterprise Wi-Fi, wired 802.1X, MACsec, WireGuard and VPNs (OpenVPN, IKEv2 with strongSwan or Libreswan, OpenConnect, L2TP), with the CA certificates that validate the other side, DNS, routes, proxy and firewall zone per network. Nodes can request a device certificate for themselves, from the Bor server's certificate authority or from the organisation's over EST or SCEP, and renew it in time. Passwords and keys stored in a policy are encrypted on the server and never shown again. The agent creates the profiles through NetworkManager and restores them when they are changed on the node. A change that would cut a node off from the Bor server is undone on that node, and a new version can go to a few nodes first. Policies bound to the same node add up; a connection name defined twice goes to the higher binding priority. Nodes without NetworkManager report the policy as inapplicable.",
    manages: [
      "NetworkManager connection profiles (stored by NetworkManager, usually in /etc/NetworkManager/system-connections)",
      "/etc/bor/network (CA certificates, device certificates and keys, WireGuard and OpenVPN keys)",
      "/etc/NetworkManager/conf.d/90-bor.conf, when the policy sets NetworkManager settings",
    ],
    appliesTo: ["Nodes that run NetworkManager 1.20 or newer"],
    examples: [
      "Put the corporate WPA3-Enterprise Wi-Fi on every laptop, with the RADIUS server's CA certificate",
      "Sign wired ports in with 802.1X and the machine's certificate",
      "Give the guest Wi-Fi a lower priority and its own firewall zone",
    ],
    docsHref: `${DOCS_BASE}/network.md`,
    Icon: NetworkIcon,
    defaultContent: () => pretty({ connections: [] }),
    validateContent: validateNetworkContent,
  },
  SshServer: {
    id: "SshServer",
    label: "SSH server",
    technicalName: "sshd",
    category: "system",
    tagline: "Logins, access, certificates and algorithms of the OpenSSH server",
    description:
      "Control how users authenticate to the OpenSSH server (root login, passwords, keys, required method combinations), which groups may log in, which certificate authorities and keys are trusted or revoked, session limits and forwarding, and which key exchange algorithms, ciphers, MACs and signature algorithms it offers. Weak host keys can be replaced. The agent writes a drop-in file, checks it with sshd -t before reloading the server and takes it back if sshd refuses it. Policies bound to the same node are merged per setting by binding priority. Nodes without an SSH server report the policy as inapplicable.",
    manages: [
      "/etc/ssh/sshd_config.d/00-bor.conf",
      "/etc/ssh/bor-banner, /etc/ssh/bor-user-ca.pub and /etc/ssh/bor-revoked-keys, when the policy sets them",
      "Weak host keys in /etc/ssh, when the policy asks to replace them",
      "A reload of the running SSH server after a change",
    ],
    appliesTo: ["Nodes with the OpenSSH server whose sshd_config includes /etc/ssh/sshd_config.d/*.conf"],
    examples: [
      "Turn off password and root logins and let only the IT support group in",
      "Require a key and a one-time code for every login",
      "Offer post-quantum key exchange first and refuse RSA keys below 3072 bits",
    ],
    docsHref: `${DOCS_BASE}/ssh-server.md`,
    Icon: TerminalIcon,
    defaultContent: () =>
      pretty({
        kexAlgorithms: [
          "mlkem768x25519-sha256",
          "sntrup761x25519-sha512",
          "sntrup761x25519-sha512@openssh.com",
          "curve25519-sha256",
          "curve25519-sha256@libssh.org",
          "ecdh-sha2-nistp384",
          "ecdh-sha2-nistp521",
          "diffie-hellman-group16-sha512",
          "diffie-hellman-group18-sha512",
        ],
      }),
    validateContent: validateSshServer,
  },
  Selinux: {
    id: "Selinux",
    label: "SELinux",
    category: "system",
    tagline: "Enforcement mode, booleans, exceptions and modules",
    description:
      "Keep SELinux enforcing on RHEL, Fedora and SUSE desktops and manage its booleans, per-domain permissive exceptions, policy modules, Bor-deployed CIL modules, file contexts and login mappings. Policies bound to the same node are merged per key by binding priority; nodes without SELinux report the policy as inapplicable unless it requires SELinux.",
    manages: [
      "The runtime mode and SELINUX= in /etc/selinux/config",
      "Booleans through setsebool -P",
      "Bor modules bor-permissive, bor-filecontexts and bor-<name> at semodule priority 450, with their sources in /etc/bor/selinux",
      "Login mappings through semanage login",
      "/var/lib/bor/agent/selinux-state.json (original values, restored on removal)",
    ],
    appliesTo: ["Nodes that run SELinux (Fedora, RHEL, Rocky, AlmaLinux, SLES 16, openSUSE Leap 16)"],
    examples: [
      "Keep every RHEL desktop enforcing and flag the ones someone switched to permissive",
      "Allow NFS home directories and deny ptrace fleet-wide",
      "Make a third-party agent's domain permissive instead of the whole system",
    ],
    docsHref: `${DOCS_BASE}/selinux.md`,
    Icon: ShieldAltIcon,
    defaultContent: () => pretty({ requireActive: true }),
    validateContent: (content) => {
      if (!parseObject(content)) return "SELinux policy content is not valid JSON";
      return validateSelinuxContent(parseSelinuxContent(content));
    },
  },
  Apparmor: {
    id: "Apparmor",
    label: "AppArmor",
    category: "system",
    tagline: "Profile modes, user namespace restriction and custom profiles",
    description:
      "Keep AppArmor enabled on Ubuntu, Debian and SUSE 15 desktops, set the mode of vendor profiles by name or pattern, control the user namespace restriction, deploy custom profiles (for example the stub that lets one application use sandboxes), add site-local rules to vendor profiles and extra home directory roots. Nodes without AppArmor report the policy as inapplicable unless it requires AppArmor.",
    manages: [
      "disable/ and force-complain/ links under /etc/apparmor.d (vendor files stay untouched)",
      "/etc/apparmor.d/bor-<name> profiles, checked with apparmor_parser before loading",
      "A managed block in /etc/apparmor.d/local/<profile> and tunables/home.d/bor",
      "/etc/sysctl.d/zz-bor-apparmor.conf for the user namespace switches",
      "/var/lib/bor/agent/apparmor-state.json (original states, restored on removal)",
    ],
    appliesTo: ["Nodes that run AppArmor (Ubuntu, Debian, SLES 15, openSUSE Leap 15)"],
    examples: [
      "Enforce every vendor profile on the Ubuntu fleet and see which ones cannot be",
      "Allow user namespaces for an in-house Electron application on Ubuntu 24.04",
      "Add NFS home directories to every profile's @{HOMEDIRS}",
    ],
    docsHref: `${DOCS_BASE}/apparmor.md`,
    Icon: FingerprintIcon,
    defaultContent: () => pretty({ requireEnabled: true }),
    validateContent: (content) => {
      if (!parseObject(content)) return "AppArmor policy content is not valid JSON";
      return validateApparmorContent(parseApparmorContent(content));
    },
  },
  Updates: {
    id: "Updates",
    label: "Software updates",
    category: "system",
    tagline: "Unattended updates, schedule, holds and the reboot",
    description:
      "Configure the distribution's unattended update engine (dnf-automatic, unattended-upgrades, os-update, rpm-ostree): what is installed without a person, when, which packages are held back, and when the node reboots afterwards. Every node reports its pending updates and whether it needs a reboot.",
    manages: [
      "The engine configuration (/etc/dnf/automatic.conf, /etc/apt/apt.conf.d/90bor-updates, /etc/os-update.conf, /etc/rpm-ostreed.conf)",
      "The engine timer and a schedule drop-in (90-bor.conf)",
      "Holds (dnf excludepkgs, apt Package-Blacklist, zypper locks)",
      "The reboot after updates: window, logged-in users, forced reboots with a warning",
      "/var/lib/bor/agent/updates-state.json (original states, restored on removal)",
    ],
    appliesTo: ["Every node with dnf, apt, zypper or rpm-ostree; the engine package is installed when missing"],
    examples: [
      "Workstations install security updates nightly and reboot between 03:00 and 05:00 when nobody is logged in",
      "Servers install everything and never reboot on their own",
      "A pilot group with a tighter schedule before the fleet",
    ],
    Icon: SyncAltIcon,
    defaultContent: () => "{}",
    validateContent: (content) => {
      if (!parseObject(content)) return "Software updates policy content is not valid JSON";
      return validateUpdatesContent(parseUpdatesContent(content));
    },
  },
  SessionAccess: {
    id: "SessionAccess",
    label: "Session Access",
    category: "system",
    tagline: "When users and groups may use the desktop",
    description:
      "Weekly time windows per user or group. When a window ends the session is locked or logged off after warnings, and PAM (optionally SSH too) keeps the machine closed until the next allowed period.",
    manages: [
      "systemd-logind session lock and terminate",
      "/etc/security/time.conf (pam_time) and the PAM stack",
      "sshd, through PAM, when SSH enforcement is enabled",
    ],
    appliesTo: ["GNOME and KDE Plasma sessions; PAM for logins and SSH"],
    examples: [
      "Computer-lab hours for student accounts",
      "Lock shared kiosks outside opening hours",
      "Log contractors off at the end of their shift",
    ],
    docsHref: `${DOCS_BASE}/session-access.md`,
    Icon: UserClockIcon,
    defaultContent: () => pretty({ rules: [], enforcePam: true, includeSsh: false }),
    validateContent: validateSessionAccess,
  },
  Package: {
    id: "Package",
    label: "Package",
    category: "system",
    tagline: "Repositories and packages to install or remove",
    description:
      "Software repositories (deb822, PPA, COPR, .ymp) and the packages that must be installed or removed, applied through PackageKit on every supported distribution.",
    manages: [
      "/etc/apt/sources.list.d and /etc/apt/trusted.gpg.d",
      "/etc/yum.repos.d and /etc/pki/rpm-gpg",
      "/etc/zypp/repos.d",
      "Package install and removal through PackageKit",
    ],
    appliesTo: ["Debian, Ubuntu, Fedora, RHEL-family and openSUSE nodes"],
    examples: [
      "Install the corporate VPN client everywhere",
      "Remove games and other unwanted packages",
      "Add a vendor repository together with its signing key",
    ],
    Icon: CubesIcon,
    defaultContent: () =>
      pretty({ repositories: [], packages: [], updateCache: true, allowDowngrade: false }),
    validateContent: (content) => {
      const parsed = parseObject(content) as { repositories?: unknown[]; packages?: unknown[] } | null;
      if (!parsed) return "Package policy content is not valid JSON";
      const repos = Array.isArray(parsed.repositories) ? parsed.repositories.length : 0;
      const pkgs = Array.isArray(parsed.packages) ? parsed.packages.length : 0;
      if (repos + pkgs === 0) return "Add at least one repository or package before saving";
      return null;
    },
  },
  Flatpak: {
    id: "Flatpak",
    label: "Flatpak apps",
    technicalName: "flatpak",
    category: "system",
    tagline: "Remotes, apps and update settings for Flatpak",
    description:
      "Flatpak remotes to configure on each node (Flathub or your own repositories, with subsets and allow/deny filters) and the applications that must be present, kept up to date or removed. Apps are picked from the server-indexed catalog.",
    manages: [
      "Flatpak remotes in the system installation",
      "/etc/bor/flatpak/*.flatpakrepo, *.filter and *.gpg",
      "Installed Flatpak applications and periodic updates",
    ],
    appliesTo: ["Nodes with flatpak installed (inapplicable elsewhere)"],
    examples: [
      "Install Firefox and LibreOffice from Flathub everywhere",
      "Allow only verified Flathub apps on shared desktops",
      "Add an internal remote and keep its apps updated nightly",
    ],
    docsHref: `${DOCS_BASE}/flatpak.md`,
    Icon: FlatpakMarkIcon,
    defaultContent: () => pretty({ remotes: [], apps: [], autoUpdate: false, uninstallUnused: false }),
    validateContent: (content) => {
      const parsed = parseObject(content) as { remotes?: unknown[]; apps?: unknown[] } | null;
      if (!parsed) return "Flatpak policy content is not valid JSON";
      const remotes = Array.isArray(parsed.remotes) ? parsed.remotes.length : 0;
      const apps = Array.isArray(parsed.apps) ? parsed.apps.length : 0;
      if (remotes + apps === 0) return "Add at least one remote or application before saving";
      return null;
    },
  },
  Portals: {
    id: "Portals",
    label: "Desktop portals",
    technicalName: "xdg-desktop-portal",
    category: "desktop",
    tagline: "What sandboxed applications may ask the desktop for",
    description:
      "Decide per application, or for all of them, what Flatpak applications get through the desktop portals: camera, location, background activity, notifications, screenshots, wallpaper and USB devices. Switch whole portals off (screen sharing, remote desktop), lock accesses for everybody the GNOME way, and take static sandbox permissions away so applications have to ask.",
    manages: [
      "The portal permission store of every logged-in user (set over the session bus, restored when changed)",
      "/var/lib/flatpak/overrides (denials added to the global and per-application overrides)",
      "/etc/xdg-desktop-portal/*portals.conf, and /etc/bor/portals with a service drop-in when the configuration is pinned",
      "/etc/dconf/db/local.d/90-bor-portals with locks (GNOME lockdown settings)",
      "/var/lib/bor/agent/portals-state.json (original values, restored on removal)",
    ],
    appliesTo: ["Desktops with xdg-desktop-portal; sandbox overrides need Flatpak, lockdown needs dconf"],
    examples: [
      "No application gets the camera, except the approved meeting client",
      "Screen sharing and remote desktop are switched off on exam workstations",
      "Applications lose direct access to the home directory and have to use the file dialog",
    ],
    docsHref: `${DOCS_BASE}/portals.md`,
    Icon: DoorOpenIcon,
    defaultContent: () => "{}",
    validateContent: (content) => {
      if (!parseObject(content)) return "Desktop portals policy content is not valid JSON";
      return validatePortalsContent(parsePortalsContent(content));
    },
  },
  DiskEncryption: {
    id: "DiskEncryption",
    label: "Disk encryption",
    technicalName: "LUKS",
    category: "system",
    tagline: "TPM2, Tang and escrowed recovery keys for LUKS2 volumes",
    description:
      "Full-disk encryption management for LUKS2 volumes: verify encryption coverage, unlock automatically with the TPM or your Tang servers, and escrow a per-volume recovery key on the Bor server - revealed only with its own permission, re-authentication and a full audit trail.",
    manages: [
      "LUKS2 keyslots and tokens (systemd-cryptenroll, clevis)",
      "Escrowed recovery keys with automatic rotation",
      "/etc/dracut.conf.d/90-bor-disk-encryption.conf and crypttab options (manage mode)",
    ],
    appliesTo: ["Nodes with LUKS2-encrypted volumes (dracut systems for TPM2 unlocking)"],
    examples: [
      "Escrow recovery keys for every laptop, BitLocker-style",
      "Unlock desktops on the office network via Tang, prompt elsewhere",
      "Require encryption and Secure Boot fleet-wide",
    ],
    docsHref: `${DOCS_BASE}/disk-encryption.md`,
    Icon: LockIcon,
    defaultContent: () =>
      pretty({
        requireEncryption: true,
        volumeScope: "LUKS_VOLUME_SCOPE_SYSTEM",
        tpm2: { enabled: true, pcrProfile: "TPM_PCR_PROFILE_SECURE_BOOT", autoReseal: true },
        recovery: { escrow: true, rotationIntervalDays: 180, rotateAfterReveal: true, serverAssistedRotation: true },
        initramfsMode: "INITRAMFS_MODE_VERIFY_ONLY",
      }),
    validateContent: (content) => {
      type DeTang = { enabled?: boolean; servers?: { url?: string; thumbprint?: string }[] };
      const parsed = parseObject(content) as {
        requireEncryption?: boolean;
        requireTpm2?: boolean;
        requireSecureBoot?: boolean;
        tpm2?: { enabled?: boolean };
        tang?: DeTang;
        recovery?: { escrow?: boolean };
      } | null;
      if (!parsed) return "Disk encryption policy content is not valid JSON";
      const anyControl =
        parsed.requireEncryption === true ||
        parsed.requireTpm2 === true ||
        parsed.requireSecureBoot === true ||
        parsed.tpm2?.enabled === true ||
        parsed.tang?.enabled === true ||
        parsed.recovery?.escrow === true;
      if (!anyControl) return "Require encryption or enable at least one protector before saving";
      if (parsed.tang?.enabled === true) {
        const servers = Array.isArray(parsed.tang.servers) ? parsed.tang.servers : [];
        if (servers.length === 0) return "The Tang protector needs at least one server";
        if (servers.some((s) => !s.thumbprint)) {
          return "Every Tang server needs its confirmed signing thumbprint";
        }
      }
      return null;
    },
  },
};

/** Display order: by category, then the order used across the UI. */
export const POLICY_TYPE_ORDER: PolicyTypeId[] = [
  "Firefox",
  "Thunderbird",
  "Chrome",
  "Edge",
  "Kconfig",
  "Dconf",
  "Polkit",
  "Firewalld",
  "Systemd",
  "Selinux",
  "Apparmor",
  "CryptoPolicy",
  "SshServer",
  "Network",
  "Updates",
  "SessionAccess",
  "Package",
  "Flatpak",
  "Portals",
  "DiskEncryption",
];

export const POLICY_TYPE_LIST: PolicyTypeDef[] = POLICY_TYPE_ORDER.map((id) => POLICY_TYPES[id]);

/** Icon for a type the registry does not know (forward compatibility). */
export const UNKNOWN_POLICY_TYPE_ICON: ComponentType<SVGIconProps> = CogIcon;

export function isPolicyTypeId(value: string): value is PolicyTypeId {
  return Object.prototype.hasOwnProperty.call(POLICY_TYPES, value);
}

export function getPolicyType(id: string): PolicyTypeDef | undefined {
  return isPolicyTypeId(id) ? POLICY_TYPES[id] : undefined;
}

/** Label for any type string; unknown types fall back to the raw identifier. */
export function policyTypeLabel(id: string): string {
  if (id === CRYPTO_REPORT_TYPE) return CRYPTO_REPORT_TYPE_LABEL;
  return getPolicyType(id)?.label ?? id;
}

/** Types grouped for the tile grid, in category order. */
export function policyTypesByCategory(): { category: { id: PolicyTypeCategory; label: string }; types: PolicyTypeDef[] }[] {
  return POLICY_TYPE_CATEGORIES.map((category) => ({
    category,
    types: POLICY_TYPE_LIST.filter((t) => t.category === category.id),
  })).filter((g) => g.types.length > 0);
}

/**
 * Empty content for a type. Unknown types get a generic single-entry list so
 * the legacy structured form still has something to render.
 */
export function defaultContentForType(type: string): string {
  return getPolicyType(type)?.defaultContent() ?? pretty([{}]);
}

/** Save-time structural check; unknown types only need valid JSON. */
export function validatePolicyContent(type: string, content: string): string | null {
  const def = getPolicyType(type);
  if (def) return def.validateContent(content);
  try {
    JSON.parse(content);
    return null;
  } catch {
    return "Policy content must be valid JSON";
  }
}
