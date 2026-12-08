// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * networkModel - the content of a Network policy as stored (protojson,
 * camelCase, enums by name), its labels and the checks the editor and
 * the registry share. The server stays authoritative.
 */

import { isSecretRef } from "../../apiClient/secretsApi";

export type ConnectionKind =
  | "NETWORK_CONNECTION_KIND_WIFI"
  | "NETWORK_CONNECTION_KIND_ETHERNET"
  | "NETWORK_CONNECTION_KIND_WIREGUARD"
  | "NETWORK_CONNECTION_KIND_VPN"
  | "NETWORK_CONNECTION_KIND_MACSEC";
export const KIND_WIFI: ConnectionKind = "NETWORK_CONNECTION_KIND_WIFI";
export const KIND_ETHERNET: ConnectionKind = "NETWORK_CONNECTION_KIND_ETHERNET";
export const KIND_WIREGUARD: ConnectionKind = "NETWORK_CONNECTION_KIND_WIREGUARD";
export const KIND_VPN: ConnectionKind = "NETWORK_CONNECTION_KIND_VPN";
export const KIND_MACSEC: ConnectionKind = "NETWORK_CONNECTION_KIND_MACSEC";

export interface NetworkIpSettings {
  method?: string;
  dns?: string[];
  dnsSearch?: string[];
  ignoreAutoDns?: boolean;
  neverDefault?: boolean;
  addresses?: string[];
  gateway?: string;
  routes?: string[];
  dnsPriority?: number;
}

export interface NetworkWireguardPeer {
  publicKey?: string;
  presharedKey?: string;
  endpoint?: string;
  allowedIps?: string[];
  persistentKeepalive?: number;
}

export interface NetworkWireguard {
  keySource?: string;
  privateKey?: string;
  listenPort?: number;
  mtu?: number;
  peers?: NetworkWireguardPeer[];
  addressPoolV4?: string;
  addressPoolV6?: string;
}

export interface NetworkVpn {
  type?: string;
  gateway?: string;
  auth?: string;
  username?: string;
  passwordSource?: string;
  password?: string;
  psk?: string;
  caNames?: string[];
  clientCert?: string;
  privateKey?: string;
  deviceCertificate?: string;
  privateKeyPasswordSource?: string;
  privateKeyPassword?: string;
  remoteIdentity?: string;
  localIdentity?: string;
  ike?: string;
  esp?: string;
  port?: number;
  tcp?: boolean;
  tlsAuthKey?: string;
  tlsAuthDirection?: number;
  tlsCryptKey?: string;
  verifyX509Name?: string;
  dataCiphers?: string;
  authDigest?: string;
  tlsVersionMin?: string;
  protocol?: string;
  extra?: Record<string, string>;
}

export interface NetworkMacsec {
  mode?: string;
  cak?: string;
  ckn?: string;
  encrypt?: boolean;
  validation?: string;
  parentInterface?: string;
  parentConnection?: string;
  port?: number;
}

export interface NetworkDeviceCertificate {
  name?: string;
  issuer?: string;
  keyAlgorithm?: string;
  commonName?: string;
  dnsNames?: string[];
  validityDays?: number;
  estUrl?: string;
  serverCaNames?: string[];
  estUsername?: string;
  estPassword?: string;
  scepUrl?: string;
  scepChallenge?: string;
  scepCaFingerprint?: string;
}

export interface NetworkRollout {
  canaryPercent?: number;
  waitMinutes?: number;
  maxFailurePercent?: number;
}

export interface NetworkWifi {
  ssid?: string;
  hidden?: boolean;
  security?: string;
  psk?: string;
  pmf?: string;
}

export interface Network8021x {
  eap?: string;
  phase2Auth?: string;
  identity?: string;
  anonymousIdentity?: string;
  caNames?: string[];
  systemCaCerts?: boolean;
  domainSuffixMatch?: string;
  altsubjectMatches?: string[];
  passwordSource?: string;
  password?: string;
  clientCert?: string;
  privateKey?: string;
  privateKeyPasswordSource?: string;
  privateKeyPassword?: string;
  deviceCertificate?: string;
}

export interface NetworkConnection {
  name?: string;
  kind?: ConnectionKind;
  autoconnect?: boolean;
  autoconnectPriority?: number;
  users?: string[];
  metered?: string;
  zone?: string;
  interfaceName?: string;
  macAddress?: string;
  ipv4?: NetworkIpSettings;
  ipv6?: NetworkIpSettings;
  proxyPacUrl?: string;
  wifi?: NetworkWifi;
  ieee8021x?: Network8021x;
  mustBeConnected?: boolean;
  wireguard?: NetworkWireguard;
  vpn?: NetworkVpn;
  macsec?: NetworkMacsec;
  serverReach?: string;
  alwaysOnWith?: string[];
  fallback?: boolean;
  fallbackAfterMinutes?: number;
  keepAfterRemovalDays?: number;
}

export interface NetworkTrustAnchor {
  name?: string;
  pem?: string;
}

export interface NetworkDaemonSettings {
  connectivityCheck?: boolean;
  connectivityCheckUri?: string;
  wifiScanRandomMac?: boolean;
  noAutoDefault?: boolean;
  unmanagedDevices?: string[];
}

export interface NetworkContent {
  connections?: NetworkConnection[];
  trustAnchors?: NetworkTrustAnchor[];
  daemon?: NetworkDaemonSettings;
  unmanagedProfiles?: { action?: string };
  deviceCertificates?: NetworkDeviceCertificate[];
  rollout?: NetworkRollout;
}

export interface Option {
  value: string;
  label: string;
}

export const WIFI_SECURITY: Option[] = [
  { value: "NETWORK_WIFI_SECURITY_WPA_EAP", label: "WPA2/WPA3-Enterprise (802.1X)" },
  { value: "NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192", label: "WPA3-Enterprise 192-bit" },
  { value: "NETWORK_WIFI_SECURITY_SAE", label: "WPA3-Personal (passphrase)" },
  { value: "NETWORK_WIFI_SECURITY_WPA_PSK", label: "WPA2-Personal (passphrase)" },
  { value: "NETWORK_WIFI_SECURITY_OWE", label: "Enhanced Open (encrypted, no sign-in)" },
  { value: "NETWORK_WIFI_SECURITY_OPEN", label: "Open (not encrypted)" },
];

export const WIFI_ENTERPRISE = ["NETWORK_WIFI_SECURITY_WPA_EAP", "NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192"];
export const WIFI_PASSPHRASE = ["NETWORK_WIFI_SECURITY_SAE", "NETWORK_WIFI_SECURITY_WPA_PSK"];

export const PMF: Option[] = [
  { value: "", label: "NetworkManager default" },
  { value: "NETWORK_PMF_REQUIRED", label: "Required" },
  { value: "NETWORK_PMF_OPTIONAL", label: "Optional" },
  { value: "NETWORK_PMF_DISABLED", label: "Off" },
];

export const EAP_METHODS: Option[] = [
  { value: "NETWORK_EAP_METHOD_TLS", label: "TLS (client certificate)" },
  { value: "NETWORK_EAP_METHOD_PEAP", label: "PEAP (user name and password)" },
  { value: "NETWORK_EAP_METHOD_TTLS", label: "TTLS (user name and password)" },
  { value: "NETWORK_EAP_METHOD_PWD", label: "PWD (user name and password, no certificate)" },
];
export const EAP_TLS = "NETWORK_EAP_METHOD_TLS";
export const EAP_PWD = "NETWORK_EAP_METHOD_PWD";
export const EAP_TUNNELLED = ["NETWORK_EAP_METHOD_PEAP", "NETWORK_EAP_METHOD_TTLS"];

export const PHASE2: Option[] = [
  { value: "NETWORK_PHASE2_AUTH_MSCHAPV2", label: "MSCHAPv2" },
  { value: "NETWORK_PHASE2_AUTH_PAP", label: "PAP (TTLS only)" },
  { value: "NETWORK_PHASE2_AUTH_GTC", label: "GTC" },
];

export const SOURCE_POLICY = "NETWORK_SECRET_SOURCE_POLICY";
export const PASSWORD_SOURCES: Option[] = [
  { value: "NETWORK_SECRET_SOURCE_USER_SAVED", label: "The user enters it once" },
  { value: "NETWORK_SECRET_SOURCE_USER_ASK", label: "The user is asked every time" },
  { value: SOURCE_POLICY, label: "Stored in this policy" },
];
export const KEY_PASSWORD_SOURCES: Option[] = [
  { value: "NETWORK_SECRET_SOURCE_NONE", label: "No password needed" },
  ...PASSWORD_SOURCES,
];

export const METERED: Option[] = [
  { value: "", label: "Let NetworkManager decide" },
  { value: "NETWORK_METERED_YES", label: "Metered" },
  { value: "NETWORK_METERED_NO", label: "Not metered" },
];

export const MAC_MODES: Option[] = [
  { value: "", label: "NetworkManager default" },
  { value: "NETWORK_MAC_ADDRESS_MODE_PERMANENT", label: "Hardware address" },
  { value: "NETWORK_MAC_ADDRESS_MODE_STABLE", label: "Generated, the same every time" },
  { value: "NETWORK_MAC_ADDRESS_MODE_RANDOM", label: "Random for every connection" },
];

export const IP_METHODS: Option[] = [
  { value: "", label: "Automatic" },
  { value: "NETWORK_IP_METHOD_DISABLED", label: "Off" },
  { value: "NETWORK_IP_METHOD_LINK_LOCAL", label: "Link-local only" },
  { value: "NETWORK_IP_METHOD_MANUAL", label: "Fixed addresses" },
];

export const VPN_OPENVPN = "NETWORK_VPN_TYPE_OPENVPN";
export const VPN_STRONGSWAN = "NETWORK_VPN_TYPE_STRONGSWAN";
export const VPN_LIBRESWAN = "NETWORK_VPN_TYPE_LIBRESWAN";
export const VPN_OPENCONNECT = "NETWORK_VPN_TYPE_OPENCONNECT";
export const VPN_L2TP = "NETWORK_VPN_TYPE_L2TP";
export const VPN_TYPES: Option[] = [
  { value: VPN_OPENVPN, label: "OpenVPN" },
  { value: VPN_STRONGSWAN, label: "IKEv2 / IPsec (strongSwan)" },
  { value: VPN_LIBRESWAN, label: "IKEv2 / IPsec (Libreswan)" },
  { value: VPN_OPENCONNECT, label: "OpenConnect (AnyConnect, GlobalProtect, Pulse, Fortinet)" },
  { value: VPN_L2TP, label: "L2TP over IPsec" },
];

export const AUTH_CERT = "NETWORK_VPN_AUTH_CERTIFICATE";
export const AUTH_PASSWORD = "NETWORK_VPN_AUTH_PASSWORD";
export const AUTH_CERT_PASSWORD = "NETWORK_VPN_AUTH_CERTIFICATE_AND_PASSWORD";
export const AUTH_PSK = "NETWORK_VPN_AUTH_PSK";
export const AUTH_EAP = "NETWORK_VPN_AUTH_EAP";
/** The ways to sign in each kind of VPN accepts. */
export const VPN_AUTH: Record<string, Option[]> = {
  [VPN_OPENVPN]: [
    { value: AUTH_CERT, label: "Certificate" },
    { value: AUTH_PASSWORD, label: "User name and password" },
    { value: AUTH_CERT_PASSWORD, label: "Certificate, user name and password" },
  ],
  [VPN_STRONGSWAN]: [
    { value: AUTH_CERT, label: "Certificate" },
    { value: AUTH_EAP, label: "User name and password (EAP)" },
    { value: AUTH_PSK, label: "Pre-shared key" },
  ],
  [VPN_LIBRESWAN]: [
    { value: AUTH_CERT, label: "Certificate in the Libreswan database" },
    { value: AUTH_PSK, label: "Pre-shared key" },
  ],
  [VPN_OPENCONNECT]: [
    { value: AUTH_PASSWORD, label: "The user signs in" },
    { value: AUTH_CERT, label: "Certificate" },
  ],
  [VPN_L2TP]: [
    { value: AUTH_PSK, label: "Pre-shared key for IPsec" },
    { value: AUTH_CERT, label: "Machine certificate for IPsec" },
  ],
};
export const VPN_USES_CERT = [AUTH_CERT, AUTH_CERT_PASSWORD];

export const OPENCONNECT_PROTOCOLS: Option[] = [
  { value: "NETWORK_OPENCONNECT_PROTOCOL_ANYCONNECT", label: "Cisco AnyConnect / ocserv" },
  { value: "NETWORK_OPENCONNECT_PROTOCOL_GLOBALPROTECT", label: "Palo Alto GlobalProtect" },
  { value: "NETWORK_OPENCONNECT_PROTOCOL_PULSE", label: "Pulse Connect Secure" },
  { value: "NETWORK_OPENCONNECT_PROTOCOL_NC", label: "Juniper Network Connect" },
  { value: "NETWORK_OPENCONNECT_PROTOCOL_F5", label: "F5 BIG-IP" },
  { value: "NETWORK_OPENCONNECT_PROTOCOL_FORTINET", label: "Fortinet" },
  { value: "NETWORK_OPENCONNECT_PROTOCOL_ARRAY", label: "Array Networks" },
];

export const SERVER_REACH: Option[] = [
  { value: "", label: "Outside the tunnel" },
  { value: "NETWORK_SERVER_REACH_THROUGH", label: "Through the tunnel" },
];

export const WG_KEY_NODE = "NETWORK_WIREGUARD_KEY_SOURCE_NODE";
export const WG_KEY_POLICY = "NETWORK_WIREGUARD_KEY_SOURCE_POLICY";
export const WG_KEY_SOURCES: Option[] = [
  { value: "", label: "Every node makes its own key" },
  { value: WG_KEY_POLICY, label: "One key for all nodes, stored in this policy" },
];

export const MACSEC_PSK = "NETWORK_MACSEC_MODE_PSK";
export const MACSEC_EAP = "NETWORK_MACSEC_MODE_EAP";
export const MACSEC_MODES: Option[] = [
  { value: MACSEC_PSK, label: "Shared key" },
  { value: MACSEC_EAP, label: "802.1X (keys from the authentication server)" },
];
export const MACSEC_VALIDATION: Option[] = [
  { value: "", label: "Strict: drop frames that fail the check" },
  { value: "NETWORK_MACSEC_VALIDATION_CHECK", label: "Check: count them, do not drop" },
  { value: "NETWORK_MACSEC_VALIDATION_DISABLE", label: "Off" },
];

export const ISSUER_BOR = "NETWORK_CERTIFICATE_ISSUER_BOR";
export const ISSUER_EST = "NETWORK_CERTIFICATE_ISSUER_EST";
export const ISSUER_SCEP = "NETWORK_CERTIFICATE_ISSUER_SCEP";
export const CERT_ISSUERS: Option[] = [
  { value: ISSUER_BOR, label: "The Bor server's certificate authority" },
  { value: ISSUER_EST, label: "The organisation's certificate authority, over EST" },
  { value: ISSUER_SCEP, label: "The organisation's certificate authority, over SCEP" },
];
export const KEY_ALGORITHMS: Option[] = [
  { value: "", label: "Default (ECDSA P-256; RSA 3072 for SCEP)" },
  { value: "NETWORK_KEY_ALGORITHM_ECDSA_P256", label: "ECDSA P-256" },
  { value: "NETWORK_KEY_ALGORITHM_ECDSA_P384", label: "ECDSA P-384" },
  { value: "NETWORK_KEY_ALGORITHM_RSA_3072", label: "RSA 3072" },
  { value: "NETWORK_KEY_ALGORITHM_RSA_4096", label: "RSA 4096" },
];

export const KIND_LABELS: Record<string, string> = {
  [KIND_WIFI]: "Wi-Fi",
  [KIND_ETHERNET]: "Wired",
  [KIND_WIREGUARD]: "WireGuard",
  [KIND_VPN]: "VPN",
  [KIND_MACSEC]: "MACsec",
};

export const UNMANAGED_ACTIONS: Option[] = [
  { value: "", label: "Keep them" },
  { value: "NETWORK_UNMANAGED_ACTION_REPORT", label: "Keep them and report the node as not compliant" },
  { value: "NETWORK_UNMANAGED_ACTION_REMOVE", label: "Remove them" },
];

/** Prefix of a secret the server stores encrypted. */
export const SEALED_PREFIX = "bor-sealed:v1:";
/**
 * Whether v is protected: a reference to a secret of the secrets
 * manager, or a value an earlier version of the server sealed in place.
 * Either way the editor has no value to check.
 */
export const isSealed = (v: string | undefined): boolean => !!v && (v.startsWith(SEALED_PREFIX) || isSecretRef(v));

export const optionLabel = (options: Option[], value: string | undefined): string =>
  options.find((o) => o.value === (value ?? ""))?.label ?? value ?? "";

export function parseNetworkContent(raw: string): NetworkContent {
  try {
    const parsed: unknown = JSON.parse(raw || "{}");
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as NetworkContent;
  } catch {
    // fall through
  }
  return {};
}

function prune<T extends object>(obj: T): T | undefined {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0)) continue;
    if (typeof v === "boolean" && v === false && k !== "autoconnect" && k !== "connectivityCheck" && k !== "wifiScanRandomMac" && k !== "noAutoDefault" && k !== "encrypt") continue;
    if (typeof v === "number" && v === 0) continue;
    if (typeof v === "object" && !Array.isArray(v)) {
      const inner = prune(v as object);
      if (inner === undefined) continue;
      out[k] = inner;
      continue;
    }
    out[k] = v;
  }
  return Object.keys(out).length > 0 ? (out as T) : undefined;
}

/** Serializes the content without empty values, so drafts stay small and stable. */
export function serializeNetworkContent(c: NetworkContent): string {
  const out: NetworkContent = {};
  const connections = (c.connections ?? []).map((conn) => {
    const pruned = prune(conn) ?? {};
    // A Wi-Fi connection keeps its wifi object even while it is empty.
    if (conn.kind === KIND_WIFI && !pruned.wifi) pruned.wifi = {};
    if (conn.kind === KIND_WIREGUARD && !pruned.wireguard) pruned.wireguard = {};
    if (conn.kind === KIND_VPN && !pruned.vpn) pruned.vpn = {};
    if (conn.kind === KIND_MACSEC && !pruned.macsec) pruned.macsec = {};
    return pruned;
  });
  if (connections.length) out.connections = connections;
  const anchors = (c.trustAnchors ?? []).map((a) => ({ name: a.name ?? "", pem: a.pem ?? "" }));
  if (anchors.length) out.trustAnchors = anchors;
  const daemon = c.daemon ? prune(c.daemon) : undefined;
  if (daemon) out.daemon = daemon;
  if (c.unmanagedProfiles?.action) out.unmanagedProfiles = { action: c.unmanagedProfiles.action };
  const certs = (c.deviceCertificates ?? []).map((d) => ({ name: d.name ?? "", ...(prune(d) ?? {}) }));
  if (certs.length) out.deviceCertificates = certs;
  const rollout = c.rollout?.canaryPercent ? prune(c.rollout) : undefined;
  if (rollout) out.rollout = rollout;
  return JSON.stringify(out, null, 2);
}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const ANCHOR_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const PLACEHOLDERS = ["${hostname}", "${fqdn}", "${node_id}", "${machine_id}"];

const WG_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const HEX_RE = /^[0-9A-Fa-f]+$/;
const ENDPOINT_RE = /^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?):[0-9]{1,5}$/;

function wireguardProblem(conn: NetworkConnection): string | null {
  const w = conn.wireguard ?? {};
  if (w.keySource === WG_KEY_POLICY) {
    if (!w.privateKey) return "Enter the private key";
    if (!isSealed(w.privateKey) && !WG_KEY_RE.test(w.privateKey)) return "The private key is 44 characters of base64";
    if (w.addressPoolV4 || w.addressPoolV6) return "An address pool needs a key per node";
  }
  const fixed = !!conn.ipv4?.addresses?.length || !!conn.ipv6?.addresses?.length;
  const pooled = !!w.addressPoolV4 || !!w.addressPoolV6;
  if (pooled && fixed) return "Use an address pool or fixed addresses, not both";
  if (!pooled && !fixed) return "Enter an address pool, so every node gets its own address";
  if (!w.peers?.length) return "Add the gateway as a peer";
  for (const [i, p] of w.peers.entries()) {
    const what = `Peer ${i + 1}`;
    if (!p.publicKey || !WG_KEY_RE.test(p.publicKey)) return `${what}: enter the public key (44 characters of base64)`;
    if (p.presharedKey && !isSealed(p.presharedKey) && !WG_KEY_RE.test(p.presharedKey)) return `${what}: the preshared key is 44 characters of base64`;
    if (p.endpoint && !ENDPOINT_RE.test(p.endpoint)) return `${what}: write the endpoint as host:port`;
    if (!p.allowedIps?.length) return `${what}: enter the networks reached through this peer`;
  }
  return null;
}

function vpnCertProblem(vp: NetworkVpn, certNames: string[]): string | null {
  if (vp.deviceCertificate) {
    return certNames.includes(vp.deviceCertificate.toLowerCase()) ? null : `The device certificate "${vp.deviceCertificate}" is not part of this policy`;
  }
  if (!vp.clientCert?.startsWith("/") || !vp.privateKey?.startsWith("/")) return "Choose a device certificate, or enter the paths of the certificate and the key on the node";
  return null;
}

function vpnProblem(conn: NetworkConnection, anchorNames: string[], certNames: string[]): string | null {
  const vp = conn.vpn ?? {};
  if (!vp.type) return "Choose the kind of VPN";
  if (!vp.gateway) return "Enter the gateway";
  for (const n of vp.caNames ?? []) {
    if (!anchorNames.includes(n.toLowerCase())) return `The CA certificate "${n}" is not part of this policy`;
  }
  const auths = VPN_AUTH[vp.type] ?? [];
  const auth = vp.auth ?? (vp.type === VPN_OPENCONNECT ? AUTH_PASSWORD : "");
  if (!auths.some((a) => a.value === auth)) return "Choose how the node signs in";
  if (vp.type === VPN_OPENVPN && !vp.caNames?.length) return "Choose the CA certificate of the gateway";
  if (vp.type === VPN_LIBRESWAN && auth === AUTH_CERT) {
    if (!vp.clientCert || vp.clientCert.startsWith("/")) return "Enter the nickname of the certificate in the Libreswan database";
  } else if (VPN_USES_CERT.includes(auth)) {
    const problem = vpnCertProblem(vp, certNames);
    if (problem) return problem;
  }
  if (auth === AUTH_PSK && !vp.psk) return "Enter the pre-shared key";
  if (vp.type === VPN_L2TP && auth === AUTH_CERT && !vp.caNames?.length) return "Choose the CA certificate of the gateway";
  const wantsPassword = vp.type !== VPN_OPENCONNECT && (auth === AUTH_PASSWORD || auth === AUTH_CERT_PASSWORD || auth === AUTH_EAP || vp.type === VPN_L2TP);
  if (wantsPassword && vp.passwordSource === SOURCE_POLICY) {
    if (!vp.username) return "A password stored in the policy needs the user name";
    if (!vp.password) return "Enter the password";
  }
  return null;
}

function macsecProblem(conn: NetworkConnection, wiredNames: string[]): string | null {
  const m = conn.macsec ?? {};
  if (!m.parentInterface && !m.parentConnection) return "Name the wired interface or the wired connection MACsec runs on";
  if (m.parentInterface && m.parentConnection) return "Name the wired interface or the wired connection, not both";
  if (m.parentConnection && !wiredNames.includes(m.parentConnection.toLowerCase())) return `"${m.parentConnection}" is not a wired connection of this policy`;
  if (m.mode === MACSEC_EAP) {
    if (!conn.ieee8021x) return "MACsec with 802.1X needs the 802.1X settings";
  } else if (m.mode === MACSEC_PSK) {
    if (!m.cak) return "Enter the key (CAK)";
    if (!isSealed(m.cak) && (!HEX_RE.test(m.cak) || (m.cak.length !== 32 && m.cak.length !== 64))) return "The key (CAK) is 32 or 64 hexadecimal digits";
    if (!m.ckn || !HEX_RE.test(m.ckn) || m.ckn.length % 2 !== 0 || m.ckn.length > 64) return "The key name (CKN) is 2 to 64 hexadecimal digits, an even number";
  } else {
    return "Choose a shared key or 802.1X";
  }
  return null;
}

/** What a connection can refer to in its policy. */
export interface NetworkRefs {
  anchorNames: string[];
  certNames: string[];
  wiredNames: string[];
}

export function networkRefs(c: NetworkContent): NetworkRefs {
  return {
    anchorNames: (c.trustAnchors ?? []).map((a) => (a.name ?? "").toLowerCase()),
    certNames: (c.deviceCertificates ?? []).map((d) => (d.name ?? "").toLowerCase()),
    wiredNames: (c.connections ?? []).filter((x) => x.kind === KIND_ETHERNET).map((x) => (x.name ?? "").toLowerCase()),
  };
}

/** The first problem of a device certificate, or null. */
export function deviceCertificateProblem(d: NetworkDeviceCertificate, anchorNames: string[]): string | null {
  if (!d.name || !ANCHOR_RE.test(d.name)) return "Give the certificate a name of letters, digits and . _ -";
  if (!d.issuer) return "Choose who issues the certificate";
  if (d.issuer === ISSUER_EST) {
    if (!d.estUrl?.startsWith("https://")) return "Enter the address of the EST service; it starts with https://";
    if (!!d.estUsername !== !!d.estPassword) return "Enter both the user name and the password of the EST service, or neither";
  }
  if (d.issuer === ISSUER_SCEP) {
    if (!/^https?:\/\//.test(d.scepUrl ?? "")) return "Enter the address of the SCEP service";
    if (d.keyAlgorithm?.includes("ECDSA")) return "SCEP needs an RSA key";
  }
  for (const n of d.serverCaNames ?? []) {
    if (!anchorNames.includes(n.toLowerCase())) return `The CA certificate "${n}" is not part of this policy`;
  }
  return null;
}

/** The first problem of one connection, or null. Mirrors the server's checks. */
export function connectionProblem(conn: NetworkConnection, anchorNames: string[], refs?: NetworkRefs): string | null {
  const certNames = refs?.certNames ?? [];
  if (!conn.name || !NAME_RE.test(conn.name) || conn.name.endsWith(" ")) {
    return "Give the connection a name of letters, digits, spaces and . _ -";
  }
  const x = conn.ieee8021x;
  if (conn.kind === KIND_WIFI) {
    const w = conn.wifi ?? {};
    if (!w.ssid) return "Enter the network name (SSID)";
    if (new TextEncoder().encode(w.ssid).length > 32) return "The network name (SSID) is longer than 32 bytes";
    if (!w.security) return "Choose a Wi-Fi security mode";
    if (WIFI_PASSPHRASE.includes(w.security)) {
      if (!w.psk) return "Enter the Wi-Fi passphrase";
      if (!isSealed(w.psk) && (w.psk.length < 8 || w.psk.length > 63)) return "The Wi-Fi passphrase must be 8 to 63 characters long";
    }
    if (WIFI_ENTERPRISE.includes(w.security) && !x) return "Enterprise Wi-Fi needs 802.1X settings";
    if (w.security === "NETWORK_WIFI_SECURITY_WPA_EAP_SUITE_B_192" && x?.eap !== EAP_TLS) return "WPA3-Enterprise 192-bit needs EAP-TLS";
  } else if (conn.kind === KIND_WIREGUARD) {
    return wireguardProblem(conn);
  } else if (conn.kind === KIND_VPN) {
    return vpnProblem(conn, anchorNames, certNames);
  } else if (conn.kind === KIND_MACSEC) {
    const problem = macsecProblem(conn, refs?.wiredNames ?? []);
    if (problem) return problem;
  } else if (conn.kind !== KIND_ETHERNET) {
    return "Choose the kind of connection";
  }
  if (conn.ipv4?.method === "NETWORK_IP_METHOD_MANUAL" && !conn.ipv4.addresses?.length) return "IPv4: fixed addresses need an address";
  if (conn.ipv6?.method === "NETWORK_IP_METHOD_MANUAL" && !conn.ipv6.addresses?.length) return "IPv6: fixed addresses need an address";
  if (x) {
    if (!x.eap) return "Choose an EAP method";
    if (!x.identity) return "Enter the identity";
    for (const ph of x.identity.match(/\$\{[^}]*\}/g) ?? []) {
      if (!PLACEHOLDERS.includes(ph)) return `Unknown placeholder ${ph}`;
    }
    if (x.eap === EAP_TLS && x.deviceCertificate) {
      if (!certNames.includes(x.deviceCertificate.toLowerCase())) return `The device certificate "${x.deviceCertificate}" is not part of this policy`;
    } else if (x.eap === EAP_TLS) {
      if (!x.clientCert) return "Enter the client certificate";
      if (!x.privateKey) return "Enter the private key";
      if (!x.privateKeyPasswordSource) return "Choose where the private key password comes from";
      if (x.privateKeyPasswordSource === SOURCE_POLICY && !x.privateKeyPassword) return "Enter the private key password";
    } else {
      if (EAP_TUNNELLED.includes(x.eap) && !x.phase2Auth) return "Choose the inner authentication";
      if (x.phase2Auth === "NETWORK_PHASE2_AUTH_PAP" && x.eap !== "NETWORK_EAP_METHOD_TTLS") return "PAP is only available inside TTLS";
      if (!x.passwordSource) return "Choose where the password comes from";
      if (x.passwordSource === SOURCE_POLICY && !x.password) return "Enter the password";
    }
    if (x.eap !== EAP_PWD) {
      if (!x.caNames?.length && !x.systemCaCerts) return "Choose a CA certificate, so the authentication server is validated";
      if (x.systemCaCerts && !x.domainSuffixMatch && !x.altsubjectMatches?.length) {
        return "With the system's certificate authorities, enter the server's domain";
      }
    }
    for (const n of x.caNames ?? []) {
      if (!anchorNames.includes(n.toLowerCase())) return `The CA certificate "${n}" is not part of this policy`;
    }
  }
  return null;
}

/** The first problem of the whole content, or null. Used by the registry before saving. */
export function validateNetworkContent(raw: string): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw || "{}");
  } catch {
    return "Network policy content is not valid JSON";
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "Network policy content is not valid JSON";
  const c = parsed as NetworkContent;
  const connections = c.connections ?? [];
  const daemon = c.daemon ?? {};
  const daemonSet =
    daemon.connectivityCheck !== undefined ||
    !!daemon.connectivityCheckUri ||
    daemon.wifiScanRandomMac !== undefined ||
    daemon.noAutoDefault !== undefined ||
    !!daemon.unmanagedDevices?.length;
  if (connections.length === 0 && !daemonSet && !c.unmanagedProfiles?.action && !c.deviceCertificates?.length) {
    return "Add a connection or choose a setting before saving";
  }
  const anchorNames: string[] = [];
  for (const a of c.trustAnchors ?? []) {
    if (!a.name || !ANCHOR_RE.test(a.name)) return "Give every CA certificate a name of letters, digits and . _ -";
    if (anchorNames.includes(a.name.toLowerCase())) return `The CA certificate name "${a.name}" is used twice`;
    if (!a.pem?.includes("BEGIN CERTIFICATE")) return `Paste the certificate of "${a.name}" in PEM format`;
    anchorNames.push(a.name.toLowerCase());
  }
  const certSeen = new Set<string>();
  for (const d of c.deviceCertificates ?? []) {
    const problem = deviceCertificateProblem(d, anchorNames);
    if (problem) return `Device certificate ${d.name || ""}: ${problem}`;
    const key = (d.name ?? "").toLowerCase();
    if (certSeen.has(key)) return `The device certificate name "${d.name}" is used twice`;
    certSeen.add(key);
  }
  const ro = c.rollout;
  if (ro?.canaryPercent) {
    if (ro.canaryPercent < 1 || ro.canaryPercent > 99) return "Staged rollout: the first group is 1 to 99 percent of the nodes";
    if (!ro.waitMinutes || ro.waitMinutes < 5 || ro.waitMinutes > 1440) return "Staged rollout: the waiting time is 5 to 1440 minutes";
  }
  const refs = networkRefs(c);
  const names = new Set<string>();
  for (const conn of connections) {
    const problem = connectionProblem(conn, anchorNames, refs);
    if (problem) return `${conn.name || "New connection"}: ${problem}`;
    const key = (conn.name ?? "").toLowerCase();
    if (names.has(key)) return `The connection name "${conn.name}" is used twice`;
    names.add(key);
  }
  return null;
}

/** One line that says what a connection is, for lists and summaries. */
export function describeConnection(conn: NetworkConnection): string {
  const parts: string[] = [];
  if (conn.kind === KIND_WIFI) {
    parts.push(`Wi-Fi "${conn.wifi?.ssid ?? ""}"`);
    if (conn.wifi?.security) parts.push(optionLabel(WIFI_SECURITY, conn.wifi.security));
  } else if (conn.kind === KIND_WIREGUARD) {
    parts.push("WireGuard");
    const endpoint = conn.wireguard?.peers?.[0]?.endpoint;
    if (endpoint) parts.push(endpoint);
  } else if (conn.kind === KIND_VPN) {
    parts.push(conn.vpn?.type ? optionLabel(VPN_TYPES, conn.vpn.type).split(" (")[0] : "VPN");
    if (conn.vpn?.gateway) parts.push(conn.vpn.gateway);
    if (conn.alwaysOnWith?.length) parts.push("always on");
  } else if (conn.kind === KIND_MACSEC) {
    parts.push("MACsec");
    parts.push(conn.macsec?.mode === MACSEC_EAP ? "802.1X" : "shared key");
  } else {
    parts.push("Wired");
    if (!conn.ieee8021x) parts.push("no 802.1X");
  }
  if (conn.ieee8021x?.eap) parts.push(`EAP-${optionLabel(EAP_METHODS, conn.ieee8021x.eap).split(" ")[0]}`);
  if (conn.fallback) parts.push("fallback");
  return parts.join(", ");
}
