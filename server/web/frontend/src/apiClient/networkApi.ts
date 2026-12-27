// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";
import type { NetworkConnection, NetworkTrustAnchor } from "../views/Policies/networkModel";
import { apiFetch } from "./apiFetch";

async function apiRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch { /* swallow */ }
    throw new Error(detail);
  }
  return res.json();
}

/** A certificate or key file an imported profile points to. */
export interface NetworkImportCertificate {
  /** ca-cert, client-cert or private-key. */
  role: string;
  path: string;
}

/** A NetworkManager profile file turned into a connection. */
export interface NetworkImportResult {
  connection: NetworkConnection;
  /** What was changed or left out. */
  notes: string[];
  certificates: NetworkImportCertificate[];
  /** CA certificates found inside the file. */
  trust_anchors?: NetworkTrustAnchor[];
}

/**
 * Converts a NetworkManager profile file, an OpenVPN configuration or a
 * WireGuard configuration into a connection. Nothing is
 * stored. The field name tells the audit log to leave the text out: a
 * profile file can hold passwords.
 */
export async function importNetworkProfile(keyfile: string, filename = ""): Promise<NetworkImportResult> {
  return apiRequest<NetworkImportResult>("/api/v1/network/import-profile", {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ secret_keyfile: keyfile, filename }),
  });
}

/** What a certificate in a PEM bundle is. */
export interface NetworkCertificateInfo {
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
  is_ca: boolean;
  key: string;
  sha256: string;
}

/**
 * Parses a PEM bundle; rejects with the reason when it cannot be used
 * as a CA certificate.
 */
export async function inspectNetworkCertificates(pem: string): Promise<NetworkCertificateInfo[]> {
  const res = await apiRequest<{ certificates: NetworkCertificateInfo[] }>("/api/v1/network/inspect-certificates", {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ pem }),
  });
  return res.certificates;
}

/** A node's WireGuard key and addresses for one connection. */
export interface NetworkWireguardPeerInfo {
  connection: string;
  node_id: string;
  node_name: string;
  public_key: string;
  address_v4?: string;
  address_v6?: string;
  updated_at: string;
}

/** The public keys the nodes registered for the WireGuard connections of a policy. */
export async function fetchWireguardPeers(policyId: string): Promise<NetworkWireguardPeerInfo[]> {
  const res = await apiRequest<{ peers: NetworkWireguardPeerInfo[] }>(`/api/v1/network/policies/${policyId}/wireguard-peers`, { headers: authHeaders() });
  return res.peers ?? [];
}

/** The peers as [Peer] sections for the configuration of the gateway. */
export async function fetchWireguardPeersConf(policyId: string, connections: string[]): Promise<string> {
  const qs = new URLSearchParams({ format: "conf" });
  for (const c of connections) qs.append("connection", c);
  const res = await apiFetch(`/api/v1/network/policies/${policyId}/wireguard-peers?${qs.toString()}`, { credentials: "same-origin", headers: authHeaders() });
  if (!res.ok) throw new Error(res.statusText);
  return res.text();
}

/** The staged rollout of the current version of a policy. */
export interface NetworkRolloutState {
  policy_id: string;
  version: number;
  /** canary, released or halted. */
  state: string;
  canary_percent: number;
  wait_minutes: number;
  max_failure_percent: number;
  started_at: string;
  decided_at?: string;
  reason?: string;
  delivered: number;
  confirmed: number;
  failed: number;
}

export async function fetchNetworkRollout(policyId: string): Promise<NetworkRolloutState | null> {
  const res = await apiRequest<{ rollout: NetworkRolloutState | null }>(`/api/v1/network/policies/${policyId}/rollout`, { headers: authHeaders() });
  return res.rollout ?? null;
}

/** Gives a waiting or halted version to all nodes. */
export async function resumeNetworkRollout(policyId: string): Promise<NetworkRolloutState | null> {
  const res = await apiRequest<{ rollout: NetworkRolloutState | null }>(`/api/v1/network/policies/${policyId}/rollout/resume`, {
    method: "POST",
    headers: authHeaders(),
  });
  return res.rollout ?? null;
}

/** What a node last reported about its network. */
export interface NodeNetworkInventory {
  available: boolean;
  version: string;
  vpn_plugins: string[];
  devices: { interface: string; type: string; state: string; managed: boolean }[];
  active: { name: string; type: string; managed: boolean; default_route: boolean; vpn: boolean }[];
  certificates: { name: string; issuer: string; subject: string; serial: string; not_after: string; key: string }[];
  wireguard: { connection: string; public_key: string; addresses: string[] }[];
  unmanaged_profiles: number;
  suspended_until?: string;
}

export interface NodeNetworkReport {
  reported: boolean;
  reported_at?: string;
  inventory?: NodeNetworkInventory;
}

export async function fetchNodeNetwork(nodeId: string): Promise<NodeNetworkReport> {
  return apiRequest<NodeNetworkReport>(`/api/v1/nodes/${nodeId}/network`, { headers: authHeaders() });
}
