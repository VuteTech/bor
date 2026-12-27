// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";
import { apiFetch } from "./apiFetch";

/** Classification of a reported cryptography asset. */
export type CryptoStatus = "pq" | "interim" | "vulnerable" | "legacy" | "info" | "unknown";

export const CRYPTO_STATUS_LABELS: Record<CryptoStatus, string> = {
  pq: "Post-quantum",
  interim: "CNSA 1.0",
  vulnerable: "Quantum-vulnerable",
  legacy: "Legacy",
  info: "Informational",
  unknown: "Unrecognised",
};

export interface CryptoAsset {
  category: string;
  component: string;
  product?: string;
  version?: string;
  usage: string;
  algorithm: string;
  parameter?: string;
  source?: string;
  attrs?: Record<string, string>;
  status: CryptoStatus;
}

export interface HardwareInfo {
  sys_vendor?: string;
  product_name?: string;
  product_version?: string;
  bios_vendor?: string;
  bios_version?: string;
  bios_date?: string;
  tpm_version?: string;
}

/** Worst status of a node: a CryptoStatus, or nothing reported yet. */
export type CryptoWorst = CryptoStatus | "not_reported";

export const CRYPTO_WORST_LABELS: Record<CryptoWorst, string> = {
  ...CRYPTO_STATUS_LABELS,
  not_reported: "Not reported",
};

export interface NodeCryptoInventory {
  node_id: string;
  node_name?: string;
  os_name?: string;
  os_version?: string;
  node_groups?: string[];
  assets: CryptoAsset[] | null;
  hardware: HardwareInfo;
  reported_at: string;
  counts: Partial<Record<CryptoStatus, number>>;
  worst: CryptoWorst;
}

/** One kind of asset across the fleet. */
export interface CryptoFinding {
  category: string;
  component: string;
  usage: string;
  algorithm: string;
  parameter?: string;
  status: CryptoStatus;
  nodes: number;
  assets: number;
  /** The policy type that deals with the finding, where Bor has one. */
  remediation?: CryptoRemediation;
}

export interface CryptoRemediation {
  policy_type: string;
  /**
   * set: the policy sets it; update: keeping the software up to date fixes
   * it; require: the policy states the requirement and reports nodes that
   * do not meet it.
   */
  action: "set" | "update" | "require";
}

export interface WebTlsCount {
  tls_version: string;
  /** Key exchange group; empty when the handshake negotiated none. */
  group: string;
  status: CryptoStatus;
  connections: number;
}

/** The last TLS handshake of the server with a service it connects to. */
export interface OutboundTls {
  integration: string;
  /** Server name of the service; empty when it is addressed by IP address. */
  endpoint: string;
  tls_version: string;
  group: string;
  status: CryptoStatus;
  cert_key_algorithm?: string;
  last_seen: string;
  connections: number;
}

/** Asset flags the fleet inventory can be limited to. */
export type CryptoFlag = "network_exposed" | "root_of_trust";

export interface FleetCryptoFilter {
  /** Keep only the nodes with this finding (see findingKey). */
  finding?: string;
  /** Keep only the nodes of this node group, by name. */
  nodeGroup?: string;
  /** Keep only the assets carrying this flag. */
  flag?: CryptoFlag | "";
}

export interface FleetCryptoInventory {
  nodes: NodeCryptoInventory[];
  findings: CryptoFinding[];
  nodes_by_worst: Partial<Record<CryptoWorst, number>>;
  assets_by_status: Partial<Record<CryptoStatus, number>>;
  /** TLS handshakes on the server's web interface port since it started. */
  web_tls?: WebTlsCount[];
  /** What the server negotiated with the services it connects to; null for callers limited to some node groups. */
  outbound_tls?: OutboundTls[] | null;
  /** Names of the node groups of the nodes in scope, whatever the filter. */
  node_groups?: string[];
}

/** Key of a finding, as the ?finding= filter takes it. */
export function findingKey(f: Pick<CryptoFinding, "category" | "component" | "usage" | "algorithm" | "parameter">): string {
  return [f.category, f.component, f.usage, f.algorithm, f.parameter ?? ""].join("|");
}

async function getJSON<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { credentials: "same-origin", headers: authHeaders() });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw new Error(detail);
  }
  return res.json();
}

/**
 * The cryptography of every node the user may view. With finding, the
 * node list holds only the nodes with that finding.
 */
export function fetchFleetCryptoInventory(filter: FleetCryptoFilter = {}): Promise<FleetCryptoInventory> {
  const params = new URLSearchParams();
  if (filter.finding) params.set("finding", filter.finding);
  if (filter.nodeGroup) params.set("node_group", filter.nodeGroup);
  if (filter.flag) params.set("flag", filter.flag);
  const q = params.toString();
  return getJSON<FleetCryptoInventory>(`/api/v1/ext/reports/crypto-inventory${q ? `?${q}` : ""}`);
}

/** The node's cryptography inventory, or null when it has not reported one. */
export async function fetchNodeCryptoInventory(nodeId: string): Promise<NodeCryptoInventory | null> {
  const res = await apiFetch(`/api/v1/nodes/${encodeURIComponent(nodeId)}/crypto`, {
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (res.status === 204) return null;
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw new Error(detail);
  }
  return res.json();
}

/**
 * The policy type that stands for the cryptography inventory in the scope
 * of a compliance report.
 */
export const CRYPTO_REPORT_TYPE = "CryptoInventory";
export const CRYPTO_REPORT_TYPE_LABEL = "Cryptography inventory";

export type CryptoExportFormat = "csv" | "json" | "cyclonedx" | "poam";

/**
 * Downloads the fleet's cryptography inventory (an enterprise feature) and
 * returns the file name.
 */
export async function downloadCryptoInventory(format: CryptoExportFormat): Promise<string> {
  const res = await apiFetch(`/api/v1/ext/reports/crypto-inventory/export?format=${format}`, {
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw new Error(detail);
  }
  const blob = await res.blob();
  const match = (res.headers.get("Content-Disposition") ?? "").match(/filename="?([^";]+)"?/);
  const filename = match?.[1] ?? `bor-crypto-inventory.${format === "cyclonedx" ? "cdx.json" : format}`;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
  return filename;
}

/** How a finding is going to be dealt with. */
export type CryptoPlanPath = "reconfigure" | "upgrade" | "replace" | "accept_risk";
export type CryptoPlanCriticality = "low" | "medium" | "high" | "critical";
export type CryptoPlanStatus = "open" | "in_progress" | "done";

export const CRYPTO_PLAN_PATH_LABELS: Record<CryptoPlanPath, string> = {
  reconfigure: "Reconfigure",
  upgrade: "Upgrade the software",
  replace: "Replace the hardware or product",
  accept_risk: "Accept the risk",
};

export const CRYPTO_PLAN_CRITICALITY_LABELS: Record<CryptoPlanCriticality, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export const CRYPTO_PLAN_STATUS_LABELS: Record<CryptoPlanStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  done: "Done",
};

/** The remediation plan entry of one finding (an enterprise feature). */
export interface CryptoPlan {
  id?: string;
  category: string;
  component: string;
  usage: string;
  algorithm: string;
  parameter: string;
  owner: string;
  criticality: CryptoPlanCriticality;
  path_forward: CryptoPlanPath;
  status: CryptoPlanStatus;
  /** YYYY-MM-DD, or empty. */
  due_date: string;
  notes: string;
  updated_by?: string;
  updated_at?: string;
}

const PLAN_URL = "/api/v1/ext/reports/crypto-inventory/plan";

async function planRequest(url: string, init: RequestInit): Promise<Response> {
  const res = await apiFetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw new Error(detail);
  }
  return res;
}

export async function fetchCryptoPlans(): Promise<CryptoPlan[]> {
  const res = await planRequest(PLAN_URL, { headers: authHeaders() });
  return (await res.json()).items ?? [];
}

export async function saveCryptoPlan(plan: CryptoPlan): Promise<CryptoPlan> {
  const res = await planRequest(PLAN_URL, {
    method: "PUT",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(plan),
  });
  return res.json();
}

export async function deleteCryptoPlan(id: string): Promise<void> {
  await planRequest(`${PLAN_URL}?id=${encodeURIComponent(id)}`, { method: "DELETE", headers: authHeaders() });
}
