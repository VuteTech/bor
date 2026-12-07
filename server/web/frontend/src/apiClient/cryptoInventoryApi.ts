// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";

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
}

export interface FleetCryptoInventory {
  nodes: NodeCryptoInventory[];
  findings: CryptoFinding[];
  nodes_by_worst: Partial<Record<CryptoWorst, number>>;
  assets_by_status: Partial<Record<CryptoStatus, number>>;
}

/** Key of a finding, as the ?finding= filter takes it. */
export function findingKey(f: CryptoFinding): string {
  return [f.category, f.component, f.usage, f.algorithm, f.parameter ?? ""].join("|");
}

async function getJSON<T>(url: string): Promise<T> {
  const res = await fetch(url, { credentials: "same-origin", headers: authHeaders() });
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
export function fetchFleetCryptoInventory(finding?: string): Promise<FleetCryptoInventory> {
  const q = finding ? `?finding=${encodeURIComponent(finding)}` : "";
  return getJSON<FleetCryptoInventory>(`/api/v1/nodes/crypto-inventory${q}`);
}

/** The node's cryptography inventory, or null when it has not reported one. */
export async function fetchNodeCryptoInventory(nodeId: string): Promise<NodeCryptoInventory | null> {
  const res = await fetch(`/api/v1/nodes/${encodeURIComponent(nodeId)}/crypto`, {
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

export type CryptoExportFormat = "csv" | "json" | "cyclonedx";

/**
 * Downloads the fleet's cryptography inventory (an enterprise feature) and
 * returns the file name.
 */
export async function downloadCryptoInventory(format: CryptoExportFormat): Promise<string> {
  const res = await fetch(`/api/v1/ext/reports/crypto-inventory/export?format=${format}`, {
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
