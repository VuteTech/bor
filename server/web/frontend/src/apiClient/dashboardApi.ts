// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";
import { fetchUpdatesSummary, type UpdatesFleetSummary } from "./updatesApi";
import { apiFetch } from "./apiFetch";

async function apiRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw Object.assign(new Error(detail), { status: res.status });
  }
  return res.json();
}

// sectionOrEmpty returns what a request of the dashboard loaded. A section
// that the user may not see (403) is empty. Any other failure is thrown:
// shown as empty, it would say that the fleet has no nodes or policies.
function sectionOrEmpty<T>(result: PromiseSettledResult<T[]>): T[] {
  if (result.status === "fulfilled") return result.value;
  if ((result.reason as { status?: number } | null)?.status === 403) return [];
  throw result.reason instanceof Error ? result.reason : new Error("Failed to load dashboard data");
}

/* ── Raw API types ── */

interface RawNode {
  id: string;
  name: string;
  status: string;
  os_name?: string;
  os_version?: string;
  desktop_env?: string;
  agent_version?: string;
  node_group_ids?: string[] | null;
  node_group_names?: string[] | null;
  last_seen?: string;
  cert_not_after?: string;
}

interface RawNodeGroup {
  id: string;
  name: string;
  description: string;
  node_count: number;
  created_at: string;
  updated_at: string;
}

interface RawPolicy {
  id: string;
  name: string;
  type: string;
  version: number;
  state: "draft" | "released" | "archived";
  updated_at: string;
}

interface RawBinding {
  id: string;
  policy_id: string;
  group_id: string;
  policy_name: string;
  policy_state: string;
  group_name: string;
  node_count: number;
  state: "enabled" | "disabled";
  priority: number;
}

/* ── Dashboard data types ── */

export interface CertExpiryEntry {
  id: string;
  name: string;
  certNotAfter: string;
  daysUntilExpiry: number;
}

export interface FleetOverview {
  totalNodes: number;
  online: number;
  offline: number;
  unknown: number;
  agentVersions: Record<string, number>;
  osDistribution: Record<string, number>;
  desktopEnvironment: Record<string, number>;
  certsExpiringSoon: CertExpiryEntry[];   // expiring within 60 days
  certsExpired: CertExpiryEntry[];        // already expired
  /** Software updates counts; absent when the summary could not be loaded. */
  updates?: UpdatesFleetSummary;
}

export interface GroupSummary {
  id: string;
  name: string;
  description: string;
  totalNodes: number;
  onlineNodes: number;
  offlineNodes: number;
  enabledPolicies: number;
  disabledPolicies: number;
}

export interface NodesGroupsOverview {
  totalGroups: number;
  nodesWithoutGroup: number;
  groups: GroupSummary[];
}

export interface PoliciesOverview {
  totalPolicies: number;
  released: number;
  draft: number;
  archived: number;
  byType: Record<string, number>;
}

export interface BindingEntry {
  id: string;
  policyName: string;
  policyState: string;
  groupName: string;
  nodeCount: number;
  state: "enabled" | "disabled";
  priority: number;
}

export interface BindingsOverview {
  totalBindings: number;
  enabledBindings: number;
  disabledBindings: number;
  groupsWithBindings: number;
  groupsWithoutBindings: number;
  bindings: BindingEntry[];
}

export interface DashboardData {
  fleet: FleetOverview;
  nodesGroups: NodesGroupsOverview;
  policies: PoliciesOverview;
  bindings: BindingsOverview;
}

/* ── Fetch ── */

// The nodes endpoint is paginated ({ items, total_pages }); the dashboard needs
// the whole fleet for its aggregates, so walk every page.
async function fetchAllNodes(): Promise<RawNode[]> {
  const hdrs = { headers: authHeaders() };
  const all: RawNode[] = [];
  for (let page = 1; ; page++) {
    const resp = await apiRequest<{ items: RawNode[]; total_pages: number }>(
      `/api/v1/nodes?page=${page}&per_page=100`,
      hdrs,
    );
    all.push(...(resp.items ?? []));
    if (!resp.items?.length || page >= (resp.total_pages ?? 1)) break;
  }
  return all;
}

export async function fetchDashboardData(): Promise<DashboardData> {
  const hdrs = { headers: authHeaders() };

  const [nodesRes, groupsRes, policiesRes, bindingsRes, updatesRes] = await Promise.allSettled([
    fetchAllNodes(),
    apiRequest<RawNodeGroup[]>("/api/v1/node-groups", hdrs),
    apiRequest<RawPolicy[]>("/api/v1/policies/all", hdrs),
    apiRequest<RawBinding[]>("/api/v1/policy-bindings", hdrs),
    fetchUpdatesSummary(),
  ]);
  const updates: UpdatesFleetSummary | undefined = updatesRes.status === "fulfilled" ? updatesRes.value : undefined;

  const rawNodes: RawNode[] = sectionOrEmpty(nodesRes);
  const rawGroups: RawNodeGroup[] = sectionOrEmpty(groupsRes);
  const rawPolicies: RawPolicy[] = sectionOrEmpty(policiesRes);
  const rawBindings: RawBinding[] = sectionOrEmpty(bindingsRes);

  /* Fleet */
  const totalNodes = rawNodes.length;
  const online = rawNodes.filter((n) => n.status === "online").length;
  const offline = rawNodes.filter((n) => n.status === "offline").length;
  const unknown = rawNodes.filter((n) => n.status === "unknown").length;

  const now = Date.now();
  const msPerDay = 86_400_000;
  const certsExpired: CertExpiryEntry[] = [];
  const certsExpiringSoon: CertExpiryEntry[] = [];
  for (const node of rawNodes) {
    if (!node.cert_not_after) continue;
    const expiryMs = new Date(node.cert_not_after).getTime();
    const daysUntilExpiry = Math.ceil((expiryMs - now) / msPerDay);
    const entry: CertExpiryEntry = { id: node.id, name: node.name, certNotAfter: node.cert_not_after, daysUntilExpiry };
    if (daysUntilExpiry <= 0) {
      certsExpired.push(entry);
    } else if (daysUntilExpiry <= 60) {
      certsExpiringSoon.push(entry);
    }
  }
  certsExpired.sort((a, b) => a.daysUntilExpiry - b.daysUntilExpiry);
  certsExpiringSoon.sort((a, b) => a.daysUntilExpiry - b.daysUntilExpiry);

  const agentVersions: Record<string, number> = {};
  const osDistribution: Record<string, number> = {};
  const desktopEnvironment: Record<string, number> = {};

  for (const node of rawNodes) {
    const ver = node.agent_version || "unknown";
    agentVersions[ver] = (agentVersions[ver] || 0) + 1;

    const osParts = [node.os_name, node.os_version].filter(Boolean);
    if (osParts.length > 0) {
      const key = osParts.join(" ");
      osDistribution[key] = (osDistribution[key] || 0) + 1;
    }

    if (node.desktop_env) {
      for (const de of node.desktop_env.split(",").map((s) => s.trim()).filter(Boolean)) {
        desktopEnvironment[de] = (desktopEnvironment[de] || 0) + 1;
      }
    }
  }

  /* Nodes & Groups — membership is many-to-many (node_group_ids array) */
  const nodesWithoutGroup = rawNodes.filter((n) => !n.node_group_ids?.length).length;

  const groupOnline: Record<string, number> = {};
  const groupOffline: Record<string, number> = {};
  const groupTotal: Record<string, number> = {};
  for (const node of rawNodes) {
    for (const gid of node.node_group_ids ?? []) {
      groupTotal[gid] = (groupTotal[gid] || 0) + 1;
      if (node.status === "online") {
        groupOnline[gid] = (groupOnline[gid] || 0) + 1;
      } else {
        groupOffline[gid] = (groupOffline[gid] || 0) + 1;
      }
    }
  }

  const groupEnabledPolicies: Record<string, number> = {};
  const groupDisabledPolicies: Record<string, number> = {};
  for (const b of rawBindings) {
    if (b.state === "enabled") {
      groupEnabledPolicies[b.group_id] = (groupEnabledPolicies[b.group_id] || 0) + 1;
    } else {
      groupDisabledPolicies[b.group_id] = (groupDisabledPolicies[b.group_id] || 0) + 1;
    }
  }

  const groups: GroupSummary[] = rawGroups.map((g) => ({
    id: g.id,
    name: g.name,
    description: g.description,
    totalNodes: groupTotal[g.id] ?? g.node_count,
    onlineNodes: groupOnline[g.id] || 0,
    offlineNodes: groupOffline[g.id] || 0,
    enabledPolicies: groupEnabledPolicies[g.id] || 0,
    disabledPolicies: groupDisabledPolicies[g.id] || 0,
  }));

  /* Policies */
  const released = rawPolicies.filter((p) => p.state === "released").length;
  const draft = rawPolicies.filter((p) => p.state === "draft").length;
  const archived = rawPolicies.filter((p) => p.state === "archived").length;

  const byType: Record<string, number> = {};
  for (const p of rawPolicies) {
    byType[p.type] = (byType[p.type] || 0) + 1;
  }

  /* Bindings */
  const enabledBindings = rawBindings.filter((b) => b.state === "enabled").length;
  const disabledBindings = rawBindings.filter((b) => b.state === "disabled").length;
  const bindingGroupIds = new Set(rawBindings.map((b) => b.group_id));
  const groupsWithBindings = bindingGroupIds.size;
  const groupsWithoutBindings = Math.max(0, rawGroups.length - groupsWithBindings);

  const bindings: BindingEntry[] = rawBindings
    .slice()
    .sort((a, b) => a.group_name.localeCompare(b.group_name) || a.priority - b.priority)
    .map((b) => ({
      id: b.id,
      policyName: b.policy_name,
      policyState: b.policy_state,
      groupName: b.group_name,
      nodeCount: b.node_count,
      state: b.state,
      priority: b.priority,
    }));

  return {
    fleet: { totalNodes, online, offline, unknown, agentVersions, osDistribution, desktopEnvironment, certsExpiringSoon, certsExpired, updates },
    nodesGroups: { totalGroups: rawGroups.length, nodesWithoutGroup, groups },
    policies: { totalPolicies: rawPolicies.length, released, draft, archived, byType },
    bindings: {
      totalBindings: rawBindings.length,
      enabledBindings,
      disabledBindings,
      groupsWithBindings,
      groupsWithoutBindings,
      bindings,
    },
  };
}
