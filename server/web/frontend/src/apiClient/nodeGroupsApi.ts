// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";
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
    throw new Error(detail);
  }
  // 204 No Content
  if (res.status === 204) return undefined as unknown as T;
  return res.json();
}

/* ── Types ── */

export interface NodeGroup {
  id: string;
  name: string;
  description: string;
  node_count: number;
  created_at: string;
  updated_at: string;
  /** Set when the object comes from the central site; it is read-only here. */
  managed_by?: string;
}

export interface CreateNodeGroupRequest {
  name: string;
  description: string;
}

export interface UpdateNodeGroupRequest {
  name?: string;
  description?: string;
}

export interface EnrollmentToken {
  token: string;
  node_group_id: string;
  expires_at: string;
}

/* ── API calls ── */

export async function fetchNodeGroups(): Promise<NodeGroup[]> {
  return apiRequest<NodeGroup[]>("/api/v1/node-groups", {
    headers: authHeaders(),
  });
}

export async function fetchNodeGroup(id: string): Promise<NodeGroup> {
  return apiRequest<NodeGroup>(`/api/v1/node-groups/${id}`, {
    headers: authHeaders(),
  });
}

export async function createNodeGroup(req: CreateNodeGroupRequest): Promise<NodeGroup> {
  return apiRequest<NodeGroup>("/api/v1/node-groups", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function updateNodeGroup(
  id: string,
  req: UpdateNodeGroupRequest
): Promise<NodeGroup> {
  return apiRequest<NodeGroup>(`/api/v1/node-groups/${id}`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deleteNodeGroup(id: string): Promise<void> {
  return apiRequest<void>(`/api/v1/node-groups/${id}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}

export async function generateEnrollmentToken(
  groupId: string
): Promise<EnrollmentToken> {
  return apiRequest<EnrollmentToken>(`/api/v1/node-groups/${groupId}/tokens`, {
    method: "POST",
    headers: authHeaders(),
  });
}

/** Adds several nodes to a group in one call; resolves to how many were new members. */
export async function addNodesToGroup(groupId: string, nodeIds: string[]): Promise<number> {
  const res = await apiRequest<{ added: number }>(`/api/v1/node-groups/${groupId}/nodes`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ node_ids: nodeIds }),
  });
  return res.added;
}

export async function removeNodeFromNodeGroup(groupId: string, nodeId: string): Promise<void> {
  return apiRequest<void>(`/api/v1/node-groups/${groupId}/nodes/${nodeId}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}
