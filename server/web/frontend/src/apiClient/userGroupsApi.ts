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
  if (res.status === 204) return undefined as unknown as T;
  return res.json();
}

/* ── Types ── */

export interface UserGroup {
  id: string;
  name: string;
  description: string;
  /** Set when an identity provider (SCIM) owns the name and membership. */
  managed_by?: string;
  /** Set when the central site manages the group, except for its members. */
  shared_by?: string;
  /** Directory groups whose members join at sign-in. */
  directory_groups?: string[];
  created_at: string;
  updated_at: string;
}

export interface CreateUserGroupRequest {
  name: string;
  description: string;
}

export interface UpdateUserGroupRequest {
  name?: string;
  description?: string;
  directory_groups?: string[];
}

/* ── API calls ── */

export async function fetchUserGroups(): Promise<UserGroup[]> {
  return apiRequest<UserGroup[]>("/api/v1/user-groups", {
    headers: authHeaders(),
  });
}

export async function fetchUserGroup(id: string): Promise<UserGroup> {
  return apiRequest<UserGroup>(`/api/v1/user-groups/${id}`, {
    headers: authHeaders(),
  });
}

export async function createUserGroup(req: CreateUserGroupRequest): Promise<UserGroup> {
  return apiRequest<UserGroup>("/api/v1/user-groups", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function updateUserGroup(
  id: string,
  req: UpdateUserGroupRequest
): Promise<UserGroup> {
  return apiRequest<UserGroup>(`/api/v1/user-groups/${id}`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deleteUserGroup(id: string): Promise<void> {
  return apiRequest<void>(`/api/v1/user-groups/${id}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}

/* ── Group Members ── */

export interface UserGroupMember {
  id: string;
  group_id: string;
  user_id: string;
  created_at: string;
}

export async function fetchGroupMembers(groupId: string): Promise<UserGroupMember[]> {
  return apiRequest<UserGroupMember[]>(
    `/api/v1/user-groups/${encodeURIComponent(groupId)}/members`,
    { headers: authHeaders() }
  );
}

export async function addGroupMember(
  groupId: string,
  userId: string
): Promise<UserGroupMember> {
  return apiRequest<UserGroupMember>(
    `/api/v1/user-groups/${encodeURIComponent(groupId)}/members`,
    {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({ user_id: userId }),
    }
  );
}

export async function removeGroupMember(
  groupId: string,
  memberId: string
): Promise<void> {
  return apiRequest<void>(
    `/api/v1/user-groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(memberId)}`,
    { method: "DELETE", headers: authHeaders() }
  );
}

/* ── Group Role Bindings ── */

export interface UserGroupRoleBinding {
  id: string;
  group_id: string;
  role_id: string;
  // "global" or "node_group" (scope_id is then the node group ID).
  scope_type: string;
  scope_id?: string;
  created_at: string;
  /** Set when the central site assigned the role. */
  managed_by?: string;
}

export async function fetchGroupRoleBindings(
  groupId: string
): Promise<UserGroupRoleBinding[]> {
  return apiRequest<UserGroupRoleBinding[]>(
    `/api/v1/user-groups/${encodeURIComponent(groupId)}/role-bindings`,
    { headers: authHeaders() }
  );
}

export async function addGroupRoleBinding(
  groupId: string,
  roleId: string,
  scope?: { scope_type: "global" | "node_group"; scope_id?: string }
): Promise<UserGroupRoleBinding> {
  return apiRequest<UserGroupRoleBinding>(
    `/api/v1/user-groups/${encodeURIComponent(groupId)}/role-bindings`,
    {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({ role_id: roleId, ...scope }),
    }
  );
}

export async function removeGroupRoleBinding(
  groupId: string,
  bindingId: string
): Promise<void> {
  return apiRequest<void>(
    `/api/v1/user-groups/${encodeURIComponent(groupId)}/role-bindings/${encodeURIComponent(bindingId)}`,
    { method: "DELETE", headers: authHeaders() }
  );
}
