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
  return res.json();
}

async function apiRequestNoBody(url: string, init?: RequestInit): Promise<void> {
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
}

/* ── Types ── */

export interface User {
  id: string;
  username: string;
  email: string;
  full_name: string;
  source: string;
  enabled: boolean;
  /** Set when the account is disabled because it is at the central site. */
  disabled_by?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateUserRequest {
  username: string;
  password: string;
  email: string;
  full_name: string;
}

export interface UpdateUserRequest {
  email?: string;
  full_name?: string;
  enabled?: boolean;
}

export interface UserRoleBinding {
  id: string;
  user_id: string;
  role_id: string;
  // "global" or "node_group" (scope_id is then the node group ID).
  scope_type: string;
  scope_id?: string;
  created_at: string;
}

export interface CreateBindingRequest {
  user_id: string;
  role_id: string;
  // Omitted means global.
  scope_type?: "global" | "node_group";
  scope_id?: string;
}

/* ── API methods ── */

export async function fetchUsers(): Promise<User[]> {
  return apiRequest<User[]>("/api/v1/users", { headers: authHeaders() });
}

export async function fetchUser(id: string): Promise<User> {
  return apiRequest<User>(`/api/v1/users/${encodeURIComponent(id)}`, {
    headers: authHeaders(),
  });
}

export async function createUser(req: CreateUserRequest): Promise<User> {
  return apiRequest<User>("/api/v1/users", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function updateUser(
  id: string,
  req: UpdateUserRequest
): Promise<void> {
  return apiRequestNoBody(`/api/v1/users/${encodeURIComponent(id)}`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function adminSetUserPassword(id: string, newPassword: string): Promise<void> {
  return apiRequestNoBody(`/api/v1/users/${encodeURIComponent(id)}/password`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify({ new_password: newPassword }),
  });
}

export async function deleteUser(id: string): Promise<void> {
  return apiRequestNoBody(`/api/v1/users/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}

export async function fetchUserBindings(
  userId: string
): Promise<UserRoleBinding[]> {
  return apiRequest<UserRoleBinding[]>(
    `/api/v1/user-role-bindings?user_id=${encodeURIComponent(userId)}`,
    { headers: authHeaders() }
  );
}

export async function createBinding(
  req: CreateBindingRequest
): Promise<UserRoleBinding> {
  return apiRequest<UserRoleBinding>("/api/v1/user-role-bindings", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deleteBinding(id: string): Promise<void> {
  return apiRequestNoBody(
    `/api/v1/user-role-bindings/${encodeURIComponent(id)}`,
    { method: "DELETE", headers: authHeaders() }
  );
}

/** Approval to link an administrator account to a single sign-on identity
 *  by email at its next sign-in (valid 24 hours). */
export interface SSOLinkApproval {
  administrator: boolean;
  allowed_until: string | null;
}

export async function allowSSOLink(userId: string): Promise<SSOLinkApproval> {
  return apiRequest<SSOLinkApproval>(`/api/v1/sso-link-approvals/${encodeURIComponent(userId)}`, {
    method: "POST",
    headers: authHeaders(),
  });
}
