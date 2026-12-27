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

export interface PolicyBinding {
  id: string;
  policy_id: string;
  group_id: string;
  state: "enabled" | "disabled";
  priority: number;
  policy_name: string;
  policy_state: string;
  group_name: string;
  node_count: number;
  created_at: string;
  updated_at: string;
  /** Set when the object comes from the central site; it is read-only here. */
  managed_by?: string;
  /** The binding goes before every one that is not central. */
  central?: boolean;
}

export interface CreatePolicyBindingRequest {
  policy_id: string;
  group_id: string;
  priority: number;
}

export interface UpdatePolicyBindingRequest {
  state?: string;
  priority?: number;
}

/* ── API calls ── */

export async function fetchBindings(): Promise<PolicyBinding[]> {
  return apiRequest<PolicyBinding[]>("/api/v1/policy-bindings", {
    headers: authHeaders(),
  });
}

export async function fetchBinding(id: string): Promise<PolicyBinding> {
  return apiRequest<PolicyBinding>(`/api/v1/policy-bindings/${id}`, {
    headers: authHeaders(),
  });
}

export async function createBinding(
  req: CreatePolicyBindingRequest
): Promise<PolicyBinding> {
  return apiRequest<PolicyBinding>("/api/v1/policy-bindings", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function updateBinding(
  id: string,
  req: UpdatePolicyBindingRequest
): Promise<PolicyBinding> {
  return apiRequest<PolicyBinding>(`/api/v1/policy-bindings/${id}`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deleteBinding(id: string): Promise<void> {
  return apiRequest<void>(`/api/v1/policy-bindings/${id}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}

/* ── Conflicts between policies of equal priority ── */

/** Another policy that sets at least one key differently on the same nodes
 *  at the same priority. Agents apply neither value for such a key. */
export interface BindingConflict {
  policy_id: string;
  policy_name: string;
  group_id: string;
  group_name: string;
  priority: number;
  /** Empty when the settings of this policy type cannot be compared. */
  keys: string[];
  affected_nodes: number;
  /** Set in an import preview: the policy comes from the bundle itself. */
  in_bundle?: boolean;
}

export interface BindingConflictCheck {
  policy_id: string;
  group_id: string;
  priority: number;
  /** The binding being edited, which never conflicts with itself. */
  exclude_binding_id?: string;
  /** Compare the content of the policy's pending revision, not its released content. */
  revision?: boolean;
}

export async function fetchBindingConflicts(check: BindingConflictCheck): Promise<BindingConflict[]> {
  const params = new URLSearchParams({
    policy_id: check.policy_id,
    group_id: check.group_id,
    priority: String(check.priority),
  });
  if (check.exclude_binding_id) params.set("exclude_binding_id", check.exclude_binding_id);
  if (check.revision) params.set("revision", "true");
  return apiRequest<BindingConflict[]>(`/api/v1/policy-bindings/conflicts?${params.toString()}`, {
    headers: authHeaders(),
  });
}

/** The checks to run before a policy is released: one per enabled binding. */
export async function enabledBindingChecks(policyIds: string[]): Promise<BindingConflictCheck[]> {
  const wanted = new Set(policyIds);
  const bindings = await fetchBindings();
  return bindings
    .filter((b) => wanted.has(b.policy_id) && b.state === "enabled")
    .map((b) => ({
      policy_id: b.policy_id,
      group_id: b.group_id,
      priority: b.priority,
      exclude_binding_id: b.id,
    }));
}
