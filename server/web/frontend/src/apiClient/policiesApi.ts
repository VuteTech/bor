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
  if (res.status === 204) return undefined as T;
  return res.json();
}

/* ── Policy types ── */

export interface Policy {
  id: string;
  name: string;
  description: string;
  type: string;
  content: string;
  version: number;
  state: "draft" | "released" | "archived";
  /** Total / enabled binding counts; populated by the list endpoint. */
  bindings_count?: number;
  enabled_bindings_count?: number;
  deprecated_at?: string | null;
  deprecation_message?: string | null;
  replacement_policy_id?: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  /** Set while the released policy has a pending, unpublished revision. */
  revision_updated_at?: string | null;
  /** Set when the object comes from the central site; it is read-only here. */
  managed_by?: string;
}

/**
 * The pending edit of a released policy. Nodes keep the released content
 * until the revision is published.
 */
export interface PolicyRevision {
  policy_id: string;
  description: string;
  content: string;
  base_version: number;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
  /** The server asks for a second person and you saved this revision last:
   *  someone else has to publish it. */
  needs_second_person?: boolean;
}

export interface CreatePolicyRequest {
  name: string;
  description: string;
  type: string;
  content: string;
}

export interface UpdatePolicyRequest {
  name?: string;
  description?: string;
  type?: string;
  content?: string;
}

export interface SetPolicyStateRequest {
  state: string;
}

export interface DeprecatePolicyRequest {
  message?: string;
  replacement_policy_id?: string;
}

/* ── API methods ── */

export async function fetchAllPolicies(): Promise<Policy[]> {
  return apiRequest<Policy[]>("/api/v1/policies/all", {
    headers: authHeaders(),
  });
}

export async function fetchPolicy(id: string): Promise<Policy> {
  return apiRequest<Policy>(`/api/v1/policies/all/${encodeURIComponent(id)}`, {
    headers: authHeaders(),
  });
}

export async function createPolicy(req: CreatePolicyRequest): Promise<Policy> {
  return apiRequest<Policy>("/api/v1/policies/all", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function updatePolicy(id: string, req: UpdatePolicyRequest): Promise<Policy> {
  return apiRequest<Policy>(`/api/v1/policies/all/${encodeURIComponent(id)}`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function setPolicyState(id: string, req: SetPolicyStateRequest): Promise<Policy> {
  return apiRequest<Policy>(`/api/v1/policies/all/${encodeURIComponent(id)}/state`, {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deprecatePolicy(id: string, req: DeprecatePolicyRequest): Promise<Policy> {
  return apiRequest<Policy>(`/api/v1/policies/all/${encodeURIComponent(id)}/deprecate`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

export async function deletePolicy(id: string): Promise<void> {
  const res = await apiFetch(`/api/v1/policies/all/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: authHeaders(),
    credentials: "same-origin",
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
}

/* ── Revisions of released policies ── */

const revisionPath = (id: string) => `/api/v1/policies/all/${encodeURIComponent(id)}/revision`;

/** The pending revision of a released policy; rejects with 404 when there is none. */
export async function fetchPolicyRevision(id: string): Promise<PolicyRevision> {
  return apiRequest<PolicyRevision>(revisionPath(id), { headers: authHeaders() });
}

/** Creates or updates the pending revision. Nodes are not affected. */
export async function savePolicyRevision(
  id: string,
  req: { description?: string; content?: string },
): Promise<PolicyRevision> {
  return apiRequest<PolicyRevision>(revisionPath(id), {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(req),
  });
}

/** Discards the pending revision; the released policy stays as it is. */
export async function discardPolicyRevision(id: string): Promise<void> {
  await apiRequest<void>(revisionPath(id), { method: "DELETE", headers: authHeaders() });
}

/** Makes the pending revision the released content, in one step. */
export async function publishPolicyRevision(id: string): Promise<Policy> {
  return apiRequest<Policy>(`${revisionPath(id)}/publish`, {
    method: "POST",
    headers: authHeaders(),
    body: "{}",
  });
}
