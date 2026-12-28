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

/* ── Types ── */

export interface AuditLog {
  id: string;
  user_id?: string;
  username: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLog[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}

export interface AuditLogListParams {
  page?: number;
  per_page?: number;
  resource_type?: string[];
  action?: string[];
  username?: string;
  sort_field?: string;
  sort_order?: "asc" | "desc";
}

/* ── API methods ── */

export async function fetchAuditLogs(
  params?: AuditLogListParams
): Promise<AuditLogListResponse> {
  const qp = new URLSearchParams();
  if (params?.page) qp.set("page", String(params.page));
  if (params?.per_page) qp.set("per_page", String(params.per_page));
  params?.resource_type?.forEach((v) => qp.append("resource_type", v));
  params?.action?.forEach((v) => qp.append("action", v));
  if (params?.username) qp.set("username", params.username);
  if (params?.sort_field) qp.set("sort_field", params.sort_field);
  if (params?.sort_order) qp.set("sort_order", params.sort_order);

  const qs = qp.toString();
  const url = `/api/v1/audit-logs${qs ? "?" + qs : ""}`;
  return apiRequest<AuditLogListResponse>(url, { headers: authHeaders() });
}

export interface AuditLogFilterValues {
  actions: string[];
  resource_types: string[];
}

/** The actions and resource types that occur in the audit log. */
export async function fetchAuditLogFilterValues(): Promise<AuditLogFilterValues> {
  return apiRequest<AuditLogFilterValues>("/api/v1/audit-logs/filter-values", { headers: authHeaders() });
}

export async function exportAuditLogs(
  format: "csv" | "json",
  params?: AuditLogListParams
): Promise<void> {
  const qp = new URLSearchParams();
  qp.set("format", format);
  params?.resource_type?.forEach((v) => qp.append("resource_type", v));
  params?.action?.forEach((v) => qp.append("action", v));
  if (params?.username) qp.set("username", params.username);
  if (params?.sort_field) qp.set("sort_field", params.sort_field);
  if (params?.sort_order) qp.set("sort_order", params.sort_order);

  const res = await apiFetch(`/api/v1/audit-logs/export?${qp.toString()}`, {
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

  // Download the file
  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `audit_logs.${format}`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.URL.revokeObjectURL(url);
}
