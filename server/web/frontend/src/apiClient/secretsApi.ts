// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * secretsApi - the secrets manager. The API is write-only: a value can
 * be set and replaced, and no call returns one.
 */

import { authHeaders } from "./authApi";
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
  if (res.status === 204) return undefined as unknown as T;
  return res.json();
}

/** Prefix of a reference to a secret in policy content. */
export const SECRET_REF_PREFIX = "bor-secret:";

const REF_RE = /^bor-secret:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Whether v refers to a secret of the secrets manager. */
export const isSecretRef = (v: string | undefined): boolean => !!v && REF_RE.test(v);

export const secretRef = (id: string): string => SECRET_REF_PREFIX + id;

export const secretRefId = (v: string | undefined): string => (isSecretRef(v) ? (v as string).slice(SECRET_REF_PREFIX.length) : "");

/** A policy that uses a secret. */
export interface SecretUser {
  id: string;
  name: string;
  type: string;
}

/** A secret, without its value. */
export interface Secret {
  id: string;
  name: string;
  kind: string;
  description: string;
  /** builtin, vault-transit or vault-kv. */
  backend: string;
  /** The value is maintained in the external secret store. */
  external: boolean;
  external_ref?: string;
  version: number;
  /** Limited to the node groups in node_group_ids. */
  scoped: boolean;
  node_group_ids: string[] | null;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
  last_used_at?: string;
  can_manage: boolean;
  used_by: SecretUser[];
  used_count: number;
}

export interface SecretList {
  secrets: Secret[];
  backends: string[];
  default_backend: string;
  kinds: string[];
  /** The caller may create secrets. */
  can_create: boolean;
  /** The caller may create secrets for all node groups. */
  can_create_all: boolean;
}

export interface CreateSecretRequest {
  name: string;
  kind: string;
  description: string;
  scoped: boolean;
  node_group_ids: string[];
  value?: string;
  external_ref?: string;
}

export interface UpdateSecretRequest {
  name?: string;
  kind?: string;
  description?: string;
  scoped?: boolean;
  node_group_ids?: string[];
}

export async function fetchSecrets(): Promise<SecretList> {
  return apiRequest<SecretList>("/api/v1/secrets", { headers: authHeaders() });
}

export async function createSecret(req: CreateSecretRequest): Promise<Secret> {
  return apiRequest<Secret>("/api/v1/secrets", {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
}

export async function updateSecret(id: string, req: UpdateSecretRequest): Promise<Secret> {
  return apiRequest<Secret>(`/api/v1/secrets/${id}`, {
    method: "PATCH",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
}

/** Stores a new value as the next version of the secret. */
export async function replaceSecretValue(id: string, value: string): Promise<Secret> {
  return apiRequest<Secret>(`/api/v1/secrets/${id}/value`, {
    method: "PUT",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ value }),
  });
}

export async function deleteSecret(id: string): Promise<void> {
  return apiRequest<void>(`/api/v1/secrets/${id}`, { method: "DELETE", headers: authHeaders() });
}

/** State of each backend: an empty string when it is usable. */
export async function fetchSecretBackendStatus(): Promise<{ backends: Record<string, string>; default_backend: string }> {
  return apiRequest("/api/v1/secrets/status", { headers: authHeaders() });
}

export async function rewrapSecrets(): Promise<{ rewrapped: number; failed: number }> {
  return apiRequest("/api/v1/secrets/rewrap", { method: "POST", headers: authHeaders() });
}

export const SECRET_KIND_LABELS: Record<string, string> = {
  password: "Password",
  passphrase: "Passphrase",
  key: "Key",
  token: "Token",
  generic: "Other",
};

export const SECRET_BACKEND_LABELS: Record<string, string> = {
  builtin: "Bor database",
  "vault-transit": "Bor database, encrypted by Vault",
  "vault-kv": "Vault",
};
