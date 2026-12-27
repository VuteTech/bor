import { apiFetch } from "./apiFetch";
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

export interface ServerVersion {
  version: string;
}

// getServerVersion fetches the running server version from the public
// /api/v1/version endpoint. No authentication is required.
export async function getServerVersion(): Promise<ServerVersion> {
  const res = await apiFetch("/api/v1/version", { credentials: "same-origin" });
  if (!res.ok) {
    throw new Error(`Failed to fetch server version: ${res.statusText}`);
  }
  return res.json() as Promise<ServerVersion>;
}
