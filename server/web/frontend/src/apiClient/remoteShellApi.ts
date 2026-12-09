// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";

/** What the person at the node experiences when a terminal is opened. */
export type RemoteShellConsent = "silent" | "notify" | "approval" | "approval_password";

export const STEP_UP_PURPOSE_REMOTE_SHELL = "remote_shell";

export interface RemoteShellSession {
  id: string;
  node_id?: string;
  node_name: string;
  username: string;
  reason: string;
  consent: RemoteShellConsent;
  applied_consent?: RemoteShellConsent;
  state: "starting" | "active" | "ended";
  end_reason?: string;
  end_message?: string;
  shell?: string;
  bytes_in: number;
  bytes_out: number;
  created_at: string;
  started_at?: string;
  ended_at?: string;
}

export interface RemoteShellStatus {
  available: boolean;
  /** Why a terminal cannot be opened; empty when available. */
  code?: string;
  message?: string;
  consent: RemoteShellConsent;
  max_session_seconds: number;
  idle_timeout_seconds: number;
  active_session?: RemoteShellSession;
}

export interface RemoteShellSettings {
  enabled: boolean;
  consent: RemoteShellConsent;
  max_session_seconds: number;
  idle_timeout_seconds: number;
  /** The server configuration switches the feature off. Read-only. */
  disabled_by_config?: boolean;
}

/** A refusal of the server, with the code the caller can branch on. */
export class RemoteShellApiError extends Error {
  code: string;
  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let detail = res.statusText;
    let code = "";
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
      if (b.code) code = b.code;
    } catch {
      /* not JSON */
    }
    throw new RemoteShellApiError(detail, code);
  }
  return res.json();
}

export function fetchRemoteShellStatus(nodeId: string): Promise<RemoteShellStatus> {
  return request(`/api/v1/nodes/${encodeURIComponent(nodeId)}/remote-shell`, { headers: authHeaders() });
}

export function fetchRemoteShellHistory(
  nodeId: string,
): Promise<{ sessions: RemoteShellSession[]; all_operators: boolean }> {
  return request(`/api/v1/nodes/${encodeURIComponent(nodeId)}/remote-shell/sessions`, { headers: authHeaders() });
}

export function startRemoteShell(
  nodeId: string,
  reason: string,
  size: { cols: number; rows: number },
  stepUpToken: string,
): Promise<RemoteShellSession> {
  return request(`/api/v1/nodes/${encodeURIComponent(nodeId)}/remote-shell/sessions`, {
    method: "POST",
    headers: { ...authHeaders(), "X-Bor-Step-Up": stepUpToken },
    body: JSON.stringify({ reason, ...size }),
  });
}

/** The WebSocket address of a session's terminal. */
export function remoteShellAttachUrl(sessionId: string): string {
  const scheme = window.location.protocol === "http:" ? "ws" : "wss";
  return `${scheme}://${window.location.host}/api/v1/remote-shell/sessions/${encodeURIComponent(sessionId)}/attach`;
}

export function fetchRemoteShellSettings(): Promise<RemoteShellSettings> {
  return request("/api/v1/settings/remote-shell", { headers: authHeaders() });
}

export function updateRemoteShellSettings(settings: RemoteShellSettings): Promise<RemoteShellSettings> {
  return request("/api/v1/settings/remote-shell", {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(settings),
  });
}

export const CONSENT_LABELS: Record<RemoteShellConsent, string> = {
  approval: "Ask the user",
  approval_password: "Ask the user, confirmed with their password",
  notify: "Start at once and show a notice",
  silent: "Start at once, nothing shown",
};

const END_REASONS: Record<string, string> = {
  shell_exited: "The shell exited",
  closed: "Closed by the operator",
  idle_timeout: "Closed after no input",
  max_duration: "The maximum session length was reached",
  revoked: "Ended by the server: no longer allowed",
  agent_disconnected: "The connection to the node was lost",
  server_disconnected: "The connection to the node was lost",
  agent_timeout: "The node did not answer",
  not_connected: "The node was not connected",
  abandoned: "The terminal was never opened",
  server_restart: "The server restarted",
  agent_stopping: "The agent on the node stopped",
  "refused:disabled_on_node": "Refused: disabled in the agent's configuration",
  "refused:consent_unavailable": "Refused: the node requires the user's approval",
  "refused:busy": "Refused: another session was open",
  "refused:start_failed": "Refused: the shell could not be started",
};

/** Words for a session's end reason. */
export function endReasonText(reason?: string): string {
  if (!reason) return "";
  return END_REASONS[reason] ?? reason;
}
