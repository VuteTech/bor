// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { authHeaders } from "./authApi";
import { apiFetch } from "./apiFetch";

/** What the person at the node experiences when a terminal is opened. */
export type RemoteShellConsent = "silent" | "notify" | "approval" | "approval_password";

export const STEP_UP_PURPOSE_REMOTE_SHELL = "remote_shell";

/** The two kinds of remote access; requests and sessions carry one. */
export type RemoteAccessKind = "shell" | "desktop";

/** A short name for the kind of a request or session. */
export const kindLabel = (kind?: RemoteAccessKind, control?: boolean): string =>
  kind === "desktop" ? (control ? "Screen, with control" : "Screen") : "Terminal";

/** An operator's request for access that a user of the node answers. */
export interface RemoteShellRequest {
  id: string;
  /** What is asked for: a terminal, or a view of the screen. */
  kind?: RemoteAccessKind;
  /** A screen request that also asks for the mouse and the keyboard. */
  control?: boolean;
  node_id?: string;
  node_name: string;
  username: string;
  reason: string;
  consent: RemoteShellConsent;
  state: "pending" | "approved" | "denied" | "cancelled" | "expired" | "withdrawn";
  /** The user of the node who answered. */
  approver?: string;
  /** Why a pending request has no answer yet. */
  waiting?: "waiting_for_user" | "cannot_ask" | "shown" | "";
  waiting_user?: string;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  /** Until when an approved request can be used to connect. */
  grant_until?: string;
  /** The approval of a second administrator: absent when none is required. */
  admin_state?: "pending" | "approved" | "denied" | "";
  admin_approver?: string;
  admin_note?: string;
  admin_decided_at?: string;
}

/** Whether a request still waits for a second administrator. */
export function awaitsAdministrator(r?: RemoteShellRequest | null): boolean {
  return !!r && r.state === "pending" && r.admin_state === "pending";
}

/** Whether a request allows a connection now. */
export function requestUsable(r?: RemoteShellRequest | null): boolean {
  return !!r && r.state === "approved" && !!r.grant_until && new Date(r.grant_until).getTime() > Date.now();
}

export interface RemoteShellSession {
  id: string;
  /** A desktop session carries the name of the desktop in shell. */
  kind?: RemoteAccessKind;
  /** The user of the node gave the operator the mouse and the keyboard. */
  control?: boolean;
  request_id?: string;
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
  /** The terminal output was being kept, and a recording can be played. */
  recorded?: boolean;
  has_recording?: boolean;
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
  /** Desktop: the caller may ask for the mouse and the keyboard of this node. */
  control?: boolean;
  /** A request has to be approved first: by a user of the node, a second administrator, or both. */
  needs_approval?: boolean;
  /** A second administrator has to approve every request. */
  four_eyes?: boolean;
  /** The terminal output of a session is recorded. */
  recorded?: boolean;
  /** The caller's latest request for the node. */
  request?: RemoteShellRequest;
  /** When the caller may ask again after a denial. */
  retry_after?: string;
  active_session?: RemoteShellSession;
}

export interface RemoteShellGroupConsent {
  node_group_id: string;
  node_group_name?: string;
  consent: RemoteShellConsent;
}

export interface RemoteShellSettings {
  enabled: boolean;
  consent: RemoteShellConsent;
  max_session_seconds: number;
  idle_timeout_seconds: number;
  /** How long an unanswered request waits for the user of the node. */
  request_lifetime_seconds: number;
  /** How long the operator may connect after the user allowed a request. */
  grant_window_seconds: number;
  /** Node groups with a mode of their own; the most restrictive applies. */
  group_consent: RemoteShellGroupConsent[];
  /** A second administrator has to approve every access request. */
  four_eyes: boolean;
  /** Keep the terminal output of every session, encrypted. */
  recording: boolean;
  recording_retention_days: number;
  /** The server has a key to encrypt recordings with. Read-only. */
  recording_available?: boolean;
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
  const res = await apiFetch(url, { credentials: "same-origin", ...init });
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

/** Asks a user of the node to allow a terminal session. */
export function requestRemoteShellAccess(nodeId: string, reason: string): Promise<RemoteShellRequest> {
  return request(`/api/v1/nodes/${encodeURIComponent(nodeId)}/remote-shell/requests`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ reason }),
  });
}

/** Withdraws the caller's own request, pending or approved. */
export function cancelRemoteShellRequest(requestId: string): Promise<{ cancelled: boolean }> {
  return request(`/api/v1/remote-shell/requests/${encodeURIComponent(requestId)}`, {
    method: "DELETE",
    headers: authHeaders(),
  });
}

/** The caller's open requests and those decided in the last day. */
export function fetchMyRemoteShellRequests(): Promise<{ requests: RemoteShellRequest[] }> {
  return request("/api/v1/remote-shell/requests", { headers: authHeaders() });
}

/** The fleet view: open and recent sessions and requests. */
export interface RemoteShellOverview {
  sessions: RemoteShellSession[];
  requests: RemoteShellRequest[];
  can_approve: boolean;
  can_terminate: boolean;
}

export function fetchRemoteShellOverview(): Promise<RemoteShellOverview> {
  return request("/api/v1/remote-shell/overview", { headers: authHeaders() });
}

/** A second administrator approves or denies another operator's request. */
export function decideRemoteShellRequest(requestId: string, approve: boolean, note: string): Promise<RemoteShellRequest> {
  return request(`/api/v1/remote-shell/requests/${encodeURIComponent(requestId)}/decision`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ approve, note }),
  });
}

/** Ends another operator's running session. */
export function terminateRemoteShell(sessionId: string): Promise<{ terminated: boolean }> {
  return request(`/api/v1/remote-shell/sessions/${encodeURIComponent(sessionId)}/terminate`, {
    method: "POST",
    headers: authHeaders(),
  });
}

/** One event of a recording: seconds since the start, kind, data. */
export type RecordingEvent = [number, "o" | "r", string];

export interface RemoteShellRecording {
  width: number;
  height: number;
  events: RecordingEvent[];
}

/** Parses a recording in the asciicast v2 format. */
export function parseRecording(text: string): RemoteShellRecording {
  const lines = text.split("\n").filter((l) => l.trim() !== "");
  const header = JSON.parse(lines[0] ?? "{}") as { width?: number; height?: number };
  const events: RecordingEvent[] = [];
  for (const line of lines.slice(1)) {
    try {
      const ev = JSON.parse(line) as unknown;
      if (Array.isArray(ev) && typeof ev[0] === "number" && (ev[1] === "o" || ev[1] === "r") && typeof ev[2] === "string") {
        events.push([ev[0], ev[1], ev[2]]);
      }
    } catch {
      /* a damaged line is skipped */
    }
  }
  return { width: header.width || 80, height: header.height || 24, events };
}

/** Fetches the recorded terminal output of a session. Every read is audit-logged. */
export async function fetchRemoteShellRecording(sessionId: string): Promise<RemoteShellRecording> {
  const res = await apiFetch(`/api/v1/remote-shell/sessions/${encodeURIComponent(sessionId)}/recording`, {
    credentials: "same-origin",
    headers: authHeaders(),
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* not JSON */
    }
    throw new RemoteShellApiError(detail, "");
  }
  return parseRecording(await res.text());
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
  revoked: "Ended: no longer allowed",
  terminated: "Ended by an administrator",
  agent_disconnected: "The connection to the node was lost",
  server_disconnected: "The connection to the node was lost",
  agent_timeout: "The node did not answer",
  not_connected: "The node was not connected",
  abandoned: "The terminal was never opened",
  server_restart: "The server restarted",
  agent_stopping: "The agent on the node stopped",
  "refused:disabled_on_node": "Refused: disabled in the agent's configuration",
  user_ended: "Ended by the user of the node",
  "refused:not_approved": "Refused: the node has no approval on record; its user is asked again",
  "refused:busy": "Refused: another session was open",
  "refused:start_failed": "Refused: the session could not be started on the node",
  locked: "Ended: the screen of the node was locked",
  desktop_ended: "Ended from the desktop of the node",
  error: "Ended by an error on the node",
  protocol_error: "Ended: the node sent something unexpected",
  "refused:user_declined": "The user did not share the screen",
  "refused:locked": "Refused: the screen of the node was locked",
  "refused:not_wayland": "Refused: the desktop session does not run on Wayland",
  "refused:unavailable": "Refused: the node cannot show a screen",
};

/** Words for a session's end reason. */
export function endReasonText(reason?: string): string {
  if (!reason) return "";
  return END_REASONS[reason] ?? reason;
}
