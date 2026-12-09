// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Desktop assistance: the screen of the user who is logged in to a node,
// shown after that user allowed it. Requests and sessions have the shape
// of the remote shell's and are withdrawn, approved and listed through
// its endpoints.

import { authHeaders } from "./authApi";
import { RemoteShellApiError, RemoteShellRequest, RemoteShellSession, RemoteShellStatus } from "./remoteShellApi";

export const STEP_UP_PURPOSE_REMOTE_DESKTOP = "remote_desktop";

export interface RemoteDesktopSettings {
  enabled: boolean;
  max_session_seconds: number;
  /** Picture updates per second, at most. */
  max_fps: number;
  /** JPEG quality of a changing picture. */
  quality: number;
  /** The server configuration switches the feature off. Read-only. */
  disabled_by_config?: boolean;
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

const nodeUrl = (nodeId: string, rest = ""): string => `/api/v1/nodes/${encodeURIComponent(nodeId)}/remote-desktop${rest}`;

export function fetchRemoteDesktopStatus(nodeId: string): Promise<RemoteShellStatus> {
  return request(nodeUrl(nodeId), { headers: authHeaders() });
}

export function fetchRemoteDesktopHistory(
  nodeId: string,
): Promise<{ sessions: RemoteShellSession[]; all_operators: boolean }> {
  return request(nodeUrl(nodeId, "/sessions"), { headers: authHeaders() });
}

/** Asks a user of the node to allow a view of their screen. */
export function requestRemoteDesktopAccess(nodeId: string, reason: string): Promise<RemoteShellRequest> {
  return request(nodeUrl(nodeId, "/requests"), {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ reason }),
  });
}

/** Opens a session under the request the user of the node allowed. */
export function startRemoteDesktop(nodeId: string, stepUpToken: string): Promise<RemoteShellSession> {
  return request(nodeUrl(nodeId, "/sessions"), {
    method: "POST",
    headers: { ...authHeaders(), "X-Bor-Step-Up": stepUpToken },
  });
}

/** The WebSocket address of a session's picture. */
export function remoteDesktopAttachUrl(sessionId: string): string {
  const scheme = window.location.protocol === "http:" ? "ws" : "wss";
  return `${scheme}://${window.location.host}/api/v1/remote-desktop/sessions/${encodeURIComponent(sessionId)}/attach`;
}

export function fetchRemoteDesktopSettings(): Promise<RemoteDesktopSettings> {
  return request("/api/v1/settings/remote-desktop", { headers: authHeaders() });
}

export function updateRemoteDesktopSettings(settings: RemoteDesktopSettings): Promise<RemoteDesktopSettings> {
  return request("/api/v1/settings/remote-desktop", {
    method: "PUT",
    headers: authHeaders(),
    body: JSON.stringify(settings),
  });
}

/** One changed part of the screen: where it goes and its JPEG image. */
export interface DesktopRect {
  x: number;
  y: number;
  width: number;
  height: number;
  jpeg: Uint8Array;
}

/** One picture frame as the server sends it. */
export interface DesktopFrame {
  sequence: number;
  /** Size of the whole picture. */
  width: number;
  height: number;
  /** The picture is consistent after this frame. */
  complete: boolean;
  rects: DesktopRect[];
}

/**
 * Reads a binary picture message, big endian:
 * u32 sequence, u16 width, u16 height, u16 rectangles, u8 flags, u8 0;
 * per rectangle u16 x, u16 y, u16 width, u16 height, u32 length, JPEG.
 * Returns null for a message that does not hold together.
 */
export function parseDesktopFrame(buffer: ArrayBuffer): DesktopFrame | null {
  if (buffer.byteLength < 12) return null;
  const view = new DataView(buffer);
  const frame: DesktopFrame = {
    sequence: view.getUint32(0),
    width: view.getUint16(4),
    height: view.getUint16(6),
    complete: (view.getUint8(10) & 1) === 1,
    rects: [],
  };
  const count = view.getUint16(8);
  if (frame.width === 0 || frame.height === 0) return null;
  let offset = 12;
  for (let i = 0; i < count; i++) {
    if (offset + 12 > buffer.byteLength) return null;
    const x = view.getUint16(offset);
    const y = view.getUint16(offset + 2);
    const width = view.getUint16(offset + 4);
    const height = view.getUint16(offset + 6);
    const length = view.getUint32(offset + 8);
    offset += 12;
    if (offset + length > buffer.byteLength || x + width > frame.width || y + height > frame.height) return null;
    frame.rects.push({ x, y, width, height, jpeg: new Uint8Array(buffer, offset, length) });
    offset += length;
  }
  return offset === buffer.byteLength ? frame : null;
}
