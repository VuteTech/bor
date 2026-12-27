// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Desktop assistance: the screen of the user who is logged in to a node,
// shown after that user allowed it. Requests and sessions have the shape
// of the remote shell's and are withdrawn, approved and listed through
// its endpoints.

import { authHeaders } from "./authApi";
import { RemoteShellApiError, RemoteShellRequest, RemoteShellSession, RemoteShellStatus } from "./remoteShellApi";
import { apiFetch } from "./apiFetch";

export const STEP_UP_PURPOSE_REMOTE_DESKTOP = "remote_desktop";

export interface RemoteDesktopSettings {
  enabled: boolean;
  max_session_seconds: number;
  /** Picture updates per second, at most. */
  max_fps: number;
  /** JPEG quality of a changing picture. */
  quality: number;
  /** Holders of remote_desktop:control may ask for the mouse and the keyboard. */
  allow_control: boolean;
  /** The server configuration switches the feature off. Read-only. */
  disabled_by_config?: boolean;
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

const nodeUrl = (nodeId: string, rest = ""): string => `/api/v1/nodes/${encodeURIComponent(nodeId)}/remote-desktop${rest}`;

export function fetchRemoteDesktopStatus(nodeId: string): Promise<RemoteShellStatus> {
  return request(nodeUrl(nodeId), { headers: authHeaders() });
}

export function fetchRemoteDesktopHistory(
  nodeId: string,
): Promise<{ sessions: RemoteShellSession[]; all_operators: boolean }> {
  return request(nodeUrl(nodeId, "/sessions"), { headers: authHeaders() });
}

/**
 * Asks a user of the node to allow a view of their screen; with control,
 * the mouse and the keyboard as well.
 */
export function requestRemoteDesktopAccess(nodeId: string, reason: string, control = false): Promise<RemoteShellRequest> {
  return request(nodeUrl(nodeId, "/requests"), {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ reason, control }),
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

// ── Input ───────────────────────────────────────────────────────────────

/** One input event as the server takes it on the session's WebSocket. */
export type DesktopInput =
  | { type: "pointer"; x: number; y: number }
  | { type: "button"; button: number; down: boolean }
  | { type: "scroll"; dx: number; dy: number }
  | { type: "key"; keycode?: number; keysym?: number; down: boolean };

/** Linux key codes, as the special-key buttons of the tab use them. */
export const KEY = { ESC: 1, TAB: 15, CTRL: 29, ALT: 56, DELETE: 111, SUPER: 125 } as const;

/**
 * Linux key codes of the keys that type no character, by the position
 * the browser reports (KeyboardEvent.code).
 */
const KEYCODE_BY_CODE: Record<string, number> = {
  Escape: 1,
  Backspace: 14,
  Tab: 15,
  Enter: 28,
  ControlLeft: 29,
  ShiftLeft: 42,
  ShiftRight: 54,
  AltLeft: 56,
  CapsLock: 58,
  F1: 59,
  F2: 60,
  F3: 61,
  F4: 62,
  F5: 63,
  F6: 64,
  F7: 65,
  F8: 66,
  F9: 67,
  F10: 68,
  NumLock: 69,
  ScrollLock: 70,
  F11: 87,
  F12: 88,
  NumpadEnter: 96,
  ControlRight: 97,
  PrintScreen: 99,
  AltRight: 100,
  Home: 102,
  ArrowUp: 103,
  PageUp: 104,
  ArrowLeft: 105,
  ArrowRight: 106,
  End: 107,
  ArrowDown: 108,
  PageDown: 109,
  Insert: 110,
  Delete: 111,
  Pause: 119,
  MetaLeft: 125,
  MetaRight: 126,
  ContextMenu: 127,
};

/** The same by the name of the key, for keys with more than one position. */
const KEYCODE_BY_KEY: Record<string, number> = {
  Escape: 1,
  Backspace: 14,
  Tab: 15,
  Enter: 28,
  Home: 102,
  ArrowUp: 103,
  PageUp: 104,
  ArrowLeft: 105,
  ArrowRight: 106,
  End: 107,
  ArrowDown: 108,
  PageDown: 109,
  Insert: 110,
  Delete: 111,
};

/** The key symbol of a character: Latin-1 as it is, the rest by its code point. */
export function keysymOf(char: string): number {
  const cp = char.codePointAt(0) ?? 0;
  if ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0xa0 && cp <= 0xff)) return cp;
  return cp >= 0x100 ? 0x01000000 + cp : 0;
}

/**
 * What to send for a key the operator pressed. A key that types a
 * character is sent as that character's key symbol, so that the node
 * types what the operator meant whatever its keyboard layout; the others
 * are sent as the key code of their position. Null for keys that cannot
 * be passed on (dead keys, input method keys).
 */
export function keyInput(code: string, key: string): { keycode: number } | { keysym: number } | null {
  if ([...key].length === 1) {
    const keysym = keysymOf(key);
    return keysym ? { keysym } : null;
  }
  const keycode = KEYCODE_BY_CODE[code] ?? KEYCODE_BY_KEY[key];
  return keycode ? { keycode } : null;
}

/** The Linux button code of a mouse button of the browser. */
export function pointerButton(button: number): number | null {
  return [0x110, 0x112, 0x111, 0x113, 0x114][button] ?? null;
}

/** Whole wheel steps of a wheel event; positive is down and right. */
export function wheelSteps(delta: number, deltaMode: number): number {
  if (delta === 0) return 0;
  // Pixels: a notch of a wheel is about 100. Lines: about 3. Pages: 1.
  const per = deltaMode === 0 ? 100 : deltaMode === 1 ? 3 : 1;
  const steps = Math.max(1, Math.round(Math.abs(delta) / per));
  return Math.sign(delta) * Math.min(10, steps);
}
