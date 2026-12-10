// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The picture of one desktop session: a canvas wired to the session's
// WebSocket. Binary messages carry the parts of the screen that changed,
// as JPEG images; text messages carry JSON state events from the server
// and acknowledgements, the close request and input from here. The node
// sends the next picture only after the last one was acknowledged, so a
// slow connection gets fewer pictures, not older ones.
//
// In a session with control the canvas takes the mouse, and the keyboard
// while it has focus. Ctrl+Alt+Shift gives the keyboard back to the
// page, so that it is never trapped in the canvas.

import React, { forwardRef, useEffect, useImperativeHandle, useRef } from "react";

import {
  DesktopInput,
  keyInput,
  parseDesktopFrame,
  pointerButton,
  remoteDesktopAttachUrl,
  wheelSteps,
} from "../../apiClient/remoteDesktopApi";

export interface DesktopState {
  state: "connecting" | "starting" | "active" | "ended";
  reason?: string;
  message?: string;
  width?: number;
  height?: number;
  desktop?: string;
  max_seconds?: number;
  /** The operator drives the mouse and the keyboard. */
  control?: boolean;
  /** They asked to, and the user of the node allowed viewing only. */
  control_declined?: boolean;
}

export interface DesktopViewerHandle {
  /** Presses the keys with these Linux key codes together and lets them go. */
  sendKeys: (keycodes: number[]) => void;
  /** Puts the keyboard into the picture. */
  focus: () => void;
}

interface Props {
  sessionId: string;
  nodeName: string;
  /** Asks the server to end the session when it turns true. */
  closeRequested: boolean;
  /** The session has control: pass the mouse and the keyboard on. */
  control: boolean;
  onState: (s: DesktopState) => void;
  /** Tells whether the keyboard is in the picture. */
  onKeyboard?: (captured: boolean) => void;
}

type KeyMessage = { keycode: number } | { keysym: number };

export const DesktopViewer = forwardRef<DesktopViewerHandle, Props>(
  ({ sessionId, nodeName, closeRequested, control, onState, onKeyboard }, ref) => {
    const canvas = useRef<HTMLCanvasElement>(null);
    const socket = useRef<WebSocket | null>(null);
    const onStateRef = useRef(onState);
    onStateRef.current = onState;
    const onKeyboardRef = useRef(onKeyboard);
    onKeyboardRef.current = onKeyboard;

    const send = (input: DesktopInput) => {
      const ws = socket.current;
      if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(input));
    };
    const sendRef = useRef(send);
    sendRef.current = send;

    useEffect(() => {
      const ws = new WebSocket(remoteDesktopAttachUrl(sessionId));
      ws.binaryType = "arraybuffer";
      socket.current = ws;
      let ended = false;
      const finish = (s: DesktopState) => {
        if (ended) return;
        ended = true;
        onStateRef.current(s);
      };

      // Frames are drawn in the order they arrive, one after the other.
      let drawing: Promise<void> = Promise.resolve();
      const draw = async (buffer: ArrayBuffer) => {
        const frame = parseDesktopFrame(buffer);
        const target = canvas.current;
        if (!frame || !target || ended) return;
        if (target.width !== frame.width || target.height !== frame.height) {
          target.width = frame.width;
          target.height = frame.height;
        }
        const context = target.getContext("2d");
        const bitmaps = await Promise.all(
          frame.rects.map((r) => createImageBitmap(new Blob([r.jpeg as BlobPart], { type: "image/jpeg" })).catch(() => null)),
        );
        bitmaps.forEach((bitmap, i) => {
          if (!bitmap) return;
          context?.drawImage(bitmap, frame.rects[i].x, frame.rects[i].y);
          bitmap.close();
        });
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "ack", sequence: frame.sequence }));
      };

      ws.onmessage = (m: MessageEvent) => {
        if (typeof m.data !== "string") {
          const buffer = m.data as ArrayBuffer;
          drawing = drawing.then(() => draw(buffer)).catch(() => undefined);
          return;
        }
        try {
          const ev = JSON.parse(m.data) as DesktopState & { type?: string };
          if (ev.type !== "state") return;
          if (ev.state === "ended") finish(ev);
          else onStateRef.current(ev);
        } catch {
          /* not a state event */
        }
      };
      ws.onclose = () => finish({ state: "ended", reason: "connection_lost", message: "The connection to the server was lost." });

      return () => {
        ended = true;
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      };
    }, [sessionId]);

    useEffect(() => {
      const ws = socket.current;
      if (closeRequested && ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "close" }));
      }
    }, [closeRequested]);

    useImperativeHandle(
      ref,
      () => ({
        sendKeys: (keycodes: number[]) => {
          keycodes.forEach((keycode) => sendRef.current({ type: "key", keycode, down: true }));
          [...keycodes].reverse().forEach((keycode) => sendRef.current({ type: "key", keycode, down: false }));
        },
        focus: () => canvas.current?.focus(),
      }),
      [],
    );

    // The mouse and the keyboard, in a session with control.
    useEffect(() => {
      const target = canvas.current;
      if (!control || !target) return undefined;
      const emit = (input: DesktopInput) => sendRef.current(input);

      // What was sent for each key that is down, by its position: the
      // release has to name the same thing, whatever Shift does meanwhile.
      const held = new Map<string, KeyMessage>();
      const buttons = new Set<number>();
      const releaseAll = () => {
        held.forEach((message) => emit({ type: "key", ...message, down: false }));
        held.clear();
        buttons.forEach((button) => emit({ type: "button", button, down: false }));
        buttons.clear();
      };

      const position = (e: MouseEvent) => {
        const box = target.getBoundingClientRect();
        if (box.width === 0 || box.height === 0) return null;
        const clamp = (v: number, max: number) => Math.min(max - 1, Math.max(0, Math.round(v)));
        return {
          x: clamp(((e.clientX - box.left) * target.width) / box.width, target.width),
          y: clamp(((e.clientY - box.top) * target.height) / box.height, target.height),
        };
      };
      // Positions are sent once per drawn frame; the last one counts.
      let pending: { x: number; y: number } | null = null;
      let scheduled = 0;
      const flush = () => {
        scheduled = 0;
        if (pending) emit({ type: "pointer", ...pending });
        pending = null;
      };
      const move = (e: MouseEvent) => {
        pending = position(e);
        if (!scheduled) scheduled = window.requestAnimationFrame(flush);
      };
      const press = (e: MouseEvent) => {
        const button = pointerButton(e.button);
        const at = position(e);
        if (button === null || !at) return;
        e.preventDefault();
        target.focus();
        pending = null;
        emit({ type: "pointer", ...at });
        buttons.add(button);
        emit({ type: "button", button, down: true });
      };
      // A button let go outside the picture is still let go.
      const lift = (e: MouseEvent) => {
        const button = pointerButton(e.button);
        if (button === null || !buttons.has(button)) return;
        buttons.delete(button);
        emit({ type: "button", button, down: false });
      };
      const wheel = (e: WheelEvent) => {
        e.preventDefault();
        const dx = wheelSteps(e.deltaX, e.deltaMode);
        const dy = wheelSteps(e.deltaY, e.deltaMode);
        if (dx !== 0 || dy !== 0) emit({ type: "scroll", dx, dy });
      };
      const menu = (e: Event) => e.preventDefault();

      const keydown = (e: KeyboardEvent) => {
        // Ctrl+Alt+Shift gives the keyboard back to the page.
        if (e.ctrlKey && e.altKey && e.shiftKey && ["Control", "Alt", "Shift"].includes(e.key)) {
          e.preventDefault();
          target.blur();
          return;
        }
        e.preventDefault();
        if (e.repeat) return; // the node repeats a key that is held
        const message = keyInput(e.code, e.key);
        if (!message) return;
        const before = held.get(e.code);
        if (before) emit({ type: "key", ...before, down: false });
        held.set(e.code, message);
        emit({ type: "key", ...message, down: true });
      };
      const keyup = (e: KeyboardEvent) => {
        e.preventDefault();
        const message = held.get(e.code);
        if (!message) return;
        held.delete(e.code);
        emit({ type: "key", ...message, down: false });
      };
      const focused = () => onKeyboardRef.current?.(true);
      const blurred = () => {
        releaseAll();
        onKeyboardRef.current?.(false);
      };

      target.addEventListener("mousemove", move);
      target.addEventListener("mousedown", press);
      window.addEventListener("mouseup", lift);
      target.addEventListener("wheel", wheel, { passive: false });
      target.addEventListener("contextmenu", menu);
      target.addEventListener("keydown", keydown);
      target.addEventListener("keyup", keyup);
      target.addEventListener("focus", focused);
      target.addEventListener("blur", blurred);
      return () => {
        releaseAll();
        if (scheduled) window.cancelAnimationFrame(scheduled);
        target.removeEventListener("mousemove", move);
        target.removeEventListener("mousedown", press);
        window.removeEventListener("mouseup", lift);
        target.removeEventListener("wheel", wheel);
        target.removeEventListener("contextmenu", menu);
        target.removeEventListener("keydown", keydown);
        target.removeEventListener("keyup", keyup);
        target.removeEventListener("focus", focused);
        target.removeEventListener("blur", blurred);
        onKeyboardRef.current?.(false);
      };
    }, [control]);

    return (
      <canvas
        ref={canvas}
        className={control ? "bor-desktop-viewer bor-desktop-viewer--control" : "bor-desktop-viewer"}
        role={control ? "application" : "img"}
        tabIndex={control ? 0 : undefined}
        aria-label={
          control
            ? `The screen of ${nodeName}, under your control. Keys go to the node while this has focus; Control, Alt and Shift together give the keyboard back. Its contents are not available as text.`
            : `The screen of ${nodeName}. A picture of a remote screen; its contents are not available as text.`
        }
        width={1280}
        height={720}
      />
    );
  },
);
DesktopViewer.displayName = "DesktopViewer";

export default DesktopViewer;
