// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The picture of one desktop session: a canvas wired to the session's
// WebSocket. Binary messages carry the parts of the screen that changed,
// as JPEG images; text messages carry JSON state events from the server
// and acknowledgements and the close request from here. The node sends
// the next picture only after the last one was acknowledged, so a slow
// connection gets fewer pictures, not older ones.

import React, { useEffect, useRef } from "react";

import { parseDesktopFrame, remoteDesktopAttachUrl } from "../../apiClient/remoteDesktopApi";

export interface DesktopState {
  state: "connecting" | "starting" | "active" | "ended";
  reason?: string;
  message?: string;
  width?: number;
  height?: number;
  desktop?: string;
  max_seconds?: number;
}

interface Props {
  sessionId: string;
  nodeName: string;
  /** Asks the server to end the session when it turns true. */
  closeRequested: boolean;
  onState: (s: DesktopState) => void;
}

export const DesktopViewer: React.FC<Props> = ({ sessionId, nodeName, closeRequested, onState }) => {
  const canvas = useRef<HTMLCanvasElement>(null);
  const socket = useRef<WebSocket | null>(null);
  const onStateRef = useRef(onState);
  onStateRef.current = onState;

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

  return (
    <canvas
      ref={canvas}
      className="bor-desktop-viewer"
      role="img"
      aria-label={`The screen of ${nodeName}. A picture of a remote screen; its contents are not available as text.`}
      width={1280}
      height={720}
    />
  );
};

export default DesktopViewer;
