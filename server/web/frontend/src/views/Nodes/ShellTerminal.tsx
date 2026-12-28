// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The terminal of one remote shell session: an xterm.js terminal wired to
// the session's WebSocket. Binary messages carry terminal input and
// output; text messages carry JSON state events from the server and
// resize / close requests from here. The terminal library is loaded on
// demand, so pages that never open a terminal do not pay for it.

import React, { useEffect, useRef, useState } from "react";
import { Spinner } from "@patternfly/react-core";

import { remoteShellAttachUrl } from "../../apiClient/remoteShellApi";

export interface ShellState {
  state: "connecting" | "starting" | "active" | "ended";
  reason?: string;
  message?: string;
  consent?: string;
  max_seconds?: number;
  idle_seconds?: number;
}

interface Props {
  sessionId: string;
  /** Asks the server to end the session when it turns true. */
  closeRequested: boolean;
  onState: (s: ShellState) => void;
}

export const ShellTerminal: React.FC<Props> = ({ sessionId, closeRequested, onState }) => {
  const holder = useRef<HTMLDivElement>(null);
  const socket = useRef<WebSocket | null>(null);
  const closeWanted = useRef(false);
  const onStateRef = useRef(onState);
  onStateRef.current = onState;
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let disposed = false;
    let cleanup = () => undefined as void;

    void (async () => {
      const { Terminal, FitAddon } = await import(/* webpackChunkName: "terminal" */ "./terminalLibrary");
      if (disposed || !holder.current) return;
      setLoading(false);

      const term = new Terminal({ screenReaderMode: true, cursorBlink: true, scrollback: 5000, fontSize: 14 });
      const fit = new FitAddon();
      term.loadAddon(fit);
      term.open(holder.current);
      fit.fit();
      term.focus();

      const ws = new WebSocket(remoteShellAttachUrl(sessionId));
      ws.binaryType = "arraybuffer";
      socket.current = ws;
      const encoder = new TextEncoder();
      let ended = false;
      const finish = (s: ShellState) => {
        if (ended) return;
        ended = true;
        term.options.disableStdin = true;
        term.options.cursorBlink = false;
        onStateRef.current(s);
      };
      const sendSize = () => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
        }
      };

      ws.onopen = () => {
        sendSize();
        if (closeWanted.current) ws.send(JSON.stringify({ type: "close" }));
      };
      ws.onmessage = (m: MessageEvent) => {
        if (typeof m.data !== "string") {
          term.write(new Uint8Array(m.data as ArrayBuffer));
          return;
        }
        try {
          const ev = JSON.parse(m.data) as ShellState & { type?: string };
          if (ev.type !== "state") return;
          if (ev.state === "ended") finish(ev);
          else onStateRef.current(ev);
        } catch {
          /* not a state event */
        }
      };
      ws.onclose = () => finish({ state: "ended", reason: "connection_lost", message: "The connection to the server was lost." });

      const data = term.onData((d: string) => {
        if (ws.readyState === WebSocket.OPEN) ws.send(encoder.encode(d));
      });
      const resized = term.onResize(sendSize);
      const observer = new ResizeObserver(() => {
        try {
          fit.fit();
        } catch {
          /* the terminal is hidden */
        }
      });
      observer.observe(holder.current);

      cleanup = () => {
        observer.disconnect();
        data.dispose();
        resized.dispose();
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
        term.dispose();
      };
    })();

    return () => {
      disposed = true;
      cleanup();
    };
  }, [sessionId]);

  useEffect(() => {
    closeWanted.current = closeRequested;
    const ws = socket.current;
    if (closeRequested && ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "close" }));
    }
    // Before the connection is open the request waits in closeWanted and
    // is sent when it opens, where it used to be dropped.
  }, [closeRequested]);

  return (
    <div className="bor-shell-terminal">
      {loading && <Spinner size="lg" aria-label="Loading" />}
      <div ref={holder} role="group" aria-label="Remote terminal" style={{ height: "28rem", width: "100%" }} />
    </div>
  );
};

export default ShellTerminal;
