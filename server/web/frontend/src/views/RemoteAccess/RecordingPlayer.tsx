// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Plays the recorded terminal output of a remote shell session. The
// recording holds what the terminal showed, with its timing; long pauses
// are shortened. Opening the player is written to the audit log by the
// server.

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Button,
  Content,
  Flex,
  FlexItem,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Spinner,
  ToggleGroup,
  ToggleGroupItem,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import {
  fetchRemoteShellRecording,
  RecordingEvent,
  RemoteShellRecording,
  RemoteShellSession,
} from "../../apiClient/remoteShellApi";

interface Props {
  session: RemoteShellSession | null;
  onClose: () => void;
}

interface TerminalLike {
  write: (data: string) => void;
  resize: (cols: number, rows: number) => void;
  reset: () => void;
  dispose: () => void;
}

/** The longest pause that is played as it was, in seconds. */
const MAX_PAUSE = 2;
const SPEEDS = [1, 2, 4];

export const RecordingPlayer: React.FC<Props> = ({ session, onClose }) => {
  const holder = useRef<HTMLDivElement>(null);
  const term = useRef<TerminalLike | null>(null);
  const recording = useRef<RemoteShellRecording | null>(null);
  const index = useRef(0);
  const speedRef = useRef(1);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [position, setPosition] = useState(0);
  const [total, setTotal] = useState(0);
  // Bumped to restart the timer chain.
  const [run, setRun] = useState(0);
  const sessionId = session?.id;

  const apply = useCallback((ev: RecordingEvent) => {
    if (!term.current) return;
    if (ev[1] === "o") {
      term.current.write(ev[2]);
      return;
    }
    const [cols, rows] = ev[2].split("x").map(Number);
    if (cols > 0 && rows > 0) term.current.resize(cols, rows);
  }, []);

  useEffect(() => {
    if (!sessionId) return undefined;
    let disposed = false;
    setReady(false);
    setError(null);
    setPosition(0);
    index.current = 0;
    void (async () => {
      try {
        const [rec, lib] = await Promise.all([
          fetchRemoteShellRecording(sessionId),
          import(/* webpackChunkName: "terminal" */ "../Nodes/terminalLibrary"),
        ]);
        if (disposed || !holder.current) return;
        const t = new lib.Terminal({
          cols: rec.width,
          rows: rec.height,
          disableStdin: true,
          cursorBlink: false,
          screenReaderMode: true,
          scrollback: 5000,
          fontSize: 14,
        });
        t.open(holder.current);
        term.current = t;
        recording.current = rec;
        setTotal(rec.events.length);
        setReady(true);
        setPlaying(true);
      } catch (e) {
        if (!disposed) setError(e instanceof Error ? e.message : "Failed to load the recording");
      }
    })();
    return () => {
      disposed = true;
      term.current?.dispose();
      term.current = null;
      recording.current = null;
    };
  }, [sessionId]);

  useEffect(() => {
    if (!ready || !playing) return undefined;
    let timer = 0;
    const step = () => {
      const rec = recording.current;
      if (!rec) return;
      const i = index.current;
      if (i >= rec.events.length) {
        setPlaying(false);
        return;
      }
      apply(rec.events[i]);
      index.current = i + 1;
      setPosition(i + 1);
      if (i + 1 >= rec.events.length) {
        setPlaying(false);
        return;
      }
      const pause = Math.min(MAX_PAUSE, Math.max(0, rec.events[i + 1][0] - rec.events[i][0]));
      timer = window.setTimeout(step, (pause * 1000) / speedRef.current);
    };
    timer = window.setTimeout(step, 0);
    return () => window.clearTimeout(timer);
  }, [ready, playing, run, apply]);

  const restart = () => {
    term.current?.reset();
    const rec = recording.current;
    if (rec && term.current) term.current.resize(rec.width, rec.height);
    index.current = 0;
    setPosition(0);
    setPlaying(true);
    setRun((n) => n + 1);
  };

  const skipToEnd = () => {
    const rec = recording.current;
    if (!rec) return;
    setPlaying(false);
    for (let i = index.current; i < rec.events.length; i++) apply(rec.events[i]);
    index.current = rec.events.length;
    setPosition(rec.events.length);
  };

  const finished = ready && position >= total;

  return (
    <Modal isOpen={session !== null} onClose={onClose} variant="large" aria-labelledby="recording-title">
      <ModalHeader
        title={session ? `Recording: ${session.node_name}` : "Recording"}
        labelId="recording-title"
        description={
          session
            ? `Session of ${session.username}, ${new Date(session.created_at).toLocaleString()}. Reason: ${session.reason}`
            : undefined
        }
      />
      <ModalBody>
        <LiveAlert message={error} variant="danger" isInline style={{ marginBottom: "1rem" }} />
        {!ready && !error && <Spinner aria-label="Loading" size="lg" />}
        <div ref={holder} style={{ overflowX: "auto" }} aria-label="Recorded terminal output" role="region" />
        <Content component="small" className="bor-text-secondary">
          The recording holds what the terminal showed, not what was typed. Pauses longer than {MAX_PAUSE} seconds are
          shortened. Opening it is written to the audit log.
        </Content>
      </ModalBody>
      <ModalFooter>
        <Flex alignItems={{ default: "alignItemsCenter" }} style={{ width: "100%" }}>
          <FlexItem>
            {finished ? (
              <Button variant="primary" onClick={restart}>
                Play again
              </Button>
            ) : (
              <Button variant="primary" isDisabled={!ready} onClick={() => setPlaying(!playing)}>
                {playing ? "Pause" : "Play"}
              </Button>
            )}
          </FlexItem>
          <FlexItem>
            <Button variant="secondary" isDisabled={!ready || finished} onClick={skipToEnd}>
              Skip to the end
            </Button>
          </FlexItem>
          <FlexItem>
            <ToggleGroup aria-label="Playback speed">
              {SPEEDS.map((s) => (
                <ToggleGroupItem
                  key={s}
                  text={`${s}x`}
                  buttonId={`recording-speed-${s}`}
                  isSelected={speed === s}
                  onChange={() => {
                    speedRef.current = s;
                    setSpeed(s);
                  }}
                />
              ))}
            </ToggleGroup>
          </FlexItem>
          <FlexItem align={{ default: "alignRight" }}>
            <Button variant="link" onClick={onClose}>
              Close
            </Button>
          </FlexItem>
        </Flex>
      </ModalFooter>
    </Modal>
  );
};
