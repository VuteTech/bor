// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { NodeShellSection } from "./NodeShellSection";
import type { ShellState } from "./ShellTerminal";
import {
  fetchRemoteShellHistory,
  fetchRemoteShellStatus,
  startRemoteShell,
  type RemoteShellSession,
  type RemoteShellStatus,
} from "../../apiClient/remoteShellApi";

vi.mock("../../apiClient/remoteShellApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../apiClient/remoteShellApi")>()),
  fetchRemoteShellStatus: vi.fn(),
  fetchRemoteShellHistory: vi.fn(),
  startRemoteShell: vi.fn(),
}));

// The re-authentication dialog is replaced by a button that hands over a token.
vi.mock("../../components/StepUpModal", () => ({
  StepUpModal: ({ isOpen, purpose, onConfirm }: { isOpen: boolean; purpose: string; onConfirm: (t: string) => Promise<void> }) =>
    isOpen ? (
      <button onClick={() => void onConfirm("step-up-token")}>confirm-{purpose}</button>
    ) : null,
}));

// The terminal is replaced by a stand-in that exposes what it was given.
let terminalState: ((s: ShellState) => void) | null = null;
vi.mock("./ShellTerminal", () => ({
  ShellTerminal: ({ sessionId, closeRequested, onState }: { sessionId: string; closeRequested: boolean; onState: (s: ShellState) => void }) => {
    terminalState = onState;
    return (
      <div>
        terminal-{sessionId}-{closeRequested ? "closing" : "open"}
      </div>
    );
  },
}));

const statusMock = vi.mocked(fetchRemoteShellStatus);
const historyMock = vi.mocked(fetchRemoteShellHistory);
const startMock = vi.mocked(startRemoteShell);

const available: RemoteShellStatus = { available: true, consent: "notify", max_session_seconds: 3600, idle_timeout_seconds: 900 };
const session: RemoteShellSession = {
  id: "abc123",
  node_name: "laptop-7",
  username: "admin",
  reason: "repair the printer",
  consent: "notify",
  state: "starting",
  bytes_in: 0,
  bytes_out: 0,
  created_at: "2026-12-09T10:00:00Z",
};

beforeEach(() => {
  vi.clearAllMocks();
  terminalState = null;
  statusMock.mockResolvedValue(available);
  historyMock.mockResolvedValue({ sessions: [], all_operators: false });
  startMock.mockResolvedValue(session);
});

describe("NodeShellSection", () => {
  it("explains why a terminal cannot be opened", async () => {
    statusMock.mockResolvedValue({
      ...available,
      available: false,
      code: "disabled",
      message: "The remote shell is switched off in Settings.",
    });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByRole("heading", { name: "The remote shell is switched off" })).toBeTruthy();
    expect(screen.getByText("The remote shell is switched off in Settings.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Open terminal" })).toBeNull();
  });

  it("names who holds the node when a session is open", async () => {
    statusMock.mockResolvedValue({
      ...available,
      available: false,
      code: "busy",
      message: "Another remote shell session is open on this node.",
      active_session: { ...session, username: "second-admin", state: "active" },
    });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/It was opened by second-admin/)).toBeTruthy();
  });

  it("asks for a reason before anything else", async () => {
    const user = userEvent.setup();
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    await user.click(await screen.findByRole("button", { name: "Open terminal" }));
    expect(screen.getByText(/Give a reason of 5 to 200 characters/)).toBeTruthy();
    expect(screen.getByRole("textbox", { name: /Reason/ }).getAttribute("aria-invalid")).toBe("true");
    expect(screen.queryByText("confirm-remote_shell")).toBeNull();
    expect(startMock).not.toHaveBeenCalled();
  });

  it("says what the user of the node will see", async () => {
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/Users logged in to the node see a notice/)).toBeTruthy();
    expect(screen.getByText(/at most 60 minutes and ends after 15 minutes without input/)).toBeTruthy();
  });

  it("opens a session after re-authentication and follows it to its end", async () => {
    const user = userEvent.setup();
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    await user.type(await screen.findByRole("textbox", { name: /Reason/ }), "  repair the printer ");
    await user.click(screen.getByRole("button", { name: "Open terminal" }));
    await user.click(screen.getByText("confirm-remote_shell"));

    await waitFor(() =>
      expect(startMock).toHaveBeenCalledWith("n1", "repair the printer", { cols: 80, rows: 24 }, "step-up-token"),
    );
    expect(await screen.findByText("terminal-abc123-open")).toBeTruthy();
    expect(screen.getByText("Waiting for the node")).toBeTruthy();

    act(() => terminalState?.({ state: "active", max_seconds: 3600, idle_seconds: 900 }));
    expect(await screen.findByText("Connected as root")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "End session" }));
    expect(screen.getByText("terminal-abc123-closing")).toBeTruthy();

    historyMock.mockResolvedValue({
      sessions: [{ ...session, state: "ended", end_reason: "closed", started_at: "2026-12-09T10:00:01Z", ended_at: "2026-12-09T10:02:06Z" }],
      all_operators: false,
    });
    act(() => terminalState?.({ state: "ended", reason: "closed" }));
    expect(await screen.findByText("Session ended")).toBeTruthy();
    expect(await screen.findByText("Closed by the operator.")).toBeTruthy();
    // The history shows the session with its length and outcome.
    expect(await screen.findByRole("cell", { name: "2 min 5 s" })).toBeTruthy();
    expect(screen.getByRole("cell", { name: "Closed by the operator" })).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "New session" }));
    expect(((await screen.findByRole("textbox", { name: /Reason/ })) as HTMLInputElement).value).toBe("");
  });

  it("labels the history by whose sessions it lists", async () => {
    historyMock.mockResolvedValue({ sessions: [{ ...session, state: "ended", end_reason: "refused:busy" }], all_operators: true });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText("Recent sessions")).toBeTruthy();
    expect(screen.getByRole("cell", { name: "Refused: another session was open" })).toBeTruthy();
  });
});
