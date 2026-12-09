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
  cancelRemoteShellRequest,
  fetchRemoteShellHistory,
  fetchRemoteShellStatus,
  requestRemoteShellAccess,
  startRemoteShell,
  type RemoteShellRequest,
  type RemoteShellSession,
  type RemoteShellStatus,
} from "../../apiClient/remoteShellApi";

vi.mock("../../apiClient/remoteShellApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../apiClient/remoteShellApi")>()),
  fetchRemoteShellStatus: vi.fn(),
  fetchRemoteShellHistory: vi.fn(),
  startRemoteShell: vi.fn(),
  requestRemoteShellAccess: vi.fn(),
  cancelRemoteShellRequest: vi.fn(),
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
const askMock = vi.mocked(requestRemoteShellAccess);
const cancelMock = vi.mocked(cancelRemoteShellRequest);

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

const needsApproval: RemoteShellStatus = {
  available: false,
  code: "approval_required",
  message: "A user of this node has to allow the session.",
  consent: "approval",
  needs_approval: true,
  max_session_seconds: 3600,
  idle_timeout_seconds: 900,
};
const pendingRequest: RemoteShellRequest = {
  id: "req1",
  node_id: "n1",
  node_name: "laptop-7",
  username: "admin",
  reason: "repair the printer",
  consent: "approval",
  state: "pending",
  waiting: "waiting_for_user",
  created_at: "2026-12-09T18:00:00Z",
  expires_at: "2026-12-10T18:00:00Z",
};
const approvedRequest: RemoteShellRequest = {
  ...pendingRequest,
  state: "approved",
  waiting: "",
  approver: "alice",
  decided_at: "2026-12-10T07:30:00Z",
  grant_until: new Date(Date.now() + 3600_000).toISOString(),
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

  it("files a request where the node asks its user, without re-authentication", async () => {
    const user = userEvent.setup();
    statusMock.mockResolvedValue(needsApproval);
    askMock.mockResolvedValue(pendingRequest);
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/This node asks its user before an administrator connects/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Open terminal" })).toBeNull();

    await user.type(screen.getByRole("textbox", { name: /Reason/ }), "repair the printer");
    statusMock.mockResolvedValue({ ...needsApproval, request: pendingRequest });
    await user.click(screen.getByRole("button", { name: "Ask the user" }));
    await waitFor(() => expect(askMock).toHaveBeenCalledWith("n1", "repair the printer"));
    expect(screen.queryByText("confirm-remote_shell")).toBeNull();

    // The request waits, and the tab says for what.
    expect(await screen.findByText("Request pending")).toBeTruthy();
    expect(screen.getByText(/Waiting for a user to log in to the desktop of the node/)).toBeTruthy();

    cancelMock.mockResolvedValue({ cancelled: true });
    statusMock.mockResolvedValue({ ...needsApproval, request: { ...pendingRequest, state: "cancelled" } });
    await user.click(screen.getByRole("button", { name: "Cancel request" }));
    await waitFor(() => expect(cancelMock).toHaveBeenCalledWith("req1"));
    expect(await screen.findByRole("button", { name: "Ask the user" })).toBeTruthy();
  });

  it("says where a pending request stands", async () => {
    statusMock.mockResolvedValue({ ...needsApproval, request: { ...pendingRequest, waiting: "shown", waiting_user: "alice" } });
    const { unmount } = render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/The request is on the screen of alice/)).toBeTruthy();
    unmount();

    statusMock.mockResolvedValue({ ...needsApproval, code: "offline", request: pendingRequest });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/The node is not connected. The request reaches it when it connects/)).toBeTruthy();
  });

  it("opens the terminal under an approved request", async () => {
    const user = userEvent.setup();
    statusMock.mockResolvedValue({ ...needsApproval, available: true, code: "", message: "", request: approvedRequest });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText("Approved by alice")).toBeTruthy();
    expect(screen.queryByRole("textbox", { name: /Reason/ })).toBeNull();

    await user.click(screen.getByRole("button", { name: "Open terminal" }));
    await user.click(screen.getByText("confirm-remote_shell"));
    // The session takes the reason of the request the user saw.
    await waitFor(() => expect(startMock).toHaveBeenCalledWith("n1", "", { cols: 80, rows: 24 }, "step-up-token"));
    expect(await screen.findByText("terminal-abc123-open")).toBeTruthy();
  });

  it("tells of a denial and when to ask again", async () => {
    statusMock.mockResolvedValue({
      ...needsApproval,
      request: { ...pendingRequest, state: "denied", approver: "alice", decided_at: "2026-12-10T07:30:00Z" },
      retry_after: new Date(Date.now() + 600_000).toISOString(),
    });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/alice denied your request/)).toBeTruthy();
    expect(screen.getByText(/You can ask again at/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Ask the user" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("labels the history by whose sessions it lists", async () => {
    historyMock.mockResolvedValue({ sessions: [{ ...session, state: "ended", end_reason: "refused:busy" }], all_operators: true });
    render(<NodeShellSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText("Recent sessions")).toBeTruthy();
    expect(screen.getByRole("cell", { name: "Refused: another session was open" })).toBeTruthy();
  });
});
