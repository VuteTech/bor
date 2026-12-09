// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { RemoteAccessPage, requestStateText } from "./RemoteAccessPage";
import { ToastProvider } from "../../components/ToastHost";
import {
  decideRemoteShellRequest,
  fetchRemoteShellOverview,
  parseRecording,
  terminateRemoteShell,
  type RemoteShellOverview,
  type RemoteShellRequest,
  type RemoteShellSession,
} from "../../apiClient/remoteShellApi";

vi.mock("../../apiClient/remoteShellApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../apiClient/remoteShellApi")>()),
  fetchRemoteShellOverview: vi.fn(),
  decideRemoteShellRequest: vi.fn(),
  terminateRemoteShell: vi.fn(),
}));

vi.mock("./RecordingPlayer", () => ({
  RecordingPlayer: ({ session }: { session: RemoteShellSession | null }) =>
    session ? <div data-testid="player">{session.id}</div> : null,
}));

const request = (over: Partial<RemoteShellRequest> = {}): RemoteShellRequest => ({
  id: "req-1",
  node_id: "node-1",
  node_name: "ws-01",
  username: "operator",
  reason: "ticket 4711",
  consent: "notify",
  state: "pending",
  admin_state: "pending",
  created_at: "2026-12-09T10:00:00Z",
  expires_at: "2026-12-10T10:00:00Z",
  ...over,
});

const session = (over: Partial<RemoteShellSession> = {}): RemoteShellSession =>
  ({
    id: "s-1",
    node_id: "node-1",
    node_name: "ws-01",
    user_id: "u1",
    username: "operator",
    reason: "ticket 4711",
    consent: "notify",
    state: "active",
    bytes_in: 0,
    bytes_out: 0,
    created_at: "2026-12-09T10:00:00Z",
    ...over,
  }) as RemoteShellSession;

const show = (o: Partial<RemoteShellOverview>) => {
  vi.mocked(fetchRemoteShellOverview).mockResolvedValue({
    sessions: [],
    requests: [],
    can_approve: true,
    can_terminate: true,
    ...o,
  });
  return render(
    <MemoryRouter>
      <ToastProvider>
        <RemoteAccessPage />
      </ToastProvider>
    </MemoryRouter>,
  );
};

describe("RemoteAccessPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("lets a second administrator approve a waiting request with a note", async () => {
    vi.mocked(decideRemoteShellRequest).mockResolvedValue(request({ admin_state: "approved" }));
    show({ requests: [request()] });
    const table = await screen.findByRole("grid", { name: "Requests waiting for an administrator" });
    await userEvent.click(within(table).getByRole("button", { name: "Approve" }));
    await userEvent.type(screen.getByLabelText("Note for the audit log"), "ok");
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(decideRemoteShellRequest).toHaveBeenCalledWith("req-1", true, "ok"));
  });

  it("hides the buttons from a caller who may not approve", async () => {
    show({ requests: [request()], can_approve: false, can_terminate: false, sessions: [session()] });
    await screen.findByRole("grid", { name: "Requests waiting for an administrator" });
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.queryByRole("button", { name: "End session" })).toBeNull();
  });

  it("ends an open session after a confirmation", async () => {
    vi.mocked(terminateRemoteShell).mockResolvedValue({ terminated: true });
    show({ sessions: [session({ recorded: true })] });
    await userEvent.click(await screen.findByRole("button", { name: "End session" }));
    expect(terminateRemoteShell).not.toHaveBeenCalled();
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "End session" }));
    await waitFor(() => expect(terminateRemoteShell).toHaveBeenCalledWith("s-1"));
    expect(screen.getByText("Recorded")).toBeTruthy();
  });

  it("offers the recording of an ended session", async () => {
    show({
      sessions: [
        session({ state: "ended", end_reason: "terminated", has_recording: true }),
        session({ id: "s-2", state: "ended", end_reason: "closed" }),
      ],
    });
    const buttons = await screen.findAllByRole("button", { name: "Play recording" });
    expect(buttons.length).toBe(1);
    expect(screen.getByText("Ended by an administrator")).toBeTruthy();
    await userEvent.click(buttons[0]);
    expect(screen.getByTestId("player").textContent).toBe("s-1");
  });
});

describe("requestStateText", () => {
  it("tells the two approvals apart", () => {
    expect(requestStateText(request())).toBe("Waiting for an administrator");
    expect(requestStateText(request({ admin_state: "approved", admin_approver: "second", consent: "approval" }))).toBe(
      "Approved by second; waiting for the user of the node",
    );
    expect(requestStateText(request({ state: "denied", admin_state: "denied", admin_approver: "second" }))).toBe(
      "Denied by administrator second",
    );
  });
});

describe("parseRecording", () => {
  it("reads the header and the events and skips damaged lines", () => {
    const rec = parseRecording(
      ['{"version": 2, "width": 100, "height": 30}', '[0.5, "o", "hello\\r\\n"]', "garbage", '[1.25, "r", "120x40"]', '[2, "i", "typed"]'].join("\n"),
    );
    expect(rec.width).toBe(100);
    expect(rec.height).toBe(30);
    expect(rec.events).toEqual([
      [0.5, "o", "hello\r\n"],
      [1.25, "r", "120x40"],
    ]);
  });
});
