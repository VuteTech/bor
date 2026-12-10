// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { NodeDesktopSection } from "./NodeDesktopSection";
import type { DesktopState } from "./DesktopViewer";
import { cancelRemoteShellRequest, type RemoteShellRequest, type RemoteShellSession, type RemoteShellStatus } from "../../apiClient/remoteShellApi";
import {
  fetchRemoteDesktopHistory,
  fetchRemoteDesktopStatus,
  keyInput,
  keysymOf,
  parseDesktopFrame,
  pointerButton,
  requestRemoteDesktopAccess,
  startRemoteDesktop,
  wheelSteps,
} from "../../apiClient/remoteDesktopApi";

vi.mock("../../apiClient/remoteDesktopApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../apiClient/remoteDesktopApi")>()),
  fetchRemoteDesktopStatus: vi.fn(),
  fetchRemoteDesktopHistory: vi.fn(),
  startRemoteDesktop: vi.fn(),
  requestRemoteDesktopAccess: vi.fn(),
}));

vi.mock("../../apiClient/remoteShellApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../apiClient/remoteShellApi")>()),
  cancelRemoteShellRequest: vi.fn(),
}));

// The re-authentication dialog is replaced by a button that hands over a token.
vi.mock("../../components/StepUpModal", () => ({
  StepUpModal: ({ isOpen, purpose, onConfirm }: { isOpen: boolean; purpose: string; onConfirm: (t: string) => Promise<void> }) =>
    isOpen ? <button onClick={() => void onConfirm("step-up-token")}>confirm-{purpose}</button> : null,
}));

// The picture is replaced by a stand-in that exposes what it was given.
let viewerState: ((s: DesktopState) => void) | null = null;
const sentKeys: number[][] = [];
vi.mock("./DesktopViewer", async () => {
  const react = await import("react");
  return {
    DesktopViewer: react.forwardRef(
      (
        { sessionId, closeRequested, control, onState }: { sessionId: string; closeRequested: boolean; control: boolean; onState: (s: DesktopState) => void },
        ref: React.Ref<{ sendKeys: (k: number[]) => void; focus: () => void }>,
      ) => {
        viewerState = onState;
        react.useImperativeHandle(ref, () => ({ sendKeys: (k: number[]) => sentKeys.push(k), focus: () => undefined }), []);
        return (
          <div>
            viewer-{sessionId}-{closeRequested ? "closing" : "open"}-{control ? "control" : "view"}
          </div>
        );
      },
    ),
  };
});

const statusMock = vi.mocked(fetchRemoteDesktopStatus);
const historyMock = vi.mocked(fetchRemoteDesktopHistory);
const startMock = vi.mocked(startRemoteDesktop);
const askMock = vi.mocked(requestRemoteDesktopAccess);
const cancelMock = vi.mocked(cancelRemoteShellRequest);

const mustAsk: RemoteShellStatus = {
  available: false,
  code: "approval_required",
  message: "A user of this node has to allow the session.",
  consent: "approval",
  needs_approval: true,
  max_session_seconds: 3600,
  idle_timeout_seconds: 0,
};

const request = (over: Partial<RemoteShellRequest>): RemoteShellRequest => ({
  id: "req1",
  kind: "desktop",
  node_name: "laptop-7",
  username: "admin",
  reason: "the printer dialog shows an error",
  consent: "approval",
  state: "pending",
  created_at: "2026-12-10T10:00:00Z",
  expires_at: "2026-12-11T10:00:00Z",
  ...over,
});

const session: RemoteShellSession = {
  id: "abc123",
  kind: "desktop",
  node_name: "laptop-7",
  username: "admin",
  reason: "the printer dialog shows an error",
  consent: "approval",
  state: "starting",
  bytes_in: 0,
  bytes_out: 0,
  created_at: "2026-12-10T10:05:00Z",
};

const renderSection = () => render(<NodeDesktopSection nodeId="n1" nodeName="laptop-7" />);

describe("NodeDesktopSection", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    viewerState = null;
    sentKeys.length = 0;
    historyMock.mockResolvedValue({ sessions: [], all_operators: false });
  });

  it("says why the screen of a node cannot be shown", async () => {
    statusMock.mockResolvedValue({
      ...mustAsk,
      code: "unavailable",
      message: "This node has no PipeWire library, which a desktop that can share its screen brings along.",
    });
    renderSection();
    expect(await screen.findByText("This node cannot show a screen")).toBeTruthy();
    expect(screen.getByText(/no PipeWire library/)).toBeTruthy();
    expect(screen.queryByRole("textbox", { name: /Reason/ })).toBeNull();
  });

  it("asks the user of the node with a reason", async () => {
    statusMock.mockResolvedValue(mustAsk);
    askMock.mockResolvedValue(request({}));
    renderSection();
    const user = userEvent.setup();
    expect(await screen.findByText(/The user of the node is always asked first/)).toBeTruthy();
    expect(screen.getByText(/cannot control it; nothing is recorded/)).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Ask the user" }));
    expect(await screen.findByText(/Give a reason of 5 to 200 characters/)).toBeTruthy();
    expect(askMock).not.toHaveBeenCalled();

    await user.type(screen.getByRole("textbox", { name: /Reason/ }), "the printer dialog shows an error");
    await user.click(screen.getByRole("button", { name: "Ask the user" }));
    await waitFor(() => expect(askMock).toHaveBeenCalledWith("n1", "the printer dialog shows an error", false));
    // Control is not on offer for this operator on this node.
    expect(screen.queryByRole("checkbox", { name: /control the mouse/ })).toBeNull();
  });

  it("asks for control when the operator may and ticks it", async () => {
    statusMock.mockResolvedValue({ ...mustAsk, control: true });
    askMock.mockResolvedValue(request({ control: true }));
    renderSection();
    const user = userEvent.setup();
    await user.type(await screen.findByRole("textbox", { name: /Reason/ }), "the printer dialog shows an error");
    await user.click(screen.getByRole("checkbox", { name: /Also ask to control the mouse and the keyboard/ }));
    await user.click(screen.getByRole("button", { name: "Ask the user" }));
    await waitFor(() => expect(askMock).toHaveBeenCalledWith("n1", "the printer dialog shows an error", true));
  });

  it("passes the mouse and the keyboard on when the user gave control", async () => {
    const approved = request({ state: "approved", approver: "ana", control: true, grant_until: new Date(Date.now() + 3600_000).toISOString() });
    statusMock.mockResolvedValue({ ...mustAsk, available: true, code: "", message: "", control: true, request: approved });
    startMock.mockResolvedValue(session);
    renderSection();
    const user = userEvent.setup();
    expect(await screen.findByText(/View and control the screen of laptop-7/)).toBeTruthy();
    expect(screen.getByText(/and whether you may control it/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "View screen" }));
    await user.click(screen.getByRole("button", { name: "confirm-remote_desktop" }));
    await screen.findByText("viewer-abc123-open-view");

    act(() => viewerState?.({ state: "active", desktop: "KDE", control: true, max_seconds: 3600 }));
    expect(await screen.findByText("Control, KDE")).toBeTruthy();
    expect(screen.getByText("viewer-abc123-open-control")).toBeTruthy();
    expect(screen.getByText(/Ctrl\+Alt\+Shift together gives the keyboard back/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Alt+Tab" }));
    await user.click(screen.getByRole("button", { name: "Ctrl+Alt+Del" }));
    expect(sentKeys).toEqual([
      [56, 15],
      [29, 56, 111],
    ]);
  });

  it("says that the user allowed viewing only", async () => {
    const approved = request({ state: "approved", approver: "ana", control: true, grant_until: new Date(Date.now() + 3600_000).toISOString() });
    statusMock.mockResolvedValue({ ...mustAsk, available: true, code: "", message: "", control: true, request: approved });
    startMock.mockResolvedValue(session);
    renderSection();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "View screen" }));
    await user.click(screen.getByRole("button", { name: "confirm-remote_desktop" }));
    await screen.findByText("viewer-abc123-open-view");
    act(() => viewerState?.({ state: "active", desktop: "GNOME", control_declined: true }));
    expect(await screen.findByText(/The user allowed viewing only/)).toBeTruthy();
    expect(screen.getByText("View only, GNOME")).toBeTruthy();
    expect(screen.getByText("viewer-abc123-open-view")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Alt+Tab" })).toBeNull();
  });

  it("shows what a pending request waits for and lets the operator cancel it", async () => {
    statusMock.mockResolvedValue({ ...mustAsk, request: request({ waiting: "shown", waiting_user: "ana" }) });
    cancelMock.mockResolvedValue({ cancelled: true });
    renderSection();
    expect(await screen.findByText(/The request is on the screen of ana/)).toBeTruthy();
    await userEvent.setup().click(screen.getByRole("button", { name: "Cancel request" }));
    await waitFor(() => expect(cancelMock).toHaveBeenCalledWith("req1"));
  });

  it("opens the session under an approval, after re-authentication", async () => {
    const approved = request({ state: "approved", approver: "ana", grant_until: new Date(Date.now() + 3600_000).toISOString() });
    statusMock.mockResolvedValue({ ...mustAsk, available: true, code: "", message: "", request: approved });
    startMock.mockResolvedValue(session);
    renderSection();
    const user = userEvent.setup();
    expect(await screen.findByText("Approved by ana")).toBeTruthy();
    expect(screen.getByText(/the desktop of the node asks ana which screen to share/)).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "View screen" }));
    await user.click(screen.getByRole("button", { name: "confirm-remote_desktop" }));
    await waitFor(() => expect(startMock).toHaveBeenCalledWith("n1", "step-up-token"));

    // Until the user chose a screen, the tab says what it waits for.
    expect(await screen.findByText(/asking its user which screen to share/)).toBeTruthy();
    expect(screen.getByText("viewer-abc123-open-view")).toBeTruthy();

    act(() => viewerState?.({ state: "active", width: 1280, height: 800, desktop: "KDE", max_seconds: 3600 }));
    expect(await screen.findByText("View only, KDE")).toBeTruthy();
    expect(screen.getByText(/You see the screen and cannot control it/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Full screen" })).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "End session" }));
    expect(screen.getByText("viewer-abc123-closing-view")).toBeTruthy();

    act(() => viewerState?.({ state: "ended", reason: "locked" }));
    expect(await screen.findByText("Ended: the screen of the node was locked.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Close" })).toBeTruthy();
  });

  it("tells that the user did not share the screen", async () => {
    const approved = request({ state: "approved", approver: "ana", grant_until: new Date(Date.now() + 3600_000).toISOString() });
    statusMock.mockResolvedValue({ ...mustAsk, available: true, code: "", message: "", request: approved });
    startMock.mockResolvedValue(session);
    renderSection();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "View screen" }));
    await user.click(screen.getByRole("button", { name: "confirm-remote_desktop" }));
    await screen.findByText("viewer-abc123-open-view");
    act(() => viewerState?.({ state: "ended", reason: "refused:user_declined" }));
    expect(await screen.findByText("The user did not share the screen.")).toBeTruthy();
  });

  it("lists the desktop sessions of the node", async () => {
    statusMock.mockResolvedValue(mustAsk);
    historyMock.mockResolvedValue({
      sessions: [{ ...session, state: "ended", shell: "GNOME", end_reason: "user_ended", started_at: "2026-12-10T10:06:00Z", ended_at: "2026-12-10T10:08:05Z" }],
      all_operators: true,
    });
    renderSection();
    expect(await screen.findByText("Recent sessions")).toBeTruthy();
    expect(screen.getByText("GNOME")).toBeTruthy();
    expect(screen.getByText("2 min 5 s")).toBeTruthy();
    expect(screen.getByText("Ended by the user of the node")).toBeTruthy();
  });
});

describe("parseDesktopFrame", () => {
  const build = (rects: { x: number; y: number; w: number; h: number; data: number[] }[], width = 640, height = 480, flags = 1) => {
    const size = 12 + rects.reduce((n, r) => n + 12 + r.data.length, 0);
    const buffer = new ArrayBuffer(size);
    const view = new DataView(buffer);
    view.setUint32(0, 7);
    view.setUint16(4, width);
    view.setUint16(6, height);
    view.setUint16(8, rects.length);
    view.setUint8(10, flags);
    let offset = 12;
    for (const r of rects) {
      view.setUint16(offset, r.x);
      view.setUint16(offset + 2, r.y);
      view.setUint16(offset + 4, r.w);
      view.setUint16(offset + 6, r.h);
      view.setUint32(offset + 8, r.data.length);
      new Uint8Array(buffer, offset + 12, r.data.length).set(r.data);
      offset += 12 + r.data.length;
    }
    return buffer;
  };

  it("reads the rectangles of a frame", () => {
    const frame = parseDesktopFrame(
      build([
        { x: 0, y: 64, w: 64, h: 64, data: [0xff, 0xd8, 1] },
        { x: 576, y: 416, w: 64, h: 64, data: [0xff, 0xd8, 2, 3] },
      ]),
    );
    expect(frame?.sequence).toBe(7);
    expect(frame?.width).toBe(640);
    expect(frame?.complete).toBe(true);
    expect(frame?.rects.length).toBe(2);
    expect(frame?.rects[1].x).toBe(576);
    expect(Array.from(frame?.rects[1].jpeg ?? [])).toEqual([0xff, 0xd8, 2, 3]);
  });

  it("refuses a message that does not hold together", () => {
    expect(parseDesktopFrame(new ArrayBuffer(4))).toBeNull();
    // A rectangle outside the picture.
    expect(parseDesktopFrame(build([{ x: 600, y: 0, w: 64, h: 64, data: [1] }]))).toBeNull();
    // A length that runs past the end.
    const cut = build([{ x: 0, y: 0, w: 64, h: 64, data: [1, 2, 3, 4] }]).slice(0, 26);
    expect(parseDesktopFrame(cut)).toBeNull();
    // Bytes after the last rectangle.
    const padded = new Uint8Array(40);
    padded.set(new Uint8Array(build([{ x: 0, y: 0, w: 8, h: 8, data: [1] }])));
    expect(parseDesktopFrame(padded.buffer)).toBeNull();
    expect(parseDesktopFrame(build([], 0, 0))).toBeNull();
  });
});

describe("desktop input mapping", () => {
  it("sends text as key symbols and the other keys by position", () => {
    expect(keyInput("KeyA", "a")).toEqual({ keysym: 0x61 });
    expect(keyInput("KeyA", "A")).toEqual({ keysym: 0x41 });
    // The same position on another layout types another character.
    expect(keyInput("KeyQ", "я")).toEqual({ keysym: 0x0100044f });
    expect(keyInput("Digit2", "@")).toEqual({ keysym: 0x40 });
    expect(keyInput("Space", " ")).toEqual({ keysym: 0x20 });
    expect(keyInput("KeyE", "é")).toEqual({ keysym: 0xe9 });
    expect(keyInput("Enter", "Enter")).toEqual({ keycode: 28 });
    expect(keyInput("ShiftLeft", "Shift")).toEqual({ keycode: 42 });
    expect(keyInput("AltRight", "AltGraph")).toEqual({ keycode: 100 });
    expect(keyInput("Numpad7", "Home")).toEqual({ keycode: 102 });
    expect(keyInput("BracketLeft", "Dead")).toBeNull();
    expect(keyInput("", "Process")).toBeNull();
    expect(keysymOf("\u0007")).toBe(0);
  });

  it("maps mouse buttons and wheel steps", () => {
    expect(pointerButton(0)).toBe(0x110);
    expect(pointerButton(1)).toBe(0x112);
    expect(pointerButton(2)).toBe(0x111);
    expect(pointerButton(7)).toBeNull();
    expect(wheelSteps(100, 0)).toBe(1);
    expect(wheelSteps(-250, 0)).toBe(-3);
    expect(wheelSteps(4, 0)).toBe(1);
    expect(wheelSteps(-3, 1)).toBe(-1);
    expect(wheelSteps(5000, 0)).toBe(10);
    expect(wheelSteps(0, 0)).toBe(0);
  });
});
