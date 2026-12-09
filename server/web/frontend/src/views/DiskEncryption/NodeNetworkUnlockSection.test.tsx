// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { NodeNetworkUnlockSection } from "./NodeNetworkUnlockSection";
import { fetchNodeNetworkUnlock, markNodeLost, restoreLostNode } from "../../apiClient/diskEncryptionApi";
import { hasPermission } from "../../apiClient/permissions";

vi.mock("../../apiClient/diskEncryptionApi", () => ({
  fetchNodeNetworkUnlock: vi.fn(),
  markNodeLost: vi.fn(),
  restoreLostNode: vi.fn(),
}));
vi.mock("../../apiClient/permissions", () => ({ hasPermission: vi.fn() }));
vi.mock("../../components/ToastHost", () => ({ useToast: () => ({ addToast: vi.fn() }) }));

const stateMock = vi.mocked(fetchNodeNetworkUnlock);
const lostMock = vi.mocked(markNodeLost);
const permMock = vi.mocked(hasPermission);

const none = { responder_enabled: true, key: null, lost_at: null, reenroll_until: null };
const active = { status: "active" as const, thumbprint: "kid", use_count: 3, last_used_at: "2026-12-09T10:00:00Z" };

describe("NodeNetworkUnlockSection", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    permMock.mockReturnValue(true);
    lostMock.mockResolvedValue();
  });

  it("stays hidden when the server has no responder and the node no key", async () => {
    stateMock.mockResolvedValue({ ...none, responder_enabled: false });
    const { container } = render(<NodeNetworkUnlockSection nodeId="n1" nodeName="laptop-7" />);
    await waitFor(() => expect(stateMock).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });

  it("marks the node as lost only after its name was typed", async () => {
    stateMock.mockResolvedValue({ ...none, key: active });
    const user = userEvent.setup();
    render(<NodeNetworkUnlockSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText("Key active")).toBeTruthy();
    expect(screen.getByText(/Unlocked 3 times/)).toBeTruthy();

    await user.click(screen.getByRole("button", { name: /Mark as lost/ }));
    const confirm = await screen.findByRole("button", { name: "Mark as lost" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    await user.type(document.getElementById("confirm-phrase") as HTMLInputElement, "laptop-7");
    await user.type(document.getElementById("mark-lost-reason") as HTMLInputElement, "stolen");
    await user.click(confirm);
    await waitFor(() => expect(lostMock).toHaveBeenCalledWith("n1", "stolen"));
  });

  it("offers no action for a disabled key or without the permission", async () => {
    stateMock.mockResolvedValue({ ...none, key: { ...active, status: "disabled" } });
    const { unmount } = render(<NodeNetworkUnlockSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/Key disabled/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Mark as lost/ })).toBeNull();
    unmount();

    permMock.mockReturnValue(false);
    stateMock.mockResolvedValue({ ...none, key: active });
    render(<NodeNetworkUnlockSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText("Key active")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Mark as lost/ })).toBeNull();
  });

  it("restores a lost node", async () => {
    vi.mocked(restoreLostNode).mockResolvedValue();
    stateMock.mockResolvedValue({
      ...none,
      key: { ...active, status: "disabled" },
      lost_at: "2026-12-09T11:00:00Z",
    });
    const user = userEvent.setup();
    render(<NodeNetworkUnlockSection nodeId="n1" nodeName="laptop-7" />);
    expect(await screen.findByText(/Marked as lost/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Mark as lost/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: /Restore/ }));
    await user.click(await screen.findByRole("button", { name: "Restore" }));
    await waitFor(() => expect(restoreLostNode).toHaveBeenCalledWith("n1", ""));
  });
});
