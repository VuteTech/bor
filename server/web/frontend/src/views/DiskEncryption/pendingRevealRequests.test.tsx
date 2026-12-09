// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import { PendingRevealBadge, PendingRevealRequestsCard } from "./pendingRevealRequests";
import { fetchRevealRequests, type RevealRequest } from "../../apiClient/diskEncryptionApi";
import { hasPermission } from "../../apiClient/permissions";

vi.mock("../../apiClient/diskEncryptionApi", () => ({ fetchRevealRequests: vi.fn() }));
vi.mock("../../apiClient/permissions", () => ({ hasPermission: vi.fn() }));

const listMock = vi.mocked(fetchRevealRequests);
const permMock = vi.mocked(hasPermission);

const request = (id: string, status: RevealRequest["status"], mine: boolean): RevealRequest => ({
  id,
  volume_id: "v1",
  requester_name: "helpdesk",
  reason: "TICKET-" + id,
  status,
  created_at: "2026-12-09T10:00:00Z",
  expires_at: "2026-12-10T10:00:00Z",
  node_name: "laptop-7",
  mapping_name: "luks-root",
  luks_uuid: "uuid-1",
  mine,
});

describe("pending reveal requests", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    permMock.mockReturnValue(true);
    listMock.mockResolvedValue({
      approval_required: true,
      items: [request("1", "pending", false), request("2", "pending", true), request("3", "approved", false)],
    });
  });

  it("counts only the requests the user can decide", async () => {
    render(<PendingRevealBadge />);
    expect(await screen.findByText("1")).toBeTruthy();
    expect(screen.getByText("reveal request waiting for your approval")).toBeTruthy();
  });

  it("lists them on the dashboard card", async () => {
    render(
      <MemoryRouter>
        <PendingRevealRequestsCard />
      </MemoryRouter>,
    );
    expect(await screen.findByText(/1 recovery key reveal is waiting for your approval/)).toBeTruthy();
    expect(screen.getByText(/TICKET-1/)).toBeTruthy();
    expect(screen.queryByText(/TICKET-2/)).toBeNull();
  });

  it("asks nothing and shows nothing without the approval permission", async () => {
    permMock.mockImplementation((p: string) => p !== "disk_encryption:approve_reveal");
    const { container } = render(<PendingRevealBadge />);
    await waitFor(() => expect(container.innerHTML).toBe(""));
    expect(listMock).not.toHaveBeenCalled();
  });
});
