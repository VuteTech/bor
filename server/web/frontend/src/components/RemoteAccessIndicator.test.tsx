// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { RemoteAccessIndicator, requestAnnouncement, requestSummary } from "./RemoteAccessIndicator";
import { fetchMyRemoteShellRequests, type RemoteShellRequest } from "../apiClient/remoteShellApi";

vi.mock("../apiClient/remoteShellApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../apiClient/remoteShellApi")>()),
  fetchMyRemoteShellRequests: vi.fn(),
}));

const listMock = vi.mocked(fetchMyRemoteShellRequests);

const pending: RemoteShellRequest = {
  id: "r1",
  node_id: "n1",
  node_name: "laptop-7",
  username: "admin",
  reason: "repair",
  consent: "approval",
  state: "pending",
  created_at: "2026-12-09T18:00:00Z",
  expires_at: "2026-12-10T18:00:00Z",
};
const approved: RemoteShellRequest = {
  ...pending,
  state: "approved",
  approver: "alice",
  grant_until: new Date(Date.now() + 3600_000).toISOString(),
};

beforeEach(() => vi.clearAllMocks());

describe("RemoteAccessIndicator", () => {
  it("stays out of the masthead without requests", async () => {
    listMock.mockResolvedValue({ requests: [] });
    const { container } = render(
      <MemoryRouter>
        <RemoteAccessIndicator />
      </MemoryRouter>,
    );
    await waitFor(() => expect(listMock).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });

  it("counts the approvals and lists the requests", async () => {
    const user = userEvent.setup();
    listMock.mockResolvedValue({ requests: [approved, { ...pending, id: "r2", node_name: "kiosk-2", kind: "desktop" }] });
    render(
      <MemoryRouter>
        <RemoteAccessIndicator />
      </MemoryRouter>,
    );
    await user.click(await screen.findByRole("button", { name: /Remote access: 1 approved/ }));
    expect(await screen.findByText("laptop-7 - Terminal")).toBeTruthy();
    expect(screen.getByText(/Approved by alice, usable until/)).toBeTruthy();
    expect(screen.getByText("kiosk-2 - Screen")).toBeTruthy();
    expect(screen.getByText("Waiting for a user of the node")).toBeTruthy();
  });
});

describe("requestAnnouncement", () => {
  it("announces answers and nothing else", () => {
    expect(requestAnnouncement("pending", approved)?.title).toBe("alice approved remote access to laptop-7");
    expect(requestAnnouncement("pending", { ...pending, state: "denied", approver: "bob" })?.title).toBe(
      "bob denied remote access to laptop-7",
    );
    expect(requestAnnouncement("approved", { ...approved, state: "withdrawn" })?.variant).toBe("warning");
    expect(requestAnnouncement("pending", { ...pending, state: "expired" })?.variant).toBe("info");
    // The end of an approval's time and the operator's own cancellation are no news.
    expect(requestAnnouncement("approved", { ...approved, state: "expired" })).toBeNull();
    expect(requestAnnouncement("pending", { ...pending, state: "cancelled" })).toBeNull();
    expect(requestAnnouncement("pending", pending)).toBeNull();
  });
});

describe("requestSummary", () => {
  it("describes each state", () => {
    expect(requestSummary({ ...pending, waiting: "shown", waiting_user: "alice" })).toBe("Shown to alice, no answer yet");
    expect(requestSummary({ ...pending, state: "denied", approver: "alice" })).toBe("Denied by alice");
    expect(requestSummary({ ...pending, state: "expired" })).toBe("Expired without an answer");
  });
});
