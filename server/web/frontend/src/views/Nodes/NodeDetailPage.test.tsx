// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";

import { NodeDetailPage } from "./NodeDetailPage";
import { deleteNode, fetchNode, revokeNodeCertificate, type Node } from "../../apiClient/nodesApi";

vi.mock("../../apiClient/nodesApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../apiClient/nodesApi")>()),
  fetchNode: vi.fn(),
  deleteNode: vi.fn(),
  revokeNodeCertificate: vi.fn(),
  refreshNodeMetadata: vi.fn(),
  updateNode: vi.fn(),
}));
vi.mock("../../apiClient/nodeGroupsApi", () => ({ fetchNodeGroups: vi.fn().mockResolvedValue([]) }));
vi.mock("../../apiClient/permissions", () => ({ hasPermission: () => true }));
vi.mock("../../components/ToastHost", () => ({ useToast: () => ({ addToast: vi.fn() }) }));

// The sections fetch their own data; stand-ins show which tab mounted what.
vi.mock("../DiskEncryption/NodeDiskEncryptionSection", () => ({ NodeDiskEncryptionSection: () => <div>disk-encryption-section</div> }));
vi.mock("../DiskEncryption/NodeNetworkUnlockSection", () => ({ NodeNetworkUnlockSection: () => null }));
vi.mock("./NodeMacSection", () => ({ NodeMacSection: () => <div>mac-section</div> }));
vi.mock("./NodeCryptoSection", () => ({ NodeCryptoSection: () => <div>crypto-section</div> }));
vi.mock("./NodeUpdatesSection", () => ({ NodeUpdatesSection: () => <div>updates-section</div> }));
vi.mock("./NodeSystemdSection", () => ({ NodeSystemdSection: () => <div>systemd-section</div> }));
vi.mock("./NodeNetworkSection", () => ({ NodeNetworkSection: () => <div>network-section</div> }));
vi.mock("./NodeShellSection", () => ({ NodeShellSection: () => <div>shell-section</div> }));

const fetchMock = vi.mocked(fetchNode);
const deleteMock = vi.mocked(deleteNode);
const revokeMock = vi.mocked(revokeNodeCertificate);

const node: Node = {
  id: "n1",
  name: "laptop-7",
  fqdn: "laptop-7.example.org",
  ip_address: "10.0.0.7",
  status: "online",
  node_group_names: ["Engineering"],
  cert_serial: "0a1b2c",
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
};

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/nodes" element={<div>nodes-list</div>} />
        <Route path="/nodes/:nodeId" element={<NodeDetailPage />} />
      </Routes>
    </MemoryRouter>,
  );

describe("NodeDetailPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    fetchMock.mockResolvedValue(node);
    deleteMock.mockResolvedValue();
    revokeMock.mockResolvedValue();
  });

  it("shows the overview first and mounts a tab only when it is opened", async () => {
    const user = userEvent.setup();
    renderAt("/nodes/n1");

    expect(await screen.findByRole("heading", { name: "laptop-7" })).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledWith("n1");
    expect(screen.getByText("Engineering")).toBeTruthy();
    expect(screen.queryByText("mac-section")).toBeNull();

    await user.click(screen.getByRole("tab", { name: "Security" }));
    expect(await screen.findByText("mac-section")).toBeTruthy();
    expect(screen.getByText("disk-encryption-section")).toBeTruthy();
    expect(screen.getByText("crypto-section")).toBeTruthy();
  });

  it("opens the tab named in the URL", async () => {
    renderAt("/nodes/n1?tab=services");
    expect(await screen.findByText("systemd-section")).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Services" }).getAttribute("aria-selected")).toBe("true");
  });

  it("reports a node that cannot be loaded and offers the way back", async () => {
    fetchMock.mockRejectedValue(new Error("node not found"));
    const user = userEvent.setup();
    renderAt("/nodes/gone");

    expect(await screen.findByText("node not found")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Back to nodes" }));
    expect(await screen.findByText("nodes-list")).toBeTruthy();
  });

  it("decommissions only after the node name was typed, then returns to the list", async () => {
    const user = userEvent.setup();
    renderAt("/nodes/n1");
    await screen.findByRole("heading", { name: "laptop-7" });

    await user.click(screen.getByRole("button", { name: "More actions for node laptop-7" }));
    await user.click(await screen.findByRole("menuitem", { name: "Decommission" }));

    const confirm = await screen.findByRole("button", { name: "Decommission" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    await user.type(screen.getByRole("textbox"), "laptop-7");
    await user.click(confirm);

    await waitFor(() => expect(deleteMock).toHaveBeenCalledWith("n1"));
    expect(await screen.findByText("nodes-list")).toBeTruthy();
  });

  it("asks before revoking the certificate", async () => {
    const user = userEvent.setup();
    renderAt("/nodes/n1");
    await screen.findByRole("heading", { name: "laptop-7" });

    await user.click(screen.getByRole("button", { name: "More actions for node laptop-7" }));
    await user.click(await screen.findByRole("menuitem", { name: "Revoke certificate" }));
    expect(revokeMock).not.toHaveBeenCalled();

    await user.click(await screen.findByRole("button", { name: "Revoke certificate" }));
    await waitFor(() => expect(revokeMock).toHaveBeenCalledWith("n1"));
  });
});
