// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const { fetchPanelTablePage } = vi.hoisted(() => ({ fetchPanelTablePage: vi.fn() }));

vi.mock("../../apiClient/extPanelsApi", () => ({ fetchPanelTablePage }));

import { ExtensionPagedTable } from "./ExtensionPagedTable";

const table = { title: "Nodes", columns: ["Site", "Name"], rows: [], data_url: "/nodes" };

describe("ExtensionPagedTable", () => {
  beforeEach(() => {
    fetchPanelTablePage.mockReset();
  });

  it("goes to the next page, and back to the first one for a search", async () => {
    fetchPanelTablePage.mockResolvedValue({ rows: [{ cells: ["Berlin", "pc-1"] }], total: 45 });
    render(<ExtensionPagedTable table={table} dataUrl="/nodes" renderActions={() => null} />);
    expect(await screen.findByText("pc-1")).toBeTruthy();

    fireEvent.click(screen.getByLabelText("Go to next page"));
    await waitFor(() => expect(fetchPanelTablePage).toHaveBeenLastCalledWith("/nodes", { page: 2, perPage: 20, search: "" }));

    fireEvent.change(screen.getByLabelText("Search nodes"), { target: { value: "sofia" } });
    await waitFor(() =>
      expect(fetchPanelTablePage).toHaveBeenLastCalledWith("/nodes", { page: 1, perPage: 20, search: "sofia" }),
    );
  });

  it("offers to clear a search without results", async () => {
    fetchPanelTablePage.mockResolvedValue({ rows: [], total: 0 });
    render(<ExtensionPagedTable table={table} dataUrl="/nodes" renderActions={() => null} />);
    fireEvent.change(screen.getByLabelText("Search nodes"), { target: { value: "x" } });
    expect(await screen.findByText("Clear all filters")).toBeTruthy();
  });

  it("shows why loading failed", async () => {
    fetchPanelTablePage.mockRejectedValue(new Error("Not allowed"));
    render(<ExtensionPagedTable table={table} dataUrl="/nodes" renderActions={() => null} />);
    expect(await screen.findByText("Not allowed")).toBeTruthy();
  });
});
