// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

vi.mock("../../apiClient/extPanelsApi", () => ({ fetchExtPanels: vi.fn() }));
vi.mock("./ExtensionPanelTab", () => ({
  ExtensionPanelTab: ({ dataUrl }: { dataUrl: string }) => <p>Panel {dataUrl}</p>,
}));

import { fetchExtPanels } from "../../apiClient/extPanelsApi";
import { clearPermissions } from "../../apiClient/permissions";
import { SettingsPage } from "./SettingsPage";

const renderPage = () =>
  render(
    <MemoryRouter>
      <SettingsPage />
    </MemoryRouter>,
  );

describe("SettingsPage without any settings permission of the server itself", () => {
  beforeEach(() => clearPermissions());
  afterEach(cleanup);

  it("opens the page of an extension the user may see", async () => {
    vi.mocked(fetchExtPanels).mockResolvedValue([{ id: "sites", title: "Sites", data_url: "/api/v1/ext/sites/admin/panel" }]);
    renderPage();
    expect(await screen.findByRole("tab", { name: "Sites" })).toHaveProperty("ariaSelected", "true");
    expect(screen.getByText("Panel /api/v1/ext/sites/admin/panel")).toBeTruthy();
    expect(screen.queryByRole("tab", { name: "Secrets" })).toBeNull();
  });

  it("denies access when there is none", async () => {
    vi.mocked(fetchExtPanels).mockResolvedValue([]);
    renderPage();
    expect(await screen.findByText("Access Denied")).toBeTruthy();
  });
});
