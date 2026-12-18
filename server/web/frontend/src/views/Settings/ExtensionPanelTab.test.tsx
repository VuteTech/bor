// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const { fetchPanel, runPanelAction } = vi.hoisted(() => ({ fetchPanel: vi.fn(), runPanelAction: vi.fn() }));

vi.mock("../../apiClient/extPanelsApi", () => ({ fetchPanel, runPanelAction, fetchPanelTablePage: vi.fn() }));
vi.mock("../../components/ToastHost", () => ({ useToast: () => ({ addToast: vi.fn() }) }));

import { ExtensionPanelTab } from "./ExtensionPanelTab";

const move = {
  label: "Move a node",
  method: "POST",
  url: "/api/v1/ext/sites/admin/moves",
  input: {
    label: "",
    fields: [
      { name: "node", label: "Node name", help: "As the node page shows it." },
      {
        name: "to",
        label: "To",
        options: [
          { value: "a", label: "Berlin" },
          { value: "b", label: "Sofia" },
        ],
      },
    ],
  },
};

describe("ExtensionPanelTab", () => {
  beforeEach(() => {
    fetchPanel.mockReset();
    runPanelAction.mockReset();
  });

  it("asks for each of several values and sends them by name", async () => {
    fetchPanel.mockResolvedValue({ sections: [{ title: "Moves", actions: [move] }] });
    runPanelAction.mockResolvedValue({ message: "Started" });
    render(<ExtensionPanelTab dataUrl="/api/v1/ext/sites/panel" />);
    fireEvent.click(await screen.findByRole("button", { name: "Move a node" }));

    const dialog = await screen.findByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: "Move a node" });
    expect(submit).toHaveProperty("disabled", true);

    fireEvent.change(within(dialog).getByLabelText(/Node name/), { target: { value: " pc-7 " } });
    expect(submit).toHaveProperty("disabled", true);
    fireEvent.change(within(dialog).getByLabelText(/^To/), { target: { value: "b" } });
    expect(submit).toHaveProperty("disabled", false);

    fireEvent.click(submit);
    await waitFor(() => expect(runPanelAction).toHaveBeenCalledWith(move, { node: "pc-7", to: "b" }));
  });
});
