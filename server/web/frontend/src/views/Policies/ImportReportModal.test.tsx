// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { ImportReportModal } from "./ImportReportModal";
import type { ImportReport } from "../../apiClient/exportApi";

const WARNING = /Warning: some bindings would set conflicting values at the same priority/;

const report = (over: Partial<ImportReport> = {}): ImportReport => ({
  ok: true,
  dry_run: true,
  created: 2,
  updated: 0,
  skipped: 0,
  errors: 0,
  results: [
    { doc: 1, kind: "Policy", name: "Firefox Baseline", status: "created", message: "would create as draft" },
    { doc: 2, kind: "PolicyBinding", name: "firefox-eng", status: "created", message: "would create" },
  ],
  ...over,
});

const conflicts: ImportReport["conflicts"] = [
  {
    doc: 2,
    name: "firefox-eng",
    policy_name: "Firefox Baseline",
    group_name: "Engineering",
    conflicts: [
      {
        policy_id: "p9",
        policy_name: "Firefox Kiosk",
        group_id: "g2",
        group_name: "Kiosks",
        priority: 10,
        keys: ["DisableTelemetry"],
        affected_nodes: 4,
      },
      {
        policy_id: "",
        policy_name: "Firefox Lab",
        group_id: "g1",
        group_name: "Engineering",
        priority: 10,
        keys: ["Homepage.URL"],
        affected_nodes: 7,
        in_bundle: true,
      },
    ],
  },
];

const renderModal = (rep: ImportReport | null, props: Partial<React.ComponentProps<typeof ImportReportModal>> = {}) => {
  const onConfirm = vi.fn();
  render(
    <ImportReportModal
      isOpen
      fileName="bundle.yaml"
      report={rep}
      isBusy={false}
      completedMessage={null}
      errorMessage={null}
      onConflict="error"
      onConflictChange={vi.fn()}
      onConfirm={onConfirm}
      onClose={vi.fn()}
      {...props}
    />,
  );
  return { onConfirm };
};

describe("ImportReportModal conflict warning", () => {
  it("shows no warning for a bundle without conflicts", () => {
    renderModal(report());

    expect(screen.getByRole("button", { name: "Import 2 resources" })).toBeTruthy();
    expect(screen.queryByText(WARNING)).toBeNull();
    expect(screen.queryByRole("list", { name: "Bindings with conflicts" })).toBeNull();
  });

  it("lists every binding of the bundle with the policies it conflicts with", () => {
    renderModal(report({ conflicts }));

    const title = screen.getByText(WARNING);
    expect(title.closest("[aria-live]")?.getAttribute("aria-live")).toBe("assertive");

    const outer = screen.getByRole("list", { name: "Bindings with conflicts" });
    expect(outer.textContent).toContain("Document 2: Firefox Baseline bound to Engineering conflicts with:");

    const items = within(screen.getByRole("list", { name: "Conflicts of document 2" })).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0].textContent).toContain("Firefox Kiosk, bound to Kiosks at priority 10 (4 nodes affected)");
    expect(items[0].textContent).toContain("Different values for: DisableTelemetry.");
    expect(items[1].textContent).toContain("Firefox Lab (from this bundle), bound to Engineering at priority 10");
    expect(items[1].textContent).toContain("Different values for: Homepage.URL.");
  });

  it("does not block the import", async () => {
    const { onConfirm } = renderModal(report({ conflicts }));

    const button = screen.getByRole("button", { name: "Import 2 resources" }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    await userEvent.setup().click(button);
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });

  it("shows no warning for a rejected bundle", () => {
    renderModal(report({ ok: false, errors: 1, conflicts }));

    expect(screen.queryByText(WARNING)).toBeNull();
    expect(screen.queryByRole("button", { name: /^Import / })).toBeNull();
  });

  it("shows no warning once the import is complete", () => {
    renderModal(report({ dry_run: false, conflicts }), { completedMessage: "Imported: 2 created, 0 updated, 0 skipped." });

    expect(screen.queryByText(WARNING)).toBeNull();
  });
});
