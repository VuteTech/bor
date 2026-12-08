// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { useBindingConflictGuard } from "./BindingConflictGuard";
import { fetchBindingConflicts, type BindingConflict, type BindingConflictCheck } from "../apiClient/bindingsApi";

vi.mock("../apiClient/bindingsApi", () => ({ fetchBindingConflicts: vi.fn() }));

const fetchMock = vi.mocked(fetchBindingConflicts);

const TITLE = "Conflicting policies at the same priority";
const check: BindingConflictCheck = { policy_id: "p1", group_id: "g1", priority: 10 };

const conflict = (over: Partial<BindingConflict> = {}): BindingConflict => ({
  policy_id: "p2",
  policy_name: "Kiosk browser",
  group_id: "g2",
  group_name: "Kiosks",
  priority: 10,
  keys: ["Homepage.URL", "DisableTelemetry"],
  affected_nodes: 3,
  ...over,
});

interface HarnessProps {
  checks?: BindingConflictCheck[] | (() => Promise<BindingConflictCheck[]>);
  proceed: () => void | Promise<void>;
  onClear?: () => void;
}

const Harness: React.FC<HarnessProps> = ({ checks = [check], proceed, onClear }) => {
  const { guard, conflictModal } = useBindingConflictGuard();
  return (
    <>
      <button onClick={() => guard(checks, "Bind anyway", proceed, onClear)}>Save</button>
      {conflictModal}
    </>
  );
};

const save = async () => {
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Save" }));
  return user;
};

beforeEach(() => {
  fetchMock.mockReset();
});

describe("useBindingConflictGuard", () => {
  it("proceeds without a dialog when nothing conflicts", async () => {
    fetchMock.mockResolvedValue([]);
    const proceed = vi.fn();
    render(<Harness proceed={proceed} />);

    await save();

    await waitFor(() => expect(proceed).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledWith(check, expect.anything(), expect.anything());
    expect(screen.queryByText(TITLE)).toBeNull();
  });

  it("runs onClear instead of proceed when nothing conflicts", async () => {
    fetchMock.mockResolvedValue([]);
    const proceed = vi.fn();
    const onClear = vi.fn();
    render(<Harness proceed={proceed} onClear={onClear} />);

    await save();

    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(1));
    expect(proceed).not.toHaveBeenCalled();
  });

  it("proceeds when the check itself fails", async () => {
    fetchMock.mockRejectedValue(new Error("server unavailable"));
    const proceed = vi.fn();
    render(<Harness proceed={proceed} />);

    await save();

    await waitFor(() => expect(proceed).toHaveBeenCalledTimes(1));
    expect(screen.queryByText(TITLE)).toBeNull();
  });

  it("proceeds when the list of checks cannot be loaded", async () => {
    const proceed = vi.fn();
    render(<Harness proceed={proceed} checks={() => Promise.reject(new Error("no bindings"))} />);

    await save();

    await waitFor(() => expect(proceed).toHaveBeenCalledTimes(1));
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("shows the conflicting policy and waits for a decision", async () => {
    fetchMock.mockResolvedValue([conflict()]);
    const proceed = vi.fn();
    render(<Harness proceed={proceed} />);

    await save();

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(TITLE)).toBeTruthy();
    const item = within(within(dialog).getByRole("list", { name: "Conflicting policies" })).getByRole("listitem");
    expect(item.textContent).toContain("Kiosk browser, bound to Kiosks at priority 10 (3 nodes affected)");
    expect(item.textContent).toContain("Different values for: Homepage.URL, DisableTelemetry.");
    expect(within(dialog).getByRole("button", { name: "Bind anyway" })).toBeTruthy();
    expect(proceed).not.toHaveBeenCalled();
  });

  it("announces the warning in an assertive live region with text, not colour alone", async () => {
    fetchMock.mockResolvedValue([conflict()]);
    render(<Harness proceed={vi.fn()} />);

    await save();

    const title = await screen.findByText(/Warning: nodes will not apply the conflicting settings/);
    expect(title.closest("[aria-live]")?.getAttribute("aria-live")).toBe("assertive");
    expect(screen.getByText(/nodes apply\s+neither value and report an error on both policies/)).toBeTruthy();
  });

  it("proceeds and closes after the administrator confirms", async () => {
    fetchMock.mockResolvedValue([conflict()]);
    const proceed = vi.fn();
    render(<Harness proceed={proceed} />);

    const user = await save();
    await user.click(await screen.findByRole("button", { name: "Bind anyway" }));

    await waitFor(() => expect(proceed).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("closes without proceeding on cancel", async () => {
    fetchMock.mockResolvedValue([conflict()]);
    const proceed = vi.fn();
    const onClear = vi.fn();
    render(<Harness proceed={proceed} onClear={onClear} />);

    const user = await save();
    await user.click(await screen.findByRole("button", { name: "Cancel" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(proceed).not.toHaveBeenCalled();
    expect(onClear).not.toHaveBeenCalled();
  });

  it("collects the conflicts of every check", async () => {
    fetchMock
      .mockResolvedValueOnce([conflict()])
      .mockResolvedValueOnce([conflict({ policy_id: "p3", policy_name: "Lab browser", group_name: "Lab" })]);
    render(<Harness proceed={vi.fn()} checks={[check, { ...check, group_id: "g3" }]} />);

    await save();

    const list = await screen.findByRole("list", { name: "Conflicting policies" });
    const items = within(list).getAllByRole("listitem");
    expect(items.map((i) => i.querySelector("strong")?.textContent)).toEqual(["Kiosk browser", "Lab browser"]);
  });

  it.each([
    {
      name: "a long list of settings is shortened",
      over: { keys: Array.from({ length: 11 }, (_, i) => `Setting${i + 1}`) },
      want: "Different values for: Setting1, Setting2, Setting3, Setting4, Setting5, Setting6, Setting7, Setting8 and 3 more.",
      not: "Setting9",
    },
    {
      name: "settings that cannot be compared",
      over: { keys: [] },
      want: "Both policies set values for the same policy type.",
      not: "Different values for",
    },
    { name: "one shared node", over: { affected_nodes: 1 }, want: "(1 node affected)", not: "1 nodes" },
    {
      name: "a policy of an import bundle",
      over: { in_bundle: true },
      want: "Kiosk browser (from this bundle), bound to Kiosks",
      not: "Kiosk browser, bound",
    },
  ])("describes $name", async ({ over, want, not }) => {
    fetchMock.mockResolvedValue([conflict(over)]);
    render(<Harness proceed={vi.fn()} />);

    await save();

    const item = within(await screen.findByRole("list", { name: "Conflicting policies" })).getByRole("listitem");
    expect(item.textContent).toContain(want);
    expect(item.textContent).not.toContain(not);
  });
});
