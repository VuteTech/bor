// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { describe, expect, it } from "vitest";
import { buildSettingsRows, diffSettingsRows } from "./policySummary";

const base = { recovery: { escrow: true }, tpm2: { enabled: true } };

describe("diffSettingsRows", () => {
  it("reports nothing for equal content", () => {
    const c = JSON.stringify(base);
    expect(diffSettingsRows("DiskEncryption", c, c)).toEqual([]);
  });

  it("reports added, changed and removed settings", () => {
    const before = JSON.stringify({ ...base, adoptExisting: false });
    const after = JSON.stringify({ ...base, ensurePackages: true });
    const changes = diffSettingsRows("DiskEncryption", before, after);
    expect(changes).toContainEqual({ setting: "Install missing tools", before: "-", after: "Yes" });
    expect(changes).toContainEqual({ setting: "Adopt existing enrollments", before: "No", after: "-" });
    // Every reported row really differs.
    for (const c of changes) expect(c.before).not.toEqual(c.after);
    // Unchanged settings are left out.
    const unchanged = buildSettingsRows("DiskEncryption", after).length - changes.filter((c) => c.after !== "-").length;
    expect(unchanged).toBeGreaterThan(0);
  });

  it("treats unreadable content as empty", () => {
    const after = JSON.stringify({ ...base, ensurePackages: true });
    expect(diffSettingsRows("DiskEncryption", "{not json", after).length).toBeGreaterThan(0);
  });
});
