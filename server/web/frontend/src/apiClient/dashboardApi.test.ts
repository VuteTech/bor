// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { fetchDashboardData } from "./dashboardApi";

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status });
}

describe("fetchDashboardData", () => {
  let failing: Record<string, number>;

  beforeEach(() => {
    failing = {};
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const path = url.split("?")[0];
        if (failing[path]) return answer(failing[path], { error: "refused" });
        if (path === "/api/v1/nodes") {
          return answer(200, { items: [{ id: "n1", name: "laptop-1", status: "online" }], total_pages: 1 });
        }
        return answer(200, []);
      }),
    );
  });

  afterEach(() => vi.unstubAllGlobals());

  it("loads the fleet", async () => {
    const data = await fetchDashboardData();
    expect(data.fleet.totalNodes).toBe(1);
  });

  it("leaves a section empty that the user may not see", async () => {
    failing["/api/v1/policy-bindings"] = 403;
    const data = await fetchDashboardData();
    expect(data.fleet.totalNodes).toBe(1);
  });

  it("fails when the server fails, and does not report an empty fleet", async () => {
    failing["/api/v1/nodes"] = 500;
    await expect(fetchDashboardData()).rejects.toThrow("refused");
  });
});
