// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "./apiFetch";
import { fetchNodesPaged } from "./nodesApi";
import { onSessionExpired } from "./session";

const REFRESH = "/api/v1/auth/refresh";

function answer(status: number, body: unknown = {}): Response {
  return new Response(JSON.stringify(body), { status });
}

describe("apiFetch", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  let expired: ReturnType<typeof vi.fn<() => void>>;
  let unsubscribe: () => void;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expired = vi.fn<() => void>();
    unsubscribe = onSessionExpired(expired);
    document.cookie = "bor_csrf=fresh";
  });

  afterEach(() => {
    unsubscribe();
    vi.unstubAllGlobals();
  });

  const urls = () => fetchMock.mock.calls.map((c) => c[0]);

  it("passes an answer through", async () => {
    fetchMock.mockResolvedValueOnce(answer(200, { ok: true }));
    const res = await apiFetch("/api/v1/nodes");
    expect(res.status).toBe(200);
    expect(urls()).toEqual(["/api/v1/nodes"]);
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ credentials: "same-origin" });
  });

  it("renews the session after a 401 and repeats the request with the new CSRF token", async () => {
    fetchMock
      .mockResolvedValueOnce(answer(401))
      .mockResolvedValueOnce(answer(200))
      .mockResolvedValueOnce(answer(200, { saved: true }));
    const res = await apiFetch("/api/v1/policies/all/p1", {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": "stale" },
      body: "{}",
    });
    expect(res.status).toBe(200);
    expect(urls()).toEqual(["/api/v1/policies/all/p1", REFRESH, "/api/v1/policies/all/p1"]);
    const repeated = fetchMock.mock.calls[2][1] as RequestInit;
    expect(repeated.method).toBe("PUT");
    expect(repeated.body).toBe("{}");
    expect(new Headers(repeated.headers).get("X-CSRF-Token")).toBe("fresh");
    expect(expired).not.toHaveBeenCalled();
  });

  it("reports an expired session when it cannot be renewed", async () => {
    fetchMock.mockResolvedValueOnce(answer(401)).mockResolvedValueOnce(answer(401));
    const res = await apiFetch("/api/v1/nodes");
    expect(res.status).toBe(401);
    expect(urls()).toEqual(["/api/v1/nodes", REFRESH]);
    expect(expired).toHaveBeenCalledTimes(1);
  });

  it("reports an expired session when the repeat is refused too", async () => {
    fetchMock
      .mockResolvedValueOnce(answer(401))
      .mockResolvedValueOnce(answer(200))
      .mockResolvedValueOnce(answer(401));
    await apiFetch("/api/v1/nodes");
    expect(expired).toHaveBeenCalledTimes(1);
  });

  it("renews once for requests that fail together", async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url === REFRESH) return answer(200);
      const seen = fetchMock.mock.calls.filter((c) => c[0] === url).length;
      return answer(seen === 1 ? 401 : 200);
    });
    await Promise.all([apiFetch("/api/v1/a"), apiFetch("/api/v1/b")]);
    expect(urls().filter((u) => u === REFRESH)).toHaveLength(1);
  });

  it.each([
    "/api/v1/auth/login",
    "/api/v1/auth/step",
    "/api/v1/auth/step-up",
    "/api/v1/users/me/mfa/disable",
  ])("does not repeat %s, where a 401 is a wrong password", async (url) => {
    fetchMock.mockResolvedValueOnce(answer(401));
    const res = await apiFetch(url, { method: "POST", body: "{}" });
    expect(res.status).toBe(401);
    expect(urls()).toEqual([url]);
    expect(expired).not.toHaveBeenCalled();
  });

  it("serves the other API clients", async () => {
    fetchMock
      .mockResolvedValueOnce(answer(401))
      .mockResolvedValueOnce(answer(200))
      .mockResolvedValueOnce(answer(200, { items: [], total: 0 }));
    await fetchNodesPaged();
    expect(urls()[1]).toBe(REFRESH);
    expect(urls()).toHaveLength(3);
  });
});
