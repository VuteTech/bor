// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The one way the web UI calls the REST API. The access token lives for a
// shorter time than the session: when it has expired, the server answers
// 401, the session is renewed with the refresh cookie and the request is
// sent once more. Every API client goes through here, so that no page is
// left with "invalid or expired token" while the session is still good.

import { notifySessionExpired } from "./session";

const REFRESH_URL = "/api/v1/auth/refresh";

// csrfToken reads the bor_csrf cookie for double-submit CSRF protection.
export function csrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)bor_csrf=([^;]*)/);
  return match ? match[1] : "";
}

let refreshInFlight: Promise<boolean> | null = null;

// tryRefresh renews the session with the refresh cookie. Requests that fail
// at the same time share one renewal. Returns true when it succeeded.
export async function tryRefresh(): Promise<boolean> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    try {
      const res = await fetch(REFRESH_URL, { method: "POST", credentials: "same-origin" });
      return res.ok;
    } catch {
      return false;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

// A 401 from these means "wrong password or code", not "session expired":
// the sign-in steps, and the confirmation of an action with a credential.
// Sending such a request again would count as a second failed attempt.
function answersWithCredentials(url: string): boolean {
  const path = url.split("?")[0];
  if (path === "/api/v1/users/me/mfa/disable") return true;
  if (!path.startsWith("/api/v1/auth/")) return false;
  return path !== "/api/v1/auth/me" && path !== "/api/v1/auth/logout";
}

/**
 * fetch for the REST API: with the session cookies, and with one renewal of
 * the session and one repeat when the server answers 401. When the session
 * cannot be renewed, the shell is told, which shows the sign-in page.
 */
export async function apiFetch(url: string, init?: RequestInit): Promise<Response> {
  const res = await fetch(url, { credentials: "same-origin", ...init });
  if (res.status !== 401 || answersWithCredentials(url)) return res;
  // A body that is a stream was used up by the first attempt.
  if (init?.body instanceof ReadableStream || !(await tryRefresh())) {
    notifySessionExpired();
    return res;
  }
  // The renewal may have issued a new CSRF token: the repeat must carry it.
  const headers = new Headers(init?.headers);
  const csrf = csrfToken();
  if (csrf && headers.has("X-CSRF-Token")) headers.set("X-CSRF-Token", csrf);
  const again = await fetch(url, { credentials: "same-origin", ...init, headers });
  if (again.status === 401) notifySessionExpired();
  return again;
}
