// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * Settings panels contributed by server extensions (pkg/ext). The UI renders
 * the panel JSON generically; it knows nothing about the extension.
 */

import { authHeaders } from "./authApi";
import { apiFetch } from "./apiFetch";

async function apiRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const b = await res.json();
      if (b.error) detail = b.error;
    } catch {
      /* swallow */
    }
    throw new Error(detail);
  }
  if (res.status === 204) return {} as T;
  return res.json();
}

export interface ExtSettingsPanel {
  id: string;
  title: string;
  data_url: string;
}

export interface PanelAction {
  label: string;
  method: string;
  url: string;
  danger?: boolean;
  confirm_phrase?: string;
  confirm?: string;
  /**
   * "secret": show the response's token once; "message": show its message;
   * "document": show the response's document (text) to copy or download.
   */
  result?: "secret" | "message" | "document" | "";
  /** Asks for a value first; it is sent as the JSON body {"panel_input": ...}. */
  input?: PanelInput;
}

export interface PanelOption {
  value: string;
  label: string;
  selected?: boolean;
}

export interface PanelInput {
  label: string;
  /** One line that is not shown while it is typed. */
  secret?: boolean;
  /** A choice of any number; the value is theirs, separated by commas. */
  options?: PanelOption[];
  help?: string;
  max_bytes?: number;
  /**
   * Several short values in place of the one above, sent as
   * {"panel_fields": {name: value}}.
   */
  fields?: PanelInputField[];
}

/** One line of text, or one of options. */
export interface PanelInputField {
  name: string;
  label: string;
  options?: PanelOption[];
  help?: string;
}

export interface PanelField {
  label: string;
  value: string;
  copy?: boolean;
}

export interface PanelTable {
  title: string;
  columns: string[];
  rows: PanelRow[];
  empty?: string;
  /** Serves the rows by page instead, with a search. */
  data_url?: string;
}

export interface PanelRow {
  cells: string[];
  actions?: PanelAction[];
}

/** One page of a table with a data_url. */
export interface PanelTablePage {
  rows: PanelRow[];
  /** Number of rows that match the search. */
  total: number;
}

export async function fetchPanelTablePage(
  dataUrl: string,
  params: { page: number; perPage: number; search: string },
): Promise<PanelTablePage> {
  const query = new URLSearchParams({ page: String(params.page), per_page: String(params.perPage) });
  if (params.search) query.set("search", params.search);
  return apiRequest<PanelTablePage>(`${dataUrl}?${query.toString()}`, { headers: authHeaders() });
}

export interface PanelSection {
  title: string;
  subtitle?: string;
  status?: "ok" | "warning" | "error" | "disabled";
  status_text?: string;
  fields?: PanelField[];
  tables?: PanelTable[];
  actions?: PanelAction[];
}

export interface Panel {
  description?: string;
  sections: PanelSection[];
}

/** What an action's response may carry, depending on PanelAction.result. */
export interface PanelActionResult {
  token?: string;
  message?: string;
  /** Text of a "document" result, and the file name to download it as. */
  document?: string;
  filename?: string;
}

/** Extension URLs are confined to the extension API. */
function checkURL(url: string): string {
  if (!url.startsWith("/api/v1/ext/") || url.includes("..")) {
    throw new Error("Invalid extension URL");
  }
  return url;
}

export async function fetchExtPanels(): Promise<ExtSettingsPanel[]> {
  return apiRequest<ExtSettingsPanel[]>("/api/v1/ext-panels", { headers: authHeaders() });
}

export async function fetchPanel(dataUrl: string): Promise<Panel> {
  return apiRequest<Panel>(checkURL(dataUrl), { headers: authHeaders() });
}

export async function runPanelAction(
  action: PanelAction,
  value?: string | Record<string, string>,
): Promise<PanelActionResult> {
  const init: RequestInit = { method: action.method, headers: authHeaders() };
  if (typeof value === "string") init.body = JSON.stringify({ panel_input: value });
  else if (value !== undefined) init.body = JSON.stringify({ panel_fields: value });
  const res = await apiRequest<PanelActionResult>(checkURL(action.url), init);
  // An extension action may change what the edition enables (a license, for
  // example); the shell re-reads the session to pick that up.
  window.dispatchEvent(new Event(SESSION_CHANGED_EVENT));
  return res;
}

/** Dispatched on window when the signed-in session's data may have changed. */
export const SESSION_CHANGED_EVENT = "bor:session-changed";
