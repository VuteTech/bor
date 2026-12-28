// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState, useEffect, useCallback, useRef } from "react";
import {
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Drawer,
  DrawerActions,
  DrawerCloseButton,
  DrawerContent,
  DrawerContentBody,
  DrawerHead,
  DrawerPanelBody,
  DrawerPanelContent,
  Flex,
  FlexItem,
  Label,
  Menu,
  MenuContent,
  MenuItem,
  MenuList,
  MenuToggle,
  PageSection,
  Pagination,
  Popper,
  Spinner,
  TextInput,
  Toolbar,
  ToolbarContent,
  ToolbarGroup,
  ToolbarItem,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td, ThProps } from "@patternfly/react-table";
import DownloadIcon from "@patternfly/react-icons/dist/esm/icons/download-icon";
import SyncIcon from "@patternfly/react-icons/dist/esm/icons/sync-icon";

import { hasPermission } from "../../apiClient/permissions";
import { LiveAlert } from "../../components/LiveAlert";
import {
  fetchAuditLogs,
  fetchAuditLogFilterValues,
  exportAuditLogs,
  AuditLog,
  AuditLogListParams,
} from "../../apiClient/auditLogsApi";

// ─── Known filter values ──────────────────────────────────────────────────────

const KNOWN_ACTIONS = ["create", "update", "delete", "revoke_role", "access_denied", "tamper_detected", "systemd.unit_action", "mac.action", "updates.action", "secret.create", "secret.update", "secret.replace", "secret.delete", "secret.rewrap"];
// policy.updates_hold is listed with the other policy audit actions in the type-specific filters below.
const KNOWN_RESOURCE_TYPES = [
  "policies", "nodes", "node-groups", "users", "roles",
  "user-groups", "user-role-bindings", "user_role_binding",
  "user_group_role_binding", "policy-bindings", "managed_file", "systemd_unit", "managed_selinux", "managed_apparmor", "managed_updates", "settings", "secret",
  // Permission resources, used by access_denied events.
  "user_group", "user", "role", "policy", "node", "node_group", "binding",
];

// ─── Badge colors ─────────────────────────────────────────────────────────────
// Audit badges render as PF6 <Label>s, so their fill/text contrast is theme-aware
// in both light and dark mode (PatternFly picks the on-color text token). Each
// action / filter type maps to a PF Label colour; the detail-panel accent reuses
// the matching `nonstatus--*` token (the same token PF uses for the Label fill),
// so the accent border and the row badge stay in sync.

type LabelColor = "blue" | "teal" | "green" | "orange" | "purple" | "red" | "grey" | "yellow";

const ACTION_LABEL_COLOR: Record<string, LabelColor> = {
  create: "green",
  update: "blue",
  delete: "red",
  revoke_role: "purple",
  access_denied: "yellow",
  tamper_detected: "orange",
  "systemd.unit_action": "teal",
  "mac.action": "teal",
  "updates.action": "teal",
  // A replaced or re-encrypted secret is a change to it.
  replace: "blue",
  rewrap: "blue",
};
const DEFAULT_ACTION_LABEL_COLOR: LabelColor = "grey";

const FILTER_LABEL_COLOR: Record<Exclude<FilterType, "action">, LabelColor> = {
  resource_type: "teal",
  username: "grey",
};

// Events that a subsystem records itself carry its name in front of what
// happened ("secret.delete", "report.delete"); those of the generic REST
// audit carry only what happened ("delete"). Both get the colour of what
// happened, so a deletion is red whoever recorded it.
function actionLabelColor(action: string): LabelColor {
  return (
    ACTION_LABEL_COLOR[action] ??
    ACTION_LABEL_COLOR[action.slice(action.lastIndexOf(".") + 1)] ??
    DEFAULT_ACTION_LABEL_COLOR
  );
}

function chipLabelColor(chip: FilterChip): LabelColor {
  // Action chips inherit their action value's colour (matching the row badge);
  // other filter types use a fixed per-type colour.
  if (chip.type === "action") return actionLabelColor(chip.value);
  return FILTER_LABEL_COLOR[chip.type];
}

// PF spells the grey token "gray"; every other colour matches the Label name.
function labelAccentToken(color: LabelColor): string {
  const token = color === "grey" ? "gray" : color;
  return `var(--pf-t--global--color--nonstatus--${token}--default)`;
}

// ─── Filter chip types ────────────────────────────────────────────────────────

type FilterType = "action" | "resource_type" | "username";

interface FilterChip { id: string; type: FilterType; value: string }

let _chipSeq = 0;
function nextChipId() { return String(++_chipSeq); }

// ─── Tamper event types ───────────────────────────────────────────────────────

interface TamperProcess { pid: number; comm: string; user: string }
/**
 * A tamper event names either a managed file (`file`) or a managed resource
 * that is not a file (`resource`, e.g. "unit:bluetooth.service" for a systemd
 * unit changed by hand); `description` says what was found and restored, and
 * `processes` holds the file holders or the journal attribution.
 */
interface TamperDetailsData { file?: string; resource?: string; description?: string; node?: string; processes?: TamperProcess[] }

function parseTamperDetails(raw: string): TamperDetailsData | null {
  try {
    const d = JSON.parse(raw);
    if (d && typeof d === "object" && ("file" in d || "resource" in d || "processes" in d)) return d;
  } catch { /* not JSON */ }
  return null;
}

/**
 * "unit:bluetooth.service" -> "bluetooth.service"; SELinux and AppArmor
 * resources ("selinux:boolean:deny_ptrace", "apparmor:profile:usr.sbin.cupsd")
 * keep their kind so the reader sees which subsystem drifted.
 */
function tamperResourceName(d: TamperDetailsData): string {
  const r = d.resource ?? "";
  if (r.startsWith("unit:")) return r.slice("unit:".length);
  if (r.startsWith("selinux:") || r.startsWith("apparmor:")) return r.replace(/^(selinux|apparmor):/, (_m, k: string) => `${k === "selinux" ? "SELinux" : "AppArmor"} `).replace(/:/g, " ");
  if (r.startsWith("updates:")) return r.replace(/^updates:/, "Software updates ").replace(/:/g, " ");
  return r;
}

function tamperDetailsSummary(d: TamperDetailsData): string {
  const subject = d.resource && !d.file ? `${tamperResourceName(d)}: ` : "";
  if (!d.processes || d.processes.length === 0) {
    return subject + (d.resource && !d.file ? (d.description || "no actor identified") : "no process identified");
  }
  const parts = d.processes.map((p) => `${p.comm} (${p.user})`);
  if (parts.length <= 2) return subject + parts.join(", ");
  return `${subject}${parts[0]}, ${parts[1]} +${parts.length - 2} more`;
}

// ─── Structured body details ──────────────────────────────────────────────────

/** Parses the stored audit details as a JSON object. Returns null for tamper events
 *  or non-JSON details strings. */
function parseBodyDetails(raw: string): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const d = JSON.parse(raw);
    if (d && typeof d === "object" && !Array.isArray(d)) {
      // Exclude tamper event payloads (they have file/processes keys).
      if ("file" in d || "processes" in d) return null;
      return d as Record<string, unknown>;
    }
  } catch { /* not JSON */ }
  return null;
}

/** Returns the resource name from a parsed body details object, if present. */
function extractResourceName(details: Record<string, unknown> | null): string | null {
  if (!details) return null;
  for (const k of ["name", "display_name", "username", "email"]) {
    if (typeof details[k] === "string" && details[k]) return details[k] as string;
  }
  return null;
}

/** Formats a camelCase/snake_case key for human display. */
function formatKey(key: string): string {
  return key
    .replace(/_/g, " ")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/^./, (c) => c.toUpperCase());
}

/** Renders a single JSON value as a string for display. */
function renderValue(val: unknown): string {
  if (val === null || val === undefined) return "—";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "string") return val || "—";
  if (typeof val === "number") return String(val);
  return JSON.stringify(val);
}

// ─── Shared small components ──────────────────────────────────────────────────

const ActionBadge: React.FC<{ action: string }> = ({ action }) => (
  <Label color={actionLabelColor(action)} isCompact>{action}</Label>
);

const FilterPill: React.FC<{ chip: FilterChip; onRemove: () => void }> = ({ chip, onRemove }) => (
  <Label
    color={chipLabelColor(chip)}
    isCompact
    onClose={onRemove}
    closeBtnAriaLabel={`Remove filter ${chip.value}`}
  >
    {chip.value}
  </Label>
);

const FilterDropdown: React.FC<{
  label: string; options: string[]; activeValues: string[]; onAdd: (v: string) => void;
}> = ({ label, options, activeValues, onAdd }) => {
  const [isOpen, setIsOpen] = useState(false);
  const toggleRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    const handler = (e: MouseEvent) => {
      if (
        toggleRef.current && !toggleRef.current.contains(e.target as Node) &&
        menuRef.current && !menuRef.current.contains(e.target as Node)
      ) setIsOpen(false);
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [isOpen]);

  const available = options.filter((o) => !activeValues.includes(o));

  return (
    <Popper
      trigger={
        <MenuToggle ref={toggleRef} onClick={() => setIsOpen((v) => !v)} isExpanded={isOpen}>
          {label}
        </MenuToggle>
      }
      popper={
        <Menu ref={menuRef} onSelect={(_ev, itemId) => { if (typeof itemId === "string") onAdd(itemId); }}>
          <MenuContent>
            <MenuList>
              {available.length === 0
                ? <MenuItem isDisabled key="none">All values active</MenuItem>
                : available.map((opt) => <MenuItem key={opt} itemId={opt}>{opt}</MenuItem>)
              }
            </MenuList>
          </MenuContent>
        </Menu>
      }
      isVisible={isOpen}
      enableFlip
    />
  );
};

// ─── Detail panel section label ───────────────────────────────────────────────

const SectionLabel: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div style={{
    fontSize: "0.6875rem", fontWeight: 700, textTransform: "uppercase",
    letterSpacing: "0.1em", color: "var(--pf-t--global--text--color--subtle)",
    marginTop: 20, marginBottom: 8,
    paddingBottom: 4, borderBottom: "1px solid var(--pf-t--global--border--color--default)",
  }}>
    {children}
  </div>
);

// ─── Detail panel content ─────────────────────────────────────────────────────

const EntryDetailPanel: React.FC<{ entry: AuditLog; onClose: () => void }> = ({ entry, onClose }) => {
  const accentBg = labelAccentToken(actionLabelColor(entry.action));
  const tamperData = entry.action === "tamper_detected" ? parseTamperDetails(entry.details) : null;
  const bodyDetails = tamperData ? null : parseBodyDetails(entry.details);
  const resourceName = extractResourceName(bodyDetails);

  const formattedTimestamp = (() => {
    try {
      const d = new Date(entry.created_at);
      return d.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" })
        + " · "
        + d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch { return entry.created_at; }
  })();

  const displayUser = entry.action === "tamper_detected"
    ? `node: ${entry.username}`
    : entry.username;

  return (
    <DrawerPanelContent style={{ borderLeft: `3px solid ${accentBg}` }}>
      <DrawerHead>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
            <ActionBadge action={entry.action} />
          </div>
          <div style={{ fontSize: "0.8125rem", color: "var(--pf-t--global--text--color--subtle)", marginTop: 4 }}>
            {formattedTimestamp}
          </div>
        </div>
        <DrawerActions>
          <DrawerCloseButton onClick={onClose} />
        </DrawerActions>
      </DrawerHead>

      <DrawerPanelBody>

        {/* ── Identity ── */}
        <SectionLabel>Identity</SectionLabel>
        <DescriptionList isCompact>
          <DescriptionListGroup>
            <DescriptionListTerm>{entry.action === "tamper_detected" ? "Node" : "User"}</DescriptionListTerm>
            <DescriptionListDescription>
              <code style={{ fontFamily: "monospace", fontSize: "0.875rem" }}>{displayUser}</code>
            </DescriptionListDescription>
          </DescriptionListGroup>
          {entry.ip_address && (
            <DescriptionListGroup>
              <DescriptionListTerm>IP Address</DescriptionListTerm>
              <DescriptionListDescription>
                <code style={{ fontFamily: "monospace", fontSize: "0.875rem" }}>{entry.ip_address}</code>
              </DescriptionListDescription>
            </DescriptionListGroup>
          )}
        </DescriptionList>

        {/* ── Event ── */}
        <SectionLabel>Event</SectionLabel>
        <DescriptionList isCompact>
          <DescriptionListGroup>
            <DescriptionListTerm>Action</DescriptionListTerm>
            <DescriptionListDescription><ActionBadge action={entry.action} /></DescriptionListDescription>
          </DescriptionListGroup>
          <DescriptionListGroup>
            <DescriptionListTerm>Resource Type</DescriptionListTerm>
            <DescriptionListDescription>{entry.resource_type || "—"}</DescriptionListDescription>
          </DescriptionListGroup>
          {resourceName && (
            <DescriptionListGroup>
              <DescriptionListTerm>Resource Name</DescriptionListTerm>
              <DescriptionListDescription>{resourceName}</DescriptionListDescription>
            </DescriptionListGroup>
          )}
          {entry.resource_id && (
            <DescriptionListGroup>
              <DescriptionListTerm>Resource ID</DescriptionListTerm>
              <DescriptionListDescription>
                <code style={{ fontFamily: "monospace", fontSize: "0.8125rem", wordBreak: "break-all" }}>
                  {entry.resource_id}
                </code>
              </DescriptionListDescription>
            </DescriptionListGroup>
          )}
        </DescriptionList>

        {/* ── Tamper: file or unit, and who touched it ── */}
        {tamperData && (
          <>
            {tamperData.file && (
              <>
                <SectionLabel>Tampered File</SectionLabel>
                <code style={{
                  display: "block", fontFamily: "monospace", fontSize: "0.8125rem",
                  wordBreak: "break-all", background: "var(--pf-t--global--background--color--secondary--default)",
                  padding: "6px 10px", borderRadius: 4,
                }}>
                  {tamperData.file}
                </code>
              </>
            )}
            {!tamperData.file && tamperData.resource && (
              <>
                <SectionLabel>{tamperData.resource.startsWith("unit:") ? "Tampered Unit" : "Tampered Resource"}</SectionLabel>
                <code style={{
                  display: "block", fontFamily: "monospace", fontSize: "0.8125rem",
                  wordBreak: "break-all", background: "var(--pf-t--global--background--color--secondary--default)",
                  padding: "6px 10px", borderRadius: 4,
                }}>
                  {tamperResourceName(tamperData)}
                </code>
              </>
            )}
            {tamperData.description && (
              <p style={{ fontSize: "0.875rem", margin: "6px 0 0" }}>{tamperData.description}</p>
            )}

            <SectionLabel>{tamperData.file ? "Processes at Detection Time" : "Attributed To"}</SectionLabel>
            {!tamperData.processes || tamperData.processes.length === 0 ? (
              <p style={{ color: "var(--pf-t--global--text--color--subtle)", fontSize: "0.875rem", margin: 0 }}>
                {tamperData.file
                  ? "No process identified — the modifying process had already exited."
                  : "No actor identified — the journal has no sudo or polkit record naming the unit (a root shell leaves none)."}
              </p>
            ) : (
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8125rem" }}>
                <thead>
                  <tr>
                    {["PID", "Process", "User"].map((h) => (
                      <th key={h} style={{
                        textAlign: "left", padding: "4px 8px",
                        borderBottom: "1px solid var(--pf-t--global--border--color--default)",
                        color: "var(--pf-t--global--text--color--subtle)", fontWeight: 600, fontSize: "0.75rem",
                      }}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {tamperData.processes.map((p) => (
                    <tr key={p.pid}>
                      <td style={{ padding: "5px 8px", fontFamily: "monospace" }}>{p.pid}</td>
                      <td style={{ padding: "5px 8px", fontFamily: "monospace" }}>{p.comm}</td>
                      <td style={{ padding: "5px 8px" }}>{p.user}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}

        {/* ── Structured body details ── */}
        {bodyDetails && Object.keys(bodyDetails).length > 0 && (
          <>
            <SectionLabel>Changed Values</SectionLabel>
            <DescriptionList isCompact>
              {Object.entries(bodyDetails).map(([k, v]) => (
                <DescriptionListGroup key={k}>
                  <DescriptionListTerm>{formatKey(k)}</DescriptionListTerm>
                  <DescriptionListDescription>
                    {v === "[REDACTED]" ? (
                      <span style={{ color: "var(--pf-t--global--text--color--subtle)", fontStyle: "italic" }}>[redacted]</span>
                    ) : typeof v === "object" && v !== null ? (
                      <pre style={{
                        margin: 0, fontSize: "0.8125rem", fontFamily: "monospace",
                        whiteSpace: "pre-wrap", wordBreak: "break-all",
                        background: "var(--pf-t--global--background--color--secondary--default)",
                        padding: "4px 8px", borderRadius: 4,
                      }}>
                        {JSON.stringify(v, null, 2)}
                      </pre>
                    ) : (
                      <span style={{ fontFamily: "monospace", fontSize: "0.875rem" }}>
                        {renderValue(v)}
                      </span>
                    )}
                  </DescriptionListDescription>
                </DescriptionListGroup>
              ))}
            </DescriptionList>
          </>
        )}

        {/* ── Fallback: plain-text details when body was not JSON ── */}
        {!tamperData && !bodyDetails && entry.details && (
          <>
            <SectionLabel>Details</SectionLabel>
            <pre style={{
              margin: 0, fontSize: "0.8125rem", fontFamily: "monospace",
              whiteSpace: "pre-wrap", wordBreak: "break-all",
              background: "var(--pf-t--global--background--color--secondary--default)",
              padding: "8px 10px", borderRadius: 4,
              maxHeight: 300, overflowY: "auto",
            }}>
              {entry.details}
            </pre>
          </>
        )}

      </DrawerPanelBody>
    </DrawerPanelContent>
  );
};

// ─── Formatting helpers ───────────────────────────────────────────────────────

const formatUser = (entry: AuditLog) =>
  entry.action === "tamper_detected" ? `node: ${entry.username}` : entry.username;

const formatTimestamp = (ts: string) => {
  try { return new Date(ts).toLocaleString(); } catch { return ts; }
};

// ─── Main page ────────────────────────────────────────────────────────────────

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(25);
  const [total, setTotal] = useState(0);
  const [filters, setFilters] = useState<FilterChip[]>([]);
  const [usernameInput, setUsernameInput] = useState("");
  const [exporting, setExporting] = useState(false);
  const [selectedEntry, setSelectedEntry] = useState<AuditLog | null>(null);
  const [sortIndex, setSortIndex] = useState<number | undefined>(undefined);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const canExport = hasPermission("audit_log:export");

  // Column index -> server sort field. Columns: Timestamp=0, User=1,
  // Action=2, Resource Type=3.
  const sortFieldByIndex: Record<number, string> = {
    0: "created_at",
    1: "username",
    2: "action",
    3: "resource_type",
  };
  const getSort = (columnIndex: number): ThProps["sort"] => ({
    sortBy: { index: sortIndex, direction: sortDir },
    onSort: (_e, index, direction) => {
      setSortIndex(index);
      setSortDir(direction);
      setPage(1);
    },
    columnIndex,
  });

  const activeActions = filters.filter((f) => f.type === "action").map((f) => f.value);
  const activeResourceTypes = filters.filter((f) => f.type === "resource_type").map((f) => f.value);
  const activeUsernames = filters.filter((f) => f.type === "username").map((f) => f.value);

  const addFilter = (type: FilterType, value: string) => {
    if (filters.some((f) => f.type === type && f.value === value)) return;
    setFilters((prev) => {
      // The server filters by a single username, so keep username single-valued:
      // a new username replaces any existing one rather than adding a dead chip.
      const base = type === "username" ? prev.filter((f) => f.type !== "username") : prev;
      return [...base, { id: nextChipId(), type, value }];
    });
    setPage(1);
  };

  const removeFilter = (id: string) => {
    setFilters((prev) => prev.filter((f) => f.id !== id));
    setPage(1);
  };

  const clearAllFilters = () => { setFilters([]); setPage(1); };

  const commitUsername = () => {
    const v = usernameInput.trim();
    if (v) { addFilter("username", v); setUsernameInput(""); }
  };

  // The filters offer what the log holds, with the common values first, so
  // that kinds of events added later (sign-ins, recovery keys, remote
  // sessions, those of extensions) can be chosen too.
  const [actionOptions, setActionOptions] = useState<string[]>(KNOWN_ACTIONS);
  const [resourceTypeOptions, setResourceTypeOptions] = useState<string[]>(KNOWN_RESOURCE_TYPES);
  useEffect(() => {
    fetchAuditLogFilterValues()
      .then((v) => {
        setActionOptions([...KNOWN_ACTIONS, ...v.actions.filter((a) => !KNOWN_ACTIONS.includes(a))]);
        setResourceTypeOptions([...KNOWN_RESOURCE_TYPES, ...v.resource_types.filter((t) => !KNOWN_RESOURCE_TYPES.includes(t))]);
      })
      .catch(() => { /* the fixed lists stay */ });
  }, []);

  // Answers can arrive out of order; only the newest request may set the
  // table, or an older page replaces the one that was asked for last.
  const requestSeq = useRef(0);
  const reload = useCallback(() => {
    const seq = ++requestSeq.current;
    setLoading(true);
    setError(null);
    const params: AuditLogListParams = { page, per_page: perPage };
    if (activeActions.length > 0) params.action = activeActions;
    if (activeResourceTypes.length > 0) params.resource_type = activeResourceTypes;
    if (activeUsernames.length > 0) params.username = activeUsernames[0];
    if (sortIndex !== undefined) {
      params.sort_field = sortFieldByIndex[sortIndex];
      params.sort_order = sortDir;
    }
    fetchAuditLogs(params)
      .then((resp) => { if (seq === requestSeq.current) { setLogs(resp.items || []); setTotal(resp.total); } })
      .catch((e) => { if (seq === requestSeq.current) setError(e.message); })
      .finally(() => { if (seq === requestSeq.current) setLoading(false); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, perPage, filters, sortIndex, sortDir]);

  useEffect(() => { reload(); }, [reload]);

  const handleExport = async (format: "csv" | "json") => {
    setExporting(true);
    setError(null);
    try {
      const params: AuditLogListParams = {};
      if (activeActions.length > 0) params.action = activeActions;
      if (activeResourceTypes.length > 0) params.resource_type = activeResourceTypes;
      if (activeUsernames.length > 0) params.username = activeUsernames[0];
      if (sortIndex !== undefined) {
        params.sort_field = sortFieldByIndex[sortIndex];
        params.sort_order = sortDir;
      }
      await exportAuditLogs(format, params);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Export failed");
    } finally {
      setExporting(false);
    }
  };

  const panelContent = selectedEntry ? (
    <EntryDetailPanel entry={selectedEntry} onClose={() => setSelectedEntry(null)} />
  ) : <DrawerPanelContent />;

  return (
    <PageSection padding={{ default: "noPadding" }}>
      <Drawer isExpanded={selectedEntry !== null} position="right">
        <DrawerContent panelContent={panelContent}>
          <DrawerContentBody>
            <div style={{ padding: "1rem 1.5rem" }}>

              <LiveAlert message={error} isInline style={{ marginBottom: 16 }} />

              {/* ── Toolbar ── */}
              <Toolbar clearAllFilters={filters.length > 0 ? clearAllFilters : undefined}>
                <ToolbarContent>
                  <ToolbarItem>
                    <FilterDropdown label="Action" options={actionOptions} activeValues={activeActions} onAdd={(v) => addFilter("action", v)} />
                  </ToolbarItem>
                  <ToolbarItem>
                    <FilterDropdown label="Resource Type" options={resourceTypeOptions} activeValues={activeResourceTypes} onAdd={(v) => addFilter("resource_type", v)} />
                  </ToolbarItem>
                  <ToolbarItem>
                    <Flex spaceItems={{ default: "spaceItemsSm" }}>
                      <FlexItem>
                        <TextInput type="text" aria-label="Filter by username" placeholder="Username…" value={usernameInput}
                          onChange={(_ev, v) => setUsernameInput(v)}
                          onKeyUp={(e) => { if (e.key === "Enter") commitUsername(); }}
                          style={{ width: 160 }}
                        />
                      </FlexItem>
                      <FlexItem>
                        <Button variant="control" onClick={commitUsername}>Add</Button>
                      </FlexItem>
                    </Flex>
                  </ToolbarItem>
                  <ToolbarItem>
                    <Button variant="plain" aria-label="Refresh" onClick={reload} isDisabled={loading}>
                      <SyncIcon />
                    </Button>
                  </ToolbarItem>
                  {canExport && (
                    <ToolbarGroup align={{ default: "alignEnd" }}>
                      <ToolbarItem>
                        <Button variant="secondary" icon={<DownloadIcon />} onClick={() => handleExport("csv")} isDisabled={exporting} isLoading={exporting}>
                          Export CSV
                        </Button>
                      </ToolbarItem>
                      <ToolbarItem>
                        <Button variant="secondary" icon={<DownloadIcon />} onClick={() => handleExport("json")} isDisabled={exporting} isLoading={exporting}>
                          Export JSON
                        </Button>
                      </ToolbarItem>
                    </ToolbarGroup>
                  )}
                </ToolbarContent>

                {filters.length > 0 && (
                  <ToolbarContent>
                    <ToolbarItem>
                      <Flex spaceItems={{ default: "spaceItemsSm" }} flexWrap={{ default: "wrap" }}>
                        {filters.map((chip) => (
                          <FlexItem key={chip.id}>
                            <FilterPill chip={chip} onRemove={() => removeFilter(chip.id)} />
                          </FlexItem>
                        ))}
                        <FlexItem>
                          <Button variant="link" isInline onClick={clearAllFilters} style={{ fontSize: "0.8rem" }}>
                            Clear all
                          </Button>
                        </FlexItem>
                      </Flex>
                    </ToolbarItem>
                  </ToolbarContent>
                )}
              </Toolbar>

              {/* ── Table ── */}
              {/* Spinner only on the very first load; refreshes/filters/page
                  changes keep the table mounted so the user doesn't lose context. */}
              {loading && logs.length === 0 ? (
                <Spinner size="lg" aria-label="Loading" style={{ marginTop: 32 }} />
              ) : (
                <>
                  <Table aria-label="Audit logs table" variant="compact">
                    <Thead>
                      <Tr>
                        <Th sort={getSort(0)}>Timestamp</Th>
                        <Th sort={getSort(1)}>User</Th>
                        <Th sort={getSort(2)}>Action</Th>
                        <Th sort={getSort(3)}>Resource Type</Th>
                        <Th>Resource ID</Th>
                        <Th>Details</Th>
                        <Th>IP Address</Th>
                      </Tr>
                    </Thead>
                    <Tbody>
                      {logs.map((entry) => {
                        const isSelected = selectedEntry?.id === entry.id;
                        const tamperData = entry.action === "tamper_detected"
                          ? parseTamperDetails(entry.details) : null;
                        const bodyDetails = tamperData ? null : parseBodyDetails(entry.details);
                        const resourceName = extractResourceName(bodyDetails);
                        const detailsSummary = tamperData
                          ? tamperDetailsSummary(tamperData)
                          : resourceName
                          ? resourceName
                          : bodyDetails
                          ? `${Object.keys(bodyDetails).length} field(s) changed`
                          : entry.details;

                        return (
                          <Tr
                            key={entry.id}
                            isClickable
                            onRowClick={() => setSelectedEntry(isSelected ? null : entry)}
                            isRowSelected={isSelected}
                          >
                            <Td style={{ whiteSpace: "nowrap" }}>{formatTimestamp(entry.created_at)}</Td>
                            <Td>
                              <span style={{ display: "inline-block", maxWidth: 160, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "middle" }} title={formatUser(entry)}>
                                {formatUser(entry) || "—"}
                              </span>
                            </Td>
                            <Td><ActionBadge action={entry.action} /></Td>
                            <Td>
                              <span style={{ display: "inline-block", maxWidth: 120, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={entry.resource_type}>
                                {entry.resource_type || "—"}
                              </span>
                            </Td>
                            <Td>
                              <span style={{ display: "inline-block", maxWidth: 160, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontFamily: "monospace", fontSize: "0.8125rem" }} title={entry.resource_id}>
                                {entry.resource_id || "—"}
                              </span>
                            </Td>
                            <Td>
                              <span style={{ display: "inline-block", maxWidth: 240, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "var(--pf-t--global--text--color--subtle)", fontSize: "0.875rem" }} title={detailsSummary}>
                                {detailsSummary || "—"}
                              </span>
                            </Td>
                            <Td>
                              <span style={{ fontFamily: "monospace", fontSize: "0.8125rem" }}>
                                {entry.ip_address || "—"}
                              </span>
                            </Td>
                          </Tr>
                        );
                      })}
                      {logs.length === 0 && (
                        <Tr><Td colSpan={7}>No audit log entries found.</Td></Tr>
                      )}
                    </Tbody>
                  </Table>

                  <Pagination
                    itemCount={total}
                    page={page}
                    perPage={perPage}
                    onSetPage={(_ev, p) => setPage(p)}
                    onPerPageSelect={(_ev, pp) => { setPerPage(pp); setPage(1); }}
                    variant="bottom"
                  />
                </>
              )}

            </div>
          </DrawerContentBody>
        </DrawerContent>
      </Drawer>
    </PageSection>
  );
};
