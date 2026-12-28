// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { useNavigate } from "react-router";
import {
  PageSection,
  Title,
  Spinner,
  Flex,
  FlexItem,
  Button,
  Label,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
  SearchInput,
  Pagination,
  MenuToggle,
  MenuToggleElement,
  Select,
  SelectOption,
  SelectList,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td, ExpandableRowContent, ThProps } from "@patternfly/react-table";
import SyncAltIcon from "@patternfly/react-icons/dist/esm/icons/sync-alt-icon";
import FileAltIcon from "@patternfly/react-icons/dist/esm/icons/file-alt-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { BorEmptyState } from "../../components/BorEmptyState";
import { hasPermission, hasFeature, FEATURE_COMPLIANCE_REPORTS } from "../../apiClient/permissions";
import {
  fetchCompliancePaged,
  fetchDConfSchemas,
  ComplianceResult,
  ComplianceStatus,
  ComplianceItem,
  DConfSchema,
} from "../../apiClient/dconfApi";

/* ── helpers ── */

const STATUS_LABELS: Record<ComplianceStatus, string> = {
  unknown:        "Unknown",
  compliant:      "Compliant",
  non_compliant:  "Non-Compliant",
  inapplicable:   "Inapplicable",
  error:          "Error",
};

/** Human labels for the disk-encryption item schema ids (luks:/platform:). */
const LUKS_ITEM_LABELS: Record<string, string> = {
  "luks:encryption":     "Encryption",
  "luks:cipher":         "Cipher",
  "luks:recovery":       "Recovery key",
  "luks:tpm2":           "TPM2 protector",
  "luks:tang":           "Tang protector",
  "luks:initramfs":      "Initramfs",
  "luks:bootstrap":      "Bootstrap slot",
  "luks:passphrase":     "User passphrases",
  "luks:adoption":       "Adoption",
  "platform:tpm2":       "TPM 2.0",
  "platform:secureboot": "Secure Boot",
};

/** Labels for Services & timers compliance items by schema id. */
const SYSTEMD_ITEM_LABELS: Record<string, string> = {
  "systemd:unit": "Unit",
  "systemd:task": "Scheduled task",
  "systemd:preset": "Preset file",
  "portals:rule": "Application permission",
  "portals:lockdown": "Lockdown",
  "portals:portal": "Portal switched off",
  "portals:pin": "Pinned portal",
  "portals:override": "Sandbox override",
  "portals:user-override": "Personal override",
  "portals:policy": "Policy",
  "selinux:active": "SELinux",
  "selinux:mode": "SELinux mode",
  "selinux:boolean": "Boolean",
  "selinux:permissive": "Permissive domain",
  "selinux:module": "Module",
  "selinux:custom": "Custom module",
  "selinux:fcontext": "File context",
  "selinux:login": "Login mapping",
  "apparmor:enabled": "AppArmor",
  "apparmor:service": "Service",
  "apparmor:userns": "User namespace restriction",
  "apparmor:unconfined": "Unconfined restriction",
  "apparmor:profile": "Profile",
  "apparmor:custom": "Custom profile",
  "apparmor:local": "Local override",
  "apparmor:homedirs": "Home directories",
  "updates:engine": "Update engine",
  "updates:mode": "Update mode",
  "updates:schedule": "Update schedule",
  "updates:reboot": "Reboot rule",
  "updates:hold": "Hold",
  "updates:last-run": "Last update run",
  "updates:security-age": "Security update age",
  "updates:reboot-age": "Reboot age",
  "updates:check-age": "Metadata age",
  "updates:firmware": "Firmware",
  "updates:offline": "Offline install",
};

const STATUS_COLORS: Record<ComplianceStatus, "green" | "red" | "grey" | "yellow" | "orange"> = {
  unknown:        "grey",
  compliant:      "green",
  non_compliant:  "red",
  inapplicable:   "grey",
  error:          "yellow",
};

const ALL_STATUSES: ComplianceStatus[] = ["unknown", "compliant", "non_compliant", "inapplicable", "error"];

// Maps the sortable table column index to the server-side sort field.
// Column indices (0 = expand toggle): Node=1, Policy=2, Status=3, Reported=5.
const SORT_FIELD_BY_INDEX: Record<number, string> = { 1: "node", 2: "policy", 3: "status", 5: "reported" };

function formatDate(raw: string): string {
  if (!raw) return "—";
  try {
    return new Date(raw).toLocaleString();
  } catch {
    return raw;
  }
}

/** Build a lookup: "${schema_id}/${key}" → summary string. */
function buildSummaryIndex(schemas: DConfSchema[]): Map<string, string> {
  const idx = new Map<string, string>();
  for (const schema of schemas) {
    for (const key of schema.keys ?? []) {
      if (key.summary) {
        idx.set(`${schema.schema_id}/${key.name}`, key.summary);
      }
    }
  }
  return idx;
}

/* ── per-item breakdown sub-table ── */

export interface ItemsTableProps {
  items: ComplianceItem[];
  summaryIndex: Map<string, string>;
}

/** Per-item breakdown of one compliance result; also used by the report pages. */
export const ItemsTable: React.FC<ItemsTableProps> = ({ items, summaryIndex }) => (
  <Table aria-label="Per-key compliance breakdown" variant="compact" borders={false}
    style={{ marginLeft: "2rem", marginTop: "0.5rem", marginBottom: "0.5rem" }}
  >
    <Thead>
      <Tr>
        <Th>Key</Th>
        <Th>Status</Th>
        <Th>Details</Th>
      </Tr>
    </Thead>
    <Tbody>
      {items.map((item, i) => {
        const isPolkit = item.schema_id?.startsWith("polkit:");
        const flatpakKind = item.schema_id === "flatpak:app"
          ? "Flatpak app"
          : item.schema_id === "flatpak:remote"
            ? "Flatpak remote"
            : null;
        // Disk encryption items: "luks:recovery" / "3f2a…" -> "Recovery key · 3f2a…".
        const luksKind = LUKS_ITEM_LABELS[item.schema_id ?? ""] ?? null;
        // Systemd items: "systemd:unit" / "bluetooth.service" -> "Unit · bluetooth.service",
        // "systemd:task" / "nightly-cleanup" -> "Scheduled task · nightly-cleanup".
        const systemdKind = SYSTEMD_ITEM_LABELS[item.schema_id ?? ""] ?? null;
        const shortKey = /^[0-9a-f]{8}-/.test(item.key ?? "") ? `${item.key.slice(0, 8)}…` : item.key;
        const label = isPolkit
          ? (item.schema_id.slice("polkit:".length) || item.key)
          : flatpakKind
            ? `${flatpakKind} · ${item.key}`
            : luksKind
              ? `${luksKind} · ${shortKey}`
              : systemdKind
                ? `${systemdKind} · ${item.key}`
                : (summaryIndex.get(`${item.schema_id}/${item.key}`) ?? item.key);
        const subtitle = isPolkit
          ? item.key
          : flatpakKind || luksKind || systemdKind
            ? item.schema_id
            : summaryIndex.has(`${item.schema_id}/${item.key}`)
              ? `${item.schema_id} / ${item.key}`
              : item.schema_id;
        return (
          <Tr key={i}>
            <Td dataLabel="Key">
              <span>{label}</span>
              <br />
              <small style={{ color: "var(--pf-t--global--text--color--subtle)", fontFamily: "monospace" }}>
                {subtitle}
              </small>
            </Td>
            <Td dataLabel="Status">
              <Label color={STATUS_COLORS[item.status] ?? "grey"} isCompact>
                {STATUS_LABELS[item.status] ?? item.status}
              </Label>
            </Td>
            <Td dataLabel="Details">
              {item.message ?? "—"}
              {item.controls?.length ? (
                <div style={{ marginTop: "0.25rem", display: "flex", gap: "0.25rem", flexWrap: "wrap" }}>
                  {item.controls.map((c) => (
                    <Label key={`${c.framework}-${c.id}`} isCompact variant="outline" title={c.title ? `${c.framework}: ${c.title}` : c.framework}>
                      {c.short}
                    </Label>
                  ))}
                </div>
              ) : null}
            </Td>
          </Tr>
        );
      })}
    </Tbody>
  </Table>
);

/* ── component ── */

export const CompliancePage: React.FC = () => {
  const reportsEnabled = hasFeature(FEATURE_COMPLIANCE_REPORTS);
  const navigate = useNavigate();
  const [results, setResults] = useState<ComplianceResult[]>([]);
  const [schemas, setSchemas] = useState<DConfSchema[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedRows, setExpandedRows] = useState<Set<string>>(new Set());

  // Filters
  const [searchText, setSearchText] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("All");
  const [statusOpen, setStatusOpen] = useState(false);
  const [sortIndex, setSortIndex] = useState<number | undefined>(undefined);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  // Server-side pagination
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [total, setTotal] = useState(0);
  // Overall per-status distribution (server-computed over the search-filtered set).
  const [counts, setCounts] = useState<Record<string, number>>({});

  const loadedOnce = useRef(false);
  const load = useCallback(async (silent = false) => {
    try {
      // Only the first load replaces the page by a spinner. A later one
      // (typing in the search, a filter, another page) keeps the table and
      // the search field mounted, or the field loses the focus at every
      // keystroke.
      if (!silent && !loadedOnce.current) setLoading(true);
      else setRefreshing(true);
      setError(null);
      const [resp, schemaData] = await Promise.all([
        fetchCompliancePaged({
          page,
          per_page: perPage,
          search: searchText || undefined,
          status: statusFilter !== "All" ? statusFilter : undefined,
          sort_field: sortIndex !== undefined ? SORT_FIELD_BY_INDEX[sortIndex] : undefined,
          sort_order: sortDir,
        }),
        fetchDConfSchemas().catch(() => [] as DConfSchema[]),
      ]);
      loadedOnce.current = true;
      setResults(resp.items);
      setTotal(resp.total);
      setCounts(resp.status_counts ?? {});
      setSchemas(schemaData);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load compliance results");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [page, perPage, searchText, statusFilter, sortIndex, sortDir]);

  useEffect(() => { load(); }, [load]);

  // Reset to the first page whenever the filters/search/sort change.
  useEffect(() => {
    setPage(1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchText, statusFilter, sortIndex, sortDir]);

  const summaryIndex = useMemo(() => buildSummaryIndex(schemas), [schemas]);

  const getSort = (columnIndex: number): ThProps["sort"] => ({
    sortBy: { index: sortIndex, direction: sortDir },
    onSort: (_e, index, direction) => {
      setSortIndex(index);
      setSortDir(direction);
    },
    columnIndex,
  });

  const rowKey = (r: ComplianceResult) => `${r.node_id}-${r.policy_id}`;

  const toggleRow = (key: string) => {
    setExpandedRows(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  if (loading) {
    return (
      <PageSection>
        <Flex justifyContent={{ default: "justifyContentCenter" }}>
          <FlexItem>
            <Spinner size="xl" aria-label="Loading compliance results" />
          </FlexItem>
        </Flex>
      </PageSection>
    );
  }

  return (
    <PageSection>
      <Flex justifyContent={{ default: "justifyContentSpaceBetween" }} alignItems={{ default: "alignItemsCenter" }} style={{ marginBottom: "1rem" }}>
        <FlexItem>
          <Title headingLevel="h1" size="xl">Compliance</Title>
        </FlexItem>
        <FlexItem>
          <Flex spaceItems={{ default: "spaceItemsSm" }} alignItems={{ default: "alignItemsCenter" }}>
            {reportsEnabled && hasPermission("report:create") && (
              <FlexItem>
                <Button variant="primary" icon={<FileAltIcon />} onClick={() => navigate("/reports?new=1")}>
                  Generate report
                </Button>
              </FlexItem>
            )}
            {reportsEnabled && hasPermission("report:view") && (
              <FlexItem>
                <Button variant="link" onClick={() => navigate("/reports")}>
                  Reports
                </Button>
              </FlexItem>
            )}
            <FlexItem>
              <Button
                variant="plain"
                onClick={() => load(true)}
                isLoading={refreshing}
                isDisabled={refreshing}
                aria-label="Refresh compliance results"
              >
                <SyncAltIcon />
              </Button>
            </FlexItem>
          </Flex>
        </FlexItem>
      </Flex>

      <LiveAlert message={error} variant="danger" style={{ marginBottom: "1rem" }} />

      {/* Summary chips — click to filter by that status (toggle back to All). */}
      <Flex spaceItems={{ default: "spaceItemsSm" }} style={{ marginBottom: "1.25rem" }}>
        {ALL_STATUSES.map(s => (
          counts[s] !== undefined
            ? (
              <FlexItem key={s}>
                <Button
                  variant="plain"
                  style={{ padding: 0 }}
                  aria-pressed={statusFilter === s}
                  aria-label={`Filter by ${STATUS_LABELS[s]} (${counts[s]})`}
                  onClick={() => setStatusFilter(statusFilter === s ? "All" : s)}
                >
                  <Label
                    color={STATUS_COLORS[s]}
                    isCompact
                    variant={statusFilter === s ? "filled" : "outline"}
                  >
                    {STATUS_LABELS[s]}: {counts[s]}
                  </Label>
                </Button>
              </FlexItem>
            ) : null
        ))}
      </Flex>

      {/* Toolbar */}
      <Toolbar clearAllFilters={() => { setSearchText(""); setStatusFilter("All"); }}>
        <ToolbarContent>
          <ToolbarItem>
            <SearchInput
              placeholder="Search node or policy…"
              value={searchText}
              onChange={(_ev, val) => setSearchText(val)}
              onClear={() => setSearchText("")}
              aria-label="Search compliance results"
            />
          </ToolbarItem>
          <ToolbarItem>
            <Select
              id="compliance-status-filter"
              isOpen={statusOpen}
              onOpenChange={setStatusOpen}
              selected={statusFilter}
              onSelect={(_ev, val) => { setStatusFilter(val as string); setStatusOpen(false); }}
              toggle={(ref: React.Ref<MenuToggleElement>) => (
                <MenuToggle
                  ref={ref}
                  onClick={() => setStatusOpen(v => !v)}
                  isExpanded={statusOpen}
                  aria-label="Filter by compliance status"
                >
                  Status: {statusFilter}
                </MenuToggle>
              )}
            >
              <SelectList>
                <SelectOption value="All">All</SelectOption>
                {ALL_STATUSES.map(s => (
                  <SelectOption key={s} value={s}>{STATUS_LABELS[s]}</SelectOption>
                ))}
              </SelectList>
            </Select>
          </ToolbarItem>
        </ToolbarContent>
      </Toolbar>

      {results.length === 0 ? (
        <BorEmptyState
          isEmptyData={total === 0 && searchText === "" && statusFilter === "All"}
          itemsLabel="compliance results"
          emptyTitle="No compliance data yet"
          emptyBody="Agents will report status here when they apply policies."
          onClearFilters={() => { setSearchText(""); setStatusFilter("All"); }}
        />
      ) : (
        <Table aria-label="Compliance results" variant="compact">
          <Thead>
            <Tr>
              {/* expand-toggle column — always present so column counts stay consistent */}
              <Th screenReaderText="Row expand" />
              <Th sort={getSort(1)}>Node</Th>
              <Th sort={getSort(2)}>Policy</Th>
              <Th sort={getSort(3)}>Status</Th>
              <Th>Message</Th>
              <Th sort={getSort(5)}>Reported</Th>
            </Tr>
          </Thead>
          {results.map((r, idx) => {
            const key = rowKey(r);
            const isExpanded = expandedRows.has(key);
            const hasItems = (r.items?.length ?? 0) > 0;

            return (
              <Tbody key={`${key}-${idx}`} isExpanded={hasItems ? isExpanded : undefined}>
                <Tr>
                  {hasItems ? (
                    <Td
                      expand={{
                        rowIndex: idx,
                        isExpanded,
                        onToggle: () => toggleRow(key),
                        expandId: `expand-toggle-${key}`,
                      }}
                    />
                  ) : (
                    /* Keep a placeholder cell so the column count stays at 6 for rows
                       that have no expandable content (non-dconf or pre-items data). */
                    <Td className="pf-v6-c-table__toggle" />
                  )}
                  <Td dataLabel="Node">{r.node_name}</Td>
                  <Td dataLabel="Policy">{r.policy_name}</Td>
                  <Td dataLabel="Status">
                    <Label color={STATUS_COLORS[r.status]} isCompact>
                      {STATUS_LABELS[r.status] ?? r.status}
                    </Label>
                  </Td>
                  <Td dataLabel="Message">{r.message ?? "—"}</Td>
                  <Td dataLabel="Reported">{formatDate(r.reported_at)}</Td>
                </Tr>
                {hasItems && (
                  <Tr isExpanded={isExpanded}>
                    <Td colSpan={6} noPadding>
                      <ExpandableRowContent>
                        <ItemsTable items={r.items!} summaryIndex={summaryIndex} />
                      </ExpandableRowContent>
                    </Td>
                  </Tr>
                )}
              </Tbody>
            );
          })}
        </Table>
      )}

      {total > 0 && (
        <Pagination
          itemCount={total}
          page={page}
          perPage={perPage}
          onSetPage={(_ev, p) => setPage(p)}
          onPerPageSelect={(_ev, pp) => {
            setPerPage(pp);
            setPage(1);
          }}
          variant="bottom"
          aria-label="Compliance pagination"
        />
      )}
    </PageSection>
  );
};
