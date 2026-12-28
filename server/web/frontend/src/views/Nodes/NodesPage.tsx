// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState, useEffect, useMemo, useCallback, useRef } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { useToast } from "../../components/ToastHost";
import { BorToolbar } from "../../components/BorToolbar";
import { SearchableSelect } from "../../components/SearchableSelect";
import { useDeployAgent } from "../../components/DeployAgentModal";
import {
  PageSection,
  Title,
  Alert,
  Spinner,
  Flex,
  FlexItem,
  ToolbarItem,
  ToolbarFilter,
  Pagination,
  MenuToggle,
  MenuToggleElement,
  Select,
  SelectOption,
  SelectList,
  Label,
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Tooltip,
  DrawerPanelContent,
  DrawerHead,
  DrawerActions,
  DrawerCloseButton,
  DrawerPanelBody,
  Drawer,
  DrawerContent,
  DrawerContentBody,
  DescriptionList,
  DescriptionListGroup,
  DescriptionListTerm,
  DescriptionListDescription,
  EmptyState,
  EmptyStateBody,
  EmptyStateFooter,
  EmptyStateActions,
  Modal,
  ModalHeader,
  ModalBody,
  ModalVariant,
  TextInput,
  Form,
  FormGroup,
  ActionGroup,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td, ThProps } from "@patternfly/react-table";
import CubesIcon from "@patternfly/react-icons/dist/esm/icons/cubes-icon";

import {
  fetchNodesPaged,
  fetchNodeFilterOptions,
  deleteNode,
  Node,
  NodeStatus,
  NodeFilterOptions,
} from "../../apiClient/nodesApi";
import { fetchNodeGroups, NodeGroup } from "../../apiClient/nodeGroupsApi";
import { ChangeGroupsModal } from "./ChangeGroupsModal";
import { NodeStatusLabel, lastSeenDisplay, macDisplay, osDisplay, timeAgo } from "./nodeDisplay";
import { decommissionPrompt, visibleSelection } from "./nodeSelection";
import { macLsmLabel } from "../../apiClient/macApi";
import { NODE_REMOTE_SHELL_FILTERS, NODE_UPDATES_FILTERS } from "../../apiClient/nodesApi";
import { downloadUpdatesExport } from "../../apiClient/updatesApi";
import { fetchMyRemoteShellRequests, requestUsable } from "../../apiClient/remoteShellApi";
import { hasPermission } from "../../apiClient/permissions";

/* ── Helpers ── */

const STATUS_OPTIONS: NodeStatus[] = ["online", "offline", "unknown"];
const MAX_NOTES_DISPLAY_LENGTH = 30;

/** The Updates column: security count, reboot flag, engine state; "" when not reported. */
const updatesCell = (node: Node): React.ReactNode => {
  const u = node.updates;
  if (!u) return "";
  const parts: React.ReactNode[] = [];
  if (u.engine === "none" || !u.engine_installed) {
    parts.push(<Label key="engine" isCompact color="grey">no engine</Label>);
  }
  if (u.pending_security > 0) {
    parts.push(<Label key="sec" isCompact color="red">{u.pending_security} security</Label>);
  } else if (u.pending_total > 0) {
    parts.push(<Label key="pending" isCompact color="blue">{u.pending_total} pending</Label>);
  } else if (u.engine !== "none" && u.engine_installed) {
    parts.push(<Label key="ok" isCompact color="green">up to date</Label>);
  }
  if (u.reboot_required) {
    parts.push(<Label key="reboot" isCompact color="orange">reboot pending</Label>);
  }
  return <span style={{ display: "inline-flex", gap: "0.25rem", flexWrap: "wrap" }}>{parts}</span>;
};

const remoteShellFilterLabel = (v: string): string => NODE_REMOTE_SHELL_FILTERS.find((f) => f.value === v)?.label ?? v;
const updatesFilterLabel = (v: string): string => NODE_UPDATES_FILTERS.find((f) => f.value === v)?.label ?? v;

type SortField = "last_seen" | "name";

/* ── Component ── */

export const NodesPage: React.FC = () => {
  const { addToast } = useToast();
  const deployAgent = useDeployAgent();
  const navigate = useNavigate();
  const [nodes, setNodes] = useState<Node[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters and the search can be seeded from the URL (?status=, ?search=)
  // for drill-down from other pages.
  const [searchParams] = useSearchParams();

  // Search
  const [searchValue, setSearchValue] = useState(() => searchParams.get("search") ?? "");
  const [appliedSearch, setAppliedSearch] = useState(() => searchParams.get("search") ?? "");

  const [statusFilter, setStatusFilter] = useState<string>(() => {
    const s = searchParams.get("status");
    return s && (STATUS_OPTIONS as string[]).includes(s) ? s : "All";
  });
  const [statusOpen, setStatusOpen] = useState(false);
  // Group filter: "All", "none" (unassigned), or a group id. Seeded from ?group=.
  const [groupFilter, setGroupFilter] = useState<string>(() => searchParams.get("group") ?? "All");
  const [osFilter, setOsFilter] = useState<string>("All");
  const [desktopFilter, setDesktopFilter] = useState<string>("All");
  const [lsmFilter, setLsmFilter] = useState<string>("All");
  // Updates filter, seeded from ?updates= for the dashboard cards.
  const [updatesFilter, setUpdatesFilter] = useState<string>(() => {
    const u = searchParams.get("updates");
    return u && NODE_UPDATES_FILTERS.some((f) => f.value === u) ? u : "All";
  });
  const [agentVersionFilter, setAgentVersionFilter] = useState<string>("All");
  const [remoteShellFilter, setRemoteShellFilter] = useState<string>(() => {
    const v = searchParams.get("remote_shell");
    return v && NODE_REMOTE_SHELL_FILTERS.some((f) => f.value === v) ? v : "All";
  });

  // Sort
  const [sortField, setSortField] = useState<SortField>("last_seen");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("desc");

  // Server-side pagination
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [total, setTotal] = useState(0);
  const [filterOptions, setFilterOptions] = useState<NodeFilterOptions>({
    os: [],
    desktops: [],
    agent_versions: [],
    lsms: [],
  });

  // Summary panel
  const [selectedNode, setSelectedNode] = useState<Node | null>(null);
  const [drawerExpanded, setDrawerExpanded] = useState(false);

  // Selection (for bulk actions)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  // Keep the details panel in step with the list after a reload (for
  // example a changed group membership).
  useEffect(() => {
    setSelectedNode((prev) => (prev ? nodes.find((n) => n.id === prev.id) ?? prev : prev));
  }, [nodes]);

  // Nodes whose user allowed the operator's remote shell request.
  const [accessApproved, setAccessApproved] = useState<Set<string>>(new Set());
  useEffect(() => {
    if (!hasPermission("remote_shell:connect")) return;
    fetchMyRemoteShellRequests()
      .then((r) => setAccessApproved(new Set((r.requests ?? []).filter(requestUsable).map((q) => q.node_id ?? ""))))
      .catch(() => undefined); // the label is a convenience
  }, []);

  // Bulk actions dropdown
  const [bulkOpen, setBulkOpen] = useState(false);

  // Action error banner
  const [actionError, setActionError] = useState<string | null>(null);

  // "Change groups" dialog: the nodes it edits (null = closed), and the
  // node groups, which also label the Group filter.
  const [groupModalTargetIds, setGroupModalTargetIds] = useState<string[] | null>(null);
  const [nodeGroups, setNodeGroups] = useState<NodeGroup[]>([]);

  // "Decommission" modal state
  const [decommModalOpen, setDecommModalOpen] = useState(false);
  const [decommTargetIds, setDecommTargetIds] = useState<string[]>([]);
  const [decommConfirmText, setDecommConfirmText] = useState("");
  const [decommLoading, setDecommLoading] = useState(false);
  const [decommError, setDecommError] = useState<string | null>(null);

  /* ── Build the current query from filters/sort/page ── */
  const nodeQuery = useCallback(
    () => ({
      search: appliedSearch || undefined,
      status: statusFilter !== "All" ? statusFilter : undefined,
      os: osFilter !== "All" ? osFilter : undefined,
      desktop: desktopFilter !== "All" ? desktopFilter : undefined,
      lsm: lsmFilter !== "All" ? lsmFilter : undefined,
      updates: updatesFilter !== "All" ? updatesFilter : undefined,
      remote_shell: remoteShellFilter !== "All" ? remoteShellFilter : undefined,
      agent_version: agentVersionFilter !== "All" ? agentVersionFilter : undefined,
      group: groupFilter !== "All" ? groupFilter : undefined,
      sort_field: sortField,
      sort_order: sortDirection,
    }),
    [appliedSearch, statusFilter, osFilter, desktopFilter, lsmFilter, updatesFilter, remoteShellFilter, agentVersionFilter, groupFilter, sortField, sortDirection],
  );

  /* ── Load a page of data (all filtering/sorting is server-side) ── */
  // Answers can arrive out of order; only the newest request may set the
  // table, or the answer to an older filter replaces the one asked last.
  const loadSeq = useRef(0);
  const loadNodes = useCallback(
    async (showSpinner = true) => {
      const seq = ++loadSeq.current;
      try {
        if (showSpinner) setLoading(true);
        setError(null);
        const result = await fetchNodesPaged({ page, per_page: perPage, ...nodeQuery() });
        if (seq !== loadSeq.current) return;
        setNodes(result.items);
        setTotal(result.total);
      } catch (err) {
        if (seq !== loadSeq.current) return;
        setError(err instanceof Error ? err.message : "Failed to load nodes");
      } finally {
        if (seq === loadSeq.current) setLoading(false);
      }
    },
    [page, perPage, nodeQuery],
  );

  useEffect(() => {
    loadNodes();
  }, [loadNodes]);

  // The selection follows what is shown: a bulk action must not reach rows
  // that another page or filter has taken out of view.
  useEffect(() => {
    setSelectedIds((prev) => visibleSelection(prev, nodes));
  }, [nodes]);

  // Reset to the first page whenever the filters/search/sort change, so the
  // user never lands on an out-of-range page.
  useEffect(() => {
    setPage(1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appliedSearch, statusFilter, osFilter, desktopFilter, lsmFilter, updatesFilter, remoteShellFilter, agentVersionFilter, groupFilter, sortField, sortDirection]);

  /* ── Filter dropdown options (distinct values, fetched once) ── */
  useEffect(() => {
    fetchNodeFilterOptions().then(setFilterOptions).catch(() => {});
  }, []);

  const osOptions = useMemo(() => ["All", ...filterOptions.os], [filterOptions.os]);
  const desktopOptions = useMemo(() => ["All", ...filterOptions.desktops], [filterOptions.desktops]);
  const lsmOptions = useMemo(() => ["All", ...(filterOptions.lsms ?? [])], [filterOptions.lsms]);
  const agentVersionOptions = useMemo(
    () => ["All", ...filterOptions.agent_versions],
    [filterOptions.agent_versions],
  );

  /* ── Sort handler ── */
  // Column indices must match the real header order, where index 0 is the
  // row-select cell: Node = 1, Last Seen = 5. sortBy.index is the *active*
  // column so only that header shows a sort arrow.
  const columnIndexFor = (field: SortField): number => (field === "name" ? 1 : 5);
  const getSortParams = (field: SortField): ThProps["sort"] => ({
    sortBy: {
      index: columnIndexFor(sortField),
      direction: sortDirection,
      defaultDirection: "asc",
    },
    onSort: (_ev, _idx, dir) => {
      setSortField(field);
      setSortDirection(dir);
    },
    columnIndex: columnIndexFor(field),
  });

  /* ── Selection ── */
  const isAllSelected = nodes.length > 0 && selectedIds.size === nodes.length;
  const toggleSelectAll = () => {
    if (isAllSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(nodes.map((n) => n.id)));
    }
  };
  const toggleSelectNode = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) { next.delete(id); } else { next.add(id); }
      return next;
    });
  };

  /* ── Export CSV ── */
  // Quote every field, double embedded quotes (RFC 4180), and neutralise
  // spreadsheet formula injection by prefixing a value that starts with
  // = + - @ (or a tab/CR) with a single quote.
  const csvCell = (value: string): string => {
    let v = value ?? "";
    if (/^[=+\-@\t\r]/.test(v)) v = `'${v}`;
    return `"${v.replace(/"/g, '""')}"`;
  };

  const exportCSV = async () => {
    // Export all rows matching the current filters (or just the selected ones),
    // not only the visible page — fetch every matching page first.
    let rows: Node[];
    if (selectedIds.size > 0) {
      rows = nodes.filter((n) => selectedIds.has(n.id));
    } else {
      const all: Node[] = [];
      const query = nodeQuery();
      try {
        for (let p = 1; ; p++) {
          const res = await fetchNodesPaged({ page: p, per_page: 100, ...query });
          all.push(...res.items);
          if (res.items.length === 0 || p >= res.total_pages) break;
        }
      } catch (err) {
        // A part of the list is not an export: nothing is downloaded.
        setError(`The export failed: ${err instanceof Error ? err.message : "the nodes could not be loaded"}`);
        return;
      }
      rows = all;
    }
    const header = "Name,Status,Node Groups,Last Seen,Agent Version,OS,Notes";
    const csvRows = rows.map((n) =>
      [
        n.name,
        n.status,
        n.node_group_names?.join("; ") || "",
        n.last_seen || "",
        n.agent_version || "",
        osDisplay(n),
        n.notes || "",
      ]
        .map((f) => csvCell(String(f)))
        .join(","),
    );
    const blob = new Blob([header + "\n" + csvRows.join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "nodes-export.csv";
    a.click();
    URL.revokeObjectURL(url);
    addToast({
      variant: "success",
      title: `Exported ${rows.length} node${rows.length === 1 ? "" : "s"} to CSV`,
    });
  };

  /* ── Pending updates export ── */
  const exportPendingUpdates = async (securityOnly: boolean) => {
    try {
      const n = await downloadUpdatesExport({
        security: securityOnly,
        group: groupFilter !== "All" && groupFilter !== "none" ? groupFilter : undefined,
        q: appliedSearch || undefined,
      });
      addToast({ variant: "success", title: `Exported ${n} pending update${n === 1 ? "" : "s"} to CSV` });
    } catch (e: unknown) {
      addToast({ variant: "danger", title: e instanceof Error ? e.message : "The export failed" });
    }
  };

  /* ── Node groups ── */
  const loadNodeGroups = useCallback(async () => {
    try {
      setNodeGroups(await fetchNodeGroups());
    } catch {
      /* keep the last known list; the filter then shows fewer names */
    }
  }, []);

  // Needed up front: the Group filter (and a ?group= deep link) shows names.
  useEffect(() => {
    loadNodeGroups();
  }, [loadNodeGroups]);

  const openGroupModal = (ids: string[]) => {
    loadNodeGroups();
    setGroupModalTargetIds(ids);
  };

  /* ── Decommission ── */
  const openDecommModal = (ids: string[]) => {
    setDecommTargetIds(ids);
    setDecommConfirmText("");
    setDecommError(null);
    setDecommLoading(false);
    setDecommModalOpen(true);
  };

  // For single node: must type the node name. For multiple: must type "Yes".
  const decommCheck = decommissionPrompt(nodes, decommTargetIds);
  const decommPrompt = decommCheck.text;

  const decommConfirmLabel = decommTargetIds.length === 1
    ? `Type the node name "${decommPrompt}" to confirm`
    : `Type "Yes" to confirm decommissioning ${decommTargetIds.length} nodes`;

  const decommValid = decommCheck.accepts(decommConfirmText);

  const handleDecommission = async () => {
    if (!decommValid) return;
    setDecommLoading(true);
    setDecommError(null);
    try {
      await Promise.all(decommTargetIds.map((id) => deleteNode(id)));
      await loadNodes();
      // Close drawer if the selected node was deleted
      if (selectedNode && decommTargetIds.includes(selectedNode.id)) closeDrawer();
      setSelectedIds(new Set());
      setDecommModalOpen(false);
    } catch (err) {
      setDecommError(err instanceof Error ? err.message : "Failed to decommission node(s)");
    } finally {
      setDecommLoading(false);
    }
  };

  /* ── Summary panel: the essentials; everything else is on the node page ── */
  const closeDrawer = () => {
    setDrawerExpanded(false);
    setSelectedNode(null);
  };

  const drawerPanel = (
    <DrawerPanelContent widths={{ default: "width_33" }}>
      <DrawerHead>
        <Title headingLevel="h2" size="lg">
          {selectedNode?.name || "Node summary"}
        </Title>
        <DrawerActions>
          <DrawerCloseButton onClick={closeDrawer} />
        </DrawerActions>
      </DrawerHead>
      {selectedNode && (
        <DrawerPanelBody>
          <DescriptionList isHorizontal isCompact>
            <DescriptionListGroup>
              <DescriptionListTerm>Status</DescriptionListTerm>
              <DescriptionListDescription><NodeStatusLabel node={selectedNode} /></DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Last Seen</DescriptionListTerm>
              <DescriptionListDescription>{lastSeenDisplay(selectedNode)}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>FQDN</DescriptionListTerm>
              <DescriptionListDescription>{selectedNode.fqdn || "-"}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>IP Address</DescriptionListTerm>
              <DescriptionListDescription>{selectedNode.ip_address || "-"}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>OS</DescriptionListTerm>
              <DescriptionListDescription>{osDisplay(selectedNode) || "-"}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Node Groups</DescriptionListTerm>
              <DescriptionListDescription>
                {selectedNode.node_group_names?.length ? selectedNode.node_group_names.join(", ") : "-"}
              </DescriptionListDescription>
            </DescriptionListGroup>
            {selectedNode.updates && (
              <DescriptionListGroup>
                <DescriptionListTerm>Updates</DescriptionListTerm>
                <DescriptionListDescription>{updatesCell(selectedNode)}</DescriptionListDescription>
              </DescriptionListGroup>
            )}
            {selectedNode.notes && (
              <DescriptionListGroup>
                <DescriptionListTerm>Notes</DescriptionListTerm>
                <DescriptionListDescription>
                  <span style={{ whiteSpace: "pre-wrap" }}>{selectedNode.notes}</span>
                </DescriptionListDescription>
              </DescriptionListGroup>
            )}
          </DescriptionList>

          <Flex spaceItems={{ default: "spaceItemsSm" }} style={{ marginTop: "1.5rem" }}>
            <FlexItem>
              <Button variant="primary" onClick={() => navigate(`/nodes/${selectedNode.id}`)}>
                Open node page
              </Button>
            </FlexItem>
            <FlexItem>
              <Button variant="secondary" onClick={() => openGroupModal([selectedNode.id])}>
                Change groups
              </Button>
            </FlexItem>
          </Flex>
          <p className="bor-text-secondary" style={{ marginTop: "0.75rem" }}>
            Security, software updates, services, network and the other actions are on the node page.
          </p>
        </DrawerPanelBody>
      )}
    </DrawerPanelContent>
  );

  /* ── Render ── */
  if (loading) {
    return (
      <PageSection>
        <Flex justifyContent={{ default: "justifyContentCenter" }}>
          <FlexItem><Spinner size="xl" aria-label="Loading" /></FlexItem>
        </Flex>
      </PageSection>
    );
  }

  if (error) {
    return (
      <PageSection>
        <div aria-live="assertive" aria-atomic="true">
          <Alert variant="danger" title="Error loading nodes">{error}</Alert>
        </div>
      </PageSection>
    );
  }

  const groupLabel = (v: string) =>
    v === "none" ? "Unassigned" : (nodeGroups.find((g) => g.id === v)?.name ?? "Unknown group");

  const activeFilters: string[] = [];
  if (statusFilter !== "All") activeFilters.push(`Status: ${statusFilter}`);
  if (osFilter !== "All") activeFilters.push(`OS: ${osFilter}`);
  if (desktopFilter !== "All") activeFilters.push(`Desktop: ${desktopFilter}`);
  if (lsmFilter !== "All") activeFilters.push(`MAC: ${macLsmLabel(lsmFilter as "selinux" | "apparmor" | "none") || lsmFilter}`);
  if (updatesFilter !== "All") activeFilters.push(`Updates: ${updatesFilterLabel(updatesFilter)}`);
  if (remoteShellFilter !== "All") activeFilters.push(`Remote shell: ${remoteShellFilterLabel(remoteShellFilter)}`);
  if (agentVersionFilter !== "All") activeFilters.push(`Agent: ${agentVersionFilter}`);
  if (groupFilter !== "All") activeFilters.push(`Group: ${groupLabel(groupFilter)}`);

  const selectedNodes = nodes.filter((n) => selectedIds.has(n.id));

  return (
    <>
      <PageSection>
        <div aria-live="assertive" aria-atomic="true">
          {actionError && (
            <Alert
              variant="danger"
              title="Action failed"
              isInline
              actionClose={<Button variant="plain" aria-label="Close" onClick={() => setActionError(null)}>×</Button>}
              style={{ marginBottom: "1rem" }}
            >
              {actionError}
            </Alert>
          )}
        </div>

        <Drawer isExpanded={drawerExpanded} isInline>
          <DrawerContent panelContent={drawerPanel}>
            <DrawerContentBody>
              {/* ── Toolbar ── */}
              <BorToolbar
                searchValue={searchValue}
                onSearchChange={setSearchValue}
                searchAriaLabel="Search nodes"
                searchPlaceholder="Search by name, FQDN, IP, group..."
                onSearch={() => setAppliedSearch(searchValue)}
                onSearchClear={() => { setSearchValue(""); setAppliedSearch(""); }}
                onClearAll={() => {
                  setStatusFilter("All");
                  setOsFilter("All");
                  setDesktopFilter("All");
                  setLsmFilter("All");
                  setUpdatesFilter("All");
                  setRemoteShellFilter("All");
                  setAgentVersionFilter("All");
                  setGroupFilter("All");
                }}
              >
                  <ToolbarFilter
                    labels={statusFilter !== "All" ? [statusFilter] : []}
                    deleteLabel={() => setStatusFilter("All")}
                    categoryName="Status"
                  >
                    <Select
                      isOpen={statusOpen}
                      selected={statusFilter}
                      onSelect={(_ev, val) => { setStatusFilter(val as string); setStatusOpen(false); }}
                      onOpenChange={setStatusOpen}
                      toggle={(ref: React.Ref<MenuToggleElement>) => (
                        <MenuToggle ref={ref} onClick={() => setStatusOpen(!statusOpen)} isExpanded={statusOpen}>
                          Status: {statusFilter}
                        </MenuToggle>
                      )}
                    >
                      <SelectList>
                        <SelectOption value="All">All</SelectOption>
                        {STATUS_OPTIONS.map((s) => (
                          <SelectOption key={s} value={s}>{s}</SelectOption>
                        ))}
                      </SelectList>
                    </Select>
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={groupFilter !== "All" ? [groupLabel(groupFilter)] : []}
                    deleteLabel={() => setGroupFilter("All")}
                    categoryName="Group"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by group"
                      placeholder="Filter by group"
                      emptyValue="All"
                      selected={groupFilter}
                      onSelect={setGroupFilter}
                      options={[
                        { value: "All", label: "All Groups" },
                        { value: "none", label: "Unassigned" },
                        ...nodeGroups.map((g) => ({ value: g.id, label: g.name })),
                      ]}
                    />
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={osFilter !== "All" ? [osFilter] : []}
                    deleteLabel={() => setOsFilter("All")}
                    categoryName="OS"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by OS"
                      placeholder="Filter by OS"
                      emptyValue="All"
                      selected={osFilter}
                      onSelect={setOsFilter}
                      options={osOptions.map((o) => ({ value: o, label: o }))}
                    />
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={desktopFilter !== "All" ? [desktopFilter] : []}
                    deleteLabel={() => setDesktopFilter("All")}
                    categoryName="Desktop"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by desktop"
                      placeholder="Filter by desktop"
                      emptyValue="All"
                      selected={desktopFilter}
                      onSelect={setDesktopFilter}
                      options={desktopOptions.map((d) => ({ value: d, label: d }))}
                    />
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={lsmFilter !== "All" ? [macLsmLabel(lsmFilter as "selinux" | "apparmor" | "none") || lsmFilter] : []}
                    deleteLabel={() => setLsmFilter("All")}
                    categoryName="MAC"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by mandatory access control"
                      placeholder="Filter by MAC"
                      emptyValue="All"
                      selected={lsmFilter}
                      onSelect={setLsmFilter}
                      options={lsmOptions.map((l) => ({ value: l, label: l === "All" ? "All" : (macLsmLabel(l as "selinux" | "apparmor" | "none") || l) }))}
                    />
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={updatesFilter !== "All" ? [updatesFilterLabel(updatesFilter)] : []}
                    deleteLabel={() => setUpdatesFilter("All")}
                    categoryName="Updates"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by software updates state"
                      placeholder="Filter by updates"
                      emptyValue="All"
                      selected={updatesFilter}
                      onSelect={setUpdatesFilter}
                      options={[{ value: "All", label: "All" }, ...NODE_UPDATES_FILTERS]}
                    />
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={remoteShellFilter !== "All" ? [remoteShellFilterLabel(remoteShellFilter)] : []}
                    deleteLabel={() => setRemoteShellFilter("All")}
                    categoryName="Remote shell"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by remote shell state"
                      placeholder="Filter by remote shell"
                      emptyValue="All"
                      selected={remoteShellFilter}
                      onSelect={setRemoteShellFilter}
                      options={[{ value: "All", label: "All" }, ...NODE_REMOTE_SHELL_FILTERS]}
                    />
                  </ToolbarFilter>

                  <ToolbarFilter
                    labels={agentVersionFilter !== "All" ? [agentVersionFilter] : []}
                    deleteLabel={() => setAgentVersionFilter("All")}
                    categoryName="Agent Version"
                  >
                    <SearchableSelect
                      ariaLabel="Filter by agent version"
                      placeholder="Filter by agent version"
                      emptyValue="All"
                      selected={agentVersionFilter}
                      onSelect={setAgentVersionFilter}
                      options={agentVersionOptions.map((v) => ({ value: v, label: v }))}
                    />
                  </ToolbarFilter>

                  {selectedIds.size > 0 && (
                    <ToolbarItem>
                      <Dropdown
                        isOpen={bulkOpen}
                        onSelect={() => setBulkOpen(false)}
                        onOpenChange={setBulkOpen}
                        toggle={(ref: React.Ref<MenuToggleElement>) => (
                          <MenuToggle
                            ref={ref}
                            onClick={() => setBulkOpen(!bulkOpen)}
                            isExpanded={bulkOpen}
                            variant="primary"
                          >
                            Actions ({selectedIds.size})
                          </MenuToggle>
                        )}
                      >
                        <DropdownList>
                          <DropdownItem key="export" onClick={exportCSV}>
                            Export selected (CSV)
                          </DropdownItem>
                          <DropdownItem
                            key="add-group"
                            onClick={() => {
                              setBulkOpen(false);
                              openGroupModal(Array.from(selectedIds));
                            }}
                          >
                            Change groups
                          </DropdownItem>
                          <DropdownItem
                            key="decommission"
                            isDanger
                            onClick={() => {
                              setBulkOpen(false);
                              openDecommModal(Array.from(selectedIds));
                            }}
                          >
                            Decommission
                          </DropdownItem>
                        </DropdownList>
                      </Dropdown>
                    </ToolbarItem>
                  )}

                  <ToolbarItem align={{ default: "alignEnd" }}>
                    {deployAgent.available && (
                      <Button variant="secondary" onClick={deployAgent.open}>
                        Deploy agent
                      </Button>
                    )}
                    <Button variant="link" onClick={exportCSV}>
                      Export CSV
                    </Button>
                    <Tooltip content="Every pending update of the listed nodes, one row per node and package, with advisory and CVE ids">
                      <Button variant="link" onClick={() => void exportPendingUpdates(false)}>
                        Export pending updates
                      </Button>
                    </Tooltip>
                    <Tooltip content="Only the pending security updates">
                      <Button variant="link" onClick={() => void exportPendingUpdates(true)}>
                        Security only
                      </Button>
                    </Tooltip>
                  </ToolbarItem>
              </BorToolbar>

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
                  isCompact
                  aria-label="Nodes pagination top"
                />
              )}

              {/* ── Table ── */}
              {nodes.length === 0 ? (
                <EmptyState titleText="No nodes found" headingLevel="h2" icon={CubesIcon}>
                  <EmptyStateBody>
                    {appliedSearch || activeFilters.length > 0
                      ? "No nodes match the current filters. Try adjusting your search or filters."
                      : "No nodes registered yet. Nodes will appear here once agents connect."}
                  </EmptyStateBody>
                  {!appliedSearch && activeFilters.length === 0 && deployAgent.available && (
                    <EmptyStateFooter>
                      <EmptyStateActions>
                        <Button variant="primary" onClick={deployAgent.open}>
                          Deploy your first agent
                        </Button>
                      </EmptyStateActions>
                    </EmptyStateFooter>
                  )}
                </EmptyState>
              ) : (
                <Table aria-label="Nodes table" variant="compact">
                  <Thead>
                    <Tr>
                      <Th
                        select={{
                          onSelect: toggleSelectAll,
                          isSelected: isAllSelected,
                        }}
                      />
                      <Th sort={getSortParams("name")}>Node</Th>
                      <Th>Status</Th>
                      <Th>Node Group</Th>
                      <Th>OS</Th>
                      <Th>MAC</Th>
                      <Th>Updates</Th>
                      <Th sort={getSortParams("last_seen")}>Last Seen</Th>
                      <Th>Agent</Th>
                      <Th>Notes</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {nodes.map((node, rowIndex) => (
                      <Tr
                        key={node.id}
                        isClickable
                        isRowSelected={selectedNode?.id === node.id}
                        onRowClick={() => {
                          setSelectedNode(node);
                          setDrawerExpanded(true);
                        }}
                      >
                        <Td
                          select={{
                            rowIndex,
                            onSelect: () => toggleSelectNode(node.id),
                            isSelected: selectedIds.has(node.id),
                          }}
                        />
                        <Td dataLabel="Node">
                          {/* The name opens the node page; the rest of the row opens the summary. */}
                          <Link to={`/nodes/${node.id}`} onClick={(e) => e.stopPropagation()}>
                            {node.name}
                          </Link>
                          {accessApproved.has(node.id) && (
                            <Label color="green" isCompact style={{ marginLeft: "0.5rem" }}>
                              Remote access approved
                            </Label>
                          )}
                        </Td>
                        <Td dataLabel="Status">
                          <NodeStatusLabel node={node} />
                        </Td>
                        <Td dataLabel="Groups">{node.node_group_names?.join(", ") || "—"}</Td>
                        <Td dataLabel="OS">{osDisplay(node) || "—"}</Td>
                        <Td dataLabel="MAC">{macDisplay(node) || "—"}</Td>
                        <Td dataLabel="Updates">{updatesCell(node) || "—"}</Td>
                        <Td dataLabel="Last Seen">{timeAgo(node.last_seen)}</Td>
                        <Td dataLabel="Agent">{node.agent_version || "—"}</Td>
                        <Td dataLabel="Notes">
                          {node.notes
                            ? node.notes.length > MAX_NOTES_DISPLAY_LENGTH
                              ? node.notes.substring(0, MAX_NOTES_DISPLAY_LENGTH) + "..."
                              : node.notes
                            : "—"}
                        </Td>
                      </Tr>
                    ))}
                  </Tbody>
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
                  aria-label="Nodes pagination bottom"
                />
              )}
            </DrawerContentBody>
          </DrawerContent>
        </Drawer>
      </PageSection>

      {/* ── Change groups dialog ── */}
      <ChangeGroupsModal
        isOpen={groupModalTargetIds !== null}
        targets={nodes.filter((n) => groupModalTargetIds?.includes(n.id))}
        groups={nodeGroups}
        onClose={() => setGroupModalTargetIds(null)}
        onChanged={() => loadNodes(false)}
        onDone={() => {
          setGroupModalTargetIds(null);
          setSelectedIds(new Set());
        }}
      />

      {/* ── Decommission confirmation modal ── */}
      <Modal
        variant={ModalVariant.small}
        isOpen={decommModalOpen}
        onClose={() => setDecommModalOpen(false)}
      >
        <ModalHeader title="Decommission node" titleIconVariant="warning" />
        <ModalBody>
        <Form>
          <p>
            {decommTargetIds.length === 1 ? (
              <>
                This will permanently delete the node record and revoke its access to the
                management server. The agent will need to re-enroll to reconnect.
              </>
            ) : (
              <>
                This will permanently delete <strong>{decommTargetIds.length} nodes</strong> and
                revoke their access. The agents will need to re-enroll to reconnect.
              </>
            )}
          </p>
          <div aria-live="assertive" aria-atomic="true">
            {decommError && (
              <Alert variant="danger" title="Error" isInline>{decommError}</Alert>
            )}
          </div>
          <FormGroup label={decommConfirmLabel} isRequired fieldId="decommission-confirm">
            <TextInput
              id="decommission-confirm"
              value={decommConfirmText}
              onChange={(_ev, val) => setDecommConfirmText(val)}
              placeholder={decommPrompt}
              validated={decommConfirmText === "" ? "default" : decommValid ? "success" : "error"}
            />
          </FormGroup>
          <ActionGroup>
            <Button
              variant="danger"
              isDisabled={!decommValid || decommLoading}
              isLoading={decommLoading}
              onClick={handleDecommission}
            >
              Decommission
            </Button>
            <Button variant="link" onClick={() => setDecommModalOpen(false)}>
              Cancel
            </Button>
          </ActionGroup>
        </Form>
        </ModalBody>
      </Modal>
    </>
  );
};
