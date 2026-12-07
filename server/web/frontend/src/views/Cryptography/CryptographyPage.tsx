// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * CryptographyPage - the fleet's quantum readiness: how many nodes still
 * depend on quantum-vulnerable or legacy cryptography, which findings
 * cause it, and which nodes each finding is on. Built from what the
 * agents report, classified on the server against CNSA 2.0.
 */

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Grid,
  GridItem,
  Label,
  MenuToggle,
  type MenuToggleElement,
  PageSection,
  Pagination,
  Spinner,
  Tab,
  Tabs,
  TabTitleText,
  ToggleGroup,
  ToggleGroupItem,
  ToolbarItem,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td } from "@patternfly/react-table";
import DownloadIcon from "@patternfly/react-icons/dist/esm/icons/download-icon";
import MinusCircleIcon from "@patternfly/react-icons/dist/esm/icons/minus-circle-icon";

import { BorEmptyState } from "../../components/BorEmptyState";
import { BorToolbar } from "../../components/BorToolbar";
import { LiveAlert } from "../../components/LiveAlert";
import { StatCard, type StatColor } from "../../components/StatCard";
import { hasFeature, FEATURE_COMPLIANCE_REPORTS } from "../../apiClient/permissions";
import {
  downloadCryptoInventory,
  fetchFleetCryptoInventory,
  findingKey,
  CRYPTO_WORST_LABELS,
  type CryptoExportFormat,
  type CryptoFinding,
  type CryptoStatus,
  type CryptoWorst,
  type FleetCryptoInventory,
  type NodeCryptoInventory,
} from "../../apiClient/cryptoInventoryApi";
import { CATEGORY_LABELS, CryptoStatusLabel, STATUS_STYLE, describe } from "../Nodes/NodeCryptoSection";

const WORST_ORDER: CryptoWorst[] = ["legacy", "vulnerable", "unknown", "interim", "pq", "not_reported"];

const WORST_COLOR: Record<CryptoWorst, StatColor> = {
  legacy: "red",
  vulnerable: "orange",
  unknown: "grey",
  interim: "blue",
  pq: "green",
  info: "grey",
  not_reported: "grey",
};

const USAGE_LABELS: Record<string, string> = {
  key_establishment: "Key exchange",
  signature: "Signature",
  symmetric: "Encryption",
  kdf: "Key derivation",
  policy: "Policy",
  protocol: "Protocol",
  library: "Library",
};

const WorstLabel: React.FC<{ worst: CryptoWorst }> = ({ worst }) =>
  worst === "not_reported" ? (
    <Label isCompact color="grey" icon={<MinusCircleIcon />}>
      {CRYPTO_WORST_LABELS.not_reported}
    </Label>
  ) : (
    <CryptoStatusLabel status={worst} />
  );

function findingText(f: CryptoFinding): string {
  return [CATEGORY_LABELS[f.category] ?? f.category, f.component, USAGE_LABELS[f.usage] ?? f.usage, describe(f)]
    .join(" ")
    .toLowerCase();
}

export const CryptographyPage: React.FC = () => {
  const [fleet, setFleet] = useState<FleetCryptoInventory | null>(null);
  const [nodes, setNodes] = useState<NodeCryptoInventory[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<"findings" | "nodes">("findings");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<CryptoWorst | "all">("all");
  // The finding whose nodes the Nodes tab lists; null lists every node.
  const [finding, setFinding] = useState<CryptoFinding | null>(null);
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const onExport = (format: CryptoExportFormat) => {
    setExportError(null);
    downloadCryptoInventory(format).catch((e: Error) => setExportError(e.message));
  };

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetchFleetCryptoInventory(finding ? findingKey(finding) : undefined)
      .then((f) => {
        if (cancelled) return;
        // The summary and findings always describe the whole fleet.
        setFleet((prev) => (finding && prev ? prev : f));
        setNodes(f.nodes);
        setError(null);
      })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [finding]);

  const clearAll = useCallback(() => {
    setSearch("");
    setStatus("all");
    setFinding(null);
    setPage(1);
  }, []);

  const term = search.trim().toLowerCase();
  const findings = useMemo(
    () =>
      (fleet?.findings ?? []).filter(
        (f) => (status === "all" || f.status === status) && (term === "" || findingText(f).includes(term)),
      ),
    [fleet, status, term],
  );
  const shownNodes = useMemo(
    () =>
      nodes.filter(
        (n) =>
          (status === "all" || n.worst === status) &&
          (term === "" ||
            [n.node_name, n.os_name, n.hardware?.product_name, ...(n.node_groups ?? [])]
              .join(" ")
              .toLowerCase()
              .includes(term)),
      ),
    [nodes, status, term],
  );
  const pageNodes = shownNodes.slice((page - 1) * perPage, page * perPage);

  if (error) {
    return (
      <PageSection>
        <LiveAlert message={error} variant="danger" isInline title="The cryptography inventory could not be loaded">
          {error}
        </LiveAlert>
      </PageSection>
    );
  }
  if (fleet === null) {
    return (
      <PageSection>
        <Spinner aria-label="Loading" />
      </PageSection>
    );
  }

  const byWorst = fleet.nodes_by_worst;
  const filtered = term !== "" || status !== "all" || finding !== null;

  return (
    <PageSection>
      <Grid hasGutter style={{ marginBottom: "1rem" }}>
        {WORST_ORDER.map((w) => (
          <GridItem key={w} span={6} md={4} xl={2}>
            <StatCard
              title={`Nodes: ${CRYPTO_WORST_LABELS[w]}`}
              value={byWorst[w] ?? 0}
              icon={w === "not_reported" ? <MinusCircleIcon /> : STATUS_STYLE[w as CryptoStatus].icon}
              color={(byWorst[w] ?? 0) > 0 ? WORST_COLOR[w] : "grey"}
            />
          </GridItem>
        ))}
      </Grid>
      <p className="bor-text-secondary" style={{ marginBottom: "1rem" }}>
        A node counts under the weakest cryptography found on it. <abbr title="Commercial National Security Algorithm Suite">CNSA</abbr>{" "}
        1.0 algorithms are acceptable until the transition deadlines; quantum-vulnerable and legacy ones need a plan.
      </p>

      <BorToolbar
        searchValue={search}
        onSearchChange={(v) => {
          setSearch(v);
          setPage(1);
        }}
        searchAriaLabel="Search findings and nodes"
        searchPlaceholder="Search"
        onClearAll={clearAll}
      >
        <ToolbarItem>
          <ToggleGroup aria-label="Filter by status">
            <ToggleGroupItem
              text="All"
              buttonId="crypto-status-all"
              isSelected={status === "all"}
              onChange={() => {
                setStatus("all");
                setPage(1);
              }}
            />
            {WORST_ORDER.map((w) => (
              <ToggleGroupItem
                key={w}
                text={CRYPTO_WORST_LABELS[w]}
                buttonId={`crypto-status-${w}`}
                isSelected={status === w}
                onChange={() => {
                  setStatus(w);
                  setPage(1);
                }}
              />
            ))}
          </ToggleGroup>
        </ToolbarItem>
        {hasFeature(FEATURE_COMPLIANCE_REPORTS) && (
          <ToolbarItem align={{ default: "alignEnd" }}>
            <Dropdown
              isOpen={exportOpen}
              onOpenChange={setExportOpen}
              onSelect={() => setExportOpen(false)}
              popperProps={{ position: "right" }}
              toggle={(ref: React.Ref<MenuToggleElement>) => (
                <MenuToggle
                  ref={ref}
                  onClick={() => setExportOpen((v) => !v)}
                  isExpanded={exportOpen}
                  variant="secondary"
                  icon={<DownloadIcon />}
                >
                  Export
                </MenuToggle>
              )}
            >
              <DropdownList>
                <DropdownItem key="csv" onClick={() => onExport("csv")} description="One row per finding on each node">
                  CSV
                </DropdownItem>
                <DropdownItem key="json" onClick={() => onExport("json")} description="Every node with its findings">
                  JSON
                </DropdownItem>
                <DropdownItem
                  key="cyclonedx"
                  onClick={() => onExport("cyclonedx")}
                  description="Cryptography bill of materials (CycloneDX 1.6)"
                >
                  CycloneDX
                </DropdownItem>
              </DropdownList>
            </Dropdown>
          </ToolbarItem>
        )}
      </BorToolbar>
      <LiveAlert message={exportError} variant="danger" style={{ marginBottom: "1rem" }} />

      <Tabs
        activeKey={tab}
        onSelect={(_e, key) => setTab(key as "findings" | "nodes")}
        aria-label="Cryptography inventory views"
      >
        <Tab eventKey="findings" title={<TabTitleText>Findings ({findings.length})</TabTitleText>}>
          {findings.length === 0 ? (
            <BorEmptyState
              isEmptyData={fleet.findings.length === 0}
              itemsLabel="findings"
              emptyTitle="No cryptography reported yet"
              emptyBody="Agents report the cryptography of their node within an hour of connecting."
              onClearFilters={clearAll}
            />
          ) : (
            <Table aria-label="Cryptography findings" variant="compact">
              <Thead>
                <Tr>
                  <Th>Area</Th>
                  <Th>Component</Th>
                  <Th>Use</Th>
                  <Th>Algorithm</Th>
                  <Th>Status</Th>
                  <Th>Nodes</Th>
                </Tr>
              </Thead>
              <Tbody>
                {findings.map((f) => (
                  <Tr key={findingKey(f)}>
                    <Td dataLabel="Area">{CATEGORY_LABELS[f.category] ?? f.category}</Td>
                    <Td dataLabel="Component">{f.component}</Td>
                    <Td dataLabel="Use">{USAGE_LABELS[f.usage] ?? f.usage}</Td>
                    <Td dataLabel="Algorithm">{describe(f)}</Td>
                    <Td dataLabel="Status">
                      <CryptoStatusLabel status={f.status} />
                    </Td>
                    <Td dataLabel="Nodes">
                      <Button
                        variant="link"
                        isInline
                        aria-label={`Show the ${f.nodes} nodes with ${f.component} ${describe(f)}`}
                        onClick={() => {
                          setFinding(f);
                          setStatus("all");
                          setPage(1);
                          setTab("nodes");
                        }}
                      >
                        {f.nodes}
                      </Button>
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </Tab>
        <Tab eventKey="nodes" title={<TabTitleText>Nodes ({shownNodes.length})</TabTitleText>}>
          {finding && (
            <p style={{ margin: "0.75rem 0" }}>
              Nodes with{" "}
              <Label isCompact onClose={() => setFinding(null)} closeBtnAriaLabel="Show all nodes">
                {finding.component}: {describe(finding)}
              </Label>
            </p>
          )}
          {loading ? (
            <Spinner aria-label="Loading" />
          ) : shownNodes.length === 0 ? (
            <BorEmptyState
              isEmptyData={!filtered}
              itemsLabel="nodes"
              emptyTitle="No nodes"
              emptyBody="Enroll a node to see its cryptography here."
              onClearFilters={clearAll}
            />
          ) : (
            <>
              <Table aria-label="Nodes by cryptography" variant="compact">
                <Thead>
                  <Tr>
                    <Th>Node</Th>
                    <Th>Operating system</Th>
                    <Th>Hardware</Th>
                    <Th>Node groups</Th>
                    <Th>Weakest</Th>
                    <Th>Legacy</Th>
                    <Th>Vulnerable</Th>
                    <Th>Reported</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {pageNodes.map((n) => (
                    <Tr key={n.node_id}>
                      <Td dataLabel="Node">
                        <Link to={`/nodes?search=${encodeURIComponent(n.node_name ?? "")}`}>{n.node_name}</Link>
                      </Td>
                      <Td dataLabel="Operating system">{[n.os_name, n.os_version].filter(Boolean).join(" ")}</Td>
                      <Td dataLabel="Hardware">
                        {[n.hardware?.sys_vendor, n.hardware?.product_name].filter(Boolean).join(" ")}
                      </Td>
                      <Td dataLabel="Node groups">{(n.node_groups ?? []).join(", ")}</Td>
                      <Td dataLabel="Weakest">
                        <WorstLabel worst={n.worst} />
                      </Td>
                      <Td dataLabel="Legacy">{n.counts.legacy ?? 0}</Td>
                      <Td dataLabel="Vulnerable">{n.counts.vulnerable ?? 0}</Td>
                      <Td dataLabel="Reported">
                        {n.reported_at && !n.reported_at.startsWith("0001") ? new Date(n.reported_at).toLocaleString() : ""}
                      </Td>
                    </Tr>
                  ))}
                </Tbody>
              </Table>
              <Pagination
                itemCount={shownNodes.length}
                page={page}
                perPage={perPage}
                onSetPage={(_e, p) => setPage(p)}
                onPerPageSelect={(_e, pp) => {
                  setPerPage(pp);
                  setPage(1);
                }}
                variant="bottom"
              />
            </>
          )}
        </Tab>
      </Tabs>
    </PageSection>
  );
};
