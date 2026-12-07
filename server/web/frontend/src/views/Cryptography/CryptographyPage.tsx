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
import { Link, useNavigate } from "react-router";
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  FormSelect,
  FormSelectOption,
  Title,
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
import { ConfirmModal } from "../../components/ConfirmModal";
import { LiveAlert } from "../../components/LiveAlert";
import { useToast } from "../../components/ToastHost";
import { createReport } from "../../apiClient/reportsApi";
import { CryptoPlanModal } from "./CryptoPlanModal";
import { StatCard, type StatColor } from "../../components/StatCard";
import { hasFeature, hasGlobalPermission, hasPermission, FEATURE_COMPLIANCE_REPORTS } from "../../apiClient/permissions";
import {
  downloadCryptoInventory,
  fetchFleetCryptoInventory,
  findingKey,
  fetchCryptoPlans,
  deleteCryptoPlan,
  CRYPTO_PLAN_PATH_LABELS,
  CRYPTO_PLAN_STATUS_LABELS,
  CRYPTO_REPORT_TYPE,
  CRYPTO_WORST_LABELS,
  type CryptoExportFormat,
  type CryptoFinding,
  type CryptoFlag,
  type CryptoPlan,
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
  trust_anchor: "Trusted authorities",
};

const WorstLabel: React.FC<{ worst: CryptoWorst }> = ({ worst }) =>
  worst === "not_reported" ? (
    <Label isCompact color="grey" icon={<MinusCircleIcon />}>
      {CRYPTO_WORST_LABELS.not_reported}
    </Label>
  ) : (
    <CryptoStatusLabel status={worst} />
  );

/** The plan entry of a finding in the findings table. */
/** The policy type that changes a finding, where Bor has one. */
function remediationType(f: CryptoFinding): string | null {
  if (f.category === "system_policy" && f.component === "crypto-policies") return "CryptoPolicy";
  // The SSH server's own algorithms and host keys; user keys are not set by policy.
  if (f.category === "ssh" && f.component === "sshd" && f.status !== "pq" && f.status !== "info") return "SshServer";
  return null;
}

const PlanCell: React.FC<{ plan?: CryptoPlan; canEdit: boolean; label: string; onEdit: () => void }> = ({
  plan,
  canEdit,
  label,
  onEdit,
}) => {
  const summary = plan
    ? [CRYPTO_PLAN_PATH_LABELS[plan.path_forward], plan.owner, plan.due_date ? `due ${plan.due_date}` : "", CRYPTO_PLAN_STATUS_LABELS[plan.status]]
        .filter(Boolean)
        .join(", ")
    : "";
  if (!canEdit) return <>{summary}</>;
  return (
    <Button variant="link" isInline onClick={onEdit} aria-label={`${plan ? "Edit" : "Add"} the remediation plan of ${label}`}>
      {summary || "Add"}
    </Button>
  );
};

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
  const [tab, setTab] = useState<"findings" | "nodes" | "server">("findings");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<CryptoWorst | "all">("all");
  // The finding whose nodes the Nodes tab lists; null lists every node.
  const [finding, setFinding] = useState<CryptoFinding | null>(null);
  const [nodeGroup, setNodeGroup] = useState("");
  const [flag, setFlag] = useState<CryptoFlag | "">("");
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const reportsOn = hasFeature(FEATURE_COMPLIANCE_REPORTS);
  const canPlan = reportsOn && hasGlobalPermission("report:manage");
  const canReport = reportsOn && hasGlobalPermission("report:create");
  const canSetPolicy = hasPermission("policy:create");
  const navigate = useNavigate();
  const { addToast } = useToast();
  // The remediation plan, by finding key.
  const [plans, setPlans] = useState<Record<string, CryptoPlan>>({});
  const [planFinding, setPlanFinding] = useState<CryptoFinding | null>(null);
  const [removePlan, setRemovePlan] = useState<CryptoPlan | null>(null);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);
  const [reporting, setReporting] = useState(false);

  const loadPlans = useCallback(() => {
    if (!reportsOn) return;
    fetchCryptoPlans()
      .then((items) => setPlans(Object.fromEntries(items.map((p) => [findingKey(p), p]))))
      .catch((e: Error) => setExportError(e.message));
  }, [reportsOn]);
  useEffect(loadPlans, [loadPlans]);

  const onRemovePlan = () => {
    if (!removePlan?.id) return;
    setRemoving(true);
    setRemoveError(null);
    deleteCryptoPlan(removePlan.id)
      .then(() => {
        setRemovePlan(null);
        loadPlans();
      })
      .catch((e: Error) => setRemoveError(e.message))
      .finally(() => setRemoving(false));
  };

  // A signed report of the inventory alone, mapped to the CNSA 2.0
  // requirements.
  const onReadinessReport = () => {
    setReporting(true);
    setExportError(null);
    createReport({
      scope: { all_nodes: true, node_group_ids: [], policy_types: [CRYPTO_REPORT_TYPE] },
      label: "CNSA 2.0 readiness",
      notes: "",
      include_items: true,
    })
      .then((r) => {
        addToast({ variant: "success", title: "Readiness report generated" });
        navigate(`/reports/${r.id}`);
      })
      .catch((e: Error) => setExportError(e.message))
      .finally(() => setReporting(false));
  };

  const onExport = (format: CryptoExportFormat) => {
    setExportError(null);
    downloadCryptoInventory(format).catch((e: Error) => setExportError(e.message));
  };

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetchFleetCryptoInventory({ finding: finding ? findingKey(finding) : undefined, nodeGroup, flag })
      .then((f) => {
        if (cancelled) return;
        // The summary and findings describe every node the filters keep,
        // not only the nodes of the selected finding.
        setFleet((prev) => (finding && prev ? prev : f));
        setNodes(f.nodes);
        setError(null);
      })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [finding, nodeGroup, flag]);

  const clearAll = useCallback(() => {
    setSearch("");
    setStatus("all");
    setNodeGroup("");
    setFlag("");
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
  const webTls = fleet.web_tls ?? [];
  const outbound = fleet.outbound_tls ?? [];
  const nodeGroups = fleet.node_groups ?? [];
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
        {nodeGroups.length > 0 && (
          <ToolbarItem>
            <FormSelect
              aria-label="Filter by node group"
              value={nodeGroup}
              onChange={(_e, v) => {
                setNodeGroup(v);
                setFinding(null);
                setPage(1);
              }}
            >
              <FormSelectOption value="" label="All node groups" />
              {nodeGroups.map((g) => (
                <FormSelectOption key={g} value={g} label={g} />
              ))}
            </FormSelect>
          </ToolbarItem>
        )}
        <ToolbarItem>
          <FormSelect
            aria-label="Filter by kind of asset"
            value={flag}
            onChange={(_e, v) => {
              setFlag(v as CryptoFlag | "");
              setFinding(null);
              setPage(1);
            }}
          >
            <FormSelectOption value="" label="All assets" />
            <FormSelectOption value="network_exposed" label="Reachable from the network" />
            <FormSelectOption value="root_of_trust" label="Roots of trust" />
          </FormSelect>
        </ToolbarItem>
        {reportsOn && (
          <ToolbarItem align={{ default: "alignEnd" }} style={{ display: "flex", gap: "0.5rem", flexWrap: "nowrap" }}>
            {canReport && (
              <Button variant="secondary" onClick={onReadinessReport} isLoading={reporting} isDisabled={reporting}>
                Readiness report
              </Button>
            )}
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
                <DropdownItem
                  key="poam"
                  onClick={() => onExport("poam")}
                  description="Every weakness with its owner, path forward and due date (CSV)"
                >
                  Remediation plan
                </DropdownItem>
              </DropdownList>
            </Dropdown>
          </ToolbarItem>
        )}
      </BorToolbar>
      <LiveAlert message={exportError} variant="danger" style={{ marginBottom: "1rem" }} />

      <Tabs
        activeKey={tab}
        onSelect={(_e, key) => setTab(key as "findings" | "nodes" | "server")}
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
                  {reportsOn && <Th>Plan</Th>}
                </Tr>
              </Thead>
              <Tbody>
                {findings.map((f) => (
                  <Tr key={findingKey(f)}>
                    <Td dataLabel="Area">{CATEGORY_LABELS[f.category] ?? f.category}</Td>
                    <Td dataLabel="Component">{f.component}</Td>
                    <Td dataLabel="Use">{USAGE_LABELS[f.usage] ?? f.usage}</Td>
                    <Td dataLabel="Algorithm">
                      {describe(f)}
                      {canSetPolicy && remediationType(f) && (
                        <>
                          {" "}
                          <Link
                            to={`/policies/new?type=${remediationType(f)}`}
                            state={{ from: "/cryptography" }}
                            aria-label={`Create a policy that replaces ${f.component} ${describe(f)}`}
                          >
                            Set with a policy
                          </Link>
                        </>
                      )}
                    </Td>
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
                    {reportsOn && (
                      <Td dataLabel="Plan">
                        <PlanCell
                          plan={plans[findingKey(f)]}
                          canEdit={canPlan}
                          label={`${f.component} ${describe(f)}`}
                          onEdit={() => setPlanFinding(f)}
                        />
                      </Td>
                    )}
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
        <Tab eventKey="server" title={<TabTitleText>Server ({webTls.length + outbound.length})</TabTitleText>}>
          <Title headingLevel="h2" size="md" style={{ marginTop: "1rem" }}>
            Web interface
          </Title>
          <p className="bor-text-secondary" style={{ margin: "0.5rem 0 0.75rem" }}>
            What browsers, API clients and enrolling agents negotiated with this server's web interface port since it started. Client
            addresses are not recorded. When every connection is post-quantum, strict cryptography can be turned on without locking
            clients out.
          </p>
          {webTls.length === 0 ? (
            <BorEmptyState isEmptyData itemsLabel="connections" emptyTitle="No connections yet" emptyBody="No client has connected since the server started." />
          ) : (
            <Table aria-label="TLS connections to the web interface" variant="compact">
              <Thead>
                <Tr>
                  <Th>
                    <abbr title="Transport Layer Security">TLS</abbr> version
                  </Th>
                  <Th>Key exchange</Th>
                  <Th>Status</Th>
                  <Th>Connections</Th>
                </Tr>
              </Thead>
              <Tbody>
                {webTls.map((c) => (
                  <Tr key={`${c.tls_version}|${c.group}`}>
                    <Td dataLabel="TLS version">{c.tls_version}</Td>
                    <Td dataLabel="Key exchange">{c.group || "None reported"}</Td>
                    <Td dataLabel="Status">
                      <CryptoStatusLabel status={c.status} />
                    </Td>
                    <Td dataLabel="Connections">{c.connections}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
          {fleet.outbound_tls != null && (
            <>
              <Title headingLevel="h2" size="md" style={{ marginTop: "1.5rem" }}>
                Connections to other services
              </Title>
              <p className="bor-text-secondary" style={{ margin: "0.5rem 0 0.75rem" }}>
                What this server negotiated the last time it connected to each service it is configured to use, since it started. A
                service that is not post-quantum has to be upgraded or reconfigured on its own side.
              </p>
              {outbound.length === 0 ? (
                <BorEmptyState
                  isEmptyData
                  itemsLabel="connections"
                  emptyTitle="No connections yet"
                  emptyBody="The server has not connected to another service over TLS since it started."
                />
              ) : (
                <Table aria-label="TLS connections to other services" variant="compact">
                  <Thead>
                    <Tr>
                      <Th>Service</Th>
                      <Th>Server name</Th>
                      <Th>
                        <abbr title="Transport Layer Security">TLS</abbr> version
                      </Th>
                      <Th>Key exchange</Th>
                      <Th>Status</Th>
                      <Th>Certificate key</Th>
                      <Th>Last connection</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {outbound.map((c) => (
                      <Tr key={`${c.integration}|${c.endpoint}`}>
                        <Td dataLabel="Service">{c.integration}</Td>
                        <Td dataLabel="Server name">{c.endpoint || "By address"}</Td>
                        <Td dataLabel="TLS version">{c.tls_version}</Td>
                        <Td dataLabel="Key exchange">{c.group || "None reported"}</Td>
                        <Td dataLabel="Status">
                          <CryptoStatusLabel status={c.status} />
                        </Td>
                        <Td dataLabel="Certificate key">{c.cert_key_algorithm || ""}</Td>
                        <Td dataLabel="Last connection">{new Date(c.last_seen).toLocaleString()}</Td>
                      </Tr>
                    ))}
                  </Tbody>
                </Table>
              )}
            </>
          )}
        </Tab>
      </Tabs>
      <CryptoPlanModal
        finding={planFinding}
        findingLabel={
          planFinding
            ? `${CATEGORY_LABELS[planFinding.category] ?? planFinding.category}: ${planFinding.component} ${describe(planFinding)}, on ${planFinding.nodes} nodes`
            : ""
        }
        plan={planFinding ? plans[findingKey(planFinding)] : undefined}
        onClose={() => setPlanFinding(null)}
        onChanged={loadPlans}
        onRemove={() => {
          setRemovePlan(planFinding ? (plans[findingKey(planFinding)] ?? null) : null);
          setRemoveError(null);
          setPlanFinding(null);
        }}
      />
      <ConfirmModal
        isOpen={removePlan !== null}
        title="Remove this finding from the plan?"
        isDanger
        confirmLabel="Remove"
        confirmPhrase="Yes"
        confirmPhraseLabel='Type "Yes" to confirm'
        isBusy={removing}
        error={removeError}
        onConfirm={onRemovePlan}
        onCancel={() => setRemovePlan(null)}
      >
        The owner, path forward, due date and notes of this finding are deleted. The finding itself stays in the inventory.
      </ConfirmModal>
    </PageSection>
  );
};
