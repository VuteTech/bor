// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * NodeDetailPage - everything Bor knows about one node, at /nodes/:nodeId.
 *
 * The header carries the node's identity and the actions on it; the tabs
 * group what the agent reported by subject. The active tab lives in the URL
 * (?tab=) so a tab can be linked to and survives a reload.
 */

import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router";
import {
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Dropdown,
  DropdownItem,
  DropdownList,
  Flex,
  FlexItem,
  Grid,
  GridItem,
  MenuToggle,
  MenuToggleElement,
  PageSection,
  Spinner,
  Tab,
  Tabs,
  TabTitleText,
  TextArea,
  Title,
  Tooltip,
} from "@patternfly/react-core";
import ArrowLeftIcon from "@patternfly/react-icons/dist/esm/icons/arrow-left-icon";
import EllipsisVIcon from "@patternfly/react-icons/dist/esm/icons/ellipsis-v-icon";
import PencilAltIcon from "@patternfly/react-icons/dist/esm/icons/pencil-alt-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { useToast } from "../../components/ToastHost";
import { ConfirmModal } from "../../components/ConfirmModal";
import {
  CRYPTO_READINESS_LABELS,
  Node,
  deleteNode,
  fetchNode,
  refreshNodeMetadata,
  revokeNodeCertificate,
  updateNode,
} from "../../apiClient/nodesApi";
import { fetchNodeGroups, NodeGroup } from "../../apiClient/nodeGroupsApi";
import { hasPermission } from "../../apiClient/permissions";
import { NodeDiskEncryptionSection } from "../DiskEncryption/NodeDiskEncryptionSection";
import { NodeNetworkUnlockSection } from "../DiskEncryption/NodeNetworkUnlockSection";
import { ChangeGroupsModal } from "./ChangeGroupsModal";
import { NodeCryptoSection } from "./NodeCryptoSection";
import { NodeMacSection } from "./NodeMacSection";
import { NodeShellSection } from "./NodeShellSection";
import { NodeDesktopSection } from "./NodeDesktopSection";
import { NodeNetworkSection } from "./NodeNetworkSection";
import { NodeSystemdSection } from "./NodeSystemdSection";
import { NodeUpdatesSection } from "./NodeUpdatesSection";
import { NodeStatusLabel, lastSeenDisplay, macDisplay, osDisplay } from "./nodeDisplay";

const TABS = ["overview", "security", "updates", "services", "network", "shell", "desktop"] as const;
type TabKey = (typeof TABS)[number];

const MS_PER_DAY = 86_400_000;

const Field: React.FC<{ term: React.ReactNode; children: React.ReactNode }> = ({ term, children }) => (
  <DescriptionListGroup>
    <DescriptionListTerm>{term}</DescriptionListTerm>
    <DescriptionListDescription>{children}</DescriptionListDescription>
  </DescriptionListGroup>
);

/* ── Overview: notes card ── */

const NotesCard: React.FC<{ node: Node; onSaved: (notes: string) => void }> = ({ node, onSaved }) => {
  const { addToast } = useToast();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await updateNode(node.id, { notes: draft });
      onSaved(draft);
      setEditing(false);
      addToast({ variant: "success", title: "Note saved" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save note");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card isCompact isFullHeight>
      <CardTitle>
        <Flex justifyContent={{ default: "justifyContentSpaceBetween" }} alignItems={{ default: "alignItemsCenter" }}>
          <FlexItem>
            <Title headingLevel="h3" size="md">Notes</Title>
          </FlexItem>
          {!editing && (
            <FlexItem>
              <Button
                variant="link"
                isInline
                icon={<PencilAltIcon />}
                onClick={() => { setDraft(node.notes ?? ""); setError(null); setEditing(true); }}
                aria-label="Edit note"
              >
                Edit
              </Button>
            </FlexItem>
          )}
        </Flex>
      </CardTitle>
      <CardBody>
        {editing ? (
          <>
            <TextArea
              aria-label={`Notes for ${node.name}`}
              value={draft}
              onChange={(_ev, v) => setDraft(v)}
              rows={5}
              placeholder="Add a note about this node"
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? "node-notes-error" : undefined}
            />
            <LiveAlert id="node-notes-error" message={error} variant="danger" isInline style={{ marginTop: "0.5rem" }} />
            <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem" }}>
              <Button variant="primary" onClick={() => void save()} isLoading={saving} isDisabled={saving}>
                Save
              </Button>
              <Button variant="link" onClick={() => { setEditing(false); setError(null); }} isDisabled={saving}>
                Cancel
              </Button>
            </div>
          </>
        ) : (
          <p className={node.notes ? undefined : "bor-text-secondary"} style={{ whiteSpace: "pre-wrap" }}>
            {node.notes || "No note yet."}
          </p>
        )}
      </CardBody>
    </Card>
  );
};

/* ── Overview: certificate and connection card ── */

const certExpiry = (notAfter?: string): { text: string; color: string } | null => {
  if (!notAfter) return null;
  const date = new Date(notAfter);
  const daysLeft = Math.ceil((date.getTime() - Date.now()) / MS_PER_DAY);
  const color =
    daysLeft <= 0 ? "var(--pf-t--global--text--color--status--danger--default)"
    : daysLeft <= 30 ? "var(--pf-t--global--text--color--status--warning--default)"
    : "var(--pf-t--global--text--color--status--success--default)";
  const state = daysLeft <= 0 ? `expired ${Math.abs(daysLeft)}d ago` : `expires in ${daysLeft}d`;
  return { text: `${date.toLocaleDateString()} (${state})`, color };
};

const ConnectionCard: React.FC<{ node: Node }> = ({ node }) => {
  const expiry = certExpiry(node.cert_not_after);
  return (
    <Card isCompact isFullHeight>
      <CardTitle>
        <Title headingLevel="h3" size="md">Certificate and connection</Title>
      </CardTitle>
      <CardBody>
        {!node.cert_serial && !node.tls_group ? (
          <p className="bor-text-secondary">The agent has not connected with a certificate yet.</p>
        ) : (
          <DescriptionList isHorizontal isCompact>
            {node.cert_serial && (
              <Field term="Certificate serial">
                <span style={{ fontFamily: "var(--pf-t--global--font--family--mono)", wordBreak: "break-all" }}>
                  {node.cert_serial}
                </span>
              </Field>
            )}
            {expiry && (
              <Field term="Certificate expires">
                <span style={{ color: expiry.color, fontWeight: 600 }}>{expiry.text}</span>
              </Field>
            )}
            {node.cert_key_algorithm && <Field term="Certificate key">{node.cert_key_algorithm}</Field>}
            {node.tls_group && (
              <>
                <Field term="Key exchange">
                  {node.tls_group}{node.tls_version ? ` (${node.tls_version})` : ""}
                </Field>
                <Field term="Quantum readiness">
                  {CRYPTO_READINESS_LABELS[node.crypto_readiness ?? "unknown"]}
                </Field>
              </>
            )}
          </DescriptionList>
        )}
      </CardBody>
    </Card>
  );
};

/* ── Page ── */

export const NodeDetailPage: React.FC = () => {
  const { nodeId = "" } = useParams<{ nodeId: string }>();
  const navigate = useNavigate();
  const { addToast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const requestedTab = searchParams.get("tab");
  const tab: TabKey = (TABS as readonly string[]).includes(requestedTab ?? "") ? (requestedTab as TabKey) : "overview";
  const selectTab = (key: string | number) => {
    setSearchParams(key === "overview" ? {} : { tab: String(key) }, { replace: true });
  };

  const [node, setNode] = useState<Node | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [actionsOpen, setActionsOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [nodeGroups, setNodeGroups] = useState<NodeGroup[]>([]);

  const [confirm, setConfirm] = useState<"revoke" | "decommission" | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);

  const load = useCallback(async (showSpinner: boolean) => {
    if (showSpinner) setLoading(true);
    try {
      setNode(await fetchNode(nodeId));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load the node");
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  useEffect(() => {
    setNode(null);
    void load(true);
  }, [load]);

  // The Shell titles the document after the section; name the node while its
  // page is open and hand the title back on the way out.
  const nodeName = node?.name;
  useEffect(() => {
    if (!nodeName) return undefined;
    const previous = document.title;
    document.title = `${nodeName} | Nodes | Bor`;
    return () => {
      document.title = previous;
    };
  }, [nodeName]);

  const backToList = () => navigate("/nodes");

  const handleRefreshMetadata = async () => {
    if (!node) return;
    setRefreshing(true);
    setActionError(null);
    try {
      await refreshNodeMetadata(node.id);
      addToast({
        variant: "success",
        title: "Metadata refresh requested",
        detail: `${node.name} will report updated details shortly.`,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to request metadata refresh");
    } finally {
      setRefreshing(false);
    }
  };

  const openGroupModal = async () => {
    setActionError(null);
    try {
      setNodeGroups(await fetchNodeGroups());
      setGroupModalOpen(true);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to load the node groups");
    }
  };

  const openConfirm = (which: "revoke" | "decommission") => {
    setConfirmError(null);
    setConfirm(which);
  };

  const handleConfirm = async () => {
    if (!node || !confirm) return;
    setConfirmBusy(true);
    setConfirmError(null);
    try {
      if (confirm === "revoke") {
        await revokeNodeCertificate(node.id);
        addToast({
          variant: "success",
          title: "Certificate revoked",
          detail: "The agent will be denied on its next reconnect attempt.",
        });
        setConfirm(null);
      } else {
        await deleteNode(node.id);
        addToast({ variant: "success", title: `Node ${node.name} decommissioned` });
        setConfirm(null);
        backToList();
      }
    } catch (err) {
      setConfirmError(
        err instanceof Error ? err.message : confirm === "revoke" ? "Failed to revoke certificate" : "Failed to decommission the node",
      );
    } finally {
      setConfirmBusy(false);
    }
  };

  const backLink = (
    <Button variant="link" icon={<ArrowLeftIcon />} onClick={backToList} style={{ paddingLeft: 0 }}>
      Back to nodes
    </Button>
  );

  if (loading && !node) {
    return (
      <PageSection>
        <Flex justifyContent={{ default: "justifyContentCenter" }}>
          <FlexItem><Spinner size="xl" aria-label="Loading" /></FlexItem>
        </Flex>
      </PageSection>
    );
  }

  if (!node) {
    return (
      <PageSection>
        {backLink}
        <LiveAlert message={loadError ?? "Node not found"} variant="danger" />
      </PageSection>
    );
  }

  const online = node.status === "online";
  const os = osDisplay(node);
  const identity = [node.fqdn && node.fqdn !== node.name ? node.fqdn : "", node.ip_address, os].filter(Boolean).join(" - ");

  return (
    <>
      <PageSection>
        {backLink}

        <Flex
          justifyContent={{ default: "justifyContentSpaceBetween" }}
          alignItems={{ default: "alignItemsCenter" }}
          style={{ margin: "0.5rem 0 1rem" }}
        >
          <FlexItem>
            <Flex spaceItems={{ default: "spaceItemsSm" }} alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem>
                <Title headingLevel="h2" size="2xl">{node.name}</Title>
              </FlexItem>
              <FlexItem><NodeStatusLabel node={node} /></FlexItem>
            </Flex>
            {identity && <p className="bor-text-secondary">{identity}</p>}
          </FlexItem>
          <FlexItem>
            <Flex spaceItems={{ default: "spaceItemsSm" }}>
              <FlexItem>
                <Tooltip content="Ask the agent to report its details again. The node has to be online.">
                  <Button
                    variant="secondary"
                    isLoading={refreshing}
                    isAriaDisabled={refreshing || !online}
                    onClick={() => { if (online && !refreshing) void handleRefreshMetadata(); }}
                  >
                    Update metadata
                  </Button>
                </Tooltip>
              </FlexItem>
              <FlexItem>
                <Button variant="secondary" onClick={() => void openGroupModal()}>
                  Change groups
                </Button>
              </FlexItem>
              <FlexItem>
                <Dropdown
                  isOpen={actionsOpen}
                  onOpenChange={setActionsOpen}
                  onSelect={() => setActionsOpen(false)}
                  popperProps={{ position: "right" }}
                  toggle={(ref: React.Ref<MenuToggleElement>) => (
                    <MenuToggle
                      ref={ref}
                      variant="plain"
                      aria-label={`More actions for node ${node.name}`}
                      onClick={() => setActionsOpen((v) => !v)}
                      isExpanded={actionsOpen}
                      icon={<EllipsisVIcon />}
                    />
                  )}
                >
                  <DropdownList>
                    <DropdownItem
                      key="revoke"
                      isAriaDisabled={!node.cert_serial}
                      tooltipProps={node.cert_serial ? undefined : { content: "The node has no certificate on record." }}
                      onClick={() => openConfirm("revoke")}
                    >
                      Revoke certificate
                    </DropdownItem>
                    <DropdownItem key="decommission" isDanger onClick={() => openConfirm("decommission")}>
                      Decommission
                    </DropdownItem>
                  </DropdownList>
                </Dropdown>
              </FlexItem>
            </Flex>
          </FlexItem>
        </Flex>

        <LiveAlert message={actionError} variant="danger" isInline style={{ marginBottom: "1rem" }} />
        <LiveAlert message={loadError} variant="danger" isInline style={{ marginBottom: "1rem" }} />

        <Tabs activeKey={tab} onSelect={(_ev, k) => selectTab(k)} aria-label="Node sections" mountOnEnter>
          <Tab eventKey="overview" title={<TabTitleText>Overview</TabTitleText>}>
            <Grid hasGutter style={{ marginTop: "1rem" }}>
              <GridItem span={12}>
                <Card isCompact>
                  <CardTitle>
                    <Title headingLevel="h3" size="md">Summary</Title>
                  </CardTitle>
                  <CardBody>
                    <DescriptionList isHorizontal isCompact columnModifier={{ default: "1Col", lg: "2Col" }}>
                      <Field term="Status"><NodeStatusLabel node={node} /></Field>
                      <Field term="Last seen">{lastSeenDisplay(node)}</Field>
                      <Field term={<abbr title="Fully qualified domain name">FQDN</abbr>}>{node.fqdn || "-"}</Field>
                      <Field term={<><abbr title="Internet Protocol">IP</abbr> address</>}>{node.ip_address || "-"}</Field>
                      <Field term="Machine ID">{node.machine_id || "-"}</Field>
                      <Field term="Node groups">
                        {node.node_group_names?.length ? node.node_group_names.join(", ") : "-"}
                      </Field>
                      <Field term={<abbr title="Operating system">OS</abbr>}>{os || "-"}</Field>
                      <Field term="Desktop">{node.desktop_env || "-"}</Field>
                      <Field term="Mandatory access control">{macDisplay(node) || "-"}</Field>
                      <Field term="Agent version">{node.agent_version || "-"}</Field>
                      <Field term="Enrolled">{new Date(node.created_at).toLocaleString()}</Field>
                    </DescriptionList>
                  </CardBody>
                </Card>
              </GridItem>
              <GridItem span={12} lg={6}>
                <NotesCard node={node} onSaved={(notes) => setNode((prev) => (prev ? { ...prev, notes } : prev))} />
              </GridItem>
              <GridItem span={12} lg={6}>
                <ConnectionCard node={node} />
              </GridItem>
            </Grid>
          </Tab>

          <Tab eventKey="security" title={<TabTitleText>Security</TabTitleText>}>
            {hasPermission("disk_encryption:view") && <NodeDiskEncryptionSection nodeId={node.id} />}
            <NodeNetworkUnlockSection nodeId={node.id} nodeName={node.name} />
            <NodeMacSection nodeId={node.id} nodeName={node.name} online={online} />
            <NodeCryptoSection nodeId={node.id} />
          </Tab>

          <Tab eventKey="updates" title={<TabTitleText>Software updates</TabTitleText>}>
            <NodeUpdatesSection nodeId={node.id} nodeName={node.name} />
          </Tab>

          <Tab eventKey="services" title={<TabTitleText>Services</TabTitleText>}>
            <NodeSystemdSection nodeId={node.id} nodeName={node.name} online={online} />
          </Tab>

          <Tab eventKey="network" title={<TabTitleText>Network</TabTitleText>}>
            <NodeNetworkSection nodeId={node.id} showUnreported />
          </Tab>

          {hasPermission("remote_shell:connect") && (
            <Tab eventKey="shell" title={<TabTitleText>Shell</TabTitleText>}>
              <NodeShellSection nodeId={node.id} nodeName={node.name} />
            </Tab>
          )}

          {hasPermission("remote_desktop:view") && (
            <Tab eventKey="desktop" title={<TabTitleText>Desktop</TabTitleText>}>
              <NodeDesktopSection nodeId={node.id} nodeName={node.name} />
            </Tab>
          )}
        </Tabs>
      </PageSection>

      <ChangeGroupsModal
        isOpen={groupModalOpen}
        targets={[node]}
        groups={nodeGroups}
        onClose={() => setGroupModalOpen(false)}
        onChanged={() => void load(false)}
        onDone={() => setGroupModalOpen(false)}
      />

      <ConfirmModal
        isOpen={confirm === "revoke"}
        title="Revoke certificate"
        isDanger
        confirmLabel="Revoke certificate"
        isBusy={confirmBusy}
        error={confirmError}
        onConfirm={() => void handleConfirm()}
        onCancel={() => setConfirm(null)}
      >
        {`The certificate of ${node.name} is revoked and the agent is denied on its next reconnect attempt. The node has to enroll again to come back.`}
      </ConfirmModal>

      <ConfirmModal
        isOpen={confirm === "decommission"}
        title="Decommission node"
        isDanger
        confirmLabel="Decommission"
        confirmPhrase={node.name}
        confirmPhraseLabel={`Type the node name "${node.name}" to confirm`}
        isBusy={confirmBusy}
        error={confirmError}
        onConfirm={() => void handleConfirm()}
        onCancel={() => setConfirm(null)}
      >
        {"This will permanently delete the node record and revoke its access to the management server. The agent will need to re-enroll to reconnect."}
      </ConfirmModal>
    </>
  );
};
