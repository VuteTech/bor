// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * DiskEncryptionPage - the fleet recovery-key directory: summary
 * StatCards, a search
 * tuned for help-desk input (hostname, LUKS UUID or escrow-id prefix with or
 * without dashes, mapping name), per-volume protectors and key age, and the
 * reveal / rotate actions. Open reveal requests are listed above the
 * directory, where a second person approves or denies them.
 */

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Button,
  Gallery,
  Label,
  MenuToggle,
  PageSection,
  Pagination,
  Spinner,
  Tooltip,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td, ActionsColumn, IAction } from "@patternfly/react-table";
import EllipsisVIcon from "@patternfly/react-icons/dist/esm/icons/ellipsis-v-icon";
import CheckCircleIcon from "@patternfly/react-icons/dist/esm/icons/check-circle-icon";
import ExclamationTriangleIcon from "@patternfly/react-icons/dist/esm/icons/exclamation-triangle-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { BorToolbar } from "../../components/BorToolbar";
import { BorEmptyState } from "../../components/BorEmptyState";
import { ConfirmModal } from "../../components/ConfirmModal";
import { StepUpModal } from "../../components/StepUpModal";
import { StatCard } from "../../components/StatCard";
import { useToast } from "../../components/ToastHost";
import { hasPermission } from "../../apiClient/permissions";
import {
  cancelRevealRequest,
  decideRevealRequest,
  STEP_UP_PURPOSE_APPROVE_REVEAL,
  DiskEncryptionSummary,
  fetchDiskEncryptionSummary,
  fetchLuksVolumes,
  fetchRevealRequests,
  LuksVolume,
  RevealRequest,
  rotateRecoveryKey,
  recoveryKeyTypedAtBoot,
  volumeProtectors,
} from "../../apiClient/diskEncryptionApi";
import { RevealKeyModal } from "./RevealKeyModal";
import { REVEAL_REQUESTS_CHANGED_EVENT } from "./pendingRevealRequests";

function keyAgeDays(v: LuksVolume): number | null {
  const at = v.active_key?.confirmed_at;
  if (!at) return null;
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return null;
  return Math.floor((Date.now() - d.getTime()) / (24 * 3600 * 1000));
}

/** Protector labels from the volume's last reported keyslots. */
function protectorLabels(v: LuksVolume): React.ReactNode {
  const kinds = new Set((v.state?.keyslots ?? []).map((k) => k.kind ?? ""));
  const protectors = volumeProtectors(v);
  const labels: React.ReactNode[] = [];
  if (protectors.combined) {
    labels.push(
      <Label key="combined" isCompact color="green" icon={<CheckCircleIcon />}>
        TPM2 + Tang together
      </Label>,
    );
  }
  if (protectors.tpm2) {
    labels.push(
      <Label key="tpm2" isCompact color="green" icon={<CheckCircleIcon />}>
        TPM2
      </Label>,
    );
  }
  if (protectors.tang) {
    labels.push(
      <Label key="tang" isCompact color="green" icon={<CheckCircleIcon />}>
        Tang
      </Label>,
    );
  }
  if (v.active_key) {
    labels.push(
      <Label key="recovery" isCompact color="green" icon={<CheckCircleIcon />}>
        Recovery key
      </Label>,
    );
  } else if (kinds.has("LUKS_KEYSLOT_KIND_BOR_RECOVERY")) {
    labels.push(
      <Label key="recovery-drift" isCompact color="orange" icon={<ExclamationTriangleIcon />}>
        Recovery key (unconfirmed)
      </Label>,
    );
  }
  if (v.state?.externallyManagedBy) {
    labels.push(
      <Label key="ext" isCompact>
        managed by {v.state.externallyManagedBy}
      </Label>,
    );
  }
  if (labels.length === 0) {
    return <span className="bor-text-secondary">no managed protectors</span>;
  }
  return <span style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>{labels}</span>;
}

export const DiskEncryptionPage: React.FC = () => {
  const canReveal = hasPermission("disk_encryption:reveal");
  const canRotate = hasPermission("disk_encryption:rotate");
  const canApprove = hasPermission("disk_encryption:approve_reveal");
  const { addToast } = useToast();
  const [requests, setRequests] = useState<RevealRequest[]>([]);
  const [denyTarget, setDenyTarget] = useState<RevealRequest | null>(null);
  const [approveTarget, setApproveTarget] = useState<RevealRequest | null>(null);
  const [requestBusy, setRequestBusy] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);

  const [summary, setSummary] = useState<DiskEncryptionSummary | null>(null);
  const [volumes, setVolumes] = useState<LuksVolume[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(25);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revealTarget, setRevealTarget] = useState<LuksVolume | null>(null);
  const [rotateTarget, setRotateTarget] = useState<LuksVolume | null>(null);
  const [rotateBusy, setRotateBusy] = useState(false);
  const [rotateError, setRotateError] = useState<string | null>(null);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    Promise.all([
      fetchDiskEncryptionSummary(),
      fetchLuksVolumes({ search: search.trim(), page, perPage }),
      // The requests are an extra: the directory works without them.
      fetchRevealRequests({ open: true }).catch(() => ({ items: [], approval_required: false })),
    ])
      .then(([sum, pageRes, reqRes]) => {
        setRequests(reqRes.items);
        // The navigation badge and the dashboard card follow this page.
        window.dispatchEvent(new Event(REVEAL_REQUESTS_CHANGED_EVENT));
        setSummary(sum);
        setVolumes(pageRes.items);
        setTotal(pageRes.total);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Failed to load volumes"))
      .finally(() => setLoading(false));
  }, [search, page, perPage]);

  useEffect(() => {
    const t = window.setTimeout(reload, 250); // debounce typing in the search box
    return () => window.clearTimeout(t);
  }, [reload]);

  const doRotate = async () => {
    if (!rotateTarget) return;
    setRotateBusy(true);
    setRotateError(null);
    try {
      await rotateRecoveryKey(rotateTarget.id);
      addToast({
        variant: "success",
        title: "Rotation requested",
        detail: `${rotateTarget.node_name} · ${rotateTarget.mapping_name || rotateTarget.luks_uuid}`,
      });
      setRotateTarget(null);
      reload();
    } catch (e: unknown) {
      setRotateError(e instanceof Error ? e.message : "Rotation request failed");
    } finally {
      setRotateBusy(false);
    }
  };

  /** Approves with the step-up token; a failure is shown in the dialog. */
  const approve = async (r: RevealRequest, stepUpToken: string) => {
    await decideRevealRequest(r.id, true, stepUpToken);
    addToast({ variant: "success", title: "Reveal approved", detail: `${r.requester_name} · ${r.node_name}` });
    setApproveTarget(null);
    reload();
  };

  const decide = async (r: RevealRequest, approve: boolean) => {
    setRequestBusy(true);
    setRequestError(null);
    try {
      await decideRevealRequest(r.id, approve);
      addToast({
        variant: "success",
        title: approve ? "Reveal approved" : "Reveal denied",
        detail: `${r.requester_name} · ${r.node_name}`,
      });
      setDenyTarget(null);
      reload();
    } catch (e: unknown) {
      setRequestError(e instanceof Error ? e.message : "The decision failed");
    } finally {
      setRequestBusy(false);
    }
  };

  const withdraw = async (r: RevealRequest) => {
    setRequestBusy(true);
    setRequestError(null);
    try {
      await cancelRevealRequest(r.id);
      reload();
    } catch (e: unknown) {
      setRequestError(e instanceof Error ? e.message : "The request could not be withdrawn");
    } finally {
      setRequestBusy(false);
    }
  };

  /** Opens the reveal dialog for the volume of the caller's approved request. */
  const revealFor = (r: RevealRequest) =>
    setRevealTarget(
      volumes.find((v) => v.id === r.volume_id) ??
        ({ id: r.volume_id, node_name: r.node_name, mapping_name: r.mapping_name, luks_uuid: r.luks_uuid } as LuksVolume),
    );

  const requestsPanel =
    requests.length === 0 ? null : (
      <section aria-labelledby="de-reveal-requests-title" style={{ marginBottom: 16 }}>
        <h2 id="de-reveal-requests-title" className="pf-v6-c-title pf-m-lg" style={{ marginBottom: 8 }}>
          Reveal requests
        </h2>
        <LiveAlert id="de-reveal-requests-error" variant="danger" isInline message={requestError} style={{ marginBottom: 8 }} />
        <Table aria-label="Open reveal requests" variant="compact">
          <Thead>
            <Tr>
              <Th>Node</Th>
              <Th>Requested by</Th>
              <Th>Reason</Th>
              <Th>Status</Th>
              <Th screenReaderText="Actions" />
            </Tr>
          </Thead>
          <Tbody>
            {requests.map((r) => (
              <Tr key={r.id}>
                <Td dataLabel="Node">
                  {r.node_name} <span className="bor-text-secondary">· {r.mapping_name || r.luks_uuid}</span>
                  {r.escrow_id && <span className="bor-text-secondary"> · earlier key {r.escrow_id.slice(0, 8)}</span>}
                </Td>
                <Td dataLabel="Requested by">
                  {r.requester_name}
                  <div className="bor-text-secondary">{new Date(r.created_at).toLocaleString()}</div>
                </Td>
                <Td dataLabel="Reason">{r.reason}</Td>
                <Td dataLabel="Status">
                  {r.status === "approved" ? (
                    <Label isCompact color="green" icon={<CheckCircleIcon />}>
                      Approved by {r.approver_name}
                    </Label>
                  ) : (
                    <Label isCompact color="orange" icon={<ExclamationTriangleIcon />}>
                      Waiting for approval
                    </Label>
                  )}
                  <div className="bor-text-secondary">until {new Date(r.expires_at).toLocaleString()}</div>
                </Td>
                <Td dataLabel="Actions" isActionCell>
                  <span style={{ display: "inline-flex", gap: 8, flexWrap: "wrap" }}>
                    {r.status === "pending" && canApprove && !r.mine && (
                      <>
                        <Button variant="primary" size="sm" isDisabled={requestBusy} onClick={() => setApproveTarget(r)}>
                          Approve
                        </Button>
                        <Button variant="secondary" size="sm" isDisabled={requestBusy} onClick={() => setDenyTarget(r)}>
                          Deny
                        </Button>
                      </>
                    )}
                    {r.mine && r.status === "approved" && canReveal && (
                      <Button variant="primary" size="sm" onClick={() => revealFor(r)}>
                        Show recovery key…
                      </Button>
                    )}
                    {r.mine && (
                      <Button variant="link" size="sm" isDanger isDisabled={requestBusy} onClick={() => void withdraw(r)}>
                        Withdraw
                      </Button>
                    )}
                  </span>
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      </section>
    );

  const rowActions = (v: LuksVolume): IAction[] => {
    const items: IAction[] = [];
    if (canReveal) {
      const blocked = !v.active_key ? "No confirmed recovery key is escrowed for this volume." : null;
      items.push({
        title: "Show recovery key…",
        onClick: () => setRevealTarget(v),
        isAriaDisabled: !!blocked,
        tooltipProps: blocked ? { content: blocked } : undefined,
      });
    }
    if (canRotate) {
      const pending = v.rotation_requested_at !== null;
      items.push({
        title: "Rotate now",
        onClick: () => {
          setRotateError(null);
          setRotateTarget(v);
        },
        isAriaDisabled: pending,
        tooltipProps: pending ? { content: "A rotation is already pending for this volume." } : undefined,
      });
    }
    return items;
  };

  const summaryCards = useMemo(() => {
    if (!summary) return null;
    return (
      <Gallery hasGutter minWidths={{ default: "160px" }} style={{ marginBottom: 16 }}>
        <StatCard title="Volumes" value={summary.volumes} color="blue" />
        <StatCard title="Keys escrowed" value={summary.escrowed_active} color="green" />
        <StatCard title="Rotations pending" value={summary.rotations_overdue} color={summary.rotations_overdue > 0 ? "orange" : "green"} />
        <StatCard title="Unencrypted mounts" value={summary.unencrypted_mounts} color={summary.unencrypted_mounts > 0 ? "red" : "green"} />
        <StatCard title="Externally managed" value={summary.externally_managed} color="grey" />
        <StatCard title="Clone suspects" value={summary.clone_suspects} color={summary.clone_suspects > 0 ? "red" : "green"} />
      </Gallery>
    );
  }, [summary]);

  return (
    <PageSection>
      {summary && !summary.escrow_configured && (
        <LiveAlert
          id="de-page-no-kek"
          variant="warning"
          isInline
          message="Recovery-key escrow is not configured on this server (BOR_ESCROW_KEK_FILE). Volumes are inventoried, but agents cannot escrow keys."
          style={{ marginBottom: 12 }}
        />
      )}
      {summaryCards}
      {requestsPanel}
      {error && <LiveAlert variant="danger" isInline message={error} style={{ marginBottom: 12 }} />}

      <BorToolbar
        searchValue={search}
        onSearchChange={(v) => {
          setSearch(v);
          setPage(1);
        }}
        searchAriaLabel="Search volumes"
        searchPlaceholder="Hostname, LUKS UUID, key ID or mapping name"
        onClearAll={() => {
          setSearch("");
          setPage(1);
        }}
      />

      {loading ? (
        <Spinner aria-label="Loading" />
      ) : volumes.length === 0 ? (
        <BorEmptyState
          isEmptyData={total === 0 && search.trim() === ""}
          itemsLabel="LUKS volumes"
          emptyTitle="No LUKS volumes reported yet"
          emptyBody="Volumes appear here once agents report their disk encryption inventory (a DiskEncryption policy is not required for the inventory)."
          onClearFilters={() => setSearch("")}
        />
      ) : (
        <>
          <Table aria-label="LUKS volumes" variant="compact">
            <Thead>
              <Tr>
                <Th>Node</Th>
                <Th>Mount</Th>
                <Th>
                  <abbr title="Linux Unified Key Setup">LUKS</abbr> UUID
                </Th>
                <Th>Protectors</Th>
                <Th>Recovery key</Th>
                <Th screenReaderText="Actions" />
              </Tr>
            </Thead>
            <Tbody>
              {volumes.map((v) => {
                const age = keyAgeDays(v);
                return (
                  <Tr key={v.id}>
                    <Td dataLabel="Node">
                      <strong>{v.node_name}</strong>
                      {v.orphaned_at && (
                        <Tooltip content="The node was deleted; the keys stay revealable until the retention elapses.">
                          <Label isCompact style={{ marginLeft: 6 }}>
                            orphaned
                          </Label>
                        </Tooltip>
                      )}
                      {v.clone_suspected && (
                        <Tooltip content="Several nodes report this LUKS UUID - cloned images share one volume key.">
                          <Label isCompact color="red" style={{ marginLeft: 6 }}>
                            clone?
                          </Label>
                        </Tooltip>
                      )}
                    </Td>
                    <Td dataLabel="Mount">{v.mountpoints.join(", ") || v.mapping_name || "-"}</Td>
                    <Td dataLabel="LUKS UUID">
                      <code>{v.luks_uuid}</code>
                    </Td>
                    <Td dataLabel="Protectors">{protectorLabels(v)}</Td>
                    <Td dataLabel="Recovery key">
                      {v.active_key ? (
                        <>
                          <code>{v.active_key.id.slice(0, 8)}</code>
                          {v.active_key.keyslot !== null && <> · slot {v.active_key.keyslot}</>}
                          {age !== null && <> · {age} day{age === 1 ? "" : "s"} old</>}
                          {v.active_key.reveal_count > 0 && <> · revealed {v.active_key.reveal_count}×</>}
                          {v.rotation_requested_at && (
                            <Label isCompact color="orange" style={{ marginLeft: 6 }}>
                              rotation pending
                            </Label>
                          )}
                          {recoveryKeyTypedAtBoot(v) && v.manual_unlock_at && (
                            <Tooltip content="The boot journal shows that somebody typed a key at the boot prompt, and the recovery key is the only key of this volume a person can type.">
                              <Label isCompact color="orange" icon={<ExclamationTriangleIcon />} style={{ marginLeft: 6 }} tabIndex={0}>
                                typed at boot {new Date(v.manual_unlock_at).toLocaleDateString()}
                              </Label>
                            </Tooltip>
                          )}
                        </>
                      ) : (
                        <span className="bor-text-secondary">not escrowed</span>
                      )}
                    </Td>
                    <Td dataLabel="Actions" isActionCell>
                      {rowActions(v).length > 0 && (
                        <ActionsColumn
                          items={rowActions(v)}
                          actionsToggle={({ onToggle, isOpen, isDisabled, toggleRef }) => (
                            <MenuToggle
                              ref={toggleRef}
                              aria-label={`Actions for volume ${v.mapping_name || v.luks_uuid} on ${v.node_name}`}
                              variant="plain"
                              onClick={onToggle}
                              isExpanded={isOpen}
                              isDisabled={isDisabled}
                              icon={<EllipsisVIcon />}
                            />
                          )}
                        />
                      )}
                    </Td>
                  </Tr>
                );
              })}
            </Tbody>
          </Table>
          <Pagination
            itemCount={total}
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

      <RevealKeyModal
        volume={revealTarget}
        onClose={() => {
          setRevealTarget(null);
          // A request may have been filed, withdrawn or used up.
          if (summary?.reveal_approval_required) reload();
        }}
      />
      <StepUpModal
        isOpen={approveTarget !== null}
        purpose={STEP_UP_PURPOSE_APPROVE_REVEAL}
        title="Approve this reveal?"
        confirmLabel="Approve"
        onConfirm={(token) => (approveTarget ? approve(approveTarget, token) : Promise.resolve())}
        onCancel={() => setApproveTarget(null)}
      >
        <p>
          <strong>{approveTarget?.requester_name}</strong> asked for the recovery key of{" "}
          <strong>{approveTarget?.node_name}</strong>: {approveTarget?.reason}
        </p>
        <p>Confirm that it is you before the key is released to them.</p>
      </StepUpModal>
      <ConfirmModal
        isOpen={denyTarget !== null}
        title="Deny this reveal request?"
        confirmLabel="Deny"
        isBusy={requestBusy}
        error={requestError}
        onConfirm={() => denyTarget && void decide(denyTarget, false)}
        onCancel={() => setDenyTarget(null)}
      >
        <p>
          <strong>{denyTarget?.requester_name}</strong> asked for the recovery key of{" "}
          <strong>{denyTarget?.node_name}</strong>: {denyTarget?.reason}
        </p>
      </ConfirmModal>
      <ConfirmModal
        isOpen={!!rotateTarget}
        title="Rotate the recovery key?"
        confirmLabel="Rotate"
        isBusy={rotateBusy}
        error={rotateError}
        onConfirm={() => void doRotate()}
        onCancel={() => setRotateTarget(null)}
      >
        <p>
          The agent on <strong>{rotateTarget?.node_name}</strong> escrows a new key for{" "}
          <code>{rotateTarget?.mapping_name || rotateTarget?.luks_uuid}</code> and wipes the old
          slot once the server confirms it. The device stays bootable throughout.
        </p>
      </ConfirmModal>
    </PageSection>
  );
};
