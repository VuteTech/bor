// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The "Network unlock" block of the node details: the state of the node's
// key at the server's own Tang responder and the "Mark as lost" action.
// It stays out of the node page when the server does not run the responder
// and the node has no key.

import React, { useCallback, useEffect, useState } from "react";
import { Button, FormGroup, Label, TextInput, Title } from "@patternfly/react-core";
import CheckCircleIcon from "@patternfly/react-icons/dist/esm/icons/check-circle-icon";
import BanIcon from "@patternfly/react-icons/dist/esm/icons/ban-icon";

import { ConfirmModal } from "../../components/ConfirmModal";
import { useToast } from "../../components/ToastHost";
import { hasPermission } from "../../apiClient/permissions";
import {
  fetchNodeNetworkUnlock,
  markNodeLost,
  NodeNetworkUnlock,
  restoreLostNode,
} from "../../apiClient/diskEncryptionApi";

interface Props {
  nodeId: string;
  nodeName: string;
  /** Called after the node was marked as lost, so the caller can reload it. */
  onMarkedLost?: () => void;
}

export const NodeNetworkUnlockSection: React.FC<Props> = ({ nodeId, nodeName, onMarkedLost }) => {
  const canMarkLost = hasPermission("node:mark_lost");
  const { addToast } = useToast();

  const [state, setState] = useState<NodeNetworkUnlock | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setState(await fetchNodeNetworkUnlock(nodeId));
    } catch {
      // The block is an addition to the node details: without an answer it
      // stays hidden instead of showing an error of its own.
      setState(null);
    }
  }, [nodeId]);

  useEffect(() => {
    setState(null);
    void load();
  }, [load]);

  const doMarkLost = async () => {
    setBusy(true);
    setError(null);
    try {
      await markNodeLost(nodeId, reason.trim());
      addToast({ variant: "success", title: "Node marked as lost", detail: nodeName });
      setConfirmOpen(false);
      setReason("");
      await load();
      onMarkedLost?.();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to mark the node as lost");
    } finally {
      setBusy(false);
    }
  };

  const doRestore = async () => {
    setBusy(true);
    setError(null);
    try {
      await restoreLostNode(nodeId, reason.trim());
      addToast({ variant: "success", title: "Node restored", detail: nodeName });
      setRestoreOpen(false);
      setReason("");
      await load();
      onMarkedLost?.();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to restore the node");
    } finally {
      setBusy(false);
    }
  };

  if (!state || (!state.responder_enabled && !state.key && !state.lost_at && !state.reenroll_until)) return null;
  const key = state.key;
  const lost = !!state.lost_at;

  return (
    <>
      <Title headingLevel="h4" size="md" style={{ marginTop: "1rem", marginBottom: "0.5rem" }}>
        Network unlock
      </Title>
      <div style={{ marginBottom: "0.5rem" }}>
        {lost && state.lost_at && (
          <div style={{ marginBottom: "0.25rem" }}>
            <Label isCompact color="red" icon={<BanIcon />}>
              Marked as lost {new Date(state.lost_at).toLocaleString()}
            </Label>
          </div>
        )}
        {state.reenroll_until && (
          <div className="bor-text-secondary" style={{ marginBottom: "0.25rem" }}>
            Restored. The machine can enroll again into this node until{" "}
            {new Date(state.reenroll_until).toLocaleString()}.
          </div>
        )}
        {!key && <span className="bor-text-secondary">This node has no key at the Bor Tang responder.</span>}
        {key?.status === "active" && (
          <Label isCompact color="green" icon={<CheckCircleIcon />}>
            Key active
          </Label>
        )}
        {key?.status === "disabled" && (
          <Label isCompact color="red" icon={<BanIcon />}>
            Key disabled{key.disabled_at ? ` ${new Date(key.disabled_at).toLocaleString()}` : ""}
          </Label>
        )}
        {key && (
          <div className="bor-text-secondary" style={{ marginTop: "0.25rem" }}>
            {key.use_count === 0
              ? "Never used to unlock"
              : `Unlocked ${key.use_count} time${key.use_count === 1 ? "" : "s"}` +
                (key.last_used_at ? `, last ${new Date(key.last_used_at).toLocaleString()}` : "")}
          </div>
        )}
      </div>
      {canMarkLost && lost && (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            setError(null);
            setRestoreOpen(true);
          }}
        >
          Restore…
        </Button>
      )}
      <ConfirmModal
        isOpen={restoreOpen}
        title="Restore this node?"
        confirmLabel="Restore"
        isBusy={busy}
        error={error}
        onConfirm={() => void doRestore()}
        onCancel={() => setRestoreOpen(false)}
      >
        <p>
          Use this when <strong>{nodeName}</strong> was found and is back in trusted hands. Its
          network unlock works again, and for 24 hours the machine can enroll again into this node
          with an enrollment token. Its old certificate stays revoked.
        </p>
        <FormGroup label="Reason (recorded in the audit log)" fieldId="restore-lost-reason">
          <TextInput
            id="restore-lost-reason"
            value={reason}
            maxLength={500}
            onChange={(_e, v) => setReason(v)}
            isDisabled={busy}
          />
        </FormGroup>
      </ConfirmModal>
      {canMarkLost && !lost && key?.status !== "disabled" && (
        <Button
          variant="danger"
          size="sm"
          onClick={() => {
            setError(null);
            setConfirmOpen(true);
          }}
        >
          Mark as lost…
        </Button>
      )}
      <ConfirmModal
        isOpen={confirmOpen}
        title="Mark this node as lost?"
        confirmLabel="Mark as lost"
        isDanger
        confirmPhrase={nodeName}
        confirmPhraseLabel={`Type the node name (${nodeName}) to confirm`}
        isBusy={busy}
        error={error}
        onConfirm={() => void doMarkLost()}
        onCancel={() => setConfirmOpen(false)}
      >
        <p>
          The server stops answering unlock requests for <strong>{nodeName}</strong> and revokes its
          agent certificate. The machine no longer unlocks its disk from the network and no longer
          receives policies.
        </p>
        <p>
          If the machine is found again, <strong>Restore</strong> turns its network unlock back on
          and lets it enroll again.
        </p>
        <FormGroup label="Reason (recorded in the audit log)" fieldId="mark-lost-reason">
          <TextInput
            id="mark-lost-reason"
            value={reason}
            maxLength={500}
            onChange={(_e, v) => setReason(v)}
            isDisabled={busy}
          />
        </FormGroup>
      </ConfirmModal>
    </>
  );
};
