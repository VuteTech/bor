// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The server's own Tang responder on Settings -> Tang servers: where
// endpoints reach it, its signing key and the rotation of that key. Hidden
// while the responder is not enabled.

import React, { useCallback, useEffect, useState } from "react";
import { Button, Card, CardBody, CardTitle } from "@patternfly/react-core";

import { ConfirmModal } from "../../components/ConfirmModal";
import { useToast } from "../../components/ToastHost";
import { hasPermission } from "../../apiClient/permissions";
import {
  fetchTangResponder,
  rotateTangResponderSigningKey,
  TangResponderStatus,
} from "../../apiClient/diskEncryptionApi";

export const TangResponderPanel: React.FC = () => {
  const canRotate = hasPermission("tang_server:edit");
  const { addToast } = useToast();
  const [status, setStatus] = useState<TangResponderStatus | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setStatus(await fetchTangResponder());
    } catch {
      setStatus(null);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const rotate = async () => {
    setBusy(true);
    setError(null);
    try {
      await rotateTangResponderSigningKey();
      addToast({ variant: "success", title: "Signing key rotated", detail: "Agents bind again on their next sync" });
      setConfirmOpen(false);
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "The rotation failed");
    } finally {
      setBusy(false);
    }
  };

  if (!status?.enabled) return null;

  return (
    <Card isCompact style={{ marginBottom: 16 }}>
      <CardTitle>Bor Tang responder</CardTitle>
      <CardBody>
        <p>
          This server answers unlock requests at <code>{status.url}</code> with a separate key for
          every node. Policies select it with <strong>Use the Bor Tang responder</strong>.
        </p>
        <p className="bor-text-secondary" style={{ marginTop: 6 }}>
          {status.node_keys} node key{status.node_keys === 1 ? "" : "s"}
          {status.disabled_node_keys > 0 && `, ${status.disabled_node_keys} disabled (marked as lost)`}
          {status.signing_thumbprint && (
            <>
              {" · "}signing key <code>{status.signing_thumbprint.slice(0, 12)}…</code>
              {status.signing_key_since && ` since ${new Date(status.signing_key_since).toLocaleDateString()}`}
            </>
          )}
        </p>
        {canRotate && (
          <Button
            variant="secondary"
            size="sm"
            style={{ marginTop: 8 }}
            onClick={() => {
              setError(null);
              setConfirmOpen(true);
            }}
          >
            Rotate signing key…
          </Button>
        )}
        <ConfirmModal
          isOpen={confirmOpen}
          title="Rotate the signing key?"
          confirmLabel="Rotate"
          isBusy={busy}
          error={error}
          onConfirm={() => void rotate()}
          onCancel={() => setConfirmOpen(false)}
        >
          <p>
            The responder signs its advertisements with a new key. Machines keep unlocking with their
            existing bindings; each agent binds its volumes again with the new key on its next sync
            and removes the old binding.
          </p>
        </ConfirmModal>
      </CardBody>
    </Card>
  );
};
