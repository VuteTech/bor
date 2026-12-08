// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * useBindingConflictGuard - warns before a change makes two policies of the
 * same type set different values at the same priority on the same nodes.
 *
 * Agents apply neither value for such a key and report an error on both
 * policies, so the administrator should learn about it here first. The
 * warning never blocks: "anyway" proceeds, and a failed check proceeds too.
 */

import React, { useCallback, useState } from "react";
import { List, ListItem } from "@patternfly/react-core";
import { ConfirmModal } from "./ConfirmModal";
import { LiveAlert } from "./LiveAlert";
import {
  fetchBindingConflicts,
  type BindingConflict,
  type BindingConflictCheck,
} from "../apiClient/bindingsApi";

interface PendingWarning {
  conflicts: BindingConflict[];
  confirmLabel: string;
  proceed: () => void | Promise<void>;
}

const MAX_KEYS_SHOWN = 8;

const nodes = (n: number) => `${n} ${n === 1 ? "node" : "nodes"}`;

export const ConflictItem: React.FC<{ conflict: BindingConflict }> = ({ conflict }) => {
  const shown = conflict.keys.slice(0, MAX_KEYS_SHOWN);
  const more = conflict.keys.length - shown.length;
  return (
    <ListItem>
      <strong>{conflict.policy_name}</strong>
      {conflict.in_bundle ? " (from this bundle)" : ""}, bound to <strong>{conflict.group_name}</strong> at priority{" "}
      {conflict.priority} ({nodes(conflict.affected_nodes)} affected).{" "}
      {conflict.keys.length === 0 ? (
        "Both policies set values for the same policy type."
      ) : (
        <>
          Different values for: {shown.join(", ")}
          {more > 0 ? ` and ${more} more` : ""}.
        </>
      )}
    </ListItem>
  );
};

export function useBindingConflictGuard(): {
  /**
   * Runs the checks. Without conflicts (or when the check itself fails)
   * onClear runs; with conflicts the warning opens and proceed runs only
   * after the administrator confirms.
   */
  guard: (
    checks: BindingConflictCheck[] | (() => Promise<BindingConflictCheck[]>),
    confirmLabel: string,
    proceed: () => void | Promise<void>,
    onClear?: () => void | Promise<void>,
  ) => Promise<void>;
  /** Render once in the page. */
  conflictModal: React.ReactNode;
} {
  const [pending, setPending] = useState<PendingWarning | null>(null);
  const [busy, setBusy] = useState(false);

  const guard = useCallback(
    async (
      checks: BindingConflictCheck[] | (() => Promise<BindingConflictCheck[]>),
      confirmLabel: string,
      proceed: () => void | Promise<void>,
      onClear?: () => void | Promise<void>,
    ) => {
      let conflicts: BindingConflict[] = [];
      try {
        const list = typeof checks === "function" ? await checks() : checks;
        conflicts = (await Promise.all(list.map(fetchBindingConflicts))).flat();
      } catch {
        // The check is advice only: never let it stand in the way.
      }
      if (conflicts.length === 0) {
        await (onClear ?? proceed)();
        return;
      }
      setPending({ conflicts, confirmLabel, proceed });
    },
    [],
  );

  const confirm = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      await pending.proceed();
    } finally {
      setBusy(false);
      setPending(null);
    }
  };

  const conflictModal = (
    <ConfirmModal
      isOpen={pending !== null}
      title="Conflicting policies at the same priority"
      confirmLabel={pending?.confirmLabel ?? "Bind anyway"}
      isDanger
      isBusy={busy}
      onConfirm={confirm}
      onCancel={() => setPending(null)}
    >
      {pending && (
        <>
          <LiveAlert
            variant="warning"
            isInline
            message="Warning: nodes will not apply the conflicting settings"
          >
            When two policies of the same type set different values at the same priority, nodes apply
            neither value and report an error on both policies. Give one binding a different priority to
            choose which policy wins.
          </LiveAlert>
          <List aria-label="Conflicting policies">
            {pending.conflicts.map((c, i) => (
              <ConflictItem key={`${c.policy_id}-${c.group_id}-${i}`} conflict={c} />
            ))}
          </List>
        </>
      )}
    </ConfirmModal>
  );

  return { guard, conflictModal };
}
