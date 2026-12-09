// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * SecretPicker - chooses a secret of the secrets manager for a field:
 * a list that filters as the user types, with an entry at its end that
 * creates a secret in a dialog and chooses it, so the author does not
 * have to leave the form to prepare one.
 */

import React, { useEffect, useMemo, useRef, useState } from "react";

import { fetchNodeGroups, NodeGroup } from "../apiClient/nodeGroupsApi";
import { Secret, SECRET_KIND_LABELS, secretRef } from "../apiClient/secretsApi";
import { invalidateSecretsCache, useSecrets } from "../apiClient/useSecrets";
import { SecretModal } from "../views/Settings/SecretModal";
import { SearchableSelect } from "./SearchableSelect";
import { useToast } from "./ToastHost";

export interface SecretPickerProps {
  /**
   * Id of the field. The text input carries it, and so must the element
   * the form shows once a secret is chosen: the focus moves there after
   * a secret is created.
   */
  id: string;
  /** Receives the reference to the chosen secret. */
  onChoose: (ref: string) => void;
  /**
   * Only secrets for all node groups qualify, and a new one is created
   * for all node groups.
   */
  allGroupsOnly?: boolean;
  isDisabled?: boolean;
  style?: React.CSSProperties;
}

/**
 * Whether the user has anything to pick: a stored secret, or the right
 * to create one.
 */
export function useCanPickSecret(allGroupsOnly?: boolean): boolean {
  const { secrets, canList, list } = useSecrets();
  if (!canList) return false;
  if (allGroupsOnly) return list.can_create_all || secrets.some((s) => !s.scoped);
  return list.can_create || secrets.length > 0;
}

export const SecretPicker: React.FC<SecretPickerProps> = ({ id, onChoose, allGroupsOnly, isDisabled, style }) => {
  const { secrets, list } = useSecrets();
  const { addToast } = useToast();
  const [creating, setCreating] = useState(false);
  const [groups, setGroups] = useState<NodeGroup[]>([]);
  const wrapRef = useRef<HTMLDivElement>(null);

  const canCreate = allGroupsOnly ? list.can_create_all : list.can_create;

  // The dialog offers the node groups; a user who may not list them
  // gets none.
  useEffect(() => {
    if (!creating || allGroupsOnly) return;
    let live = true;
    fetchNodeGroups()
      .then((g) => {
        if (live) setGroups(g);
      })
      .catch(() => {
        if (live) setGroups([]);
      });
    return () => {
      live = false;
    };
  }, [creating, allGroupsOnly]);

  const options = useMemo(
    () =>
      secrets
        .filter((s) => !allGroupsOnly || !s.scoped)
        .map((s) => ({
          value: s.id,
          label: s.name,
          description: [SECRET_KIND_LABELS[s.kind] ?? s.kind, s.scoped ? "selected node groups only" : "", s.description]
            .filter(Boolean)
            .join(" - "),
        })),
    [secrets, allGroupsOnly],
  );

  // The entry that opened the dialog is gone by the time it closes, so
  // the focus is put back by hand.
  const focusLater = (find: () => HTMLElement | null | undefined) => window.setTimeout(() => find()?.focus(), 50);

  const onSaved = (saved: Secret) => {
    setCreating(false);
    invalidateSecretsCache();
    addToast({ variant: "success", title: "Secret added", detail: saved.name });
    onChoose(secretRef(saved.id));
    // The form now shows the chosen secret under the same id.
    focusLater(() => document.getElementById(id)?.querySelector<HTMLElement>("button") ?? document.getElementById(id));
  };

  const onClose = () => {
    setCreating(false);
    focusLater(() => wrapRef.current?.querySelector<HTMLElement>("input"));
  };

  return (
    <div ref={wrapRef} style={style}>
      <SearchableSelect
        inputId={id}
        options={options}
        selected=""
        onSelect={(v) => {
          if (v) onChoose(secretRef(v));
        }}
        ariaLabel="Choose a stored secret"
        placeholder={options.length > 0 ? "Search the stored secrets" : "No stored secrets yet"}
        isDisabled={isDisabled}
        action={canCreate ? { label: "Create a new secret", onClick: () => setCreating(true) } : undefined}
      />
      <SecretModal
        isOpen={creating}
        mode="create"
        initial={null}
        kinds={list.kinds}
        groups={groups}
        canCreateAll={list.can_create_all}
        hasExternalStore={list.backends.includes("vault-kv")}
        allGroupsOnly={allGroupsOnly}
        onSaved={onSaved}
        onClose={onClose}
      />
    </div>
  );
};
