// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * SecretsTab - Settings -> Secrets: the secrets the server keeps for
 * policies. A secret has a name, a value nobody can read back, and the
 * node groups it is for.
 */

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { Button, Label, MenuToggle, Spinner, Tooltip } from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td, ActionsColumn, IAction } from "@patternfly/react-table";
import EllipsisVIcon from "@patternfly/react-icons/dist/esm/icons/ellipsis-v-icon";
import PlusCircleIcon from "@patternfly/react-icons/dist/esm/icons/plus-circle-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { BorToolbar } from "../../components/BorToolbar";
import { BorEmptyState } from "../../components/BorEmptyState";
import { ConfirmModal } from "../../components/ConfirmModal";
import { useToast } from "../../components/ToastHost";
import { hasGlobalPermission } from "../../apiClient/permissions";
import { fetchNodeGroups, NodeGroup } from "../../apiClient/nodeGroupsApi";
import {
  deleteSecret,
  fetchSecretBackendStatus,
  fetchSecrets,
  rewrapSecrets,
  Secret,
  SECRET_BACKEND_LABELS,
  SECRET_KIND_LABELS,
  SecretList,
  secretRef,
} from "../../apiClient/secretsApi";
import { invalidateSecretsCache } from "../../apiClient/useSecrets";
import { SecretModal, SecretModalMode } from "./SecretModal";

function formatWhen(ts: string | undefined): string {
  if (!ts) return "Never";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

const EMPTY: SecretList = { secrets: [], backends: [], default_backend: "builtin", kinds: [], can_create: false, can_create_all: false };

export const SecretsTab: React.FC = () => {
  const canRewrap = hasGlobalPermission("secret:manage");
  const { addToast } = useToast();

  const [list, setList] = useState<SecretList>(EMPTY);
  const [groups, setGroups] = useState<NodeGroup[]>([]);
  const [backendErrors, setBackendErrors] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [modal, setModal] = useState<{ open: boolean; mode: SecretModalMode; secret: Secret | null }>({ open: false, mode: "create", secret: null });
  const [deleteTarget, setDeleteTarget] = useState<Secret | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [rewrapOpen, setRewrapOpen] = useState(false);
  const [rewrapBusy, setRewrapBusy] = useState(false);
  const [rewrapError, setRewrapError] = useState<string | null>(null);

  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    invalidateSecretsCache();
    fetchSecrets()
      .then(setList)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Failed to load the secrets"))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    reload();
    fetchNodeGroups()
      .then(setGroups)
      .catch(() => setGroups([]));
    fetchSecretBackendStatus()
      .then((st) =>
        setBackendErrors(
          Object.entries(st.backends)
            .filter(([name, problem]) => problem !== "" && name === st.default_backend)
            .map(([name, problem]) => `${SECRET_BACKEND_LABELS[name] ?? name}: ${problem}`),
        ),
      )
      .catch(() => setBackendErrors([]));
  }, [reload]);

  const groupName = useMemo(() => {
    const names = new Map(groups.map((g) => [g.id, g.name]));
    return (id: string) => names.get(id) ?? "another node group";
  }, [groups]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return list.secrets;
    return list.secrets.filter((s) => [s.name, s.description, s.kind].some((v) => v.toLowerCase().includes(q)));
  }, [list.secrets, search]);

  const hasExternalStore = list.backends.includes("vault-kv");

  const copyReference = async (s: Secret) => {
    try {
      await navigator.clipboard.writeText(secretRef(s.id));
      addToast({ variant: "success", title: "Reference copied", detail: "It names the secret and holds no value." });
    } catch {
      addToast({ variant: "danger", title: "Copying failed", detail: secretRef(s.id) });
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await deleteSecret(deleteTarget.id);
      addToast({ variant: "success", title: "Secret deleted", detail: deleteTarget.name });
      setDeleteTarget(null);
      reload();
    } catch (e: unknown) {
      setDeleteError(e instanceof Error ? e.message : "Delete failed");
    } finally {
      setDeleteBusy(false);
    }
  };

  const handleRewrap = async () => {
    setRewrapBusy(true);
    setRewrapError(null);
    try {
      const res = await rewrapSecrets();
      addToast({
        variant: res.failed > 0 ? "warning" : "success",
        title: res.failed > 0 ? "Some secrets could not be re-encrypted" : "Secrets re-encrypted",
        detail: `${res.rewrapped} re-encrypted, ${res.failed} failed`,
      });
      setRewrapOpen(false);
    } catch (e: unknown) {
      setRewrapError(e instanceof Error ? e.message : "Re-encrypting failed");
    } finally {
      setRewrapBusy(false);
    }
  };

  const rowActions = (s: Secret): IAction[] => {
    const items: IAction[] = [{ title: "Copy reference", onClick: () => void copyReference(s) }];
    if (!s.can_manage) return items;
    items.push({ isSeparator: true });
    items.push({
      title: "Replace value",
      onClick: () => setModal({ open: true, mode: "replace", secret: s }),
      isAriaDisabled: s.external,
      tooltipProps: s.external ? { content: "The value is maintained in the external secret store." } : undefined,
    });
    items.push({ title: "Edit", onClick: () => setModal({ open: true, mode: "edit", secret: s }) });
    items.push({ isSeparator: true });
    items.push({
      title: "Delete",
      isDanger: true,
      isAriaDisabled: s.used_count > 0,
      tooltipProps: s.used_count > 0 ? { content: "Policies use this secret. Remove it from them first." } : undefined,
      onClick: () => {
        setDeleteError(null);
        setDeleteTarget(s);
      },
    });
    return items;
  };

  const usedBy = (s: Secret) => {
    if (s.used_count === 0) return <span className="bor-text-secondary">Not used</span>;
    if (s.used_by.length === 0) return `${s.used_count} ${s.used_count === 1 ? "use" : "uses"}`;
    return s.used_by.map((p) => (
      <div key={p.id || `${p.type}:${p.name}`}>
        {p.id ? <Link to={`/policies/${p.id}/edit`}>{p.name}</Link> : p.name}
      </div>
    ));
  };

  const scope = (s: Secret) => {
    if (!s.scoped) return "All node groups";
    const ids = s.node_group_ids ?? [];
    if (ids.length === 0) {
      return (
        <Tooltip content="Its node groups were deleted. No node receives the value until node groups are chosen again.">
          <Label color="orange" isCompact>No node group</Label>
        </Tooltip>
      );
    }
    return ids.map((id) => <div key={id}>{groupName(id)}</div>);
  };

  const addButton = (variant: "primary") =>
    list.can_create ? (
      <Button variant={variant} icon={<PlusCircleIcon />} onClick={() => setModal({ open: true, mode: "create", secret: null })}>
        Add secret
      </Button>
    ) : undefined;

  return (
    <div>
      <p style={{ marginBottom: 12 }}>
        Passwords, keys and tokens that policies use. A policy holds only the name of a secret; the value is stored
        encrypted, reaches a node together with the policy, and cannot be read here or through the{" "}
        <abbr title="Application Programming Interface">API</abbr>. Replacing a value updates every node that uses it,
        without a new version of the policy.
      </p>
      {error && <LiveAlert variant="danger" isInline message={error} style={{ marginBottom: 12 }} />}
      {backendErrors.map((msg) => (
        <LiveAlert key={msg} variant="warning" isInline message={`New secrets cannot be stored. ${msg}`} style={{ marginBottom: 12 }} />
      ))}

      <BorToolbar
        searchValue={search}
        onSearchChange={setSearch}
        searchAriaLabel="Search secrets"
        searchPlaceholder="Search by name or description"
        onClearAll={() => setSearch("")}
      >
        {addButton("primary")}
        {canRewrap && list.secrets.length > 0 && (
          <Button variant="secondary" onClick={() => { setRewrapError(null); setRewrapOpen(true); }}>
            Re-encrypt with the current key
          </Button>
        )}
      </BorToolbar>

      {loading ? (
        <Spinner aria-label="Loading" />
      ) : filtered.length === 0 ? (
        <BorEmptyState
          isEmptyData={list.secrets.length === 0}
          itemsLabel="secrets"
          emptyTitle="No secrets"
          emptyBody="Add a secret here, or type one into a policy: it is stored as a secret when the policy is saved."
          action={addButton("primary")}
          onClearFilters={() => setSearch("")}
        />
      ) : (
        <Table aria-label="Secrets" variant="compact">
          <Thead>
            <Tr>
              <Th>Name</Th>
              <Th>Kind</Th>
              <Th>Available to</Th>
              <Th>Used by</Th>
              <Th modifier="nowrap">Version</Th>
              <Th>Last changed</Th>
              <Th>Last used</Th>
              <Th screenReaderText="Actions" />
            </Tr>
          </Thead>
          <Tbody>
            {filtered.map((s) => (
              <Tr key={s.id}>
                <Td dataLabel="Name">
                  <strong>{s.name}</strong>
                  {s.description && <div className="bor-text-secondary">{s.description}</div>}
                  {s.backend !== "builtin" && (
                    <div className="bor-text-secondary">
                      {s.external ? "Read from the external secret store" : SECRET_BACKEND_LABELS[s.backend] ?? s.backend}
                      {s.external_ref && s.external ? `: ${s.external_ref}` : ""}
                    </div>
                  )}
                </Td>
                <Td dataLabel="Kind">{SECRET_KIND_LABELS[s.kind] ?? s.kind}</Td>
                <Td dataLabel="Available to">{scope(s)}</Td>
                <Td dataLabel="Used by">{usedBy(s)}</Td>
                <Td dataLabel="Version">{s.external ? "-" : s.version}</Td>
                <Td dataLabel="Last changed">
                  {formatWhen(s.updated_at)}
                  {s.updated_by && <div className="bor-text-secondary">by {s.updated_by}</div>}
                </Td>
                <Td dataLabel="Last used">{formatWhen(s.last_used_at)}</Td>
                <Td dataLabel="Actions" isActionCell>
                  <ActionsColumn
                    items={rowActions(s)}
                    actionsToggle={({ onToggle, isOpen, isDisabled, toggleRef }) => (
                      <MenuToggle
                        ref={toggleRef}
                        aria-label={`Actions for secret ${s.name}`}
                        variant="plain"
                        onClick={onToggle}
                        isExpanded={isOpen}
                        isDisabled={isDisabled}
                        icon={<EllipsisVIcon />}
                      />
                    )}
                  />
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}

      <SecretModal
        isOpen={modal.open}
        mode={modal.mode}
        initial={modal.secret}
        kinds={list.kinds}
        groups={groups}
        canCreateAll={list.can_create_all}
        hasExternalStore={hasExternalStore}
        onSaved={(saved) => {
          const title = modal.mode === "create" ? "Secret added" : modal.mode === "replace" ? "Value replaced" : "Secret updated";
          setModal({ open: false, mode: "create", secret: null });
          addToast({ variant: "success", title, detail: saved.name });
          reload();
        }}
        onClose={() => setModal({ open: false, mode: "create", secret: null })}
      />
      <ConfirmModal
        isOpen={!!deleteTarget}
        title="Delete secret"
        confirmLabel="Delete"
        isDanger
        confirmPhrase={deleteTarget?.name}
        isBusy={deleteBusy}
        error={deleteError}
        onConfirm={() => void handleDelete()}
        onCancel={() => setDeleteTarget(null)}
      >
        <p>
          This deletes <strong>{deleteTarget?.name}</strong> and its value for good. The value cannot be recovered.
        </p>
      </ConfirmModal>
      <ConfirmModal
        isOpen={rewrapOpen}
        title="Re-encrypt the secrets"
        confirmLabel="Re-encrypt"
        isBusy={rewrapBusy}
        error={rewrapError}
        onConfirm={() => void handleRewrap()}
        onCancel={() => setRewrapOpen(false)}
      >
        <p>
          After the key that protects the secrets was changed, this encrypts every stored value again with the
          current key, so the previous key can be retired. The values themselves do not change and nodes are not
          contacted.
        </p>
      </ConfirmModal>
    </div>
  );
};
