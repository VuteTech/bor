// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * SecretModal - creates a secret, changes what describes one, or
 * replaces its value. A value is typed and sent; it is never loaded.
 */

import React, { useEffect, useState } from "react";
import {
  Button,
  Checkbox,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  Radio,
  TextArea,
  TextInput,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import type { NodeGroup } from "../../apiClient/nodeGroupsApi";
import {
  createSecret,
  replaceSecretValue,
  Secret,
  SECRET_KIND_LABELS,
  updateSecret,
} from "../../apiClient/secretsApi";

export type SecretModalMode = "create" | "edit" | "replace";

interface Props {
  isOpen: boolean;
  mode: SecretModalMode;
  /** The secret to edit or replace; null to create one. */
  initial: Secret | null;
  kinds: string[];
  groups: NodeGroup[];
  /** The caller may make a secret available to all node groups. */
  canCreateAll: boolean;
  /** An external secret store is configured. */
  hasExternalStore: boolean;
  onSaved: (saved: Secret) => void;
  onClose: () => void;
}

const TITLES: Record<SecretModalMode, string> = {
  create: "Add secret",
  edit: "Edit secret",
  replace: "Replace value",
};

export const SecretModal: React.FC<Props> = ({ isOpen, mode, initial, kinds, groups, canCreateAll, hasExternalStore, onSaved, onClose }) => {
  const [name, setName] = useState("");
  const [kind, setKind] = useState("generic");
  const [description, setDescription] = useState("");
  const [scoped, setScoped] = useState(false);
  const [groupIds, setGroupIds] = useState<Set<string>>(new Set());
  const [source, setSource] = useState<"value" | "external">("value");
  const [value, setValue] = useState("");
  const [multiline, setMultiline] = useState(false);
  const [externalRef, setExternalRef] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setName(initial?.name ?? "");
    setKind(initial?.kind ?? "password");
    setDescription(initial?.description ?? "");
    setScoped(initial ? initial.scoped : !canCreateAll);
    setGroupIds(new Set(initial?.node_group_ids ?? []));
    setSource("value");
    setValue("");
    setMultiline(false);
    setExternalRef("");
    setError(null);
    setBusy(false);
  }, [isOpen, initial, canCreateAll]);

  // The typed value does not stay in memory after the dialog closes.
  const close = () => {
    setValue("");
    onClose();
  };

  const toggleGroup = (id: string, on: boolean) =>
    setGroupIds((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });

  const describes = mode !== "replace";
  const takesValue = mode !== "edit";
  const scopeOk = !scoped || groupIds.size > 0;
  const valueOk = !takesValue || (source === "value" ? value !== "" : externalRef.trim() !== "");
  const canSave = (!describes || (name.trim() !== "" && scopeOk)) && valueOk;

  const doSave = async () => {
    setBusy(true);
    setError(null);
    try {
      let saved: Secret;
      if (mode === "replace" && initial) {
        saved = await replaceSecretValue(initial.id, value);
      } else if (mode === "edit" && initial) {
        saved = await updateSecret(initial.id, {
          name: name.trim(),
          kind,
          description,
          scoped,
          node_group_ids: scoped ? [...groupIds] : [],
        });
      } else {
        saved = await createSecret({
          name: name.trim(),
          kind,
          description,
          scoped,
          node_group_ids: scoped ? [...groupIds] : [],
          ...(source === "value" ? { value } : { external_ref: externalRef.trim() }),
        });
      }
      setValue("");
      onSaved(saved);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Saving the secret failed");
    } finally {
      setBusy(false);
    }
  };

  const errorId = "secret-modal-error";
  const title = TITLES[mode];

  return (
    <Modal variant={ModalVariant.medium} isOpen={isOpen} onClose={close} aria-label={title}>
      <ModalHeader title={title} description={mode === "replace" && initial ? initial.name : undefined} />
      <ModalBody>
        <Form onSubmit={(e) => e.preventDefault()}>
          {describes && (
            <>
              <FormGroup label="Name" isRequired fieldId="secret-name">
                <TextInput
                  id="secret-name"
                  value={name}
                  onChange={(_e, v) => setName(v)}
                  isRequired
                  maxLength={128}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? errorId : undefined}
                />
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem>Policy authors choose the secret by this name.</HelperTextItem>
                  </HelperText>
                </FormHelperText>
              </FormGroup>
              <FormGroup label="Kind" fieldId="secret-kind">
                <FormSelect id="secret-kind" value={kind} onChange={(_e, v) => setKind(v)}>
                  {kinds.map((k) => (
                    <FormSelectOption key={k} value={k} label={SECRET_KIND_LABELS[k] ?? k} />
                  ))}
                </FormSelect>
              </FormGroup>
              <FormGroup label="Description" fieldId="secret-description">
                <TextInput id="secret-description" value={description} onChange={(_e, v) => setDescription(v)} maxLength={1024} />
              </FormGroup>
            </>
          )}

          {mode === "create" && hasExternalStore && canCreateAll && (
            <FormGroup label="Where the value is kept" role="radiogroup" fieldId="secret-source" isInline>
              <Radio
                id="secret-source-value"
                name="secret-source"
                label="Enter the value here"
                isChecked={source === "value"}
                onChange={() => setSource("value")}
              />
              <Radio
                id="secret-source-external"
                name="secret-source"
                label="Read it from the external secret store"
                isChecked={source === "external"}
                onChange={() => setSource("external")}
              />
            </FormGroup>
          )}

          {takesValue && source === "value" && (
            <FormGroup label={mode === "replace" ? "New value" : "Value"} isRequired fieldId="secret-value">
              {multiline ? (
                <TextArea
                  id="secret-value"
                  value={value}
                  onChange={(_e, v) => setValue(v)}
                  isRequired
                  rows={8}
                  autoComplete="off"
                  spellCheck={false}
                  resizeOrientation="vertical"
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? errorId : undefined}
                />
              ) : (
                <TextInput
                  id="secret-value"
                  type="password"
                  autoComplete="new-password"
                  value={value}
                  onChange={(_e, v) => setValue(v)}
                  isRequired
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? errorId : undefined}
                />
              )}
              <Checkbox
                id="secret-multiline"
                label="The value has several lines (a key file, for example)"
                isChecked={multiline}
                onChange={(_e, v) => setMultiline(v)}
                style={{ marginTop: "0.5rem" }}
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>
                    {mode === "replace"
                      ? "The nodes that use the secret get the new value right away. The old value is gone."
                      : "Stored encrypted. It cannot be shown again, only replaced."}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          )}

          {takesValue && source === "external" && (
            <FormGroup label="Path in the external secret store" isRequired fieldId="secret-external-ref">
              <TextInput
                id="secret-external-ref"
                value={externalRef}
                onChange={(_e, v) => setExternalRef(v)}
                placeholder="team/wifi#psk"
                isRequired
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? errorId : undefined}
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>
                    The path below the key-value mount, optionally followed by # and the name of the field
                    (the field <code>value</code> otherwise). Bor reads the value when a policy needs it and
                    never changes it.
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          )}

          {describes && (
            <FormGroup label="Available to" role="radiogroup" fieldId="secret-scope">
              <Radio
                id="secret-scope-all"
                name="secret-scope"
                label="All node groups"
                isChecked={!scoped}
                onChange={() => setScoped(false)}
                isDisabled={!canCreateAll}
                description={canCreateAll ? undefined : "Needs a role that is not limited to node groups."}
              />
              <Radio
                id="secret-scope-groups"
                name="secret-scope"
                label="Selected node groups"
                isChecked={scoped}
                onChange={() => setScoped(true)}
                description="Only nodes of these groups receive the value, and only their administrators see the secret."
              />
              {scoped && (
                <div role="group" aria-label="Node groups" style={{ marginTop: "0.5rem", marginLeft: "1.5rem", maxHeight: "12rem", overflowY: "auto" }}>
                  {groups.length === 0 && <span className="bor-text-secondary">There are no node groups.</span>}
                  {groups.map((g) => (
                    <Checkbox
                      key={g.id}
                      id={`secret-group-${g.id}`}
                      label={g.name}
                      isChecked={groupIds.has(g.id)}
                      onChange={(_e, v) => toggleGroup(g.id, v)}
                    />
                  ))}
                </div>
              )}
            </FormGroup>
          )}

          <LiveAlert id={errorId} variant="danger" isInline message={error} />
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button variant="primary" onClick={() => void doSave()} isDisabled={!canSave || busy} isLoading={busy}>
          {mode === "create" ? "Add secret" : mode === "replace" ? "Replace value" : "Save"}
        </Button>
        <Button variant="link" onClick={close} isDisabled={busy}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
};
