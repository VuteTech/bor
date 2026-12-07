// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * CryptoPlanModal - the remediation plan entry of one cryptography
 * finding: who owns moving it to approved algorithms, how and by when.
 */

import React, { useEffect, useState } from "react";
import {
  Button,
  Form,
  FormGroup,
  FormSelect,
  FormSelectOption,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  TextArea,
  TextInput,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import {
  CRYPTO_PLAN_CRITICALITY_LABELS,
  CRYPTO_PLAN_PATH_LABELS,
  CRYPTO_PLAN_STATUS_LABELS,
  saveCryptoPlan,
  type CryptoFinding,
  type CryptoPlan,
  type CryptoPlanCriticality,
  type CryptoPlanPath,
  type CryptoPlanStatus,
} from "../../apiClient/cryptoInventoryApi";

interface CryptoPlanModalProps {
  /** The finding being planned; null closes the dialog. */
  finding: CryptoFinding | null;
  /** What the finding is, in words, for the dialog's description. */
  findingLabel: string;
  /** The finding's current entry, if it has one. */
  plan?: CryptoPlan;
  onClose: () => void;
  /** Called after a save. */
  onChanged: () => void;
  /** Asks to remove the finding's entry; the caller confirms it. */
  onRemove: () => void;
}

export const CryptoPlanModal: React.FC<CryptoPlanModalProps> = ({ finding, findingLabel, plan, onClose, onChanged, onRemove }) => {
  const [owner, setOwner] = useState("");
  const [criticality, setCriticality] = useState<CryptoPlanCriticality>("medium");
  const [path, setPath] = useState<CryptoPlanPath>("reconfigure");
  const [status, setStatus] = useState<CryptoPlanStatus>("open");
  const [dueDate, setDueDate] = useState("");
  const [notes, setNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!finding) return;
    setOwner(plan?.owner ?? "");
    setCriticality(plan?.criticality ?? "medium");
    setPath(plan?.path_forward ?? "reconfigure");
    setStatus(plan?.status ?? "open");
    setDueDate(plan?.due_date ?? "");
    setNotes(plan?.notes ?? "");
    setError(null);
  }, [finding, plan]);

  const save = () => {
    if (!finding) return;
    setSaving(true);
    setError(null);
    saveCryptoPlan({
          category: finding.category,
          component: finding.component,
          usage: finding.usage,
          algorithm: finding.algorithm,
          parameter: finding.parameter ?? "",
          owner,
          criticality,
          path_forward: path,
          status,
          due_date: dueDate,
          notes,
    })
      .then(() => {
        onChanged();
        onClose();
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to save the plan"))
      .finally(() => setSaving(false));
  };

  return (
    <Modal variant={ModalVariant.small} isOpen={finding !== null} onClose={() => !saving && onClose()} aria-label="Remediation plan">
      <ModalHeader title="Remediation plan" description={findingLabel} />
      <ModalBody>
        <LiveAlert id="err-crypto-plan" message={error} variant="danger" isInline style={{ marginBottom: "1rem" }} />
        <Form
          onSubmit={(e) => {
            e.preventDefault();
            save();
          }}
        >
          <FormGroup label="Owner" fieldId="crypto-plan-owner">
            <TextInput
              id="crypto-plan-owner"
              value={owner}
              onChange={(_e, v) => setOwner(v)}
              maxLength={255}
              placeholder="The person or team responsible"
            />
          </FormGroup>
          <FormGroup label="Criticality" fieldId="crypto-plan-criticality">
            <FormSelect id="crypto-plan-criticality" value={criticality} onChange={(_e, v) => setCriticality(v as CryptoPlanCriticality)}>
              {Object.entries(CRYPTO_PLAN_CRITICALITY_LABELS).map(([value, label]) => (
                <FormSelectOption key={value} value={value} label={label} />
              ))}
            </FormSelect>
          </FormGroup>
          <FormGroup label="Path forward" fieldId="crypto-plan-path">
            <FormSelect id="crypto-plan-path" value={path} onChange={(_e, v) => setPath(v as CryptoPlanPath)}>
              {Object.entries(CRYPTO_PLAN_PATH_LABELS).map(([value, label]) => (
                <FormSelectOption key={value} value={value} label={label} />
              ))}
            </FormSelect>
          </FormGroup>
          <FormGroup label="Progress" fieldId="crypto-plan-status">
            <FormSelect id="crypto-plan-status" value={status} onChange={(_e, v) => setStatus(v as CryptoPlanStatus)}>
              {Object.entries(CRYPTO_PLAN_STATUS_LABELS).map(([value, label]) => (
                <FormSelectOption key={value} value={value} label={label} />
              ))}
            </FormSelect>
          </FormGroup>
          <FormGroup label="Due date" fieldId="crypto-plan-due">
            <TextInput id="crypto-plan-due" type="date" value={dueDate} onChange={(_e, v) => setDueDate(v)} />
          </FormGroup>
          <FormGroup label="Notes" fieldId="crypto-plan-notes">
            <TextArea
              id="crypto-plan-notes"
              value={notes}
              onChange={(_e, v) => setNotes(v)}
              rows={3}
              maxLength={4000}
              placeholder="The milestones, the ticket, what the change depends on."
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button variant="primary" onClick={save} isLoading={saving} isDisabled={saving}>
          Save
        </Button>
        {plan?.id && (
          <Button variant="secondary" isDanger isDisabled={saving} onClick={onRemove}>
            Remove from the plan
          </Button>
        )}
        <Button variant="link" onClick={onClose} isDisabled={saving}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
};
