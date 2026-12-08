// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React, { useState } from "react";
import { Button, FormSelect, FormSelectOption, Label, TextInput } from "@patternfly/react-core";

import KeyIcon from "@patternfly/react-icons/dist/esm/icons/key-icon";

import { isSecretRef, secretRef, secretRefId } from "../../../apiClient/secretsApi";
import { useSecrets } from "../../../apiClient/useSecrets";
import { FieldHelp } from "./FieldHelp";

export interface StringOrSecretInputProps {
  id: string;
  value: string;
  onChange: (value: string) => void;
  isDisabled?: boolean;
}

/**
 * A text setting that can take its value from a secret of the secrets
 * manager instead: an enrollment token, or an address that carries one.
 * A typed value stays part of the policy as it is; a chosen secret puts
 * a reference in its place, which the server replaces by the value when
 * it sends the policy to a node.
 */
export const StringOrSecretInput: React.FC<StringOrSecretInputProps> = ({ id, value, onChange, isDisabled }) => {
  const { secrets, canList } = useSecrets();
  const [choosing, setChoosing] = useState(false);

  if (isSecretRef(value)) {
    const found = secrets.find((s) => s.id === secretRefId(value));
    return (
      <>
        <div id={id} style={{ display: "flex", gap: "0.75rem", alignItems: "center", flexWrap: "wrap" }}>
          <Label color="green" icon={<KeyIcon />}>
            {found ? found.name : "Stored secret"}
          </Label>
          {!isDisabled && (
            <Button variant="link" isInline onClick={() => { setChoosing(false); onChange(""); }}>
              Change
            </Button>
          )}
        </div>
        <FieldHelp>
          The value comes from this secret in Settings, Secrets, and cannot be shown. Replace it there and every policy
          that uses it follows.
        </FieldHelp>
      </>
    );
  }
  const canChoose = canList && secrets.length > 0 && !isDisabled;
  if (choosing && canChoose) {
    return (
      <>
        <FormSelect
          id={id}
          value=""
          onChange={(_e, v) => {
            if (v) onChange(secretRef(v));
          }}
        >
          <FormSelectOption value="" label="Choose a stored secret" isPlaceholder />
          {secrets.map((s) => (
            <FormSelectOption key={s.id} value={s.id} label={s.scoped ? `${s.name} (selected node groups)` : s.name} />
          ))}
        </FormSelect>
        <FieldHelp>
          Secrets from Settings, Secrets. A secret for selected node groups reaches only the nodes of those groups.{" "}
          <Button variant="link" isInline onClick={() => setChoosing(false)}>
            Type a value instead
          </Button>
        </FieldHelp>
      </>
    );
  }
  return (
    <>
      <TextInput id={id} value={value} onChange={(_e, v) => onChange(v)} isDisabled={isDisabled} />
      {canChoose && (
        <FieldHelp>
          For a token or another value that must stay secret:{" "}
          <Button variant="link" isInline onClick={() => setChoosing(true)}>
            Use a stored secret
          </Button>
        </FieldHelp>
      )}
    </>
  );
};
