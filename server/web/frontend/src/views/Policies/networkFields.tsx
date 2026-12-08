// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * networkFields - the form fields the parts of the network policy
 * editor share.
 */

import React from "react";
import { Button, FormGroup, FormHelperText, FormSelect, FormSelectOption, HelperText, HelperTextItem, Label, TextInput } from "@patternfly/react-core";

import { ListEditor } from "./ListEditor";
import { isSealed } from "./networkModel";
import type { Option } from "./networkModel";

export const FIELD_WIDTH = { maxWidth: "32rem" };

export const Help: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <FormHelperText>
    <HelperText>
      <HelperTextItem>{children}</HelperTextItem>
    </HelperText>
  </FormHelperText>
);

export interface SelectFieldProps {
  id: string;
  label: string;
  value: string | undefined;
  options: Option[];
  onChange: (value: string) => void;
  isDisabled?: boolean;
  placeholder?: string;
  help?: React.ReactNode;
}

export const SelectField: React.FC<SelectFieldProps> = ({ id, label, value, options, onChange, isDisabled, placeholder, help }) => (
  <FormGroup label={label} fieldId={id}>
    <FormSelect id={id} value={value ?? ""} onChange={(_e, v) => onChange(v)} isDisabled={isDisabled} style={FIELD_WIDTH}>
      {placeholder !== undefined && <FormSelectOption value="" label={placeholder} isPlaceholder />}
      {options.map((o) => (
        <FormSelectOption key={o.value} value={o.value} label={o.label} />
      ))}
    </FormSelect>
    {help && <Help>{help}</Help>}
  </FormGroup>
);

export interface TextFieldProps {
  id: string;
  label: string;
  value: string | undefined;
  onChange: (value: string) => void;
  isDisabled?: boolean;
  isRequired?: boolean;
  placeholder?: string;
  help?: React.ReactNode;
}

export const TextField: React.FC<TextFieldProps> = ({ id, label, value, onChange, isDisabled, isRequired, placeholder, help }) => (
  <FormGroup label={label} fieldId={id} isRequired={isRequired}>
    <TextInput
      id={id}
      value={value ?? ""}
      onChange={(_e, v) => onChange(v)}
      isDisabled={isDisabled}
      isRequired={isRequired}
      placeholder={placeholder}
      style={FIELD_WIDTH}
    />
    {help && <Help>{help}</Help>}
  </FormGroup>
);

export interface SecretFieldProps {
  id: string;
  label: string;
  value: string | undefined;
  onChange: (value: string) => void;
  isDisabled?: boolean;
  help?: React.ReactNode;
  /** The secret may be left out. */
  isOptional?: boolean;
}

/**
 * A write-only secret. Once saved, the server returns an encrypted value
 * instead of the secret; the field then only says that one is stored and
 * offers to replace it.
 */
export const SecretField: React.FC<SecretFieldProps> = ({ id, label, value, onChange, isDisabled, help, isOptional }) => {
  if (isSealed(value)) {
    return (
      <FormGroup label={label} fieldId={id}>
        <div id={id} style={{ display: "flex", gap: "0.75rem", alignItems: "center" }}>
          <Label color="green">Stored encrypted</Label>
          {!isDisabled && (
            <Button variant="link" isInline onClick={() => onChange("")}>
              Replace
            </Button>
          )}
        </div>
        <Help>The value cannot be shown again. Replace it to enter a new one.</Help>
      </FormGroup>
    );
  }
  return (
    <FormGroup label={label} fieldId={id} isRequired={!isOptional}>
      <TextInput
        id={id}
        type="password"
        autoComplete="new-password"
        value={value ?? ""}
        onChange={(_e, v) => onChange(v)}
        isDisabled={isDisabled}
        isRequired={!isOptional}
        style={FIELD_WIDTH}
      />
      <Help>{help ?? "Stored encrypted on the server once the policy is saved, and never shown again."}</Help>
    </FormGroup>
  );
};

export interface StringListProps {
  idPrefix: string;
  label: string;
  items: string[] | undefined;
  onChange: (items: string[]) => void;
  addLabel: string;
  placeholder?: string;
  isDisabled?: boolean;
  help?: React.ReactNode;
}

export const StringList: React.FC<StringListProps> = ({ idPrefix, label, items, onChange, addLabel, placeholder, isDisabled, help }) => {
  const list = items ?? [];
  return (
    <FormGroup label={label} role="group" aria-label={label}>
      <ListEditor
        items={list}
        renderItem={(item, i) => (
          <TextInput
            id={`${idPrefix}-${i}`}
            aria-label={`${label} ${i + 1}`}
            value={item}
            placeholder={placeholder}
            onChange={(_e, v) => onChange(list.map((x, j) => (j === i ? v : x)))}
            isDisabled={isDisabled}
            style={FIELD_WIDTH}
          />
        )}
        onRemove={(i) => onChange(list.filter((_x, j) => j !== i))}
        onAdd={() => onChange([...list, ""])}
        addLabel={addLabel}
        addVariant="link"
        removeAriaLabel={(i) => `Remove ${label} ${i + 1}`}
        isDisabled={isDisabled}
      />
      {help && <Help>{help}</Help>}
    </FormGroup>
  );
};
