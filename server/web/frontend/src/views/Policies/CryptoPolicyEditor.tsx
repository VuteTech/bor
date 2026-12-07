// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * CryptoPolicyEditor - the system-wide cryptographic policy of a node:
 * a base profile and the subpolicies applied on top of it.
 */

import React, { useMemo } from "react";
import {
  CodeBlock,
  CodeBlockCode,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  TextInput,
} from "@patternfly/react-core";

import { ListEditor } from "./ListEditor";

/** Content as stored (protojson, camelCase). */
export interface CryptoPolicyContent {
  profile?: string;
  subpolicies?: string[];
  optionalSubpolicies?: string[];
}

/** Profile and subpolicy names: capitals, digits, "-" and "_". */
export const CRYPTO_POLICY_NAME = /^[A-Z0-9][A-Z0-9_-]{0,63}$/;

const PROFILES: { value: string; label: string; hint: string }[] = [
  { value: "DEFAULT", label: "DEFAULT", hint: "The distribution's default: secure for current threats and compatible with most servers." },
  {
    value: "FUTURE",
    label: "FUTURE",
    hint: "Stricter: larger keys and no SHA-1. Connections to servers and networks that only offer older cryptography fail.",
  },
  { value: "LEGACY", label: "LEGACY", hint: "Allows older, weaker cryptography for compatibility with legacy systems. Lowers security." },
];
const CUSTOM = "__custom__";

export function parseCryptoPolicyContent(raw: string): CryptoPolicyContent {
  try {
    const v = JSON.parse(raw);
    if (v && typeof v === "object" && !Array.isArray(v)) {
      return {
        profile: typeof v.profile === "string" ? v.profile : "",
        subpolicies: Array.isArray(v.subpolicies) ? v.subpolicies.map(String) : [],
        optionalSubpolicies: Array.isArray(v.optionalSubpolicies ?? v.optional_subpolicies)
          ? (v.optionalSubpolicies ?? v.optional_subpolicies).map(String)
          : [],
      };
    }
  } catch {
    /* fall through */
  }
  return { profile: "", subpolicies: [], optionalSubpolicies: [] };
}

function serialize(c: CryptoPolicyContent): string {
  const out: CryptoPolicyContent = { profile: c.profile ?? "" };
  if (c.subpolicies?.length) out.subpolicies = c.subpolicies;
  if (c.optionalSubpolicies?.length) out.optionalSubpolicies = c.optionalSubpolicies;
  return JSON.stringify(out, null, 2);
}

/** What the agent runs, for the preview. */
export function cryptoPolicyCommand(c: CryptoPolicyContent): string {
  const required = [c.profile || "?", ...(c.subpolicies ?? []).filter(Boolean)].join(":");
  const optional = (c.optionalSubpolicies ?? []).filter(Boolean);
  return `update-crypto-policies --set ${required}${optional.length ? `   (plus ${optional.join(", ")} where installed)` : ""}`;
}

const NameList: React.FC<{
  label: string;
  idPrefix: string;
  values: string[];
  helper: string;
  isDisabled?: boolean;
  onChange: (v: string[]) => void;
}> = ({ label, idPrefix, values, helper, isDisabled, onChange }) => (
  <FormGroup label={label} fieldId={`${idPrefix}-0`}>
    <ListEditor
      items={values}
      renderItem={(v, idx) => (
        <TextInput
          id={`${idPrefix}-${idx}`}
          value={v}
          onChange={(_ev, nv) => onChange(values.map((x, i) => (i === idx ? nv.toUpperCase().trim() : x)))}
          placeholder="NO-SHA1"
          isDisabled={isDisabled}
          aria-label={`${label} ${idx + 1}`}
          validated={v && !CRYPTO_POLICY_NAME.test(v) ? "error" : "default"}
          style={{ maxWidth: "20rem" }}
        />
      )}
      onRemove={(idx) => onChange(values.filter((_, i) => i !== idx))}
      onAdd={() => onChange([...values, ""])}
      addLabel="Add subpolicy"
      addVariant="link"
      removeAriaLabel={(idx) => `Remove ${label.toLowerCase()} ${idx + 1}`}
      isDisabled={isDisabled}
    />
    <FormHelperText>
      <HelperText>
        <HelperTextItem>{helper}</HelperTextItem>
      </HelperText>
    </FormHelperText>
  </FormGroup>
);

interface CryptoPolicyEditorProps {
  contentRaw: string;
  onChange: (content: string) => void;
  isDisabled?: boolean;
}

export const CryptoPolicyEditor: React.FC<CryptoPolicyEditorProps> = ({ contentRaw, onChange, isDisabled }) => {
  const content = useMemo(() => parseCryptoPolicyContent(contentRaw), [contentRaw]);
  const update = (patch: Partial<CryptoPolicyContent>) => onChange(serialize({ ...content, ...patch }));

  const profile = content.profile ?? "";
  const preset = PROFILES.find((p) => p.value === profile);
  const profileInvalid = profile !== "" && (!CRYPTO_POLICY_NAME.test(profile) || profile === "FIPS");

  return (
    <Form onSubmit={(e) => e.preventDefault()}>
      <FormGroup label="Profile" isRequired fieldId="crypto-policy-profile">
        <FormSelect
          id="crypto-policy-profile"
          value={preset ? profile : CUSTOM}
          onChange={(_e, v) => update({ profile: v === CUSTOM ? "" : v })}
          isDisabled={isDisabled}
          style={{ maxWidth: "20rem" }}
        >
          {PROFILES.map((p) => (
            <FormSelectOption key={p.value} value={p.value} label={p.label} />
          ))}
          <FormSelectOption value={CUSTOM} label="Another profile" />
        </FormSelect>
        {!preset && (
          <div style={{ maxWidth: "20rem", marginTop: "0.5rem" }}>
            <TextInput
              id="crypto-policy-profile-custom"
              aria-label="Profile name"
              value={profile}
              onChange={(_e, v) => update({ profile: v.toUpperCase().trim() })}
              placeholder="The name of a profile installed on the nodes"
              isDisabled={isDisabled}
              validated={profileInvalid ? "error" : "default"}
              aria-invalid={profileInvalid ? true : undefined}
              aria-describedby="crypto-policy-profile-help"
            />
          </div>
        )}
        <FormHelperText>
          <HelperText id="crypto-policy-profile-help">
            <HelperTextItem variant={profileInvalid ? "error" : "default"}>
              {profile === "FIPS"
                ? "The FIPS profile is not managed here: FIPS mode also needs the kernel and boot configuration."
                : profileInvalid
                  ? "Use capital letters, digits, - and _."
                  : (preset?.hint ?? "A custom profile must be installed on every node; a node without it reports an error.")}
            </HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>

      <NameList
        label="Subpolicies"
        idPrefix="crypto-policy-sub"
        values={content.subpolicies ?? []}
        helper="Applied on top of the profile, in order. Every node must have them: a node that lacks one reports an error and keeps its current policy."
        isDisabled={isDisabled}
        onChange={(v) => update({ subpolicies: v })}
      />
      <NameList
        label="Subpolicies where available"
        idPrefix="crypto-policy-opt"
        values={content.optionalSubpolicies ?? []}
        helper="Applied only on the nodes that have them. Use it for names that differ between releases, such as PQ for post-quantum key exchange, which newer releases build into the profiles."
        isDisabled={isDisabled}
        onChange={(v) => update({ optionalSubpolicies: v })}
      />

      <FormGroup label="What the agent runs" fieldId="crypto-policy-preview">
        <CodeBlock id="crypto-policy-preview">
          <CodeBlockCode>{cryptoPolicyCommand(content)}</CodeBlockCode>
        </CodeBlock>
        <FormHelperText>
          <HelperText>
            <HelperTextItem>
              Applications that are already running keep their old settings until they restart, so plan a reboot. When the policy no longer
              applies to a node, the agent puts back the profile the node had before.
            </HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>
    </Form>
  );
};
