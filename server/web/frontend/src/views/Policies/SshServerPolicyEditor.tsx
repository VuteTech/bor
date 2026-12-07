// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * SshServerPolicyEditor - the cryptographic algorithms the OpenSSH server
 * of a node offers. Every list is the complete list for its setting; an
 * empty list leaves the setting to the node.
 */

import React, { useMemo } from "react";
import {
  Button,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  NumberInput,
  TextInput,
} from "@patternfly/react-core";

import { ListEditor } from "./ListEditor";
import { LiveAlert } from "../../components/LiveAlert";

/** Content as stored (protojson, camelCase). */
export interface SshServerContent {
  kexAlgorithms?: string[];
  ciphers?: string[];
  macs?: string[];
  hostKeyAlgorithms?: string[];
  pubkeyAcceptedAlgorithms?: string[];
  requiredRsaSize?: number;
}

type ListField = "kexAlgorithms" | "ciphers" | "macs" | "hostKeyAlgorithms" | "pubkeyAcceptedAlgorithms";

/** OpenSSH algorithm names. */
export const SSH_ALGORITHM_NAME = /^[a-z0-9][a-z0-9@._+-]{0,79}$/;

/** The list settings, with the sshd_config keyword each one writes. */
export const SSH_SERVER_LISTS: { field: ListField; keyword: string; label: string; placeholder: string; helper: string }[] = [
  {
    field: "kexAlgorithms",
    keyword: "KexAlgorithms",
    label: "Key exchange algorithms",
    placeholder: "mlkem768x25519-sha256",
    helper: "Most preferred first. The post-quantum ones are mlkem768x25519-sha256 and sntrup761x25519-sha512.",
  },
  { field: "ciphers", keyword: "Ciphers", label: "Ciphers", placeholder: "aes256-gcm@openssh.com", helper: "Encryption of the session." },
  {
    field: "macs",
    keyword: "MACs",
    label: "Message authentication codes",
    placeholder: "hmac-sha2-512-etm@openssh.com",
    helper: "Not used with the GCM and ChaCha20-Poly1305 ciphers, which authenticate on their own.",
  },
  {
    field: "hostKeyAlgorithms",
    keyword: "HostKeyAlgorithms",
    label: "Host key algorithms",
    placeholder: "ssh-ed25519",
    helper: "Signature algorithms the server offers for its host keys. Host keys themselves are not generated or removed.",
  },
  {
    field: "pubkeyAcceptedAlgorithms",
    keyword: "PubkeyAcceptedAlgorithms",
    label: "Accepted user key algorithms",
    placeholder: "ssh-ed25519",
    helper: "Users whose keys use another algorithm can no longer log in with them.",
  },
];

const KEX_PQ = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
const KEX_FALLBACK = [
  "curve25519-sha256",
  "curve25519-sha256@libssh.org",
  "ecdh-sha2-nistp384",
  "ecdh-sha2-nistp521",
  "diffie-hellman-group16-sha512",
  "diffie-hellman-group18-sha512",
];

export function parseSshServerContent(raw: string): SshServerContent {
  const out: SshServerContent = {};
  try {
    const v = JSON.parse(raw);
    if (v && typeof v === "object" && !Array.isArray(v)) {
      for (const { field } of SSH_SERVER_LISTS) {
        if (Array.isArray(v[field])) out[field] = v[field].map(String);
      }
      const size = Number(v.requiredRsaSize);
      if (Number.isFinite(size) && size > 0) out.requiredRsaSize = size;
    }
  } catch {
    /* fall through */
  }
  return out;
}

function serialize(c: SshServerContent): string {
  const out: SshServerContent = {};
  for (const { field } of SSH_SERVER_LISTS) {
    if (c[field]?.length) out[field] = c[field];
  }
  if (c.requiredRsaSize) out.requiredRsaSize = c.requiredRsaSize;
  return JSON.stringify(out, null, 2);
}

interface SshServerPolicyEditorProps {
  contentRaw: string;
  onChange: (content: string) => void;
  isDisabled?: boolean;
}

export const SshServerPolicyEditor: React.FC<SshServerPolicyEditorProps> = ({ contentRaw, onChange, isDisabled }) => {
  const content = useMemo(() => parseSshServerContent(contentRaw), [contentRaw]);
  const update = (patch: Partial<SshServerContent>) => onChange(serialize({ ...content, ...patch }));
  const kex = content.kexAlgorithms ?? [];
  const pqOnly = kex.length > 0 && kex.every((k) => KEX_PQ.includes(k));

  return (
    <Form onSubmit={(e) => e.preventDefault()}>
      <LiveAlert
        variant="warning"
        isInline
        title="A list that leaves out what your SSH clients support locks them out"
      >
        Each list replaces the node's own list for that setting. Bind the policy to a test group first and keep a session open while you
        check a new login. Algorithms a node's OpenSSH does not know are left out on that node.
      </LiveAlert>
      {SSH_SERVER_LISTS.map(({ field, keyword, label, placeholder, helper }) => {
        const values = content[field] ?? [];
        return (
          <FormGroup key={field} label={`${label} (${keyword})`} fieldId={`ssh-${field}-0`}>
            {field === "kexAlgorithms" && (
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.5rem" }}>
                <Button variant="secondary" size="sm" isDisabled={isDisabled} onClick={() => update({ kexAlgorithms: [...KEX_PQ, ...KEX_FALLBACK] })}>
                  Fill in: post-quantum first
                </Button>
                <Button variant="secondary" size="sm" isDisabled={isDisabled} onClick={() => update({ kexAlgorithms: [...KEX_PQ] })}>
                  Fill in: post-quantum only
                </Button>
              </div>
            )}
            <ListEditor
              items={values}
              renderItem={(v, idx) => (
                <TextInput
                  id={`ssh-${field}-${idx}`}
                  value={v}
                  onChange={(_ev, nv) => update({ [field]: values.map((x, i) => (i === idx ? nv.trim() : x)) })}
                  placeholder={placeholder}
                  isDisabled={isDisabled}
                  aria-label={`${label} ${idx + 1}`}
                  validated={v && !SSH_ALGORITHM_NAME.test(v) ? "error" : "default"}
                  style={{ maxWidth: "28rem" }}
                />
              )}
              onRemove={(idx) => update({ [field]: values.filter((_, i) => i !== idx) })}
              onAdd={() => update({ [field]: [...values, ""] })}
              addLabel="Add algorithm"
              addVariant="link"
              removeAriaLabel={(idx) => `Remove ${label.toLowerCase()} ${idx + 1}`}
              emptyText="Not managed: the node keeps its own list."
              isDisabled={isDisabled}
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem>{helper}</HelperTextItem>
                {field === "kexAlgorithms" && pqOnly && (
                  <HelperTextItem variant="warning">
                    Only post-quantum key exchange: clients older than OpenSSH 8.5, and other clients without these algorithms, cannot
                    connect.
                  </HelperTextItem>
                )}
              </HelperText>
            </FormHelperText>
          </FormGroup>
        );
      })}

      <FormGroup label="Smallest RSA key accepted (RequiredRSASize)" fieldId="ssh-required-rsa-size">
        <NumberInput
          inputName="ssh-required-rsa-size"
          inputAriaLabel="Smallest RSA key accepted, in bits"
          value={content.requiredRsaSize ?? 0}
          min={0}
          max={16384}
          widthChars={6}
          unit="bits"
          isDisabled={isDisabled}
          onMinus={() => update({ requiredRsaSize: (content.requiredRsaSize ?? 0) <= 2048 ? 0 : (content.requiredRsaSize ?? 0) - 1024 })}
          onPlus={() => update({ requiredRsaSize: Math.min(16384, Math.max(2048, (content.requiredRsaSize ?? 0) + 1024)) })}
          onChange={(e) => {
            const n = parseInt((e.target as HTMLInputElement).value, 10);
            update({ requiredRsaSize: Number.isFinite(n) && n > 0 ? n : 0 });
          }}
          minusBtnAriaLabel="Decrease the smallest RSA key size"
          plusBtnAriaLabel="Increase the smallest RSA key size"
        />
        <FormHelperText>
          <HelperText>
            <HelperTextItem>
              0 leaves it to the node; otherwise 2048 to 16384. Applies to host and user keys. Needs OpenSSH 9.1 or later; older servers skip
              it.
            </HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>
    </Form>
  );
};
