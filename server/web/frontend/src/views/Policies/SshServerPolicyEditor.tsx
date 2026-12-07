// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * SshServerPolicyEditor - how users authenticate to the OpenSSH server of
 * a node, which groups may log in and which cryptographic algorithms it
 * offers. A setting that is left empty or "Not managed" stays the node's
 * own.
 */

import React, { useMemo } from "react";
import {
  Button,
  Form,
  FormGroup,
  FormHelperText,
  FormSection,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  NumberInput,
  Switch,
  TextArea,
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
  permitRootLogin?: string;
  passwordAuthentication?: boolean;
  kbdInteractiveAuthentication?: boolean;
  pubkeyAuthentication?: boolean;
  permitEmptyPasswords?: boolean;
  gssapiAuthentication?: boolean;
  authenticationMethods?: string[];
  maxAuthTries?: number;
  loginGraceTimeSeconds?: number;
  allowGroups?: string[];
  clientAliveIntervalSeconds?: number;
  clientAliveCountMax?: number;
  maxSessions?: number;
  allowTcpForwarding?: string;
  allowAgentForwarding?: boolean;
  x11Forwarding?: boolean;
  permitTunnel?: boolean;
  banner?: string;
  logLevel?: string;
  trustedUserCaKeys?: string[];
  revokedKeys?: string[];
  authorizedKeysLocation?: string;
  replaceWeakHostKeys?: boolean;
}

type NumberField = "requiredRsaSize" | "maxAuthTries" | "loginGraceTimeSeconds" | "clientAliveIntervalSeconds" | "clientAliveCountMax" | "maxSessions";
type ChoiceField = "permitRootLogin" | "allowTcpForwarding" | "logLevel" | "authorizedKeysLocation";
type StringListField = "authenticationMethods" | "allowGroups" | "trustedUserCaKeys" | "revokedKeys";

/** Settings with a fixed set of values, with the sshd_config keyword each one writes. */
export const SSH_SERVER_CHOICES: { field: ChoiceField; keyword: string; label: string; options: { value: string; label: string }[]; helper?: string }[] = [
  {
    field: "permitRootLogin",
    keyword: "PermitRootLogin",
    label: "Root login",
    options: [
      { value: "no", label: "No" },
      { value: "prohibit-password", label: "With a key only (prohibit-password)" },
      { value: "forced-commands-only", label: "With a key, forced commands only" },
      { value: "yes", label: "Yes" },
    ],
  },
  {
    field: "allowTcpForwarding",
    keyword: "AllowTcpForwarding",
    label: "TCP port forwarding",
    options: [
      { value: "no", label: "Not allowed" },
      { value: "local", label: "Local only (-L)" },
      { value: "remote", label: "Remote only (-R)" },
      { value: "yes", label: "Allowed" },
    ],
    helper: "Users with a shell can still run their own forwarders.",
  },
  {
    field: "logLevel",
    keyword: "LogLevel",
    label: "Log level",
    options: ["QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG"].map((v) => ({ value: v, label: v })),
    helper: "VERBOSE records the fingerprint of the key used for each login.",
  },
  {
    field: "authorizedKeysLocation",
    keyword: "AuthorizedKeysFile",
    label: "Where user keys are read from",
    options: [
      { value: "home", label: "The home directory (.ssh/authorized_keys)" },
      { value: "system", label: "/etc/ssh/authorized_keys/<user>, which users cannot change" },
      { value: "none", label: "Nowhere: certificates only" },
    ],
    helper: "With the last two, keys in the home directories stop working. Make sure the other way in works first.",
  },
];
const choice = (field: ChoiceField) => SSH_SERVER_CHOICES.find((c) => c.field === field)!;

/** One public key in authorized_keys format, without options. */
export const SSH_PUBLIC_KEY =
  /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{32,}={0,2}( [A-Za-z0-9@._:+-]{1,128})?$/;

type SwitchField =
  | "allowAgentForwarding"
  | "x11Forwarding"
  | "permitTunnel"
  | "pubkeyAuthentication"
  | "passwordAuthentication"
  | "kbdInteractiveAuthentication"
  | "gssapiAuthentication"
  | "permitEmptyPasswords";

/** The yes/no settings, with the sshd_config keyword each one writes. */
export const SSH_SERVER_SWITCHES: { field: SwitchField; keyword: string; label: string; helper: string; noOnly?: boolean; forwarding?: boolean }[] = [
  { field: "pubkeyAuthentication", keyword: "PubkeyAuthentication", label: "Public key login", helper: "Login with SSH keys." },
  { field: "passwordAuthentication", keyword: "PasswordAuthentication", label: "Password login", helper: "Login with the account password." },
  {
    field: "kbdInteractiveAuthentication",
    keyword: "KbdInteractiveAuthentication",
    label: "Keyboard-interactive login",
    helper: "Prompts from PAM, such as one-time codes. PAM can also ask for the password here, so turn this off too to rule passwords out.",
  },
  { field: "gssapiAuthentication", keyword: "GSSAPIAuthentication", label: "Kerberos login", helper: "Single sign-on with a Kerberos ticket." },
  {
    field: "permitEmptyPasswords",
    keyword: "PermitEmptyPasswords",
    label: "Accounts with an empty password",
    helper: "A policy can only forbid them.",
    noOnly: true,
  },
  {
    field: "allowAgentForwarding",
    keyword: "AllowAgentForwarding",
    label: "SSH agent forwarding",
    helper: "Lets a login use the keys of the client's SSH agent from this node.",
    forwarding: true,
  },
  { field: "x11Forwarding", keyword: "X11Forwarding", label: "X11 forwarding", helper: "Graphical applications shown on the client.", forwarding: true },
  { field: "permitTunnel", keyword: "PermitTunnel", label: "Tunnel devices", helper: "VPN-like tunnels over SSH (tun devices).", forwarding: true },
];

/** One AuthenticationMethods entry: methods that must all succeed. */
export const SSH_AUTH_METHODS = /^(publickey|password|keyboard-interactive|gssapi-with-mic|hostbased)(,(publickey|password|keyboard-interactive|gssapi-with-mic|hostbased))*$/;

/** Group names AllowGroups takes. */
export const SSH_GROUP_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.@$-]{0,63}$/;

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
      for (const field of ["requiredRsaSize", "maxAuthTries", "loginGraceTimeSeconds", "clientAliveIntervalSeconds", "clientAliveCountMax", "maxSessions"] as const) {
        const n = Number(v[field]);
        if (Number.isFinite(n) && n > 0) out[field] = n;
      }
      for (const { field } of SSH_SERVER_SWITCHES) {
        if (typeof v[field] === "boolean") out[field] = v[field];
      }
      for (const { field } of SSH_SERVER_CHOICES) {
        if (typeof v[field] === "string" && v[field]) out[field] = v[field];
      }
      if (typeof v.banner === "string" && v.banner) out.banner = v.banner;
      if (v.replaceWeakHostKeys === true) out.replaceWeakHostKeys = true;
      for (const field of ["authenticationMethods", "allowGroups", "trustedUserCaKeys", "revokedKeys"] as const) {
        if (Array.isArray(v[field])) out[field] = v[field].map(String);
      }
    }
  } catch {
    /* fall through */
  }
  return out;
}

function serialize(c: SshServerContent): string {
  const out: SshServerContent = {};
  if (c.permitRootLogin) out.permitRootLogin = c.permitRootLogin;
  for (const { field } of SSH_SERVER_SWITCHES) {
    if (c[field] !== undefined) out[field] = c[field];
  }
  if (c.authenticationMethods?.length) out.authenticationMethods = c.authenticationMethods;
  if (c.maxAuthTries) out.maxAuthTries = c.maxAuthTries;
  if (c.loginGraceTimeSeconds) out.loginGraceTimeSeconds = c.loginGraceTimeSeconds;
  if (c.allowGroups?.length) out.allowGroups = c.allowGroups;
  for (const { field } of SSH_SERVER_LISTS) {
    if (c[field]?.length) out[field] = c[field];
  }
  if (c.requiredRsaSize) out.requiredRsaSize = c.requiredRsaSize;
  if (c.replaceWeakHostKeys) out.replaceWeakHostKeys = true;
  if (c.trustedUserCaKeys?.length) out.trustedUserCaKeys = c.trustedUserCaKeys;
  if (c.revokedKeys?.length) out.revokedKeys = c.revokedKeys;
  if (c.authorizedKeysLocation) out.authorizedKeysLocation = c.authorizedKeysLocation;
  if (c.clientAliveIntervalSeconds) out.clientAliveIntervalSeconds = c.clientAliveIntervalSeconds;
  if (c.clientAliveCountMax) out.clientAliveCountMax = c.clientAliveCountMax;
  if (c.maxSessions) out.maxSessions = c.maxSessions;
  if (c.allowTcpForwarding) out.allowTcpForwarding = c.allowTcpForwarding;
  if (c.banner) out.banner = c.banner;
  if (c.logLevel) out.logLevel = c.logLevel;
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
  const noLogin =
    content.pubkeyAuthentication === false &&
    content.passwordAuthentication === false &&
    content.kbdInteractiveAuthentication === false &&
    content.gssapiAuthentication !== true;
  const triState = (v: boolean | undefined) => (v === undefined ? "" : v ? "yes" : "no");

  const triStateField = ({ field, keyword, label, helper, noOnly }: (typeof SSH_SERVER_SWITCHES)[number]) => (
          <FormGroup key={field} label={`${label} (${keyword})`} fieldId={`ssh-${field}`}>
            <FormSelect
              id={`ssh-${field}`}
              value={triState(content[field])}
              onChange={(_e, v) => update({ [field]: v === "" ? undefined : v === "yes" })}
              isDisabled={isDisabled}
              style={{ maxWidth: "28rem" }}
            >
              <FormSelectOption value="" label="Not managed" />
              {!noOnly && <FormSelectOption value="yes" label="Allowed" />}
              <FormSelectOption value="no" label="Not allowed" />
            </FormSelect>
            <FormHelperText>
              <HelperText>
                <HelperTextItem>{helper}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
  );

  const choiceField = (field: ChoiceField) => {
    const { keyword, label, options, helper } = choice(field);
    return (
      <FormGroup label={`${label} (${keyword})`} fieldId={`ssh-${field}`}>
        <FormSelect
          id={`ssh-${field}`}
          value={content[field] ?? ""}
          onChange={(_e, v) => update({ [field]: v || undefined })}
          isDisabled={isDisabled}
          style={{ maxWidth: "28rem" }}
        >
          <FormSelectOption value="" label="Not managed" />
          {options.map((o) => (
            <FormSelectOption key={o.value} value={o.value} label={o.label} />
          ))}
        </FormSelect>
        {helper && (
          <FormHelperText>
            <HelperText>
              <HelperTextItem>{helper}</HelperTextItem>
            </HelperText>
          </FormHelperText>
        )}
      </FormGroup>
    );
  };

  const stringList = (
    field: StringListField,
    label: string,
    pattern: RegExp,
    placeholder: string,
    addLabel: string,
    helper: string,
  ) => {
    const values = content[field] ?? [];
    return (
      <FormGroup label={label} fieldId={`ssh-${field}-0`}>
        <ListEditor
          items={values}
          renderItem={(v, idx) => (
            <TextInput
              id={`ssh-${field}-${idx}`}
              value={v}
              onChange={(_ev, nv) => {
                // Keys have spaces between their parts; keep one while typing.
                const isKey = field === "trustedUserCaKeys" || field === "revokedKeys";
                const next = isKey ? nv.replace(/\s+/g, " ").trimStart() : nv.trim();
                update({ [field]: values.map((x, i) => (i === idx ? next : x)) });
              }}
              placeholder={placeholder}
              isDisabled={isDisabled}
              aria-label={`${label} ${idx + 1}`}
              validated={v && !pattern.test(v) ? "error" : "default"}
              style={{ maxWidth: field === "trustedUserCaKeys" || field === "revokedKeys" ? "48rem" : "28rem" }}
            />
          )}
          onRemove={(idx) => update({ [field]: values.filter((_, i) => i !== idx) })}
          onAdd={() => update({ [field]: [...values, ""] })}
          addLabel={addLabel}
          addVariant="link"
          removeAriaLabel={(idx) => `Remove ${label.toLowerCase()} ${idx + 1}`}
          emptyText="Not managed: the node keeps its own setting."
          isDisabled={isDisabled}
        />
        <FormHelperText>
          <HelperText>
            <HelperTextItem>{helper}</HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>
    );
  };

  const numberField = (
    field: NumberField,
    label: string,
    opts: { min: number; max: number; step: number; unit?: string; helper: string },
  ) => {
    const value = content[field] ?? 0;
    return (
      <FormGroup label={label} fieldId={`ssh-${field}`}>
        <NumberInput
          inputName={`ssh-${field}`}
          inputAriaLabel={label}
          value={value}
          min={0}
          max={opts.max}
          widthChars={6}
          unit={opts.unit}
          isDisabled={isDisabled}
          onMinus={() => update({ [field]: value <= opts.min ? 0 : value - opts.step })}
          onPlus={() => update({ [field]: Math.min(opts.max, Math.max(opts.min, value + opts.step)) })}
          onChange={(e) => {
            const n = parseInt((e.target as HTMLInputElement).value, 10);
            update({ [field]: Number.isFinite(n) && n > 0 ? n : 0 });
          }}
          minusBtnAriaLabel={`Decrease: ${label}`}
          plusBtnAriaLabel={`Increase: ${label}`}
        />
        <FormHelperText>
          <HelperText>
            <HelperTextItem>{opts.helper}</HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>
    );
  };

  return (
    <Form onSubmit={(e) => e.preventDefault()}>
      <LiveAlert variant="warning" isInline title="These settings can lock people out of SSH">
        Bind the policy to a test group first and keep a session open while you check a new login. A setting left empty or "Not managed"
        stays the node's own. When several policies reach a node, each setting comes from the policy with the highest priority that sets
        it.
      </LiveAlert>

      <FormSection title="Authentication" titleElement="h3">
        {choiceField("permitRootLogin")}
        {SSH_SERVER_SWITCHES.filter((sw) => !sw.forwarding).map(triStateField)}
        {noLogin && (
          <LiveAlert variant="danger" isInline title="No login method is left">
            Public key, password and keyboard-interactive login are all turned off. Unless Kerberos login works on the nodes, nobody can
            log in over SSH.
          </LiveAlert>
        )}
        {stringList(
          "authenticationMethods",
          "Required method combinations (AuthenticationMethods)",
          SSH_AUTH_METHODS,
          "publickey,keyboard-interactive",
          "Add combination",
          "Each entry lists methods that must all succeed, separated by commas; a login needs one of the entries. Methods: publickey, password, keyboard-interactive, gssapi-with-mic, hostbased. Every method named must also be allowed above.",
        )}
        {numberField("maxAuthTries", "Authentication attempts per connection (MaxAuthTries)", {
          min: 1,
          max: 100,
          step: 1,
          helper: "0 leaves it to the node. Each key a client offers counts as an attempt, so values below 3 lock out users with several keys.",
        })}
        {numberField("loginGraceTimeSeconds", "Time allowed to log in (LoginGraceTime)", {
          min: 10,
          max: 3600,
          step: 10,
          unit: "seconds",
          helper: "0 leaves it to the node; otherwise 10 to 3600.",
        })}
      </FormSection>

      <FormSection title="Who may log in" titleElement="h3">
        {stringList(
          "allowGroups",
          "Allowed groups (AllowGroups)",
          SSH_GROUP_NAME,
          "it-support",
          "Add group",
          "Only members of at least one of these groups may log in over SSH, root included. A node that has none of the groups keeps its own setting and reports an error.",
        )}
      </FormSection>

      <FormSection title="Keys and certificates" titleElement="h3">
        {stringList(
          "trustedUserCaKeys",
          "Trusted user certificate authorities (TrustedUserCAKeys)",
          SSH_PUBLIC_KEY,
          "ssh-ed25519 AAAA... user-ca",
          "Add CA key",
          "The public keys of the authorities whose user certificates are accepted for login: type, key and an optional comment without spaces. Kept in /etc/ssh/bor-user-ca.pub.",
        )}
        {choiceField("authorizedKeysLocation")}
        {stringList(
          "revokedKeys",
          "Revoked keys (RevokedKeys)",
          SSH_PUBLIC_KEY,
          "ssh-ed25519 AAAA... lost-laptop",
          "Add revoked key",
          "Public keys that are refused, including CA keys and keys inside certificates. Kept in /etc/ssh/bor-revoked-keys.",
        )}
      </FormSection>

      <FormSection title="Sessions and forwarding" titleElement="h3">
        {numberField("clientAliveIntervalSeconds", "Probe idle clients every (ClientAliveInterval)", {
          min: 15,
          max: 3600,
          step: 15,
          unit: "seconds",
          helper: "0 leaves it to the node; otherwise 15 to 3600. Together with the next setting it closes connections whose client no longer answers.",
        })}
        {numberField("clientAliveCountMax", "Unanswered probes before disconnecting (ClientAliveCountMax)", {
          min: 1,
          max: 10,
          step: 1,
          helper: "0 leaves it to the node; otherwise 1 to 10.",
        })}
        {numberField("maxSessions", "Sessions per connection (MaxSessions)", {
          min: 1,
          max: 100,
          step: 1,
          helper: "0 leaves it to the node; otherwise 1 to 100.",
        })}
        {choiceField("allowTcpForwarding")}
        {SSH_SERVER_SWITCHES.filter((sw) => sw.forwarding).map(triStateField)}
        <FormGroup label="Banner shown before login (Banner)" fieldId="ssh-banner">
          <TextArea
            id="ssh-banner"
            value={content.banner ?? ""}
            onChange={(_e, v) => update({ banner: v })}
            isDisabled={isDisabled}
            rows={4}
            resizeOrientation="vertical"
            aria-label="Banner shown before login"
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>Empty leaves the banner to the node. Kept in /etc/ssh/bor-banner.</HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>
        {choiceField("logLevel")}
      </FormSection>

      <FormSection title="Cryptographic algorithms" titleElement="h3">
        <p className="bor-text-secondary">
          Each list replaces the node's own list for that setting. Algorithms a node's OpenSSH does not know are left out on that node.
        </p>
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

        {numberField("requiredRsaSize", "Smallest RSA key accepted (RequiredRSASize)", {
          min: 2048,
          max: 16384,
          step: 1024,
          unit: "bits",
          helper: "0 leaves it to the node; otherwise 2048 to 16384. Applies to host and user keys. Needs OpenSSH 9.1 or later; older servers skip it.",
        })}
      </FormSection>

      <FormSection title="Host keys" titleElement="h3">
        <Switch
          id="ssh-replace-weak-host-keys"
          label="Replace weak host keys"
          isChecked={content.replaceWeakHostKeys === true}
          onChange={(_e, checked) => update({ replaceWeakHostKeys: checked })}
          isDisabled={isDisabled}
        />
        <p className="bor-text-secondary">
          RSA host keys below 3072 bits are replaced by a new 4096-bit key and DSA host keys are removed. The old keys are moved to
          /var/lib/bor/agent/ssh-host-keys on the node.
        </p>
        {content.replaceWeakHostKeys && (
          <LiveAlert variant="warning" isInline title="The host key fingerprints of affected nodes change">
            Clients that have connected to those nodes before will warn that the host key changed, and automation that pins host keys stops
            connecting until its known hosts are updated. Removing the policy does not put the old keys back.
          </LiveAlert>
        )}
      </FormSection>
    </Form>
  );
};
