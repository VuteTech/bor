// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * NodeCryptoSection - the "Cryptography" block of the node drawer: the
 * make, model and firmware of the machine and every use of cryptography
 * the agent reported (system crypto policy, TLS libraries, SSH, package
 * signing keys, VPN and Wi-Fi profiles, certificates, Secure Boot keys,
 * Kerberos, browsers), each classified against CNSA 2.0. Self-contained:
 * fetches its own data.
 */

import React, { useEffect, useState } from "react";
import {
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Label,
  Spinner,
  Title,
} from "@patternfly/react-core";
import { Table, Thead, Tr, Th, Tbody, Td } from "@patternfly/react-table";
import CheckCircleIcon from "@patternfly/react-icons/dist/esm/icons/check-circle-icon";
import InfoCircleIcon from "@patternfly/react-icons/dist/esm/icons/info-circle-icon";
import ExclamationTriangleIcon from "@patternfly/react-icons/dist/esm/icons/exclamation-triangle-icon";
import ExclamationCircleIcon from "@patternfly/react-icons/dist/esm/icons/exclamation-circle-icon";
import QuestionCircleIcon from "@patternfly/react-icons/dist/esm/icons/question-circle-icon";

import { LiveAlert } from "../../components/LiveAlert";
import {
  fetchNodeCryptoInventory,
  CRYPTO_STATUS_LABELS,
  type CryptoAsset,
  type CryptoStatus,
  type NodeCryptoInventory,
} from "../../apiClient/cryptoInventoryApi";

type LabelColor = React.ComponentProps<typeof Label>["color"];

export const STATUS_STYLE: Record<CryptoStatus, { color: LabelColor; icon: React.ReactNode }> = {
  pq: { color: "green", icon: <CheckCircleIcon /> },
  interim: { color: "blue", icon: <InfoCircleIcon /> },
  vulnerable: { color: "orange", icon: <ExclamationTriangleIcon /> },
  legacy: { color: "red", icon: <ExclamationCircleIcon /> },
  info: { color: "grey", icon: <InfoCircleIcon /> },
  unknown: { color: "grey", icon: <QuestionCircleIcon /> },
};

const STATUS_ORDER: CryptoStatus[] = ["legacy", "vulnerable", "unknown", "interim", "pq", "info"];

export const CATEGORY_LABELS: Record<string, string> = {
  system_policy: "System crypto policy",
  tls: "TLS",
  ssh: "SSH",
  code_signing: "Package signing",
  disk_encryption: "Disk encryption",
  vpn: "VPN",
  wifi: "Wi-Fi",
  secure_boot: "Secure Boot",
  kerberos: "Kerberos",
  browser: "Browsers",
  bor: "Bor agent",
};

export const CryptoStatusLabel: React.FC<{ status: CryptoStatus }> = ({ status }) => {
  const s = STATUS_STYLE[status] ?? STATUS_STYLE.unknown;
  return (
    <Label isCompact color={s.color} icon={s.icon}>
      {CRYPTO_STATUS_LABELS[status] ?? status}
    </Label>
  );
};

const ALGORITHM_LABELS: Record<string, string> = {
  rsa: "RSA",
  dsa: "DSA",
  dh: "DH",
  ecdh: "ECDH",
  ecdsa: "ECDSA",
  elgamal: "ElGamal",
  mlkem: "ML-KEM",
  mldsa: "ML-DSA",
  slhdsa: "SLH-DSA",
  sntrup: "sntrup",
  x25519: "X25519",
  x448: "X448",
  ed25519: "Ed25519",
  ed448: "Ed448",
  rc4: "RC4",
  des: "DES",
  "3des": "3DES",
  camellia: "Camellia",
  tls: "TLS (uses the TLS library settings)",
};

const WIFI_MODE_LABELS: Record<string, string> = {
  open: "Open (not encrypted)",
  wep: "WEP",
  "wpa-psk": "WPA2 Personal",
  sae: "WPA3 Personal",
  owe: "Enhanced Open (OWE)",
  "wpa-eap": "WPA Enterprise",
  "wpa-eap-suite-b-192": "WPA3 Enterprise 192-bit",
  ieee8021x: "Dynamic WEP (802.1X)",
};

const BROWSER_ENGINES = ["firefox", "chromium"];

export function describe(a: Pick<CryptoAsset, "usage" | "algorithm" | "parameter" | "attrs">): string {
  const name = a.attrs?.name;
  const label = ALGORITHM_LABELS[a.algorithm] ?? a.algorithm;
  // A parameter that already names the algorithm ("X25519", "Ed25519",
  // "SecP384r1MLKEM1024") stands on its own.
  const squash = (v: string) => v.toLowerCase().replace(/[^a-z0-9]/g, "");
  const alg = !a.parameter
    ? label
    : squash(a.parameter).includes(squash(a.algorithm))
      ? a.parameter
      : `${label} ${a.parameter}`;
  if (a.usage === "library" && BROWSER_ENGINES.includes(a.algorithm)) return `version ${a.parameter ?? ""}`;
  if (a.algorithm === "wifi-key-mgmt") {
    const mode = WIFI_MODE_LABELS[a.parameter ?? ""] ?? a.parameter ?? "";
    return a.attrs?.eap ? `${mode} (EAP ${a.attrs.eap.toUpperCase()})` : mode;
  }
  if (a.usage === "library") return a.parameter === "mlkem" ? "offers ML-KEM" : a.parameter === "classical" ? "no ML-KEM" : "";
  if (a.usage === "policy" || a.usage === "protocol") return a.parameter ?? "";
  if (a.usage === "symmetric" && a.algorithm === "none") return "not encrypted";
  if (a.usage === "symmetric" && !a.parameter) return name ? `${label} (${name})` : label;
  if (a.usage === "symmetric" && name) return `${label}-${a.parameter} (${name})`;
  if (a.usage === "symmetric" && a.parameter) return `${a.algorithm.toUpperCase()}-${a.parameter}${a.attrs?.mode ? ` ${a.attrs.mode.toUpperCase()}` : ""}`;
  if (a.usage === "kdf") return `key derivation ${a.algorithm}`;
  return name && name !== a.parameter ? `${alg} (${name})` : alg;
}

/** Where an asset was found and how many: the certificate subject and
 * expiry, the connection profile, or the number of keys or networks. */
function detail(a: CryptoAsset): string {
  const at = a.attrs ?? {};
  return [
    at.subject,
    at.connection ? `connection ${at.connection}` : "",
    at.count ? `${at.count} found` : "",
    at.not_after ? `expires ${at.not_after}` : "",
    at.preshared_key === "true" ? "with a pre-shared key" : "",
  ]
    .filter(Boolean)
    .join(", ");
}

export const NodeCryptoSection: React.FC<{ nodeId: string }> = ({ nodeId }) => {
  const [inv, setInv] = useState<NodeCryptoInventory | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setInv(undefined);
    setError(null);
    fetchNodeCryptoInventory(nodeId)
      .then((i) => !cancelled && setInv(i))
      .catch((e) => !cancelled && setError(e instanceof Error ? e.message : String(e)));
    return () => {
      cancelled = true;
    };
  }, [nodeId]);

  const heading = (
    <Title headingLevel="h3" size="md" style={{ marginTop: "1.5rem", marginBottom: "1rem" }}>
      Cryptography
    </Title>
  );
  if (error) {
    return (
      <>
        {heading}
        <LiveAlert variant="danger" isInline title="Couldn't load the cryptography inventory">{error}</LiveAlert>
      </>
    );
  }
  if (inv === undefined) {
    return (
      <>
        {heading}
        <Spinner size="md" aria-label="Loading" />
      </>
    );
  }
  if (inv === null) {
    return (
      <>
        {heading}
        <p className="bor-text-secondary">The agent has not reported a cryptography inventory yet.</p>
      </>
    );
  }

  const assets = [...(inv.assets ?? [])].sort(
    (a, b) =>
      a.category.localeCompare(b.category) ||
      STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) ||
      a.component.localeCompare(b.component),
  );
  const hw = inv.hardware;
  const model = [hw.sys_vendor, hw.product_name, hw.product_version].filter(Boolean).join(" ");
  const firmware = [hw.bios_vendor, hw.bios_version, hw.bios_date].filter(Boolean).join(" ");

  return (
    <>
      {heading}
      <DescriptionList isHorizontal isCompact>
        {model && (
          <DescriptionListGroup>
            <DescriptionListTerm>Machine</DescriptionListTerm>
            <DescriptionListDescription>{model}</DescriptionListDescription>
          </DescriptionListGroup>
        )}
        {firmware && (
          <DescriptionListGroup>
            <DescriptionListTerm>Firmware</DescriptionListTerm>
            <DescriptionListDescription>{firmware}</DescriptionListDescription>
          </DescriptionListGroup>
        )}
        <DescriptionListGroup>
          <DescriptionListTerm>
            <abbr title="Trusted Platform Module">TPM</abbr>
          </DescriptionListTerm>
          <DescriptionListDescription>{hw.tpm_version ? `TPM ${hw.tpm_version}.0` : "None found"}</DescriptionListDescription>
        </DescriptionListGroup>
        <DescriptionListGroup>
          <DescriptionListTerm>Summary</DescriptionListTerm>
          <DescriptionListDescription>
            {STATUS_ORDER.filter((s) => inv.counts[s]).map((s) => (
              <span key={s} style={{ marginRight: "0.5rem" }}>
                <CryptoStatusLabel status={s} /> {inv.counts[s]}
              </span>
            ))}
          </DescriptionListDescription>
        </DescriptionListGroup>
        <DescriptionListGroup>
          <DescriptionListTerm>Reported</DescriptionListTerm>
          <DescriptionListDescription>{new Date(inv.reported_at).toLocaleString()}</DescriptionListDescription>
        </DescriptionListGroup>
      </DescriptionList>
      {assets.length > 0 && (
        <Table aria-label="Cryptography in use" variant="compact" style={{ marginTop: "0.75rem" }}>
          <Thead>
            <Tr>
              <Th>Area</Th>
              <Th>Component</Th>
              <Th>Algorithm</Th>
              <Th>Status</Th>
              <Th>Source</Th>
            </Tr>
          </Thead>
          <Tbody>
            {assets.map((a, i) => (
              <Tr key={i}>
                <Td dataLabel="Area">{CATEGORY_LABELS[a.category] ?? a.category}</Td>
                <Td dataLabel="Component">
                  {a.component}
                  {a.version ? <span className="bor-text-secondary"> {a.version}</span> : null}
                </Td>
                <Td dataLabel="Algorithm">
                  {describe(a)}
                  {detail(a) ? <div className="bor-text-secondary">{detail(a)}</div> : null}
                </Td>
                <Td dataLabel="Status"><CryptoStatusLabel status={a.status} /></Td>
                <Td dataLabel="Source" style={{ fontFamily: "monospace", fontSize: "0.8rem", wordBreak: "break-all" }}>
                  {a.source}
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}
    </>
  );
};
