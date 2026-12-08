// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * NetworkPolicyEditor - NetworkManager connection profiles (Wi-Fi,
 * wired, WireGuard, VPN and MACsec), the CA certificates they validate
 * the other side with, the device certificates nodes request, the
 * staged rollout, a few NetworkManager settings and what happens to
 * profiles Bor did not create.
 */

import React, { useId, useMemo, useState } from "react";
import {
  Button,
  Checkbox,
  ExpandableSection,
  FileUpload,
  Form,
  FormGroup,
  FormHelperText,
  FormSection,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  Label,
  List,
  ListItem,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  NumberInput,
  TextInput,
  Title,
} from "@patternfly/react-core";
import TrashIcon from "@patternfly/react-icons/dist/esm/icons/trash-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { ListEditor } from "./ListEditor";
import { importNetworkProfile, inspectNetworkCertificates } from "../../apiClient/networkApi";
import type { NetworkCertificateInfo, NetworkImportResult } from "../../apiClient/networkApi";
import {
  EAP_METHODS,
  EAP_PWD,
  EAP_TLS,
  EAP_TUNNELLED,
  IP_METHODS,
  KEY_PASSWORD_SOURCES,
  KIND_ETHERNET,
  KIND_MACSEC,
  KIND_VPN,
  KIND_WIFI,
  KIND_WIREGUARD,
  MACSEC_EAP,
  MAC_MODES,
  METERED,
  PASSWORD_SOURCES,
  PHASE2,
  PMF,
  SOURCE_POLICY,
  UNMANAGED_ACTIONS,
  WIFI_ENTERPRISE,
  WIFI_PASSPHRASE,
  WIFI_SECURITY,
  connectionProblem,
  describeConnection,
  networkRefs,
  parseNetworkContent,
  serializeNetworkContent,
} from "./networkModel";
import type {
  Network8021x,
  NetworkConnection,
  NetworkContent,
  NetworkDaemonSettings,
  NetworkDeviceCertificate,
  NetworkIpSettings,
  NetworkRefs,
  NetworkTrustAnchor,
  Option,
} from "./networkModel";

import { FIELD_WIDTH, Help, SecretField, SelectField, StringList, TextField } from "./networkFields";
import { ClientCertFields, DeviceCertificateEditor, MacsecForm, NumberField, RolloutSection, VpnForm, WireguardForm, isBaseKind } from "./NetworkVpnForms";

interface IpSectionProps {
  idp: string;
  title: string;
  value: NetworkIpSettings | undefined;
  onChange: (value: NetworkIpSettings) => void;
  isDisabled?: boolean;
  dnsPlaceholder: string;
}

const IpSection: React.FC<IpSectionProps> = ({ idp, title, value, onChange, isDisabled, dnsPlaceholder }) => {
  const ip = value ?? {};
  const v6 = dnsPlaceholder.includes(":");
  const addressPlaceholder = v6 ? "2001:db8::10/64" : "10.0.0.10/24";
  const routePlaceholder = v6 ? "2001:db8:1::/48 via 2001:db8::1" : "10.20.0.0/16 via 10.0.0.1";
  const set = (patch: Partial<NetworkIpSettings>) => onChange({ ...ip, ...patch });
  return (
    <FormSection title={title} titleElement="h5">
      <SelectField id={`${idp}-method`} label="Addresses" value={ip.method} options={IP_METHODS} onChange={(v) => set({ method: v })} isDisabled={isDisabled} />
      {(ip.method === "NETWORK_IP_METHOD_MANUAL" || !!ip.addresses?.length) && (
        <>
          <StringList
            idPrefix={`${idp}-addr`}
            label="Fixed addresses"
            items={ip.addresses}
            onChange={(addresses) => set({ addresses })}
            addLabel="Add address"
            placeholder={addressPlaceholder}
            isDisabled={isDisabled}
            help="With the prefix length. Every node that gets this policy uses the same address, so this fits a policy for one node."
          />
          <TextField id={`${idp}-gw`} label="Gateway" value={ip.gateway} onChange={(v) => set({ gateway: v.trim() })} isDisabled={isDisabled} />
        </>
      )}
      <StringList
        idPrefix={`${idp}-route`}
        label="Routes"
        items={ip.routes}
        onChange={(routes) => set({ routes })}
        addLabel="Add route"
        placeholder={routePlaceholder}
        isDisabled={isDisabled}
        help="A network, optionally followed by via and the next hop."
      />
      <StringList
        idPrefix={`${idp}-dns`}
        label="DNS servers"
        items={ip.dns}
        onChange={(dns) => set({ dns })}
        addLabel="Add DNS server"
        placeholder={dnsPlaceholder}
        isDisabled={isDisabled}
      />
      <StringList
        idPrefix={`${idp}-search`}
        label="Search domains"
        items={ip.dnsSearch}
        onChange={(dnsSearch) => set({ dnsSearch })}
        addLabel="Add search domain"
        placeholder="example.org"
        isDisabled={isDisabled}
      />
      <Checkbox
        id={`${idp}-ignore-dns`}
        label="Use only these DNS servers, not the ones the network announces"
        isChecked={!!ip.ignoreAutoDns}
        onChange={(_e, checked) => set({ ignoreAutoDns: checked })}
        isDisabled={isDisabled}
      />
      <Checkbox
        id={`${idp}-never-default`}
        label="Never use this connection as the default route"
        isChecked={!!ip.neverDefault}
        onChange={(_e, checked) => set({ neverDefault: checked })}
        isDisabled={isDisabled}
      />
    </FormSection>
  );
};

interface AuthSectionProps {
  certs: NetworkDeviceCertificate[];
  idp: string;
  value: Network8021x;
  onChange: (value: Network8021x) => void;
  anchors: NetworkTrustAnchor[];
  isDisabled?: boolean;
}

/** The 802.1X settings shared by enterprise Wi-Fi and wired connections. */
const AuthSection: React.FC<AuthSectionProps> = ({ idp, value: x, onChange, anchors, certs, isDisabled }) => {
  const set = (patch: Partial<Network8021x>) => onChange({ ...x, ...patch });
  const isTLS = x.eap === EAP_TLS;
  const tunnelled = !!x.eap && EAP_TUNNELLED.includes(x.eap);
  const caNames = x.caNames ?? [];

  const setEap = (eap: string) => {
    // Fields of the other method family are cleared, so nothing stale is saved.
    if (eap === EAP_TLS) {
      onChange({ ...x, eap, phase2Auth: undefined, passwordSource: undefined, password: undefined, privateKeyPasswordSource: x.privateKeyPasswordSource ?? "NETWORK_SECRET_SOURCE_NONE" });
    } else {
      onChange({
        ...x,
        eap,
        phase2Auth: EAP_TUNNELLED.includes(eap) ? (x.phase2Auth ?? "NETWORK_PHASE2_AUTH_MSCHAPV2") : undefined,
        passwordSource: x.passwordSource ?? "NETWORK_SECRET_SOURCE_USER_SAVED",
        clientCert: undefined,
        privateKey: undefined,
        privateKeyPasswordSource: undefined,
        privateKeyPassword: undefined,
      });
    }
  };

  return (
    <FormSection title="802.1X authentication" titleElement="h5">
      <SelectField id={`${idp}-eap`} label="EAP method" value={x.eap} options={EAP_METHODS} onChange={setEap} isDisabled={isDisabled} placeholder="Choose a method" />
      {tunnelled && (
        <SelectField
          id={`${idp}-phase2`}
          label="Inner authentication"
          value={x.phase2Auth}
          options={x.eap === "NETWORK_EAP_METHOD_PEAP" ? PHASE2.filter((p) => p.value !== "NETWORK_PHASE2_AUTH_PAP") : PHASE2}
          onChange={(v) => set({ phase2Auth: v })}
          isDisabled={isDisabled}
        />
      )}
      <TextField
        id={`${idp}-identity`}
        label="Identity"
        value={x.identity}
        onChange={(v) => set({ identity: v })}
        isDisabled={isDisabled}
        isRequired
        placeholder="host/${fqdn}"
        help={
          <>
            The user or machine name every node signs in with. The placeholders {"${hostname}"}, {"${fqdn}"}, {"${node_id}"} and{" "}
            {"${machine_id}"} are replaced on the node, which gives each machine its own identity.
          </>
        }
      />
      {x.eap !== EAP_PWD && (
        <TextField
          id={`${idp}-anon`}
          label="Anonymous identity"
          value={x.anonymousIdentity}
          onChange={(v) => set({ anonymousIdentity: v })}
          isDisabled={isDisabled}
          placeholder="anonymous@example.org"
          help="Sent unencrypted in place of the identity. Optional."
        />
      )}

      {isTLS && (
        <>
          <ClientCertFields
            idp={`${idp}-cc`}
            deviceCertificate={x.deviceCertificate}
            clientCert={x.clientCert}
            privateKey={x.privateKey}
            onChange={(patch) => set(patch.deviceCertificate ? { ...patch, privateKeyPasswordSource: undefined, privateKeyPassword: undefined } : patch)}
            certs={certs}
            isDisabled={isDisabled}
          />
          {!x.deviceCertificate && (
          <SelectField
            id={`${idp}-keypw-src`}
            label="Private key password"
            value={x.privateKeyPasswordSource}
            options={KEY_PASSWORD_SOURCES}
            onChange={(v) => set({ privateKeyPasswordSource: v, privateKeyPassword: v === SOURCE_POLICY ? x.privateKeyPassword : undefined })}
            isDisabled={isDisabled}
          />
          )}
          {!x.deviceCertificate && x.privateKeyPasswordSource === SOURCE_POLICY && (
            <SecretField id={`${idp}-keypw`} label="Password of the private key" value={x.privateKeyPassword} onChange={(v) => set({ privateKeyPassword: v })} isDisabled={isDisabled} />
          )}
        </>
      )}

      {!!x.eap && !isTLS && (
        <>
          <SelectField
            id={`${idp}-pw-src`}
            label="Password"
            value={x.passwordSource}
            options={PASSWORD_SOURCES}
            onChange={(v) => set({ passwordSource: v, password: v === SOURCE_POLICY ? x.password : undefined })}
            isDisabled={isDisabled}
            help="A password the user enters stays in the user's keyring and never reaches the server."
          />
          {x.passwordSource === SOURCE_POLICY && (
            <>
              <SecretField id={`${idp}-pw`} label="Password" value={x.password} onChange={(v) => set({ password: v })} isDisabled={isDisabled} />
              <LiveAlert
                variant="warning"
                isInline
                message="Every node that gets this policy signs in with the same account and stores its password. Prefer a client certificate or a password the user enters."
              />
            </>
          )}
        </>
      )}

      {x.eap !== EAP_PWD && (
        <>
          <FormGroup label="CA certificates of the authentication server" role="group" aria-label="CA certificates of the authentication server" isRequired>
            {anchors.length === 0 && <p className="bor-text-secondary">Add a certificate under "CA certificates" below, then select it here.</p>}
            {anchors.map((a, i) => (
              <Checkbox
                key={`${a.name}-${i}`}
                id={`${idp}-ca-${i}`}
                label={a.name || "(unnamed certificate)"}
                isChecked={!!a.name && caNames.includes(a.name)}
                onChange={(_e, checked) => set({ caNames: checked ? [...caNames, a.name ?? ""] : caNames.filter((n) => n !== a.name) })}
                isDisabled={isDisabled || !a.name}
              />
            ))}
            <Checkbox
              id={`${idp}-system-ca`}
              label="Also accept the certificate authorities trusted by the operating system"
              isChecked={!!x.systemCaCerts}
              onChange={(_e, checked) => set({ systemCaCerts: checked })}
              isDisabled={isDisabled}
            />
            <Help>
              Without this check a node would give its credentials to any access point or switch that uses the network&apos;s name, so a policy cannot be
              released without it.
            </Help>
          </FormGroup>
          <TextField
            id={`${idp}-domain`}
            label="Server domain"
            value={x.domainSuffixMatch}
            onChange={(v) => set({ domainSuffixMatch: v })}
            isDisabled={isDisabled}
            isRequired={!!x.systemCaCerts}
            placeholder="radius.example.org"
            help="The server's certificate must be issued for this domain or a subdomain. Required with the system's certificate authorities, recommended otherwise."
          />
        </>
      )}
    </FormSection>
  );
};

interface ConnectionFormProps {
  idp: string;
  conn: NetworkConnection;
  onChange: (conn: NetworkConnection) => void;
  anchors: NetworkTrustAnchor[];
  certs: NetworkDeviceCertificate[];
  /** The other connections of the policy. */
  others: NetworkConnection[];
  isDisabled?: boolean;
}

const ConnectionForm: React.FC<ConnectionFormProps> = ({ idp, conn, onChange, anchors, certs, others, isDisabled }) => {
  const set = (patch: Partial<NetworkConnection>) => onChange({ ...conn, ...patch });
  const wifi = conn.wifi ?? {};
  const isWifi = conn.kind === KIND_WIFI;
  const isWired = conn.kind === KIND_ETHERNET;
  const isVpn = conn.kind === KIND_VPN;
  const isMacsec = conn.kind === KIND_MACSEC;
  const base = isBaseKind(conn);
  const names = (kinds: string[]) => others.filter((o) => !!o.name && kinds.includes(o.kind ?? "")).map((o) => o.name ?? "");
  const enterprise = isWifi && !!wifi.security && WIFI_ENTERPRISE.includes(wifi.security);

  const setSecurity = (security: string) => {
    const next: NetworkConnection = { ...conn, wifi: { ...wifi, security, psk: WIFI_PASSPHRASE.includes(security) ? wifi.psk : undefined } };
    if (WIFI_ENTERPRISE.includes(security)) {
      next.ieee8021x = conn.ieee8021x ?? {};
    } else {
      delete next.ieee8021x;
    }
    onChange(next);
  };

  return (
    <Form isHorizontal onSubmit={(e) => e.preventDefault()} style={{ marginTop: "0.5rem" }}>
      <TextField
        id={`${idp}-name`}
        label="Name"
        value={conn.name}
        onChange={(v) => set({ name: v })}
        isDisabled={isDisabled}
        isRequired
        help="The name users see in their network settings. Changing it later replaces the profile on the nodes."
      />

      {isWifi && (
        <FormSection title="Wi-Fi" titleElement="h5">
          <TextField id={`${idp}-ssid`} label="Network name (SSID)" value={wifi.ssid} onChange={(v) => set({ wifi: { ...wifi, ssid: v } })} isDisabled={isDisabled} isRequired />
          <Checkbox
            id={`${idp}-hidden`}
            label="The network does not announce its name"
            isChecked={!!wifi.hidden}
            onChange={(_e, checked) => set({ wifi: { ...wifi, hidden: checked } })}
            isDisabled={isDisabled}
          />
          <SelectField id={`${idp}-security`} label="Security" value={wifi.security} options={WIFI_SECURITY} onChange={setSecurity} isDisabled={isDisabled} placeholder="Choose a security mode" />
          {!!wifi.security && WIFI_PASSPHRASE.includes(wifi.security) && (
            <SecretField
              id={`${idp}-psk`}
              label="Passphrase"
              value={wifi.psk}
              onChange={(v) => set({ wifi: { ...wifi, psk: v } })}
              isDisabled={isDisabled}
              help="8 to 63 characters. Stored encrypted on the server once the policy is saved, and never shown again."
            />
          )}
          {wifi.security === "NETWORK_WIFI_SECURITY_OPEN" && (
            <LiveAlert variant="warning" isInline message="Traffic on an open network can be read by anyone nearby." />
          )}
          {!!wifi.security && wifi.security !== "NETWORK_WIFI_SECURITY_OPEN" && (
            <SelectField
              id={`${idp}-pmf`}
              label="Protected management frames"
              value={wifi.pmf}
              options={PMF}
              onChange={(v) => set({ wifi: { ...wifi, pmf: v } })}
              isDisabled={isDisabled}
            />
          )}
        </FormSection>
      )}

      {conn.kind === KIND_WIREGUARD && <WireguardForm idp={`${idp}-wg`} conn={conn} onChange={onChange} isDisabled={isDisabled} />}
      {isVpn && (
        <VpnForm idp={`${idp}-vpn`} conn={conn} onChange={onChange} anchors={anchors} certs={certs} baseNames={names([KIND_WIFI, KIND_ETHERNET])} isDisabled={isDisabled} />
      )}
      {isMacsec && <MacsecForm idp={`${idp}-ms`} conn={conn} onChange={onChange} wiredNames={names([KIND_ETHERNET])} isDisabled={isDisabled} />}

      {isWired && (
        <Checkbox
          id={`${idp}-wired-auth`}
          label="The network port requires 802.1X authentication"
          isChecked={!!conn.ieee8021x}
          onChange={(_e, checked) => {
            const next = { ...conn };
            if (checked) next.ieee8021x = {};
            else delete next.ieee8021x;
            onChange(next);
          }}
          isDisabled={isDisabled}
        />
      )}

      {(enterprise || (isWired && conn.ieee8021x) || (isMacsec && conn.macsec?.mode === MACSEC_EAP)) && (
        <AuthSection idp={`${idp}-auth`} value={conn.ieee8021x ?? {}} onChange={(ieee8021x) => set({ ieee8021x })} anchors={anchors} certs={certs} isDisabled={isDisabled} />
      )}

      <FormSection title="Connecting" titleElement="h5">
        {isVpn ? (
          <Checkbox
            id={`${idp}-autoconnect`}
            label="Connect by itself whenever the node has a network"
            isChecked={conn.autoconnect === true}
            onChange={(_e, checked) => set({ autoconnect: checked ? true : undefined })}
            isDisabled={isDisabled}
            description="Works for a VPN that needs nothing from the user. Otherwise use Always on above, or let users start the VPN."
          />
        ) : (
          <Checkbox
            id={`${idp}-autoconnect`}
            label="Connect automatically"
            isChecked={conn.autoconnect !== false && !conn.fallback}
            onChange={(_e, checked) => set({ autoconnect: checked ? undefined : false })}
            isDisabled={isDisabled || !!conn.fallback}
          />
        )}
        {base && (
          <>
            <Checkbox
              id={`${idp}-fallback`}
              label="Fallback: connect only when no other connection of the policies works"
              isChecked={!!conn.fallback}
              onChange={(_e, checked) => set({ fallback: checked, fallbackAfterMinutes: checked ? conn.fallbackAfterMinutes : undefined, mustBeConnected: checked ? false : conn.mustBeConnected })}
              isDisabled={isDisabled}
              description="A way back for a node that a broken profile cut off, for example a guest network from which the Bor server can be reached."
            />
            {conn.fallback && (
              <NumberField id={`${idp}-fallback-after`} label="After (minutes offline)" value={conn.fallbackAfterMinutes} onChange={(n) => set({ fallbackAfterMinutes: n })} min={0} max={1440}
                isDisabled={isDisabled} help="0: 10 minutes." />
            )}
          </>
        )}
        <FormGroup label="Priority" fieldId={`${idp}-priority`}>
          <NumberInput
            inputName={`${idp}-priority`}
            inputAriaLabel="Priority"
            id={`${idp}-priority`}
            value={conn.autoconnectPriority ?? 0}
            min={-999}
            max={999}
            onMinus={() => set({ autoconnectPriority: Math.max(-999, (conn.autoconnectPriority ?? 0) - 1) })}
            onPlus={() => set({ autoconnectPriority: Math.min(999, (conn.autoconnectPriority ?? 0) + 1) })}
            onChange={(e) => {
              const n = Number((e.target as HTMLInputElement).value);
              if (Number.isFinite(n)) set({ autoconnectPriority: Math.max(-999, Math.min(999, Math.trunc(n))) });
            }}
            minusBtnAriaLabel="Lower the priority"
            plusBtnAriaLabel="Raise the priority"
            isDisabled={isDisabled}
          />
          <Help>When several networks are in reach, the one with the higher number is used.</Help>
        </FormGroup>
        <Checkbox
          id={`${idp}-must-connect`}
          label="Report the node as not compliant while it is not connected with this profile"
          isChecked={!!conn.mustBeConnected}
          onChange={(_e, checked) => set({ mustBeConnected: checked })}
          isDisabled={isDisabled || !!conn.fallback}
        />
        <NumberField id={`${idp}-keep`} label="Keep after removal (days)" value={conn.keepAfterRemovalDays} onChange={(n) => set({ keepAfterRemovalDays: n })} min={0} max={365}
          isDisabled={isDisabled} help="How long the profile stays on a node after it left the policy, so that an old and a new network overlap. 0: removed at once." />
      </FormSection>

      <ExpandableSection toggleText="More settings">
        <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
          <StringList
            idPrefix={`${idp}-users`}
            label="Only for these users"
            items={conn.users}
            onChange={(users) => set({ users })}
            addLabel="Add user"
            placeholder="alice"
            isDisabled={isDisabled}
            help="Local user names. Empty: every user of the node may use the profile."
          />
          {base && (
            <SelectField id={`${idp}-mac`} label="MAC address" value={conn.macAddress} options={MAC_MODES} onChange={(v) => set({ macAddress: v })} isDisabled={isDisabled}
              help="Choose the hardware address where access control or address reservations depend on it." />
          )}
          <SelectField id={`${idp}-metered`} label="Billed by volume" value={conn.metered} options={METERED} onChange={(v) => set({ metered: v })} isDisabled={isDisabled} />
          <TextField id={`${idp}-zone`} label="Firewall zone" value={conn.zone} onChange={(v) => set({ zone: v })} isDisabled={isDisabled} placeholder="work"
            help="The firewalld zone of this network. Empty: the default zone." />
          {base && (
            <TextField id={`${idp}-iface`} label="Only on interface" value={conn.interfaceName} onChange={(v) => set({ interfaceName: v })} isDisabled={isDisabled}
              help="Interface names differ between machines; leave empty unless every node uses the same name." />
          )}
          <TextField id={`${idp}-pac`} label="Proxy configuration URL" value={conn.proxyPacUrl} onChange={(v) => set({ proxyPacUrl: v })} isDisabled={isDisabled}
            placeholder="http://proxy.example.org/proxy.pac" />
          <IpSection idp={`${idp}-ipv4`} title="IPv4" value={conn.ipv4} onChange={(ipv4) => set({ ipv4 })} isDisabled={isDisabled} dnsPlaceholder="10.0.0.53" />
          <IpSection idp={`${idp}-ipv6`} title="IPv6" value={conn.ipv6} onChange={(ipv6) => set({ ipv6 })} isDisabled={isDisabled} dnsPlaceholder="2001:db8::53" />
        </Form>
      </ExpandableSection>
    </Form>
  );
};

interface AnchorEditorProps {
  idp: string;
  anchor: NetworkTrustAnchor;
  onChange: (anchor: NetworkTrustAnchor) => void;
  onRemove: () => void;
  isDisabled?: boolean;
}

/** One CA certificate: a name, the PEM text and what the server reads in it. */
const AnchorEditor: React.FC<AnchorEditorProps> = ({ idp, anchor, onChange, onRemove, isDisabled }) => {
  const [info, setInfo] = useState<NetworkCertificateInfo[] | null>(null);
  const [error, setError] = useState("");
  const [filename, setFilename] = useState("");
  const errId = `${idp}-error`;

  const inspect = async (pem: string) => {
    setError("");
    setInfo(null);
    if (!pem.trim()) return;
    try {
      setInfo(await inspectNetworkCertificates(pem));
    } catch (e) {
      setError(e instanceof Error ? e.message : "The certificate could not be read");
    }
  };

  return (
    <div style={{ borderBottom: "1px solid var(--pf-t--global--border--color--default)", paddingBottom: "1rem", marginBottom: "1rem" }}>
      <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
        <TextField
          id={`${idp}-name`}
          label="Name"
          value={anchor.name}
          onChange={(v) => onChange({ ...anchor, name: v })}
          isDisabled={isDisabled}
          isRequired
          placeholder="radius-ca"
          help="Connections refer to the certificate by this name."
        />
        <FormGroup label="Certificate (PEM)" fieldId={`${idp}-pem`} isRequired>
          <FileUpload
            id={`${idp}-pem`}
            type="text"
            value={anchor.pem ?? ""}
            filename={filename}
            filenamePlaceholder="Drop a .pem or .crt file, or paste the certificate below"
            onFileInputChange={(_e, file) => setFilename(file.name)}
            onDataChange={(_e, text) => {
              onChange({ ...anchor, pem: text });
              void inspect(text);
            }}
            onTextChange={(_e, text) => onChange({ ...anchor, pem: text })}
            onClearClick={() => {
              setFilename("");
              setInfo(null);
              setError("");
              onChange({ ...anchor, pem: "" });
            }}
            browseButtonText="Upload"
            isDisabled={isDisabled}
            allowEditingUploadedText
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errId : undefined}
          />
          <Help>Only the CA certificate, never a private key. Several certificates in one entry are accepted, which lets a CA be replaced without an interruption.</Help>
        </FormGroup>
        <div style={{ display: "flex", gap: "0.75rem" }}>
          <Button variant="secondary" size="sm" onClick={() => void inspect(anchor.pem ?? "")} isDisabled={!anchor.pem}>
            Check certificate
          </Button>
          {!isDisabled && (
            <Button variant="link" isDanger icon={<TrashIcon />} onClick={onRemove}>
              Remove certificate
            </Button>
          )}
        </div>
        <LiveAlert id={errId} message={error} variant="danger" isInline />
        {info && (
          <List isPlain aria-label="Certificates in this entry">
            {info.map((c) => (
              <ListItem key={c.sha256}>
                <strong>{c.subject}</strong>
                <div className="bor-text-secondary">
                  {c.key}, valid until {new Date(c.not_after).toLocaleDateString()}, issued by {c.issuer}
                </div>
              </ListItem>
            ))}
          </List>
        )}
      </Form>
    </div>
  );
};

interface ImportModalProps {
  isOpen: boolean;
  onClose: () => void;
  onImport: (conn: NetworkConnection, anchors: NetworkTrustAnchor[]) => void;
}

/** Turns a profile or VPN configuration file into a connection of the policy. */
const ImportModal: React.FC<ImportModalProps> = ({ isOpen, onClose, onImport }) => {
  const idp = useId();
  const [text, setText] = useState("");
  const [filename, setFilename] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<NetworkImportResult | null>(null);
  const errId = `${idp}-error`;

  const reset = () => {
    setText("");
    setFilename("");
    setError("");
    setResult(null);
    setBusy(false);
  };
  const close = () => {
    reset();
    onClose();
  };
  const convert = async () => {
    setError("");
    setBusy(true);
    try {
      setResult(await importNetworkProfile(text, filename));
    } catch (e) {
      setError(e instanceof Error ? e.message : "The file could not be read");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal variant={ModalVariant.medium} isOpen={isOpen} onClose={close} aria-labelledby={`${idp}-title`}>
      <ModalHeader title="Import a profile or VPN configuration" labelId={`${idp}-title`} />
      <ModalBody>
        {!result && (
          <Form onSubmit={(e) => e.preventDefault()}>
            <p>
              Upload a NetworkManager profile file (<code>.nmconnection</code>, for example from <code>/etc/NetworkManager/system-connections/</code>), an
              OpenVPN client configuration (<code>.ovpn</code>) or a WireGuard configuration (<code>.conf</code>), or paste its text. Nothing is stored
              until you save the policy.
            </p>
            <FormGroup label="Profile file" fieldId={`${idp}-file`} isRequired>
              <FileUpload
                id={`${idp}-file`}
                type="text"
                value={text}
                filename={filename}
                filenamePlaceholder="Drop a file or paste its text below"
                onFileInputChange={(_e, file) => setFilename(file.name)}
                onDataChange={(_e, value) => setText(value)}
                onTextChange={(_e, value) => setText(value)}
                onClearClick={() => {
                  setText("");
                  setFilename("");
                }}
                browseButtonText="Upload"
                allowEditingUploadedText
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? errId : undefined}
              />
            </FormGroup>
            <LiveAlert id={errId} message={error} variant="danger" isInline />
          </Form>
        )}
        {result && (
          <>
            <p>
              <strong>{result.connection.name || "Connection"}</strong>: {describeConnection(result.connection)}
            </p>
            {result.notes.length > 0 ? (
              <>
                <p style={{ marginTop: "1rem" }}>Please read what was changed or left out:</p>
                <List aria-label="Import notes">
                  {result.notes.map((n, i) => (
                    <ListItem key={i}>{n}</ListItem>
                  ))}
                </List>
              </>
            ) : (
              <p>Every setting of the file was imported.</p>
            )}
          </>
        )}
      </ModalBody>
      <ModalFooter>
        {!result && (
          <Button variant="primary" onClick={() => void convert()} isDisabled={!text.trim() || busy} isLoading={busy}>
            Read file
          </Button>
        )}
        {result && (
          <Button
            variant="primary"
            onClick={() => {
              onImport(result.connection, result.trust_anchors ?? []);
              close();
            }}
          >
            Add to policy
          </Button>
        )}
        {result && (
          <Button variant="secondary" onClick={reset}>
            Back
          </Button>
        )}
        <Button variant="link" onClick={close}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
};

interface NetworkPolicyEditorProps {
  contentRaw: string;
  onChange: (content: string) => void;
  isDisabled?: boolean;
}

export const NetworkPolicyEditor: React.FC<NetworkPolicyEditorProps> = ({ contentRaw, onChange, isDisabled }) => {
  const idp = useId();
  const content = useMemo(() => parseNetworkContent(contentRaw), [contentRaw]);
  const connections = content.connections ?? [];
  const anchors = content.trustAnchors ?? [];
  const daemon = content.daemon ?? {};
  const certs = content.deviceCertificates ?? [];
  const refs: NetworkRefs = networkRefs(content);
  const [expanded, setExpanded] = useState<number | null>(connections.length === 1 ? 0 : null);
  const [importOpen, setImportOpen] = useState(false);

  const update = (patch: Partial<NetworkContent>) => onChange(serializeNetworkContent({ ...content, ...patch }));
  const setConnection = (i: number, conn: NetworkConnection) => update({ connections: connections.map((c, j) => (j === i ? conn : c)) });
  const addConnection = (conn: NetworkConnection, imported: NetworkTrustAnchor[] = []) => {
    // CA certificates found inside an imported file come along, unless
    // the policy already has one of that name.
    const fresh = imported.filter((a) => !anchors.some((x) => (x.name ?? "").toLowerCase() === (a.name ?? "").toLowerCase()));
    update({ connections: [...connections, conn], ...(fresh.length ? { trustAnchors: [...anchors, ...fresh] } : {}) });
    setExpanded(connections.length);
  };
  const removeConnection = (i: number) => {
    update({ connections: connections.filter((_c, j) => j !== i) });
    setExpanded(null);
  };
  const setDaemon = (patch: Partial<NetworkDaemonSettings>) => update({ daemon: { ...daemon, ...patch } });
  const triState = (v: boolean | undefined) => (v === undefined ? "" : v ? "yes" : "no");
  const fromTriState = (v: string) => (v === "" ? undefined : v === "yes");
  const TRI: Option[] = [
    { value: "", label: "Not managed" },
    { value: "yes", label: "On" },
    { value: "no", label: "Off" },
  ];
  const anchorNames = anchors.map((a) => (a.name ?? "").toLowerCase());
  const removeAction = content.unmanagedProfiles?.action === "NETWORK_UNMANAGED_ACTION_REMOVE";

  return (
    <div>
      <section>
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
          Connections
        </Title>
        <p className="bor-text-secondary">
          Each connection becomes a NetworkManager profile on the nodes. A change to the profile a node is connected with is only kept when the node can
          still reach the Bor server afterwards; otherwise the node goes back to the previous profile.
        </p>
        {connections.length === 0 && <p className="bor-text-secondary">No connections yet.</p>}
        {connections.map((conn, i) => {
          const problem = connectionProblem(conn, anchorNames, refs);
          return (
            <ExpandableSection
              key={i}
              isExpanded={expanded === i}
              onToggle={(_e, open) => setExpanded(open ? i : null)}
              toggleContent={
                <span>
                  <strong>{conn.name || "New connection"}</strong>
                  <span className="bor-text-secondary"> - {describeConnection(conn)}</span>
                  {problem && (
                    <Label color="orange" isCompact style={{ marginLeft: "0.5rem" }}>
                      Incomplete
                    </Label>
                  )}
                </span>
              }
            >
              {problem && <LiveAlert variant="info" isInline message={problem} />}
              <ConnectionForm
                idp={`${idp}-c${i}`}
                conn={conn}
                onChange={(c) => setConnection(i, c)}
                anchors={anchors}
                certs={certs}
                others={connections.filter((_c, j) => j !== i)}
                isDisabled={isDisabled}
              />
              {!isDisabled && (
                <Button variant="link" isDanger icon={<TrashIcon />} onClick={() => removeConnection(i)} style={{ marginTop: "0.5rem" }}>
                  Remove connection {conn.name}
                </Button>
              )}
            </ExpandableSection>
          );
        })}
        {!isDisabled && (
          <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap", marginTop: "0.5rem" }}>
            <Button variant="secondary" onClick={() => addConnection({ name: "", kind: KIND_WIFI, wifi: {} })}>
              Add Wi-Fi connection
            </Button>
            <Button variant="secondary" onClick={() => addConnection({ name: "", kind: KIND_ETHERNET })}>
              Add wired connection
            </Button>
            <Button variant="secondary" onClick={() => addConnection({ name: "", kind: KIND_WIREGUARD, wireguard: { peers: [{ persistentKeepalive: 25 }] } })}>
              Add WireGuard connection
            </Button>
            <Button variant="secondary" onClick={() => addConnection({ name: "", kind: KIND_VPN, vpn: {} })}>
              Add VPN connection
            </Button>
            <Button variant="secondary" onClick={() => addConnection({ name: "", kind: KIND_MACSEC, macsec: {} })}>
              Add MACsec connection
            </Button>
            <Button variant="link" onClick={() => setImportOpen(true)}>
              Import a profile or VPN configuration
            </Button>
          </div>
        )}
      </section>

      <section style={{ marginTop: "2rem" }}>
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
          CA certificates
        </Title>
        <p className="bor-text-secondary">
          The certificate authorities that issued the certificate of the authentication (<abbr title="Remote Authentication Dial-In User Service">RADIUS</abbr>)
          server or of the VPN gateway. Connections select them by name.
        </p>
        {anchors.map((a, i) => (
          <AnchorEditor
            key={i}
            idp={`${idp}-a${i}`}
            anchor={a}
            onChange={(next) => update({ trustAnchors: anchors.map((x, j) => (j === i ? next : x)) })}
            onRemove={() => update({ trustAnchors: anchors.filter((_x, j) => j !== i) })}
            isDisabled={isDisabled}
          />
        ))}
        {!isDisabled && (
          <div>
            <Button variant="secondary" onClick={() => update({ trustAnchors: [...anchors, { name: "", pem: "" }] })}>
              Add CA certificate
            </Button>
          </div>
        )}
      </section>

      <section style={{ marginTop: "2rem" }}>
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
          Device certificates
        </Title>
        <p className="bor-text-secondary">
          A certificate every node requests for itself, to sign in to a network or a VPN. The private key is made on the node and never leaves it; the
          node renews the certificate before it expires.
        </p>
        {certs.map((d, i) => (
          <DeviceCertificateEditor
            key={i}
            idp={`${idp}-d${i}`}
            cert={d}
            onChange={(next) => update({ deviceCertificates: certs.map((x, j) => (j === i ? next : x)) })}
            onRemove={() => update({ deviceCertificates: certs.filter((_x, j) => j !== i) })}
            anchors={anchors}
            isDisabled={isDisabled}
          />
        ))}
        {!isDisabled && (
          <div>
            <Button variant="secondary" onClick={() => update({ deviceCertificates: [...certs, { name: "", issuer: "NETWORK_CERTIFICATE_ISSUER_BOR" }] })}>
              Add device certificate
            </Button>
          </div>
        )}
      </section>

      <section style={{ marginTop: "2rem" }}>
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
          Staged rollout
        </Title>
        <RolloutSection idp={`${idp}-ro`} rollout={content.rollout} onChange={(rollout) => update({ rollout })} isDisabled={isDisabled} />
      </section>

      <section style={{ marginTop: "2rem" }}>
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
          NetworkManager settings
        </Title>
        <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
          <SelectField
            id={`${idp}-connectivity`}
            label="Connectivity check"
            value={triState(daemon.connectivityCheck)}
            options={TRI}
            onChange={(v) => setDaemon({ connectivityCheck: fromTriState(v), connectivityCheckUri: v === "no" ? undefined : daemon.connectivityCheckUri })}
            isDisabled={isDisabled}
            help="NetworkManager requests a web page from time to time to find out whether the internet is reachable or a sign-in page is in the way."
          />
          {daemon.connectivityCheck !== false && (
            <TextField
              id={`${idp}-connectivity-uri`}
              label="Connectivity check URL"
              value={daemon.connectivityCheckUri}
              onChange={(v) => setDaemon({ connectivityCheckUri: v })}
              isDisabled={isDisabled}
              placeholder="http://check.example.org/"
              help="Empty: the address the distribution uses. Set your own to keep the request inside the organisation."
            />
          )}
          <SelectField
            id={`${idp}-scan-mac`}
            label="Random MAC address while scanning for Wi-Fi"
            value={triState(daemon.wifiScanRandomMac)}
            options={TRI}
            onChange={(v) => setDaemon({ wifiScanRandomMac: fromTriState(v) })}
            isDisabled={isDisabled}
          />
          <Checkbox
            id={`${idp}-no-auto-default`}
            label='Do not create a default "Wired connection" profile for wired devices'
            isChecked={!!daemon.noAutoDefault}
            onChange={(_e, checked) => setDaemon({ noAutoDefault: checked ? true : undefined })}
            isDisabled={isDisabled}
            description="With it, a wired port only works with a profile from a policy or one a user creates."
          />
          <StringList
            idPrefix={`${idp}-unmanaged-dev`}
            label="Devices NetworkManager leaves alone"
            items={daemon.unmanagedDevices}
            onChange={(unmanagedDevices) => setDaemon({ unmanagedDevices })}
            addLabel="Add device"
            placeholder="veth*"
            isDisabled={isDisabled}
            help="Interface names; * and ? are wildcards. A pattern that matches the interface a node is connected with is refused on that node."
          />
        </Form>
      </section>

      <section style={{ marginTop: "2rem" }}>
        <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
          Profiles Bor did not create
        </Title>
        <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
          <SelectField
            id={`${idp}-unmanaged`}
            label="Other Wi-Fi and wired profiles"
            value={content.unmanagedProfiles?.action}
            options={UNMANAGED_ACTIONS}
            onChange={(v) => update({ unmanagedProfiles: { action: v } })}
            isDisabled={isDisabled}
            help="Profiles users added themselves, such as their home network. Only their number is reported, never their names."
          />
          {removeAction && (
            <LiveAlert
              variant="warning"
              isInline
              message="Users lose their own networks. The profile a node is connected with is kept until the node is connected another way. A user who works away from the organisation's networks needs to be allowed to add a network again, or the node cannot reach the Bor server from there."
            />
          )}
        </Form>
      </section>

      <ImportModal isOpen={importOpen} onClose={() => setImportOpen(false)} onImport={addConnection} />
    </div>
  );
};

