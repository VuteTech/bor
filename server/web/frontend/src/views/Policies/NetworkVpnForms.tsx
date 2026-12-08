// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * NetworkVpnForms - the parts of the network policy editor for
 * WireGuard, plugin VPNs and MACsec connections, the device
 * certificates nodes request, and the staged rollout.
 */

import React, { useState } from "react";
import { Button, Checkbox, ExpandableSection, Form, FormGroup, FormSection, NumberInput, TextArea, TextInput } from "@patternfly/react-core";
import TrashIcon from "@patternfly/react-icons/dist/esm/icons/trash-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { ListEditor } from "./ListEditor";
import { FIELD_WIDTH, Help, SecretField, SelectField, StringList, TextField } from "./networkFields";
import {
  AUTH_CERT,
  AUTH_CERT_PASSWORD,
  AUTH_EAP,
  AUTH_PASSWORD,
  AUTH_PSK,
  CERT_ISSUERS,
  ISSUER_BOR,
  ISSUER_EST,
  ISSUER_SCEP,
  KEY_ALGORITHMS,
  KEY_PASSWORD_SOURCES,
  KIND_ETHERNET,
  KIND_WIFI,
  MACSEC_EAP,
  MACSEC_MODES,
  MACSEC_PSK,
  MACSEC_VALIDATION,
  OPENCONNECT_PROTOCOLS,
  PASSWORD_SOURCES,
  SERVER_REACH,
  SOURCE_POLICY,
  VPN_AUTH,
  VPN_L2TP,
  VPN_LIBRESWAN,
  VPN_OPENCONNECT,
  VPN_OPENVPN,
  VPN_STRONGSWAN,
  VPN_TYPES,
  VPN_USES_CERT,
  WG_KEY_POLICY,
  WG_KEY_SOURCES,
  deviceCertificateProblem,
} from "./networkModel";
import type {
  NetworkConnection,
  NetworkDeviceCertificate,
  NetworkMacsec,
  NetworkRollout,
  NetworkTrustAnchor,
  NetworkVpn,
  NetworkWireguard,
  NetworkWireguardPeer,
  Option,
} from "./networkModel";

interface NumberFieldProps {
  id: string;
  label: string;
  value: number | undefined;
  onChange: (value: number) => void;
  min: number;
  max: number;
  isDisabled?: boolean;
  help?: React.ReactNode;
}

/** A whole number between min and max; 0 stands for "not set". */
export const NumberField: React.FC<NumberFieldProps> = ({ id, label, value, onChange, min, max, isDisabled, help }) => {
  const v = value ?? 0;
  const clamp = (n: number) => Math.max(min, Math.min(max, Math.trunc(n)));
  return (
    <FormGroup label={label} fieldId={id}>
      <NumberInput
        id={id}
        inputName={id}
        inputAriaLabel={label}
        value={v}
        min={min}
        max={max}
        onMinus={() => onChange(clamp(v - 1))}
        onPlus={() => onChange(clamp(v + 1))}
        onChange={(e) => {
          const n = Number((e.target as HTMLInputElement).value);
          if (Number.isFinite(n)) onChange(clamp(n));
        }}
        minusBtnAriaLabel={`Lower ${label}`}
        plusBtnAriaLabel={`Raise ${label}`}
        isDisabled={isDisabled}
        widthChars={6}
      />
      {help && <Help>{help}</Help>}
    </FormGroup>
  );
};

interface NameChecksProps {
  idp: string;
  label: string;
  names: string[];
  selected: string[] | undefined;
  onChange: (selected: string[]) => void;
  emptyText: string;
  isDisabled?: boolean;
  isRequired?: boolean;
  help?: React.ReactNode;
}

/** Selects entries of the policy (CA certificates, connections) by name. */
export const NameChecks: React.FC<NameChecksProps> = ({ idp, label, names, selected, onChange, emptyText, isDisabled, isRequired, help }) => {
  const sel = selected ?? [];
  return (
    <FormGroup label={label} role="group" aria-label={label} isRequired={isRequired}>
      {names.length === 0 && <p className="bor-text-secondary">{emptyText}</p>}
      {names.map((n, i) => (
        <Checkbox
          key={`${n}-${i}`}
          id={`${idp}-${i}`}
          label={n}
          isChecked={sel.includes(n)}
          onChange={(_e, checked) => onChange(checked ? [...sel, n] : sel.filter((x) => x !== n))}
          isDisabled={isDisabled}
        />
      ))}
      {help && <Help>{help}</Help>}
    </FormGroup>
  );
};

const anchorNamesOf = (anchors: NetworkTrustAnchor[]) => anchors.map((a) => a.name ?? "").filter((n) => n !== "");
const certOptions = (certs: NetworkDeviceCertificate[]): Option[] => [
  { value: "", label: "Files that already exist on the node" },
  ...certs.filter((c) => !!c.name).map((c) => ({ value: c.name ?? "", label: `Device certificate "${c.name}"` })),
];

interface ClientCertFieldsProps {
  idp: string;
  deviceCertificate: string | undefined;
  clientCert: string | undefined;
  privateKey: string | undefined;
  onChange: (patch: { deviceCertificate?: string; clientCert?: string; privateKey?: string }) => void;
  certs: NetworkDeviceCertificate[];
  isDisabled?: boolean;
}

/** A device certificate of the policy, or the paths of files on the node. */
export const ClientCertFields: React.FC<ClientCertFieldsProps> = ({ idp, deviceCertificate, clientCert, privateKey, onChange, certs, isDisabled }) => (
  <>
    <SelectField
      id={`${idp}-devcert`}
      label="Client certificate"
      value={deviceCertificate}
      options={certOptions(certs)}
      onChange={(v) => onChange(v ? { deviceCertificate: v, clientCert: undefined, privateKey: undefined } : { deviceCertificate: undefined })}
      isDisabled={isDisabled}
      help='A device certificate is requested by every node for itself and renewed in time. Define one under "Device certificates" below.'
    />
    {!deviceCertificate && (
      <>
        <TextField
          id={`${idp}-cert`}
          label="Certificate file"
          value={clientCert}
          onChange={(v) => onChange({ clientCert: v })}
          isDisabled={isDisabled}
          isRequired
          placeholder="/etc/pki/tls/certs/host.crt"
          help="The path of a certificate file that already exists on the node."
        />
        <TextField
          id={`${idp}-key`}
          label="Private key file"
          value={privateKey}
          onChange={(v) => onChange({ privateKey: v })}
          isDisabled={isDisabled}
          isRequired
          placeholder="/etc/pki/tls/private/host.key"
          help="The path of the key file on the node. The key itself never leaves the node."
        />
      </>
    )}
  </>
);

interface WireguardFormProps {
  idp: string;
  conn: NetworkConnection;
  onChange: (conn: NetworkConnection) => void;
  isDisabled?: boolean;
}

export const WireguardForm: React.FC<WireguardFormProps> = ({ idp, conn, onChange, isDisabled }) => {
  const w = conn.wireguard ?? {};
  const set = (patch: Partial<NetworkWireguard>) => onChange({ ...conn, wireguard: { ...w, ...patch } });
  const peers = w.peers ?? [];
  const setPeer = (i: number, patch: Partial<NetworkWireguardPeer>) => set({ peers: peers.map((p, j) => (j === i ? { ...p, ...patch } : p)) });
  const shared = w.keySource === WG_KEY_POLICY;
  const fullTunnel = peers.some((p) => (p.allowedIps ?? []).some((a) => a === "0.0.0.0/0" || a === "::/0"));

  return (
    <FormSection title="WireGuard" titleElement="h5">
      <SelectField
        id={`${idp}-keysrc`}
        label="Private key"
        value={w.keySource === WG_KEY_POLICY ? WG_KEY_POLICY : ""}
        options={WG_KEY_SOURCES}
        onChange={(v) => set({ keySource: v || undefined, privateKey: v ? w.privateKey : undefined })}
        isDisabled={isDisabled}
        help="A key a node makes for itself never leaves it. The server collects the public keys; download them for the gateway from the policy's page."
      />
      {shared && (
        <>
          <SecretField id={`${idp}-privkey`} label="Private key" value={w.privateKey} onChange={(v) => set({ privateKey: v })} isDisabled={isDisabled} />
          <LiveAlert
            variant="warning"
            isInline
            message="Every node holds the same key, so the gateway cannot tell the nodes apart and one lost laptop means a new key for all. Prefer a key per node."
          />
        </>
      )}
      {!shared && (
        <>
          <TextField
            id={`${idp}-pool4`}
            label="IPv4 address pool"
            value={w.addressPoolV4}
            onChange={(v) => set({ addressPoolV4: v })}
            isDisabled={isDisabled}
            placeholder="10.90.0.0/24"
            help="The server gives every node one address of this network. The first address is left for the gateway."
          />
          <TextField id={`${idp}-pool6`} label="IPv6 address pool" value={w.addressPoolV6} onChange={(v) => set({ addressPoolV6: v })} isDisabled={isDisabled} placeholder="fd00:90::/64" />
        </>
      )}

      <FormGroup label="Peers" role="group" aria-label="Peers" isRequired>
        <ListEditor
          items={peers}
          renderItem={(p, i) => (
            <div style={{ display: "grid", gap: "0.5rem" }}>
              <TextField id={`${idp}-peer${i}-key`} label="Public key" value={p.publicKey} onChange={(v) => setPeer(i, { publicKey: v.trim() })} isDisabled={isDisabled} isRequired
                help="The public key of the gateway." />
              <TextField id={`${idp}-peer${i}-endpoint`} label="Endpoint" value={p.endpoint} onChange={(v) => setPeer(i, { endpoint: v.trim() })} isDisabled={isDisabled}
                placeholder="vpn.example.org:51820" help="The address and port of the gateway." />
              <StringList
                idPrefix={`${idp}-peer${i}-allowed`}
                label="Networks behind it"
                items={p.allowedIps}
                onChange={(allowedIps) => setPeer(i, { allowedIps })}
                addLabel="Add network"
                placeholder="10.0.0.0/8"
                isDisabled={isDisabled}
              />
              <SecretField
                id={`${idp}-peer${i}-psk`}
                label="Preshared key"
                value={p.presharedKey}
                onChange={(v) => setPeer(i, { presharedKey: v })}
                isDisabled={isDisabled}
                isOptional
                help="An extra symmetric key shared with the gateway. Leave empty when the gateway has none."
              />
              <NumberField
                id={`${idp}-peer${i}-keepalive`}
                label="Keepalive (seconds)"
                value={p.persistentKeepalive}
                onChange={(n) => setPeer(i, { persistentKeepalive: n })}
                min={0}
                max={65535}
                isDisabled={isDisabled}
                help="25 keeps the tunnel open behind a home router. 0: off."
              />
            </div>
          )}
          onRemove={(i) => set({ peers: peers.filter((_p, j) => j !== i) })}
          onAdd={() => set({ peers: [...peers, { persistentKeepalive: 25 }] })}
          addLabel="Add peer"
          addVariant="link"
          removeAriaLabel={(i) => `Remove peer ${i + 1}`}
          isDisabled={isDisabled}
        />
        <Help>
          Use the networks <code>0.0.0.0/0</code> and <code>::/0</code> to send all traffic through the tunnel.
        </Help>
      </FormGroup>

      <SelectField
        id={`${idp}-reach`}
        label="The Bor server is reached"
        value={conn.serverReach}
        options={SERVER_REACH}
        onChange={(v) => onChange({ ...conn, serverReach: v || undefined })}
        isDisabled={isDisabled}
        help="Outside: a tunnel for all traffic leaves the way to the Bor server out, so a broken tunnel cannot cut a node off. Choose through the tunnel only when the server cannot be reached any other way."
      />
      {fullTunnel && (
        <LiveAlert
          variant="info"
          isInline
          message="This tunnel takes all traffic. A node keeps it only when it can still reach the Bor server once the tunnel is up; otherwise the profile is removed again and the node reports the error."
        />
      )}
      <ExpandableSection toggleText="Port and packet size">
        <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
          <NumberField id={`${idp}-port`} label="Listen port" value={w.listenPort} onChange={(n) => set({ listenPort: n })} min={0} max={65535} isDisabled={isDisabled} help="0: a free port." />
          <NumberField id={`${idp}-mtu`} label="MTU" value={w.mtu} onChange={(n) => set({ mtu: n })} min={0} max={9000} isDisabled={isDisabled} help="0: automatic." />
        </Form>
      </ExpandableSection>
    </FormSection>
  );
};

interface VpnFormProps {
  idp: string;
  conn: NetworkConnection;
  onChange: (conn: NetworkConnection) => void;
  anchors: NetworkTrustAnchor[];
  certs: NetworkDeviceCertificate[];
  /** Names of the Wi-Fi and wired connections of the policy. */
  baseNames: string[];
  isDisabled?: boolean;
}

const VPN_PACKAGES: Record<string, string> = {
  [VPN_OPENVPN]: "NetworkManager-openvpn",
  [VPN_STRONGSWAN]: "NetworkManager-strongswan",
  [VPN_LIBRESWAN]: "NetworkManager-libreswan",
  [VPN_OPENCONNECT]: "NetworkManager-openconnect",
  [VPN_L2TP]: "NetworkManager-l2tp",
};

export const VpnForm: React.FC<VpnFormProps> = ({ idp, conn, onChange, anchors, certs, baseNames, isDisabled }) => {
  const vp = conn.vpn ?? {};
  const set = (patch: Partial<NetworkVpn>) => onChange({ ...conn, vpn: { ...vp, ...patch } });
  const type = vp.type ?? "";
  const auths = VPN_AUTH[type] ?? [];
  const auth = vp.auth ?? "";
  const usesCert = VPN_USES_CERT.includes(auth);
  const libreswanCert = type === VPN_LIBRESWAN && auth === AUTH_CERT;
  const usesPassword = type !== VPN_OPENCONNECT && (auth === AUTH_PASSWORD || auth === AUTH_CERT_PASSWORD || auth === AUTH_EAP || type === VPN_L2TP);
  const ipsec = type === VPN_STRONGSWAN || type === VPN_LIBRESWAN || type === VPN_L2TP;
  const always = conn.alwaysOnWith ?? [];
  const everywhere = always.includes("*");

  const setType = (t: string) => {
    // Settings of the other kind are dropped, so nothing stale is saved.
    onChange({ ...conn, vpn: { type: t, gateway: vp.gateway, caNames: vp.caNames, auth: VPN_AUTH[t]?.[0]?.value, tlsAuthDirection: t === VPN_OPENVPN ? -1 : undefined } });
  };

  return (
    <FormSection title="VPN" titleElement="h5">
      <SelectField id={`${idp}-type`} label="Kind" value={type} options={VPN_TYPES} onChange={setType} isDisabled={isDisabled} placeholder="Choose the kind of VPN" />
      {!!type && (
        <LiveAlert
          variant="info"
          isInline
          message={`Nodes need the package ${VPN_PACKAGES[type]} (network-manager-... on Debian and Ubuntu). A node without it reports the missing package and leaves the profile out; a Packages policy can install it.`}
        />
      )}
      <TextField id={`${idp}-gateway`} label="Gateway" value={vp.gateway} onChange={(v) => set({ gateway: v.trim() })} isDisabled={isDisabled} isRequired placeholder="vpn.example.org" />
      {type === VPN_OPENCONNECT && (
        <SelectField
          id={`${idp}-protocol`}
          label="Protocol"
          value={vp.protocol ?? "NETWORK_OPENCONNECT_PROTOCOL_ANYCONNECT"}
          options={OPENCONNECT_PROTOCOLS}
          onChange={(v) => set({ protocol: v })}
          isDisabled={isDisabled}
        />
      )}
      {type === VPN_OPENVPN && (
        <>
          <NumberField id={`${idp}-port`} label="Port" value={vp.port} onChange={(n) => set({ port: n })} min={0} max={65535} isDisabled={isDisabled} help="0: 1194." />
          <Checkbox id={`${idp}-tcp`} label="Use TCP instead of UDP" isChecked={!!vp.tcp} onChange={(_e, checked) => set({ tcp: checked })} isDisabled={isDisabled} />
        </>
      )}

      <NameChecks
        idp={`${idp}-ca`}
        label="CA certificates of the gateway"
        names={anchorNamesOf(anchors)}
        selected={vp.caNames}
        onChange={(caNames) => set({ caNames })}
        emptyText='Add a certificate under "CA certificates" below, then select it here.'
        isDisabled={isDisabled}
        isRequired={type === VPN_OPENVPN}
        help={
          type === VPN_OPENVPN
            ? "Required: without it a node would accept any server."
            : "Without one, the certificate authorities trusted by the operating system decide."
        }
      />

      {!!type && (
        <SelectField id={`${idp}-auth`} label="The node signs in with" value={auth} options={auths} onChange={(v) => set({ auth: v })} isDisabled={isDisabled} placeholder="Choose" />
      )}
      {usesCert && !libreswanCert && (
        <ClientCertFields
          idp={`${idp}-cc`}
          deviceCertificate={vp.deviceCertificate}
          clientCert={vp.clientCert}
          privateKey={vp.privateKey}
          onChange={(patch) => set(patch)}
          certs={certs}
          isDisabled={isDisabled}
        />
      )}
      {usesCert && type === VPN_OPENVPN && !vp.deviceCertificate && (
        <>
          <SelectField
            id={`${idp}-keypw-src`}
            label="Private key password"
            value={vp.privateKeyPasswordSource ?? "NETWORK_SECRET_SOURCE_NONE"}
            options={KEY_PASSWORD_SOURCES}
            onChange={(v) => set({ privateKeyPasswordSource: v, privateKeyPassword: v === SOURCE_POLICY ? vp.privateKeyPassword : undefined })}
            isDisabled={isDisabled}
          />
          {vp.privateKeyPasswordSource === SOURCE_POLICY && (
            <SecretField id={`${idp}-keypw`} label="Password of the private key" value={vp.privateKeyPassword} onChange={(v) => set({ privateKeyPassword: v })} isDisabled={isDisabled} />
          )}
        </>
      )}
      {libreswanCert && (
        <TextField
          id={`${idp}-nick`}
          label="Certificate nickname"
          value={vp.clientCert}
          onChange={(v) => set({ clientCert: v })}
          isDisabled={isDisabled}
          isRequired
          help="Libreswan keeps certificates in its own database (/var/lib/ipsec/nss). Enter the nickname the certificate has there."
        />
      )}
      {usesPassword && (
        <>
          <TextField
            id={`${idp}-user`}
            label="User name"
            value={vp.username}
            onChange={(v) => set({ username: v })}
            isDisabled={isDisabled}
            help="Empty: the user is asked. ${hostname}, ${fqdn}, ${node_id} and ${machine_id} are replaced on the node."
          />
          <SelectField
            id={`${idp}-pw-src`}
            label="Password"
            value={vp.passwordSource ?? "NETWORK_SECRET_SOURCE_USER_SAVED"}
            options={PASSWORD_SOURCES}
            onChange={(v) => set({ passwordSource: v, password: v === SOURCE_POLICY ? vp.password : undefined })}
            isDisabled={isDisabled}
            help="A password the user enters stays in the user's keyring and never reaches the server."
          />
          {vp.passwordSource === SOURCE_POLICY && (
            <>
              <SecretField id={`${idp}-pw`} label="Password" value={vp.password} onChange={(v) => set({ password: v })} isDisabled={isDisabled} />
              <LiveAlert variant="warning" isInline message="Every node that gets this policy signs in with the same account and stores its password. Prefer a certificate." />
            </>
          )}
        </>
      )}
      {auth === AUTH_PSK && (
        <>
          <SecretField id={`${idp}-psk`} label="Pre-shared key" value={vp.psk} onChange={(v) => set({ psk: v })} isDisabled={isDisabled} />
          <LiveAlert variant="warning" isInline message="Every node holds the same key. Whoever has it can pose as the gateway to the others. Prefer certificates." />
        </>
      )}
      {type === VPN_OPENCONNECT && auth !== AUTH_CERT && (
        <p className="bor-text-secondary">The user signs in when connecting, with the gateway&apos;s own page if it has one. Nothing is stored in the policy.</p>
      )}

      <FormGroup label="Always on" role="group" aria-label="Always on">
        <Checkbox
          id={`${idp}-always-all`}
          label="Start this VPN with every Wi-Fi and wired connection of the policies"
          isChecked={everywhere}
          onChange={(_e, checked) => onChange({ ...conn, alwaysOnWith: checked ? ["*"] : undefined })}
          isDisabled={isDisabled}
        />
        {!everywhere &&
          baseNames.map((n, i) => (
            <Checkbox
              key={`${n}-${i}`}
              id={`${idp}-always-${i}`}
              label={`Start it with "${n}"`}
              isChecked={always.includes(n)}
              onChange={(_e, checked) => onChange({ ...conn, alwaysOnWith: checked ? [...always, n] : always.filter((x) => x !== n) })}
              isDisabled={isDisabled}
            />
          ))}
        <Help>
          NetworkManager brings the VPN up together with the connection, and the connection fails when the VPN does not come up. Without this, users
          start the VPN themselves. A VPN that needs the user to sign in cannot start before somebody is logged in.
        </Help>
      </FormGroup>

      <ExpandableSection toggleText="Encryption and further settings">
        <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
          {ipsec && (
            <>
              <TextField id={`${idp}-ike`} label="IKE proposal" value={vp.ike} onChange={(v) => set({ ike: v })} isDisabled={isDisabled} placeholder="aes256gcm16-prfsha384-ecp384"
                help="Empty: the defaults of the plugin. DES, 3DES, MD5, SHA-1 and groups below 3072 bits are refused." />
              <TextField id={`${idp}-esp`} label="ESP proposal" value={vp.esp} onChange={(v) => set({ esp: v })} isDisabled={isDisabled} placeholder="aes256gcm16-ecp384" />
            </>
          )}
          {(type === VPN_STRONGSWAN || type === VPN_LIBRESWAN) && (
            <>
              <TextField id={`${idp}-rid`} label="Identity of the gateway" value={vp.remoteIdentity} onChange={(v) => set({ remoteIdentity: v })} isDisabled={isDisabled}
                help="Empty: the gateway's address. The gateway's certificate must carry this identity." />
              <TextField id={`${idp}-lid`} label="Identity of the node" value={vp.localIdentity} onChange={(v) => set({ localIdentity: v })} isDisabled={isDisabled} placeholder="${fqdn}" />
            </>
          )}
          {type === VPN_OPENVPN && (
            <>
              <TextField id={`${idp}-x509`} label="Name in the gateway's certificate" value={vp.verifyX509Name} onChange={(v) => set({ verifyX509Name: v })} isDisabled={isDisabled}
                placeholder="vpn.example.org" help="The connection is refused when the gateway's certificate is issued for another name. Recommended." />
              <TextField id={`${idp}-ciphers`} label="Data ciphers" value={vp.dataCiphers} onChange={(v) => set({ dataCiphers: v })} isDisabled={isDisabled} placeholder="AES-256-GCM:CHACHA20-POLY1305"
                help="Empty: the defaults of OpenVPN. Only AES-GCM and CHACHA20-POLY1305 are accepted." />
              <SelectField id={`${idp}-digest`} label="HMAC digest" value={vp.authDigest} isDisabled={isDisabled} onChange={(v) => set({ authDigest: v })}
                options={[{ value: "", label: "Default" }, { value: "SHA256", label: "SHA256" }, { value: "SHA384", label: "SHA384" }, { value: "SHA512", label: "SHA512" }]} />
              <SelectField id={`${idp}-tlsmin`} label="Lowest TLS version" value={vp.tlsVersionMin} isDisabled={isDisabled} onChange={(v) => set({ tlsVersionMin: v })}
                options={[{ value: "", label: "Default" }, { value: "1.2", label: "1.2" }, { value: "1.3", label: "1.3" }]} />
              <StaticKeyField idp={`${idp}-tc`} label="tls-crypt key" value={vp.tlsCryptKey} onChange={(v) => set({ tlsCryptKey: v })} isDisabled={isDisabled || !!vp.tlsAuthKey} />
              <StaticKeyField idp={`${idp}-ta`} label="tls-auth key" value={vp.tlsAuthKey} onChange={(v) => set({ tlsAuthKey: v })} isDisabled={isDisabled || !!vp.tlsCryptKey} />
              {!!vp.tlsAuthKey && (
                <SelectField id={`${idp}-tadir`} label="tls-auth key direction" value={String(vp.tlsAuthDirection ?? 0)} isDisabled={isDisabled}
                  onChange={(v) => set({ tlsAuthDirection: Number(v) })}
                  options={[{ value: "-1", label: "None" }, { value: "1", label: "1 (usual for clients)" }, { value: "0", label: "0" }]} />
              )}
            </>
          )}
          <ExtraSettings idp={`${idp}-extra`} value={vp.extra} onChange={(extra) => set({ extra })} isDisabled={isDisabled} />
        </Form>
      </ExpandableSection>
    </FormSection>
  );
};

interface ExtraSettingsProps {
  idp: string;
  value: Record<string, string> | undefined;
  onChange: (value: Record<string, string> | undefined) => void;
  isDisabled?: boolean;
}

/**
 * Name and value pairs. The rows live here while they are typed; only
 * rows with a name reach the policy.
 */
const ExtraSettings: React.FC<ExtraSettingsProps> = ({ idp, value, onChange, isDisabled }) => {
  const [rows, setRows] = useState<[string, string][]>(() => Object.entries(value ?? {}));
  const update = (next: [string, string][]) => {
    setRows(next);
    const named = next.filter(([k]) => k !== "");
    onChange(named.length ? Object.fromEntries(named) : undefined);
  };
  return (
    <FormGroup label="Further plugin settings" role="group" aria-label="Further plugin settings">
      <ListEditor
        items={rows}
        renderItem={([k, v], i) => (
          <div style={{ display: "flex", gap: "0.5rem", ...FIELD_WIDTH }}>
            <TextInput id={`${idp}${i}-k`} aria-label={`Name of setting ${i + 1}`} placeholder="Name" value={k} isDisabled={isDisabled}
              onChange={(_e, nk) => update(rows.map((e, j) => (j === i ? [nk.trim(), e[1]] : e)))} />
            <TextInput id={`${idp}${i}-v`} aria-label={`Value of setting ${i + 1}`} placeholder="Value" value={v} isDisabled={isDisabled}
              onChange={(_e, nv) => update(rows.map((e, j) => (j === i ? [e[0], nv] : e)))} />
          </div>
        )}
        onRemove={(i) => update(rows.filter((_e, j) => j !== i))}
        onAdd={() => update([...rows, ["", ""]])}
        addLabel="Add setting"
        addVariant="link"
        removeAriaLabel={(i) => `Remove setting ${i + 1}`}
        isDisabled={isDisabled}
      />
      <Help>
        Settings of the NetworkManager plugin that have no field here, by the name the plugin uses in a profile file. Settings that make the plugin
        run a program are refused.
      </Help>
    </FormGroup>
  );
};

interface StaticKeyFieldProps {
  idp: string;
  label: string;
  value: string | undefined;
  onChange: (value: string) => void;
  isDisabled?: boolean;
}

/** An OpenVPN static key: several lines, write-only once saved. */
const StaticKeyField: React.FC<StaticKeyFieldProps> = ({ idp, label, value, onChange, isDisabled }) => {
  if (value?.startsWith("bor-sealed:")) {
    return <SecretField id={idp} label={label} value={value} onChange={onChange} isDisabled={isDisabled} />;
  }
  return (
    <FormGroup label={label} fieldId={idp}>
      <TextArea
        id={idp}
        value={value ?? ""}
        onChange={(_e, v) => onChange(v)}
        isDisabled={isDisabled}
        rows={3}
        resizeOrientation="vertical"
        placeholder="-----BEGIN OpenVPN Static key V1-----"
        style={FIELD_WIDTH}
      />
      <Help>Paste the key file the gateway uses. Stored encrypted once the policy is saved. Use tls-crypt or tls-auth, not both.</Help>
    </FormGroup>
  );
};

interface MacsecFormProps {
  idp: string;
  conn: NetworkConnection;
  onChange: (conn: NetworkConnection) => void;
  /** Names of the wired connections of the policy. */
  wiredNames: string[];
  isDisabled?: boolean;
}

export const MacsecForm: React.FC<MacsecFormProps> = ({ idp, conn, onChange, wiredNames, isDisabled }) => {
  const m = conn.macsec ?? {};
  const set = (patch: Partial<NetworkMacsec>) => onChange({ ...conn, macsec: { ...m, ...patch } });
  const setMode = (mode: string) => {
    const next: NetworkConnection = { ...conn, macsec: { ...m, mode, cak: mode === MACSEC_PSK ? m.cak : undefined, ckn: mode === MACSEC_PSK ? m.ckn : undefined } };
    if (mode === MACSEC_EAP) next.ieee8021x = conn.ieee8021x ?? {};
    else delete next.ieee8021x;
    onChange(next);
  };
  const parents: Option[] = [{ value: "", label: "An interface, by name" }, ...wiredNames.map((n) => ({ value: n, label: `The wired connection "${n}"` }))];

  return (
    <FormSection title="MACsec (802.1AE)" titleElement="h5">
      <p className="bor-text-secondary">
        Encrypts everything between the node and the switch port. The switch has to support <abbr title="MACsec Key Agreement">MKA</abbr> and be set up
        with the same key, or hand out keys through 802.1X.
      </p>
      <SelectField
        id={`${idp}-parent`}
        label="Runs on"
        value={m.parentConnection}
        options={parents}
        onChange={(v) => set({ parentConnection: v || undefined, parentInterface: v ? undefined : m.parentInterface })}
        isDisabled={isDisabled}
      />
      {!m.parentConnection && (
        <TextField id={`${idp}-iface`} label="Wired interface" value={m.parentInterface} onChange={(v) => set({ parentInterface: v.trim() })} isDisabled={isDisabled} isRequired placeholder="enp1s0"
          help="Interface names differ between machines; a wired connection of this policy is the safer choice." />
      )}
      <SelectField id={`${idp}-mode`} label="Keys" value={m.mode} options={MACSEC_MODES} onChange={setMode} isDisabled={isDisabled} placeholder="Choose" />
      {m.mode === MACSEC_PSK && (
        <>
          <SecretField id={`${idp}-cak`} label="Key (CAK)" value={m.cak} onChange={(v) => set({ cak: v.trim() })} isDisabled={isDisabled}
            help="32 hexadecimal digits (128 bits) or 64 (256 bits). Stored encrypted on the server once the policy is saved." />
          <TextField id={`${idp}-ckn`} label="Key name (CKN)" value={m.ckn} onChange={(v) => set({ ckn: v.trim() })} isDisabled={isDisabled} isRequired
            help="2 to 64 hexadecimal digits, the same as on the switch." />
        </>
      )}
      <Checkbox id={`${idp}-encrypt`} label="Encrypt the traffic (off: only protect it against changes)" isChecked={m.encrypt !== false}
        onChange={(_e, checked) => set({ encrypt: checked ? undefined : false })} isDisabled={isDisabled} />
      <SelectField id={`${idp}-validation`} label="Incoming frames" value={m.validation} options={MACSEC_VALIDATION} onChange={(v) => set({ validation: v || undefined })} isDisabled={isDisabled} />
    </FormSection>
  );
};

interface DeviceCertificateEditorProps {
  idp: string;
  cert: NetworkDeviceCertificate;
  onChange: (cert: NetworkDeviceCertificate) => void;
  onRemove: () => void;
  anchors: NetworkTrustAnchor[];
  isDisabled?: boolean;
}

export const DeviceCertificateEditor: React.FC<DeviceCertificateEditorProps> = ({ idp, cert, onChange, onRemove, anchors, isDisabled }) => {
  const set = (patch: Partial<NetworkDeviceCertificate>) => onChange({ ...cert, ...patch });
  const problem = deviceCertificateProblem(cert, anchors.map((a) => (a.name ?? "").toLowerCase()));
  const setIssuer = (issuer: string) =>
    onChange({ name: cert.name, issuer, commonName: cert.commonName, dnsNames: cert.dnsNames, keyAlgorithm: issuer === ISSUER_SCEP ? undefined : cert.keyAlgorithm });
  const keyOptions = cert.issuer === ISSUER_SCEP ? KEY_ALGORITHMS.filter((o) => !o.value.includes("ECDSA")) : KEY_ALGORITHMS;

  return (
    <div className="bor-network-anchor" style={{ marginBottom: "1.5rem" }}>
      {problem && <LiveAlert variant="info" isInline message={problem} />}
      <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
        <TextField id={`${idp}-name`} label="Name" value={cert.name} onChange={(v) => set({ name: v })} isDisabled={isDisabled} isRequired placeholder="machine"
          help="Connections refer to the certificate by this name." />
        <SelectField id={`${idp}-issuer`} label="Issued by" value={cert.issuer} options={CERT_ISSUERS} onChange={setIssuer} isDisabled={isDisabled} placeholder="Choose" />
        {cert.issuer === ISSUER_BOR && (
          <>
            <LiveAlert
              variant="info"
              isInline
              message="The authentication server or VPN gateway has to trust the Bor server's CA certificate. Download it from /agent/ca.crt on the Bor server."
            />
            <NumberField id={`${idp}-days`} label="Lifetime (days)" value={cert.validityDays} onChange={(n) => set({ validityDays: n })} min={0} max={397} isDisabled={isDisabled}
              help="0: 90 days. Nodes renew after two thirds of the lifetime." />
          </>
        )}
        {cert.issuer === ISSUER_EST && (
          <>
            <TextField id={`${idp}-est-url`} label="EST service" value={cert.estUrl} onChange={(v) => set({ estUrl: v.trim() })} isDisabled={isDisabled} isRequired
              placeholder="https://ca.example.org/.well-known/est"
              help={<>The address up to and without the operation. The Bor server sends the nodes&apos; requests there (<abbr title="Enrollment over Secure Transport">EST</abbr>, RFC 7030); nodes do not need to reach it.</>} />
            <TextField id={`${idp}-est-user`} label="User name" value={cert.estUsername} onChange={(v) => set({ estUsername: v })} isDisabled={isDisabled} />
            <SecretField id={`${idp}-est-pw`} label="Password" value={cert.estPassword} onChange={(v) => set({ estPassword: v })} isDisabled={isDisabled}
              help="The account the Bor server signs in to the EST service with. It stays on the server and is never sent to nodes." />
          </>
        )}
        {cert.issuer === ISSUER_SCEP && (
          <>
            <TextField id={`${idp}-scep-url`} label="SCEP service" value={cert.scepUrl} onChange={(v) => set({ scepUrl: v.trim() })} isDisabled={isDisabled} isRequired
              placeholder="http://ca.example.org/certsrv/mscep/mscep.dll"
              help={<>The Bor server passes the nodes&apos; messages on to this address (<abbr title="Simple Certificate Enrolment Protocol">SCEP</abbr>, RFC 8894); nodes do not need to reach it.</>} />
            <SecretField id={`${idp}-scep-pw`} label="Enrolment password" value={cert.scepChallenge} onChange={(v) => set({ scepChallenge: v })} isDisabled={isDisabled}
              help="The challenge password of the SCEP service. Nodes need it to make their request, so it is delivered to them." />
            <TextField id={`${idp}-scep-fp`} label="SHA-256 of the CA certificate" value={cert.scepCaFingerprint} onChange={(v) => set({ scepCaFingerprint: v.trim() })} isDisabled={isDisabled}
              help="Recommended: nodes then refuse an answer from any other certificate authority." />
          </>
        )}
        {(cert.issuer === ISSUER_EST || cert.issuer === ISSUER_SCEP) && (
          <NameChecks
            idp={`${idp}-srvca`}
            label="CA certificates of the service"
            names={anchorNamesOf(anchors)}
            selected={cert.serverCaNames}
            onChange={(serverCaNames) => set({ serverCaNames })}
            emptyText="None selected: the certificate authorities trusted by the Bor server's operating system decide."
            isDisabled={isDisabled}
            help="The certificate of the service itself (https) must be issued by one of them."
          />
        )}
        {!!cert.issuer && (
          <ExpandableSection toggleText="Names and key">
            <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
              <TextField id={`${idp}-cn`} label="Common name" value={cert.commonName} onChange={(v) => set({ commonName: v })} isDisabled={isDisabled} placeholder="${fqdn}"
                help="Empty: the node's full host name. ${hostname}, ${fqdn}, ${node_id} and ${machine_id} are replaced on the node; the server refuses a request for another node's name." />
              <StringList idPrefix={`${idp}-dns`} label="DNS names" items={cert.dnsNames} onChange={(dnsNames) => set({ dnsNames })} addLabel="Add DNS name"
                placeholder="${hostname}.vpn.example.org" isDisabled={isDisabled} />
              <SelectField id={`${idp}-alg`} label="Key" value={cert.keyAlgorithm} options={keyOptions} onChange={(v) => set({ keyAlgorithm: v || undefined })} isDisabled={isDisabled}
                help="The key is made on the node and never leaves it." />
            </Form>
          </ExpandableSection>
        )}
      </Form>
      {!isDisabled && (
        <Button variant="link" isDanger icon={<TrashIcon />} onClick={onRemove} style={{ marginTop: "0.5rem" }}>
          Remove device certificate {cert.name}
        </Button>
      )}
    </div>
  );
};

interface RolloutSectionProps {
  idp: string;
  rollout: NetworkRollout | undefined;
  onChange: (rollout: NetworkRollout | undefined) => void;
  isDisabled?: boolean;
}

export const RolloutSection: React.FC<RolloutSectionProps> = ({ idp, rollout, onChange, isDisabled }) => {
  const on = !!rollout?.canaryPercent;
  const ro = rollout ?? {};
  return (
    <Form isHorizontal onSubmit={(e) => e.preventDefault()}>
      <Checkbox
        id={`${idp}-on`}
        label="Give a new version to a few nodes first"
        isChecked={on}
        onChange={(_e, checked) => onChange(checked ? { canaryPercent: 10, waitMinutes: 30, maxFailurePercent: 0 } : undefined)}
        isDisabled={isDisabled}
        description="The other nodes keep what they have until the first ones confirmed the change. When too many of them fail or go silent, the rollout stops and waits for an administrator."
      />
      {on && (
        <>
          <NumberField id={`${idp}-percent`} label="First group (% of the nodes)" value={ro.canaryPercent} onChange={(n) => onChange({ ...ro, canaryPercent: n })} min={1} max={99} isDisabled={isDisabled}
            help="At least one node, chosen the same way for every version." />
          <NumberField id={`${idp}-wait`} label="Wait (minutes)" value={ro.waitMinutes} onChange={(n) => onChange({ ...ro, waitMinutes: n })} min={5} max={1440} isDisabled={isDisabled}
            help="How long the first group is watched before the others follow. Nodes that are offline do not count; nodes that received the version and then went silent count as failed." />
          <NumberField id={`${idp}-fail`} label="Accepted failures (%)" value={ro.maxFailurePercent} onChange={(n) => onChange({ ...ro, maxFailurePercent: n })} min={0} max={99} isDisabled={isDisabled} />
        </>
      )}
    </Form>
  );
};

export const isBaseKind = (c: NetworkConnection): boolean => c.kind === KIND_WIFI || c.kind === KIND_ETHERNET;
