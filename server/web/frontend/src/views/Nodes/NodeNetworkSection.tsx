// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * NodeNetworkSection - the "Network" block of the node page: the
 * NetworkManager version and VPN plugins, the devices, the active
 * connections, the device certificates and the WireGuard keys the node
 * last reported. Self-contained: fetches its own data.
 */

import React, { useEffect, useState } from "react";
import { Label, Spinner, Title } from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";

import { LiveAlert } from "../../components/LiveAlert";
import { fetchNodeNetwork } from "../../apiClient/networkApi";
import type { NodeNetworkReport } from "../../apiClient/networkApi";

const subtle: React.CSSProperties = { color: "var(--pf-t--global--text--color--subtle)", fontSize: "0.85rem" };
const DAY = 86400000;

interface Props {
  nodeId: string;
  /** Say that nothing was reported instead of rendering nothing. */
  showUnreported?: boolean;
}

export const NodeNetworkSection: React.FC<Props> = ({ nodeId, showUnreported = false }) => {
  const [report, setReport] = useState<NodeNetworkReport | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let live = true;
    setReport(null);
    setError("");
    fetchNodeNetwork(nodeId)
      .then((r) => live && setReport(r))
      .catch((e: unknown) => live && setError(e instanceof Error ? e.message : "Failed to load the network state"));
    return () => {
      live = false;
    };
  }, [nodeId]);

  const inv = report?.inventory;
  // A node that never had a network policy reports nothing.
  if (report && !report.reported) {
    if (!showUnreported) return null;
    return (
      <>
        <Title headingLevel="h3" size="md" style={{ marginTop: "1.5rem", marginBottom: "0.5rem" }}>
          Network
        </Title>
        <p style={subtle}>Not reported: the node reports its network state once a network policy applies to it.</p>
      </>
    );
  }

  return (
    <>
      <Title headingLevel="h3" size="md" style={{ marginTop: "1.5rem", marginBottom: "0.5rem" }}>
        Network
      </Title>
      <LiveAlert message={error} variant="danger" isInline />
      {!report && !error && <Spinner size="md" aria-label="Loading" />}
      {inv && !inv.available && <p style={subtle}>NetworkManager does not run on this node.</p>}
      {inv && inv.available && (
        <>
          <p style={subtle}>
            NetworkManager {inv.version}
            {inv.vpn_plugins?.length ? `, VPN plugins: ${inv.vpn_plugins.join(", ")}` : ", no VPN plugins"}
            {`, ${inv.unmanaged_profiles} profiles not from Bor`}
            {report?.reported_at ? `. Reported ${new Date(report.reported_at).toLocaleString()}.` : "."}
          </p>
          {inv.suspended_until && (
            <LiveAlert variant="warning" isInline message={`The network policies are suspended on this node until ${new Date(inv.suspended_until).toLocaleString()}.`} />
          )}
          {inv.active?.length > 0 && (
            <Table aria-label="Active connections" variant="compact">
              <Thead>
                <Tr>
                  <Th>Active connection</Th>
                  <Th>Type</Th>
                  <Th>From</Th>
                </Tr>
              </Thead>
              <Tbody>
                {inv.active.map((a, i) => (
                  <Tr key={i}>
                    <Td dataLabel="Active connection">
                      {a.managed ? a.name : "(a profile not from Bor)"}
                      {a.default_route && (
                        <Label isCompact color="blue" style={{ marginLeft: "0.5rem" }}>
                          Default route
                        </Label>
                      )}
                    </Td>
                    <Td dataLabel="Type">{a.type}</Td>
                    <Td dataLabel="From">{a.managed ? "Bor" : "User"}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
          {inv.devices?.length > 0 && (
            <Table aria-label="Network devices" variant="compact">
              <Thead>
                <Tr>
                  <Th>Device</Th>
                  <Th>Type</Th>
                  <Th>State</Th>
                </Tr>
              </Thead>
              <Tbody>
                {inv.devices.map((d) => (
                  <Tr key={d.interface}>
                    <Td dataLabel="Device">{d.interface}</Td>
                    <Td dataLabel="Type">{d.type}</Td>
                    <Td dataLabel="State">{d.managed ? d.state : `${d.state} (not managed by NetworkManager)`}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
          {inv.certificates?.length > 0 && (
            <Table aria-label="Device certificates" variant="compact">
              <Thead>
                <Tr>
                  <Th>Device certificate</Th>
                  <Th>Subject and issuer</Th>
                  <Th>Expires</Th>
                </Tr>
              </Thead>
              <Tbody>
                {inv.certificates.map((c) => {
                  const left = Math.floor((new Date(c.not_after).getTime() - Date.now()) / DAY);
                  return (
                    <Tr key={c.name}>
                      <Td dataLabel="Device certificate">{c.name}</Td>
                      <Td dataLabel="Subject and issuer" modifier="breakWord">
                        {c.subject}
                        <div style={subtle}>from {c.issuer}</div>
                      </Td>
                      <Td dataLabel="Expires" modifier="nowrap">
                        <div>{new Date(c.not_after).toLocaleDateString()}</div>
                        {Number.isFinite(left) && (
                          <Label isCompact color={left < 0 ? "red" : left < 14 ? "orange" : "green"}>
                            {left < 0 ? "Expired" : `${left} days left`}
                          </Label>
                        )}
                      </Td>
                    </Tr>
                  );
                })}
              </Tbody>
            </Table>
          )}
          {inv.wireguard?.length > 0 && (
            <Table aria-label="WireGuard connections" variant="compact">
              <Thead>
                <Tr>
                  <Th>WireGuard connection</Th>
                  <Th>Public key</Th>
                  <Th>Addresses</Th>
                </Tr>
              </Thead>
              <Tbody>
                {inv.wireguard.map((w) => (
                  <Tr key={w.connection}>
                    <Td dataLabel="WireGuard connection">{w.connection}</Td>
                    <Td dataLabel="Public key" modifier="breakWord">
                      <code>{w.public_key}</code>
                    </Td>
                    <Td dataLabel="Addresses">{(w.addresses ?? []).join(", ")}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </>
      )}
    </>
  );
};
