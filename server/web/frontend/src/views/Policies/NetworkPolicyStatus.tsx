// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * NetworkPolicyStatus - what the server knows about a saved network
 * policy: the staged rollout of its current version, and the WireGuard
 * keys and addresses its nodes registered. Self-contained: fetches its
 * own data.
 */

import React, { useCallback, useEffect, useState } from "react";
import { Button, Label, Spinner, Title } from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";

import { LiveAlert } from "../../components/LiveAlert";
import { fetchNetworkRollout, fetchWireguardPeers, fetchWireguardPeersConf, resumeNetworkRollout } from "../../apiClient/networkApi";
import type { NetworkRolloutState, NetworkWireguardPeerInfo } from "../../apiClient/networkApi";

const ROLLOUT_LABELS: Record<string, { text: string; color: "blue" | "green" | "red" }> = {
  canary: { text: "First group", color: "blue" },
  released: { text: "All nodes", color: "green" },
  halted: { text: "Stopped", color: "red" },
};

function download(text: string, name: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

interface Props {
  policyId: string;
  policyName: string;
  canEdit: boolean;
  /** The WireGuard connections the policy has now. Keys registered for others are left out. */
  wireguardNames: string[];
}

export const NetworkPolicyStatus: React.FC<Props> = ({ policyId, policyName, canEdit, wireguardNames }) => {
  const [rollout, setRollout] = useState<NetworkRolloutState | null>(null);
  const [peers, setPeers] = useState<NetworkWireguardPeerInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setError("");
    try {
      const [ro, ps] = await Promise.all([fetchNetworkRollout(policyId), fetchWireguardPeers(policyId)]);
      setRollout(ro);
      setPeers(ps);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load the state of the policy");
    } finally {
      setLoading(false);
    }
  }, [policyId]);

  useEffect(() => {
    void load();
  }, [load]);

  const resume = async () => {
    setBusy(true);
    setError("");
    try {
      setRollout(await resumeNetworkRollout(policyId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "The rollout could not be resumed");
    } finally {
      setBusy(false);
    }
  };
  const downloadConf = async () => {
    setError("");
    try {
      download(await fetchWireguardPeersConf(policyId, wireguardNames), `${policyName.replace(/[^A-Za-z0-9._-]+/g, "-") || "policy"}-peers.conf`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The peers could not be downloaded");
    }
  };

  const shown = peers.filter((p) => wireguardNames.some((n) => n.toLowerCase() === p.connection));
  const nameOf = (key: string) => wireguardNames.find((n) => n.toLowerCase() === key) ?? key;
  if (loading) return <Spinner size="md" aria-label="Loading" />;
  if (!error && !rollout && shown.length === 0) return null;
  const label = rollout ? (ROLLOUT_LABELS[rollout.state] ?? { text: rollout.state, color: "blue" as const }) : null;

  return (
    <div style={{ marginBottom: "2rem" }}>
      <LiveAlert message={error} variant="danger" isInline />
      {rollout && label && (
        <section style={{ marginBottom: "1.5rem" }}>
          <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
            Rollout of version {rollout.version}
          </Title>
          <p>
            <Label color={label.color}>{label.text}</Label>{" "}
            <span className="bor-text-secondary">
              {rollout.delivered} nodes received it, {rollout.confirmed} confirmed, {rollout.failed} failed.
            </span>
          </p>
          {rollout.reason && <p style={{ marginTop: "0.5rem" }}>{rollout.reason}</p>}
          {rollout.state === "canary" && (
            <p className="bor-text-secondary" style={{ marginTop: "0.5rem" }}>
              The first {rollout.canary_percent}% of the nodes have this version; the others follow {rollout.wait_minutes} minutes after{" "}
              {new Date(rollout.started_at).toLocaleString()}, unless more than {rollout.max_failure_percent}% of the first group fail.
            </p>
          )}
          {rollout.state === "halted" && (
            <LiveAlert
              variant="warning"
              isInline
              message="The other nodes keep the previous version. Correct the policy and release it again, or give this version to all nodes anyway."
            />
          )}
          {canEdit && rollout.state !== "released" && (
            <Button variant="secondary" onClick={() => void resume()} isLoading={busy} isDisabled={busy} style={{ marginTop: "0.5rem" }}>
              Give this version to all nodes
            </Button>
          )}
        </section>
      )}
      {shown.length > 0 && (
        <section>
          <Title headingLevel="h3" size="lg" style={{ marginBottom: "0.5rem" }}>
            WireGuard keys of the nodes
          </Title>
          <p className="bor-text-secondary">The gateway needs every node as a peer. Download the list and add it to the gateway&apos;s configuration.</p>
          <Table aria-label="WireGuard keys of the nodes" variant="compact">
            <Thead>
              <Tr>
                <Th>Node</Th>
                <Th>Connection</Th>
                <Th>Public key</Th>
                <Th>Addresses</Th>
              </Tr>
            </Thead>
            <Tbody>
              {shown.map((p) => (
                <Tr key={`${p.connection}-${p.node_id}`}>
                  <Td dataLabel="Node">{p.node_name}</Td>
                  <Td dataLabel="Connection">{nameOf(p.connection)}</Td>
                  <Td dataLabel="Public key" modifier="breakWord">
                    <code>{p.public_key}</code>
                  </Td>
                  <Td dataLabel="Addresses">{[p.address_v4, p.address_v6].filter(Boolean).join(", ")}</Td>
                </Tr>
              ))}
            </Tbody>
          </Table>
          <Button variant="secondary" onClick={() => void downloadConf()} style={{ marginTop: "0.5rem" }}>
            Download the peers for the gateway
          </Button>
        </section>
      )}
    </div>
  );
};
