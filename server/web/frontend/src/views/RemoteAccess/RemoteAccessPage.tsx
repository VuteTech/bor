// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The fleet view of remote access: the requests that wait for a second
// administrator, the terminals that are open now, and what happened in
// the last week. Sessions can be ended and recordings played from here.

import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  Button,
  Card,
  CardBody,
  CardTitle,
  Content,
  FormGroup,
  Label,
  Spinner,
  TextInput,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";

import { ConfirmModal } from "../../components/ConfirmModal";
import { LiveAlert } from "../../components/LiveAlert";
import { useToast } from "../../components/ToastHost";
import {
  awaitsAdministrator,
  CONSENT_LABELS,
  decideRemoteShellRequest,
  endReasonText,
  kindLabel,
  fetchRemoteShellOverview,
  RemoteShellOverview,
  RemoteShellRequest,
  RemoteShellSession,
  terminateRemoteShell,
} from "../../apiClient/remoteShellApi";
import { RecordingPlayer } from "./RecordingPlayer";

const POLL_MS = 15000;

const time = (iso?: string): string => (iso ? new Date(iso).toLocaleString() : "-");

const nodeLink = (id: string | undefined, name: string): React.ReactNode =>
  id ? <Link to={`/nodes/${id}`}>{name}</Link> : name;

/** Where a request stands, in words. */
export const requestStateText = (r: RemoteShellRequest): string => {
  switch (r.state) {
    case "pending":
      if (r.admin_state === "pending") return "Waiting for an administrator";
      return r.admin_state === "approved"
        ? `Approved by ${r.admin_approver}; waiting for the user of the node`
        : "Waiting for the user of the node";
    case "approved":
      return r.approver
        ? `Allowed by ${r.approver} until ${time(r.grant_until)}`
        : `Approved by ${r.admin_approver || "an administrator"} until ${time(r.grant_until)}`;
    case "denied":
      return r.admin_state === "denied" ? `Denied by administrator ${r.admin_approver}` : `Denied by ${r.approver || "the user"}`;
    case "withdrawn":
      return `Withdrawn by ${r.approver || "the user"}`;
    case "cancelled":
      return "Cancelled by the operator";
    case "expired":
      return "Expired";
    default:
      return r.state;
  }
};

interface Decision {
  request: RemoteShellRequest;
  approve: boolean;
}

export const RemoteAccessPage: React.FC = () => {
  const { addToast } = useToast();
  const [overview, setOverview] = useState<RemoteShellOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [note, setNote] = useState("");
  const [terminate, setTerminate] = useState<RemoteShellSession | null>(null);
  const [playing, setPlaying] = useState<RemoteShellSession | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setOverview(await fetchRemoteShellOverview());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load remote access");
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const decide = async () => {
    if (!decision) return;
    setBusy(true);
    setActionError(null);
    try {
      await decideRemoteShellRequest(decision.request.id, decision.approve, note.trim());
      addToast({
        title: decision.approve
          ? `Approved the request of ${decision.request.username}`
          : `Denied the request of ${decision.request.username}`,
        variant: "success",
      });
      setDecision(null);
      setNote("");
      await load();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "The decision was not recorded");
    } finally {
      setBusy(false);
    }
  };

  const doTerminate = async () => {
    if (!terminate) return;
    setBusy(true);
    setActionError(null);
    try {
      await terminateRemoteShell(terminate.id);
      addToast({ title: `Ended the session of ${terminate.username} on ${terminate.node_name}`, variant: "success" });
      setTerminate(null);
      await load();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "The session was not ended");
    } finally {
      setBusy(false);
    }
  };

  if (!overview) {
    return error ? <LiveAlert message={error} variant="danger" isInline /> : <Spinner aria-label="Loading" size="lg" />;
  }

  const waiting = overview.requests.filter(awaitsAdministrator);
  const otherRequests = overview.requests.filter((r) => !awaitsAdministrator(r));
  const active = overview.sessions.filter((s) => s.state !== "ended");
  const ended = overview.sessions.filter((s) => s.state === "ended");

  return (
    <div>
      <LiveAlert message={error} variant="danger" isInline style={{ marginBottom: "1rem" }} />

      {(overview.can_approve || waiting.length > 0) && (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>Requests waiting for an administrator</CardTitle>
          <CardBody>
            {waiting.length === 0 ? (
              <Content component="p">No request waits for approval.</Content>
            ) : (
              <Table aria-label="Requests waiting for an administrator" variant="compact">
                <Thead>
                  <Tr>
                    <Th>Asked</Th>
                    <Th>Node</Th>
                  <Th>Kind</Th>
                    <Th>Operator</Th>
                    <Th>Reason</Th>
                    <Th>Mode</Th>
                    <Th screenReaderText="Actions" />
                  </Tr>
                </Thead>
                <Tbody>
                  {waiting.map((r) => (
                    <Tr key={r.id}>
                      <Td dataLabel="Asked">{time(r.created_at)}</Td>
                      <Td dataLabel="Node">{nodeLink(r.node_id, r.node_name)}</Td>
                    <Td dataLabel="Kind">{kindLabel(r.kind, r.control)}</Td>
                      <Td dataLabel="Operator">{r.username}</Td>
                      <Td dataLabel="Reason">{r.reason}</Td>
                      <Td dataLabel="Mode">{CONSENT_LABELS[r.consent] ?? r.consent}</Td>
                      <Td dataLabel="Actions" isActionCell>
                        {overview.can_approve && (
                          <>
                            <Button
                              variant="primary"
                              size="sm"
                              onClick={() => setDecision({ request: r, approve: true })}
                              style={{ marginInlineEnd: "0.5rem" }}
                            >
                              Approve
                            </Button>
                            <Button variant="secondary" size="sm" onClick={() => setDecision({ request: r, approve: false })}>
                              Deny
                            </Button>
                          </>
                        )}
                      </Td>
                    </Tr>
                  ))}
                </Tbody>
              </Table>
            )}
          </CardBody>
        </Card>
      )}

      <Card style={{ marginBottom: "1rem" }}>
        <CardTitle>Open sessions</CardTitle>
        <CardBody>
          {active.length === 0 ? (
            <Content component="p">No session is open.</Content>
          ) : (
            <Table aria-label="Open remote shell sessions" variant="compact">
              <Thead>
                <Tr>
                  <Th>Started</Th>
                  <Th>Node</Th>
                  <Th>Kind</Th>
                  <Th>Operator</Th>
                  <Th>Reason</Th>
                  <Th>Mode</Th>
                  <Th>Recording</Th>
                  <Th screenReaderText="Actions" />
                </Tr>
              </Thead>
              <Tbody>
                {active.map((s) => (
                  <Tr key={s.id}>
                    <Td dataLabel="Started">{time(s.started_at ?? s.created_at)}</Td>
                    <Td dataLabel="Node">{nodeLink(s.node_id, s.node_name)}</Td>
                    <Td dataLabel="Kind">{kindLabel(s.kind, s.control)}</Td>
                    <Td dataLabel="Operator">{s.username}</Td>
                    <Td dataLabel="Reason">{s.reason}</Td>
                    <Td dataLabel="Mode">{CONSENT_LABELS[s.applied_consent ?? s.consent] ?? s.consent}</Td>
                    <Td dataLabel="Recording">{s.recorded ? <Label color="blue">Recorded</Label> : "Not recorded"}</Td>
                    <Td dataLabel="Actions" isActionCell>
                      {overview.can_terminate && (
                        <Button variant="danger" size="sm" onClick={() => setTerminate(s)}>
                          End session
                        </Button>
                      )}
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      <Card style={{ marginBottom: "1rem" }}>
        <CardTitle>Requests of the last week</CardTitle>
        <CardBody>
          {otherRequests.length === 0 ? (
            <Content component="p">No access request was filed.</Content>
          ) : (
            <Table aria-label="Remote access requests" variant="compact">
              <Thead>
                <Tr>
                  <Th>Asked</Th>
                  <Th>Node</Th>
                  <Th>Kind</Th>
                  <Th>Operator</Th>
                  <Th>Reason</Th>
                  <Th>State</Th>
                </Tr>
              </Thead>
              <Tbody>
                {otherRequests.map((r) => (
                  <Tr key={r.id}>
                    <Td dataLabel="Asked">{time(r.created_at)}</Td>
                    <Td dataLabel="Node">{nodeLink(r.node_id, r.node_name)}</Td>
                    <Td dataLabel="Kind">{kindLabel(r.kind, r.control)}</Td>
                    <Td dataLabel="Operator">{r.username}</Td>
                    <Td dataLabel="Reason">{r.reason}</Td>
                    <Td dataLabel="State">
                      {requestStateText(r)}
                      {r.admin_note ? <div className="bor-text-secondary">Note: {r.admin_note}</div> : null}
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardTitle>Sessions of the last week</CardTitle>
        <CardBody>
          {ended.length === 0 ? (
            <Content component="p">No session has ended in the last week.</Content>
          ) : (
            <Table aria-label="Ended remote shell sessions" variant="compact">
              <Thead>
                <Tr>
                  <Th>Requested</Th>
                  <Th>Node</Th>
                  <Th>Kind</Th>
                  <Th>Operator</Th>
                  <Th>Reason</Th>
                  <Th>Outcome</Th>
                  <Th screenReaderText="Recording" />
                </Tr>
              </Thead>
              <Tbody>
                {ended.map((s) => (
                  <Tr key={s.id}>
                    <Td dataLabel="Requested">{time(s.created_at)}</Td>
                    <Td dataLabel="Node">{nodeLink(s.node_id, s.node_name)}</Td>
                    <Td dataLabel="Kind">{kindLabel(s.kind, s.control)}</Td>
                    <Td dataLabel="Operator">{s.username}</Td>
                    <Td dataLabel="Reason">{s.reason}</Td>
                    <Td dataLabel="Outcome">{endReasonText(s.end_reason)}</Td>
                    <Td dataLabel="Recording" isActionCell>
                      {s.has_recording && (
                        <Button variant="link" size="sm" onClick={() => setPlaying(s)}>
                          Play recording
                        </Button>
                      )}
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      <ConfirmModal
        isOpen={decision !== null}
        title={decision?.approve ? "Approve this access request?" : "Deny this access request?"}
        confirmLabel={decision?.approve ? "Approve" : "Deny"}
        isDanger={decision ? !decision.approve : false}
        isBusy={busy}
        error={actionError}
        onConfirm={() => void decide()}
        onCancel={() => {
          setDecision(null);
          setNote("");
          setActionError(null);
        }}
      >
        {decision && (
          <>
            <Content component="p">
              {decision.request.username} asks {decision.request.kind === "desktop"
                ? decision.request.control
                  ? "to view and control the screen of"
                  : "to view the screen of"
                : "for a root terminal on"}{" "}
              {decision.request.node_name}. Reason:{" "}
              {decision.request.reason}
            </Content>
            <FormGroup label="Note (optional)" fieldId="ra-decision-note">
              <TextInput
                id="ra-decision-note"
                value={note}
                maxLength={300}
                onChange={(_e, v) => setNote(v)}
                aria-label="Note for the audit log"
              />
            </FormGroup>
          </>
        )}
      </ConfirmModal>

      <ConfirmModal
        isOpen={terminate !== null}
        title="End this session?"
        confirmLabel="End session"
        isDanger
        isBusy={busy}
        error={actionError}
        onConfirm={() => void doTerminate()}
        onCancel={() => {
          setTerminate(null);
          setActionError(null);
        }}
      >
        {terminate &&
          `The ${terminate.kind === "desktop" ? "desktop session" : "terminal"} of ${terminate.username} on ${terminate.node_name} closes at once.`}
      </ConfirmModal>

      <RecordingPlayer session={playing} onClose={() => setPlaying(null)} />
    </div>
  );
};
