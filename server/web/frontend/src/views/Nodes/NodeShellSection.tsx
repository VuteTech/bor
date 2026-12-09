// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The Shell tab of the node page: a terminal as root on the node, opened
// on request. The operator states a reason and proves who they are again;
// the session is recorded and listed below the terminal.

import React, { useCallback, useEffect, useState } from "react";
import {
  Button,
  Card,
  CardBody,
  CardTitle,
  Content,
  EmptyState,
  EmptyStateBody,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  Label,
  Spinner,
  TextInput,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import TerminalIcon from "@patternfly/react-icons/dist/esm/icons/terminal-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { StepUpModal } from "../../components/StepUpModal";
import {
  CONSENT_LABELS,
  endReasonText,
  fetchRemoteShellHistory,
  fetchRemoteShellStatus,
  RemoteShellSession,
  RemoteShellStatus,
  startRemoteShell,
  STEP_UP_PURPOSE_REMOTE_SHELL,
} from "../../apiClient/remoteShellApi";
import { ShellState, ShellTerminal } from "./ShellTerminal";

const REASON_MIN = 5;
const REASON_MAX = 200;

const UNAVAILABLE_TITLES: Record<string, string> = {
  disabled_by_config: "The remote shell is disabled on this server",
  disabled: "The remote shell is switched off",
  unsupported: "This node does not support the remote shell",
  disabled_on_node: "The remote shell is disabled on this node",
  offline: "The node is not connected",
  approval_unavailable: "This node requires the user's approval",
  busy: "A session is already open on this node",
};

const minutes = (seconds: number): string => {
  const m = Math.round(seconds / 60);
  return m === 1 ? "1 minute" : `${m} minutes`;
};

const duration = (s: RemoteShellSession): string => {
  if (!s.started_at) return "-";
  const end = s.ended_at ? new Date(s.ended_at).getTime() : Date.now();
  const secs = Math.max(0, Math.round((end - new Date(s.started_at).getTime()) / 1000));
  return secs < 60 ? `${secs} s` : `${Math.floor(secs / 60)} min ${secs % 60} s`;
};

interface Props {
  nodeId: string;
  nodeName: string;
}

export const NodeShellSection: React.FC<Props> = ({ nodeId, nodeName }) => {
  const [status, setStatus] = useState<RemoteShellStatus | null>(null);
  const [history, setHistory] = useState<RemoteShellSession[]>([]);
  const [allOperators, setAllOperators] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const [session, setSession] = useState<RemoteShellSession | null>(null);
  const [shell, setShell] = useState<ShellState>({ state: "connecting" });
  const [closeRequested, setCloseRequested] = useState(false);

  const load = useCallback(async () => {
    try {
      const [st, hist] = await Promise.all([fetchRemoteShellStatus(nodeId), fetchRemoteShellHistory(nodeId)]);
      setStatus(st);
      setHistory(hist.sessions);
      setAllOperators(hist.all_operators);
      setLoadError(null);
    } catch (e: unknown) {
      setLoadError(e instanceof Error ? e.message : "Failed to load the remote shell state");
    }
  }, [nodeId]);

  useEffect(() => {
    void load();
  }, [load]);

  const onShellState = useCallback(
    (s: ShellState) => {
      setShell(s);
      if (s.state === "active" || s.state === "ended") void load();
    },
    [load],
  );

  const trimmed = reason.trim();
  const reasonError =
    trimmed.length < REASON_MIN || trimmed.length > REASON_MAX
      ? `Give a reason of ${REASON_MIN} to ${REASON_MAX} characters. It is recorded in the audit log.`
      : null;

  const open = async (stepUpToken: string) => {
    const started = await startRemoteShell(nodeId, trimmed, { cols: 80, rows: 24 }, stepUpToken);
    setConfirmOpen(false);
    setCloseRequested(false);
    setShell({ state: "connecting" });
    setSession(started);
  };

  const reset = () => {
    setSession(null);
    setReason("");
    setReasonTouched(false);
    void load();
  };

  if (!status && !loadError) return <Spinner size="lg" aria-label="Loading" style={{ marginTop: "1rem" }} />;

  const ended = shell.state === "ended";

  return (
    <div style={{ marginTop: "1rem" }}>
      <LiveAlert message={loadError} variant="danger" isInline style={{ marginBottom: "1rem" }} />

      {session ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>
            <Flex alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem>Terminal on {nodeName}</FlexItem>
              <FlexItem>
                {shell.state === "active" && <Label color="green">Connected as root</Label>}
                {(shell.state === "connecting" || shell.state === "starting") && <Label color="blue">Waiting for the node</Label>}
                {ended && <Label color="grey">Session ended</Label>}
              </FlexItem>
              <FlexItem align={{ default: "alignRight" }}>
                {ended ? (
                  <Button variant="secondary" onClick={reset}>
                    New session
                  </Button>
                ) : (
                  <Button variant="danger" onClick={() => setCloseRequested(true)} isDisabled={closeRequested}>
                    End session
                  </Button>
                )}
              </FlexItem>
            </Flex>
          </CardTitle>
          <CardBody>
            {shell.state === "active" && shell.max_seconds !== undefined && shell.idle_seconds !== undefined && (
              <Content component="small">
                The session ends after {minutes(shell.idle_seconds)} without input and at the latest in{" "}
                {minutes(shell.max_seconds)}. Leaving this page ends it too.
              </Content>
            )}
            <LiveAlert
              message={ended ? `${endReasonText(shell.reason) || "The session ended"}${shell.message ? `: ${shell.message}` : "."}` : null}
              variant="info"
              isInline
              style={{ marginBottom: "0.5rem" }}
            />
            <ShellTerminal sessionId={session.id} closeRequested={closeRequested} onState={onShellState} />
          </CardBody>
        </Card>
      ) : status && !status.available ? (
        <EmptyState
          titleText={UNAVAILABLE_TITLES[status.code ?? ""] ?? "The remote shell is not available"}
          headingLevel="h2"
          icon={TerminalIcon}
        >
          <EmptyStateBody>
            {status.message}
            {status.code === "busy" && status.active_session
              ? ` It was opened by ${status.active_session.username} at ${new Date(status.active_session.created_at).toLocaleString()}.`
              : ""}
          </EmptyStateBody>
        </EmptyState>
      ) : status ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>Open a terminal on {nodeName}</CardTitle>
          <CardBody>
            <Content component="p">
              The terminal runs as <strong>root</strong> on the node. The session, its reason and its length are written
              to the audit log; what is typed is not recorded.{" "}
              {status.consent === "notify"
                ? "Users logged in to the node see a notice for as long as the session runs."
                : "Nothing is shown to users logged in to the node."}{" "}
              A session lasts at most {minutes(status.max_session_seconds)} and ends after{" "}
              {minutes(status.idle_timeout_seconds)} without input.
            </Content>
            <Form
              style={{ maxWidth: 640 }}
              onSubmit={(e) => {
                e.preventDefault();
                setReasonTouched(true);
                if (!reasonError) setConfirmOpen(true);
              }}
            >
              <FormGroup label="Reason" isRequired fieldId="shell-reason">
                <TextInput
                  id="shell-reason"
                  value={reason}
                  maxLength={REASON_MAX}
                  onChange={(_e, v) => setReason(v)}
                  onBlur={() => setReasonTouched(true)}
                  placeholder="For example: ticket 4711, printer driver repair"
                  aria-invalid={reasonTouched && reasonError ? true : undefined}
                  aria-describedby="shell-reason-help"
                  validated={reasonTouched && reasonError ? "error" : "default"}
                />
                <FormHelperText>
                  <HelperText id="shell-reason-help">
                    <HelperTextItem variant={reasonTouched && reasonError ? "error" : "default"}>
                      {reasonTouched && reasonError ? reasonError : "Shown in the audit log and, in the notice mode, to the user of the node."}
                    </HelperTextItem>
                  </HelperText>
                </FormHelperText>
              </FormGroup>
              <div>
                <Button type="submit" variant="primary" icon={<TerminalIcon />}>
                  Open terminal
                </Button>
              </div>
            </Form>
          </CardBody>
        </Card>
      ) : null}

      <Card>
        <CardTitle>{allOperators ? "Recent sessions" : "Your recent sessions"}</CardTitle>
        <CardBody>
          {history.length === 0 ? (
            <Content component="p">No remote shell session has been opened on this node.</Content>
          ) : (
            <Table aria-label="Remote shell sessions" variant="compact">
              <Thead>
                <Tr>
                  <Th>Requested</Th>
                  <Th>Operator</Th>
                  <Th>Reason</Th>
                  <Th>Mode</Th>
                  <Th>Length</Th>
                  <Th>Outcome</Th>
                </Tr>
              </Thead>
              <Tbody>
                {history.map((s) => (
                  <Tr key={s.id}>
                    <Td dataLabel="Requested">{new Date(s.created_at).toLocaleString()}</Td>
                    <Td dataLabel="Operator">{s.username}</Td>
                    <Td dataLabel="Reason">{s.reason}</Td>
                    <Td dataLabel="Mode">{CONSENT_LABELS[s.applied_consent ?? s.consent] ?? s.consent}</Td>
                    <Td dataLabel="Length">{duration(s)}</Td>
                    <Td dataLabel="Outcome">
                      {s.state === "ended" ? endReasonText(s.end_reason) : s.state === "active" ? "In progress" : "Starting"}
                    </Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      <StepUpModal
        isOpen={confirmOpen}
        purpose={STEP_UP_PURPOSE_REMOTE_SHELL}
        title={`Open a root terminal on ${nodeName}`}
        confirmLabel="Open terminal"
        onConfirm={open}
        onCancel={() => setConfirmOpen(false)}
      >
        <Content component="p">Confirm who you are to open the terminal. Reason: {trimmed}</Content>
      </StepUpModal>
    </div>
  );
};
