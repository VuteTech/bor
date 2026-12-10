// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The Shell tab of the node page: a terminal as root on the node, opened
// on request. The operator states a reason and proves who they are again;
// the session is recorded and listed below the terminal. Where the mode
// asks the user of the node, the operator first files a request and
// connects once that user allowed it, which can be hours later.

import React, { useCallback, useEffect, useRef, useState } from "react";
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
import { RecordingPlayer } from "../RemoteAccess/RecordingPlayer";
import {
  cancelRemoteShellRequest,
  CONSENT_LABELS,
  endReasonText,
  fetchRemoteShellHistory,
  fetchRemoteShellStatus,
  RemoteShellRequest,
  RemoteShellSession,
  RemoteShellStatus,
  requestRemoteShellAccess,
  requestUsable,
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
  busy: "A session is already open on this node",
};

const RECORDED_NOTE = "What the terminal shows in the session is recorded, and the user of the node is told so.";

/** How often the tab asks for the answer to a waiting request. */
const REQUEST_POLL_MS = 10000;

const time = (iso?: string): string => (iso ? new Date(iso).toLocaleString() : "");

/** Why a pending request has no answer yet, in words. */
export const waitingText = (r: RemoteShellRequest, nodeOffline: boolean): string => {
  if (r.admin_state === "pending") {
    return "Another administrator has to approve the request under Remote Access. Nothing is shown on the node before that.";
  }
  if (nodeOffline) return "The node is not connected. The request reaches it when it connects.";
  switch (r.waiting) {
    case "shown":
      return `The request is on the screen of ${r.waiting_user || "a user"}. Waiting for their answer.`;
    case "cannot_ask":
      return `The desktop of ${r.waiting_user || "the logged-in user"} cannot show an approval request. Waiting for a session that can.`;
    case "waiting_for_user":
      return "Waiting for a user to log in to the desktop of the node, or to unlock its screen.";
    default:
      return "Waiting for the node to show the request.";
  }
};

/** What became of the last request, when it cannot be used. */
export const outcomeText = (r: RemoteShellRequest): string | null => {
  switch (r.state) {
    case "denied":
      if (r.admin_state === "denied") {
        return `Administrator ${r.admin_approver} denied your request of ${time(r.created_at)}.${r.admin_note ? ` Note: ${r.admin_note}` : ""}`;
      }
      return `${r.approver || "A user of the node"} denied your request of ${time(r.created_at)}.`;
    case "withdrawn":
      return `${r.approver || "The user of the node"} withdrew the approval at ${time(r.decided_at)}.`;
    case "expired":
      return r.approver
        ? `The approval ${r.approver} gave ran out at ${time(r.grant_until)}.`
        : `Your request of ${time(r.created_at)} expired without an answer.`;
    default:
      return null;
  }
};

export const minutes = (seconds: number): string => {
  const m = Math.round(seconds / 60);
  return m === 1 ? "1 minute" : `${m} minutes`;
};

export const duration = (s: RemoteShellSession): string => {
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
  const [playing, setPlaying] = useState<RemoteShellSession | null>(null);

  const [session, setSession] = useState<RemoteShellSession | null>(null);
  const [shell, setShell] = useState<ShellState>({ state: "connecting" });
  const [closeRequested, setCloseRequested] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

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

  // While a request waits for the user of the node, or an approval is
  // usable, look for changes: the answer, a withdrawal, the end of the
  // approval.
  const request = status?.request;
  const requestOpen = !!request && (request.state === "pending" || request.state === "approved");
  const watching = requestOpen && !session;
  const loadRef = useRef(load);
  loadRef.current = load;
  useEffect(() => {
    if (!watching) return undefined;
    const timer = window.setInterval(() => void loadRef.current(), REQUEST_POLL_MS);
    return () => window.clearInterval(timer);
  }, [watching]);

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
    // Under an approved request the session carries that request's
    // reason, the one the user of the node was shown.
    const started = await startRemoteShell(nodeId, status?.needs_approval ? "" : trimmed, { cols: 80, rows: 24 }, stepUpToken);
    setConfirmOpen(false);
    setCloseRequested(false);
    setShell({ state: "connecting" });
    setSession(started);
  };

  const ask = async () => {
    setBusy(true);
    setActionError(null);
    try {
      await requestRemoteShellAccess(nodeId, trimmed);
      setReason("");
      setReasonTouched(false);
      await load();
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : "The request could not be filed");
    } finally {
      setBusy(false);
    }
  };

  const cancelRequest = async () => {
    if (!request) return;
    setBusy(true);
    setActionError(null);
    try {
      await cancelRemoteShellRequest(request.id);
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : "The request could not be cancelled");
    } finally {
      setBusy(false);
      await load();
    }
  };

  const reset = () => {
    setSession(null);
    setReason("");
    setReasonTouched(false);
    void load();
  };

  if (!status && !loadError) return <Spinner size="lg" aria-label="Loading" style={{ marginTop: "1rem" }} />;

  const ended = shell.state === "ended";
  const needsApproval = status?.needs_approval === true;
  const asksUser = status?.consent === "approval" || status?.consent === "approval_password";
  const usable = requestUsable(request);
  const pending = request?.state === "pending";
  // Causes that no request can change.
  const blocked = !!status && !status.available && !(needsApproval && ["approval_required", "offline", "busy"].includes(status.code ?? ""));
  const outcome = request && !pending && !usable ? outcomeText(request) : null;
  const reasonHelp = needsApproval
    ? "Shown to the user of the node with your name, and written to the audit log."
    : "Shown in the audit log and, in the notice mode, to the user of the node.";

  return (
    <div style={{ marginTop: "1rem" }}>
      <LiveAlert message={loadError} variant="danger" isInline style={{ marginBottom: "1rem" }} />
      <LiveAlert message={actionError} variant="danger" isInline style={{ marginBottom: "1rem" }} />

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
      ) : status && needsApproval && !blocked && pending && request ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>
            <Flex alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem>Waiting for approval on {nodeName}</FlexItem>
              <FlexItem>
                <Label color="blue">Request pending</Label>
              </FlexItem>
            </Flex>
          </CardTitle>
          <CardBody>
            <LiveAlert message={waitingText(request, status.code === "offline")} variant="info" isInline style={{ marginBottom: "1rem" }} />
            <Content component="p">
              You asked at {time(request.created_at)}. Reason: {request.reason}
            </Content>
            <Content component="p">
              The request waits until {time(request.expires_at)}. You do not have to stay on this page: the Remote
              access menu at the top tells you when it was answered.
            </Content>
            <Button variant="secondary" onClick={() => void cancelRequest()} isDisabled={busy}>
              Cancel request
            </Button>
          </CardBody>
        </Card>
      ) : status && needsApproval && !blocked && usable && request ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>
            <Flex alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem>Open a terminal on {nodeName}</FlexItem>
              <FlexItem>
                <Label color="green">Approved by {request.approver || request.admin_approver || "the user"}</Label>
              </FlexItem>
            </Flex>
          </CardTitle>
          <CardBody>
            <Content component="p">
              {request.approver
                ? `${request.approver} allowed your request.`
                : `Administrator ${request.admin_approver || ""} approved your request.`}{" "}
              You can connect until <strong>{time(request.grant_until)}</strong>, more than once
              {request.approver ? "; the user can withdraw the approval at any time" : ""}. Reason: {request.reason}
            </Content>
            <Content component="p">
              The terminal runs as <strong>root</strong> on the node. A session lasts at most{" "}
              {minutes(status.max_session_seconds)} and ends after {minutes(status.idle_timeout_seconds)} without input;
              the user sees a notice while it runs and can end it.{status.recorded ? ` ${RECORDED_NOTE}` : ""}
            </Content>
            <LiveAlert
              message={
                status.available
                  ? null
                  : status.code === "busy" && status.active_session
                    ? `Another session is open on this node, started by ${status.active_session.username}.`
                    : status.message || null
              }
              variant="warning"
              isInline
              style={{ marginBottom: "1rem" }}
            />
            <Flex>
              <FlexItem>
                <Button variant="primary" icon={<TerminalIcon />} onClick={() => setConfirmOpen(true)} isDisabled={!status.available}>
                  Open terminal
                </Button>
              </FlexItem>
              <FlexItem>
                <Button variant="link" onClick={() => void cancelRequest()} isDisabled={busy}>
                  Give the approval back
                </Button>
              </FlexItem>
            </Flex>
          </CardBody>
        </Card>
      ) : status && needsApproval && !blocked ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>Ask for a terminal on {nodeName}</CardTitle>
          <CardBody>
            <LiveAlert message={outcome} variant="warning" isInline style={{ marginBottom: "1rem" }} />
            {status.four_eyes && (
              <Content component="p">
                Another administrator has to approve your request before it goes any further.
                {asksUser ? " The user of the node is asked after that." : ""}
              </Content>
            )}
            {asksUser ? (
              <Content component="p">
                This node asks its user before an administrator connects
                {status.consent === "approval_password" ? ", and the user confirms with their password" : ""}. Your
                request appears on the desktop of the logged-in user with your name and reason. If nobody is logged in it
                waits, for example until the next morning, and you are told here when it was answered. After the approval
                you open the terminal, which runs as <strong>root</strong>.
              </Content>
            ) : (
              <Content component="p">
                After the approval you open the terminal, which runs as <strong>root</strong>.
              </Content>
            )}
            {status.recorded && <Content component="p">{RECORDED_NOTE}</Content>}
            <Form
              style={{ maxWidth: 640 }}
              onSubmit={(e) => {
                e.preventDefault();
                setReasonTouched(true);
                if (!reasonError) void ask();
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
                      {reasonTouched && reasonError ? reasonError : reasonHelp}
                    </HelperTextItem>
                  </HelperText>
                </FormHelperText>
              </FormGroup>
              <div>
                <Button type="submit" variant="primary" isDisabled={busy || !!status.retry_after} isLoading={busy}>
                  {status.four_eyes ? "Request access" : "Ask the user"}
                </Button>
              </div>
              {status.retry_after && (
                <Content component="small">You can ask again at {new Date(status.retry_after).toLocaleTimeString()}.</Content>
              )}
            </Form>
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
              to the audit log; what is typed is not recorded.{status.recorded ? ` ${RECORDED_NOTE}` : ""}{" "}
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
                      {reasonTouched && reasonError ? reasonError : reasonHelp}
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
                  {allOperators && <Th screenReaderText="Recording" />}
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
                    {allOperators && (
                      <Td dataLabel="Recording" isActionCell>
                        {s.has_recording && (
                          <Button variant="link" size="sm" onClick={() => setPlaying(s)}>
                            Play recording
                          </Button>
                        )}
                      </Td>
                    )}
                  </Tr>
                ))}
              </Tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      <RecordingPlayer session={playing} onClose={() => setPlaying(null)} />

      <StepUpModal
        isOpen={confirmOpen}
        purpose={STEP_UP_PURPOSE_REMOTE_SHELL}
        title={`Open a root terminal on ${nodeName}`}
        confirmLabel="Open terminal"
        onConfirm={open}
        onCancel={() => setConfirmOpen(false)}
      >
        <Content component="p">
          Confirm who you are to open the terminal. Reason: {needsApproval && request ? request.reason : trimmed}
        </Content>
      </StepUpModal>
    </div>
  );
};
