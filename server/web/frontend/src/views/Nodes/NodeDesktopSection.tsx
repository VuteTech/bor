// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The Desktop tab of the node page: the screen of the user who is logged
// in to the node, shown after that user allowed it. The operator files a
// request with a reason; the user answers it on their desktop, which can
// be hours later; the operator then opens the session, and the desktop of
// the node asks its user which screen to share. The operator sees the
// screen; if they asked for control and the user gave it, they also
// drive the mouse and the keyboard.

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Button,
  Card,
  Checkbox,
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
import DesktopIcon from "@patternfly/react-icons/dist/esm/icons/desktop-icon";
import ExpandIcon from "@patternfly/react-icons/dist/esm/icons/expand-icon";

import { LiveAlert } from "../../components/LiveAlert";
import { StepUpModal } from "../../components/StepUpModal";
import {
  cancelRemoteShellRequest,
  endReasonText,
  RemoteShellSession,
  RemoteShellStatus,
  requestUsable,
} from "../../apiClient/remoteShellApi";
import {
  fetchRemoteDesktopHistory,
  fetchRemoteDesktopStatus,
  requestRemoteDesktopAccess,
  KEY,
  startRemoteDesktop,
  STEP_UP_PURPOSE_REMOTE_DESKTOP,
} from "../../apiClient/remoteDesktopApi";
import { DesktopState, DesktopViewer, DesktopViewerHandle } from "./DesktopViewer";
import { duration, minutes, outcomeText, waitingText } from "./NodeShellSection";

const REASON_MIN = 5;
const REASON_MAX = 200;

const UNAVAILABLE_TITLES: Record<string, string> = {
  disabled_by_config: "Desktop assistance is disabled on this server",
  disabled: "Desktop assistance is switched off",
  unsupported: "This node does not support desktop assistance",
  disabled_on_node: "Desktop assistance is disabled on this node",
  unavailable: "This node cannot show a screen",
};

/** How often the tab asks for the answer to a waiting request. */
const REQUEST_POLL_MS = 10000;

const time = (iso?: string): string => (iso ? new Date(iso).toLocaleString() : "");

interface Props {
  nodeId: string;
  nodeName: string;
}

export const NodeDesktopSection: React.FC<Props> = ({ nodeId, nodeName }) => {
  const [status, setStatus] = useState<RemoteShellStatus | null>(null);
  const [history, setHistory] = useState<RemoteShellSession[]>([]);
  const [allOperators, setAllOperators] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [askControl, setAskControl] = useState(false);
  const [keyboard, setKeyboard] = useState(false);
  const viewer = useRef<DesktopViewerHandle>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const [session, setSession] = useState<RemoteShellSession | null>(null);
  const [screen, setScreen] = useState<DesktopState>({ state: "connecting" });
  const [closeRequested, setCloseRequested] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const frame = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    try {
      const [st, hist] = await Promise.all([fetchRemoteDesktopStatus(nodeId), fetchRemoteDesktopHistory(nodeId)]);
      setStatus(st);
      setHistory(hist.sessions);
      setAllOperators(hist.all_operators);
      setLoadError(null);
    } catch (e: unknown) {
      setLoadError(e instanceof Error ? e.message : "Failed to load the state of desktop assistance");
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

  const onScreenState = useCallback(
    (s: DesktopState) => {
      setScreen(s);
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
    const started = await startRemoteDesktop(nodeId, stepUpToken);
    setConfirmOpen(false);
    setCloseRequested(false);
    setScreen({ state: "connecting" });
    setSession(started);
  };

  const ask = async () => {
    setBusy(true);
    setActionError(null);
    try {
      await requestRemoteDesktopAccess(nodeId, trimmed, askControl && status?.control === true);
      setAskControl(false);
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
    void load();
  };

  if (!status && !loadError) return <Spinner size="lg" aria-label="Loading" style={{ marginTop: "1rem" }} />;

  const ended = screen.state === "ended";
  const waitingForScreen = screen.state === "connecting" || screen.state === "starting";
  const usable = requestUsable(request);
  const pending = request?.state === "pending";
  // Causes that no request can change.
  const blocked = !!status && !status.available && !["approval_required", "offline", "busy"].includes(status.code ?? "");
  const outcome = request && !pending && !usable ? outcomeText(request) : null;
  const controlling = screen.state === "active" && screen.control === true;
  const wantsControl = request?.control === true;

  return (
    <div style={{ marginTop: "1rem" }}>
      <LiveAlert message={loadError} variant="danger" isInline style={{ marginBottom: "1rem" }} />
      <LiveAlert message={actionError} variant="danger" isInline style={{ marginBottom: "1rem" }} />

      {session ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>
            <Flex alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem>Screen of {nodeName}</FlexItem>
              <FlexItem>
                {screen.state === "active" && (
                  <Label color={controlling ? "orange" : "green"}>
                    {controlling ? "Control" : "View only"}
                    {screen.desktop ? `, ${screen.desktop}` : ""}
                  </Label>
                )}
                {waitingForScreen && <Label color="blue">Waiting for the user</Label>}
                {ended && <Label color="grey">Session ended</Label>}
              </FlexItem>
              <FlexItem align={{ default: "alignRight" }}>
                <Flex>
                  {controlling && (
                    <>
                      <FlexItem>
                        <Button variant="tertiary" onClick={() => viewer.current?.sendKeys([KEY.SUPER])}>
                          Super
                        </Button>
                      </FlexItem>
                      <FlexItem>
                        <Button variant="tertiary" onClick={() => viewer.current?.sendKeys([KEY.ALT, KEY.TAB])}>
                          Alt+Tab
                        </Button>
                      </FlexItem>
                      <FlexItem>
                        <Button variant="tertiary" onClick={() => viewer.current?.sendKeys([KEY.CTRL, KEY.ALT, KEY.DELETE])}>
                          Ctrl+Alt+Del
                        </Button>
                      </FlexItem>
                    </>
                  )}
                  {screen.state === "active" && (
                    <FlexItem>
                      <Button variant="secondary" icon={<ExpandIcon />} onClick={() => void frame.current?.requestFullscreen?.()}>
                        Full screen
                      </Button>
                    </FlexItem>
                  )}
                  <FlexItem>
                    {ended ? (
                      <Button variant="secondary" onClick={reset}>
                        Close
                      </Button>
                    ) : (
                      <Button variant="danger" onClick={() => setCloseRequested(true)} isDisabled={closeRequested}>
                        End session
                      </Button>
                    )}
                  </FlexItem>
                </Flex>
              </FlexItem>
            </Flex>
          </CardTitle>
          <CardBody>
            <LiveAlert
              message={
                waitingForScreen
                  ? "The desktop of the node is asking its user which screen to share. The picture appears when they have chosen."
                  : ended
                    ? `${endReasonText(screen.reason) || "The session ended"}${screen.message ? `: ${screen.message}` : "."}`
                    : null
              }
              variant="info"
              isInline
              style={{ marginBottom: "0.5rem" }}
            />
            <LiveAlert
              message={
                screen.state === "active" && screen.control_declined
                  ? "The user allowed viewing only. You see the screen and cannot control it."
                  : null
              }
              variant="warning"
              isInline
              style={{ marginBottom: "0.5rem" }}
            />
            <LiveAlert
              message={
                controlling
                  ? keyboard
                    ? "The keyboard is in the picture: what you type goes to the node. Press Ctrl+Alt+Shift together to get it back."
                    : "Select the picture to type on the node. Ctrl+Alt+Shift together gives the keyboard back to this page."
                  : null
              }
              variant="info"
              isInline
              isPlain
              style={{ marginBottom: "0.5rem" }}
            />
            {screen.state === "active" && (
              <Content component="small">
                {controlling
                  ? "You see the screen and control its mouse and keyboard, together with the user. Keys your browser keeps for itself, such as Ctrl+W, do not reach the node; the buttons above send the common ones. "
                  : "You see the screen and cannot control it. "}
                The user sees a notice while the session runs and can end it;
                it also ends when their screen locks, when you leave this page
                {screen.max_seconds !== undefined ? `, and at the latest in ${minutes(screen.max_seconds)}` : ""}. The
                picture is not recorded. It is an image: its contents are not available to a screen reader, and the
                Shell tab remains the way to work on the node with one.
              </Content>
            )}
            <div ref={frame} className="bor-desktop-frame" hidden={screen.state !== "active" && !ended}>
              <DesktopViewer
                ref={viewer}
                sessionId={session.id}
                nodeName={nodeName}
                closeRequested={closeRequested}
                control={controlling}
                onState={onScreenState}
                onKeyboard={setKeyboard}
              />
            </div>
          </CardBody>
        </Card>
      ) : status && !blocked && pending && request ? (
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
      ) : status && !blocked && usable && request ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>
            <Flex alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem>
                {wantsControl ? "View and control" : "View"} the screen of {nodeName}
              </FlexItem>
              <FlexItem>
                <Label color="green">Approved by {request.approver || "the user"}</Label>
              </FlexItem>
            </Flex>
          </CardTitle>
          <CardBody>
            <Content component="p">
              {request.approver || "The user"} allowed your request. You can connect until{" "}
              <strong>{time(request.grant_until)}</strong>, more than once; the user can withdraw the approval at any
              time. Reason: {request.reason}
            </Content>
            <Content component="p">
              When you connect, the desktop of the node asks {request.approver || "its user"} which screen to share
              {wantsControl ? " and whether you may control it" : ""}, so they should be at the computer.{" "}
              {wantsControl
                ? "If they allow it, you control the mouse and the keyboard together with them."
                : "You see the screen and cannot control it."}{" "}
              A session lasts at most{" "}
              {minutes(status.max_session_seconds)}, ends when the screen locks, and is not recorded.
            </Content>
            <LiveAlert
              message={
                status.available
                  ? null
                  : status.code === "busy" && status.active_session
                    ? `Another desktop session is open on this node, started by ${status.active_session.username}.`
                    : status.message || null
              }
              variant="warning"
              isInline
              style={{ marginBottom: "1rem" }}
            />
            <Flex>
              <FlexItem>
                <Button variant="primary" icon={<DesktopIcon />} onClick={() => setConfirmOpen(true)} isDisabled={!status.available}>
                  View screen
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
      ) : status && !blocked ? (
        <Card style={{ marginBottom: "1rem" }}>
          <CardTitle>Ask to view the screen of {nodeName}</CardTitle>
          <CardBody>
            <LiveAlert message={outcome} variant="warning" isInline style={{ marginBottom: "1rem" }} />
            {status.four_eyes && (
              <Content component="p">
                Another administrator has to approve your request before it goes any further. The user of the node is
                asked after that.
              </Content>
            )}
            <Content component="p">
              The user of the node is always asked first
              {status.consent === "approval_password" ? ", and confirms with their password" : ""}. Your request appears
              on their desktop with your name and reason. If nobody is logged in it waits, for example until the next
              morning, and you are told here when it was answered. When you then connect, the desktop asks the user
              which screen to share. You see the screen and cannot control it; nothing is recorded.
              {status.control ? " If looking is not enough, you can ask for control below; the user decides." : ""}
            </Content>
            <Form
              style={{ maxWidth: 640 }}
              onSubmit={(e) => {
                e.preventDefault();
                setReasonTouched(true);
                if (!reasonError) void ask();
              }}
            >
              <FormGroup label="Reason" isRequired fieldId="desktop-reason">
                <TextInput
                  id="desktop-reason"
                  value={reason}
                  maxLength={REASON_MAX}
                  onChange={(_e, v) => setReason(v)}
                  onBlur={() => setReasonTouched(true)}
                  placeholder="For example: ticket 4711, the printer dialog shows an error"
                  aria-invalid={reasonTouched && reasonError ? true : undefined}
                  aria-describedby="desktop-reason-help"
                  validated={reasonTouched && reasonError ? "error" : "default"}
                />
                <FormHelperText>
                  <HelperText id="desktop-reason-help">
                    <HelperTextItem variant={reasonTouched && reasonError ? "error" : "default"}>
                      {reasonTouched && reasonError
                        ? reasonError
                        : "Shown to the user of the node with your name, and written to the audit log."}
                    </HelperTextItem>
                  </HelperText>
                </FormHelperText>
              </FormGroup>
              {status.control && (
                <FormGroup fieldId="desktop-control" role="group" label="Control">
                  <Checkbox
                    id="desktop-control"
                    label="Also ask to control the mouse and the keyboard"
                    description="The user of the node is told, and decides in the dialog of their desktop. Ask for it only when looking is not enough."
                    isChecked={askControl}
                    onChange={(_e, v) => setAskControl(v)}
                  />
                </FormGroup>
              )}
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
      ) : status ? (
        <EmptyState
          titleText={UNAVAILABLE_TITLES[status.code ?? ""] ?? "Desktop assistance is not available"}
          headingLevel="h2"
          icon={DesktopIcon}
        >
          <EmptyStateBody>{status.message}</EmptyStateBody>
        </EmptyState>
      ) : null}

      <Card>
        <CardTitle>{allOperators ? "Recent sessions" : "Your recent sessions"}</CardTitle>
        <CardBody>
          {history.length === 0 ? (
            <Content component="p">No desktop session has been opened on this node.</Content>
          ) : (
            <Table aria-label="Desktop sessions" variant="compact">
              <Thead>
                <Tr>
                  <Th>Requested</Th>
                  <Th>Operator</Th>
                  <Th>Reason</Th>
                  <Th>Desktop</Th>
                  <Th>Access</Th>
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
                    <Td dataLabel="Desktop">{s.shell || "-"}</Td>
                    <Td dataLabel="Access">{s.control ? "Control" : "View"}</Td>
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
        purpose={STEP_UP_PURPOSE_REMOTE_DESKTOP}
        title={`${wantsControl ? "View and control" : "View"} the screen of ${nodeName}`}
        confirmLabel="View screen"
        onConfirm={open}
        onCancel={() => setConfirmOpen(false)}
      >
        <Content component="p">Confirm who you are to view the screen. Reason: {request?.reason}</Content>
      </StepUpModal>
    </div>
  );
};
