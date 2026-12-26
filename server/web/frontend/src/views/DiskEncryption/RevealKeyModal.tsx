// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * RevealKeyModal - reveals an escrowed LUKS recovery key. Requires a reason
 * (audited) and step-up re-authentication: a registered security key or
 * passkey, or the password plus a TOTP code when
 * the account has one enrolled, or for single sign-on accounts a fresh
 * login at the identity provider in a popup (plus the TOTP code when still
 * needed). The key is shown once, never cached in
 * client state beyond this modal, and auto-hidden after two minutes. It
 * is shown as text and as a QR code the server draws.
 *
 * When the server requires approval, the modal first files a request with
 * the reason, then waits for a second person, and offers the reveal only
 * once the request is approved. An approval is good for one reveal.
 */

import React, { useEffect, useRef, useState } from "react";
import { startAuthentication } from "@simplewebauthn/browser";
import {
  Button,
  ClipboardCopy,
  Content,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  TextInput,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import {
  beginStepUp,
  cancelRevealRequest,
  collectStepUp,
  fetchRevealRequests,
  getStepUpMethod,
  issueStepUp,
  issueStepUpWithKey,
  LuksVolume,
  requestReveal,
  revealRecoveryKey,
  RevealRecoveryKeyResponse,
  RevealRequest,
  STEP_UP_PURPOSE_REVEAL,
  StepUpMethod,
} from "../../apiClient/diskEncryptionApi";
import { reauthenticateInPopup } from "../../utils/stepUpPopup";

const AUTO_HIDE_MS = 2 * 60 * 1000;

interface Props {
  /** null keeps the modal closed. */
  volume: LuksVolume | null;
  /** Reveal a previous key instead of the active one. */
  escrowId?: string;
  onClose: () => void;
}

export const RevealKeyModal: React.FC<Props> = ({ volume, escrowId, onClose }) => {
  const [reason, setReason] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<RevealRecoveryKeyResponse | null>(null);
  const [hidden, setHidden] = useState(false);
  const [method, setMethod] = useState<StepUpMethod | null>(null);
  // Identity provider re-authentication done; collecting may need TOTP.
  const [reauthDone, setReauthDone] = useState(false);
  const [totpNeeded, setTotpNeeded] = useState(false);
  // The identity provider reported no second factor and Bor knows none:
  // signing in again would end the same way.
  const [mfaRefused, setMfaRefused] = useState(false);
  const hideTimer = useRef<number | null>(null);
  const isRedirect = method?.method === "redirect";
  // The account has a security key; the password form stays as a fallback.
  const keyAvailable = !isRedirect && method?.webauthn === true;
  const [usePassword, setUsePassword] = useState(false);
  // With a second factor required, the password alone is not enough: the
  // user needs an authenticator app with it, or a security key instead.
  const passwordUsable = isRedirect || method?.totp !== false || method?.mfa_required !== true;
  const useKey = keyAvailable && (!usePassword || !passwordUsable);
  const mfaMissing = mfaRefused || (method !== null && !passwordUsable && !keyAvailable);
  const askTotp = method?.totp !== false;
  // Approval by a second person: null until the server answered.
  const [approvalRequired, setApprovalRequired] = useState<boolean | null>(null);
  const [request, setRequest] = useState<RevealRequest | null>(null);
  // The reveal form shows only without approval or with an approved request.
  const needsRequest = approvalRequired === true && request?.status !== "approved";

  useEffect(() => {
    if (!volume) return;
    setReason("");
    setPassword("");
    setTotpCode("");
    setBusy(false);
    setError(null);
    setRevealed(null);
    setHidden(false);
    setMethod(null);
    setReauthDone(false);
    setTotpNeeded(false);
    setMfaRefused(false);
    setUsePassword(false);
    setApprovalRequired(null);
    setRequest(null);
    loadRequest(volume.id);
    getStepUpMethod(STEP_UP_PURPOSE_REVEAL)
      .then(setMethod)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Re-authentication is not available"));
    return () => {
      if (hideTimer.current !== null) window.clearTimeout(hideTimer.current);
    };
  }, [volume, escrowId]);

  const loadRequest = (volumeId: string) => {
    fetchRevealRequests({ open: true, mine: true, volumeId })
      .then((res) => {
        const own = res.items.find((r) => (r.escrow_id ?? "") === (escrowId ?? "")) ?? null;
        setApprovalRequired(res.approval_required);
        setRequest(own);
        if (own) setReason(own.reason);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Reveal requests are not available"));
  };

  const doRequest = async () => {
    if (!volume) return;
    setBusy(true);
    setError(null);
    try {
      setRequest(await requestReveal(volume.id, reason.trim(), escrowId));
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "The request failed");
    } finally {
      setBusy(false);
    }
  };

  const doWithdraw = async () => {
    if (!request) return;
    setBusy(true);
    setError(null);
    try {
      await cancelRevealRequest(request.id);
      setRequest(null);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "The request could not be withdrawn");
    } finally {
      setBusy(false);
    }
  };

  const doReveal = async () => {
    if (!volume) return;
    setBusy(true);
    setError(null);
    try {
      let stepUp: { token: string };
      if (isRedirect && method?.url) {
        // window.open must run before any await to count as a user action.
        if (!reauthDone) {
          await reauthenticateInPopup(method.url);
          setReauthDone(true);
        }
        try {
          stepUp = await collectStepUp(totpCode || undefined);
          // A re-authentication is collected once; a retry needs a new one.
          setReauthDone(false);
          setTotpNeeded(false);
        } catch (e: unknown) {
          if (e instanceof Error && e.message === "totp_required") {
            setTotpNeeded(true);
            setError("Enter your authenticator code to finish.");
            return;
          }
          if (e instanceof Error && e.message === "mfa_required") {
            setMfaRefused(true);
            return;
          }
          setReauthDone(false);
          throw e;
        }
      } else if (useKey) {
        const { publicKey } = await beginStepUp(STEP_UP_PURPOSE_REVEAL);
        let assertion: unknown;
        try {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          assertion = await startAuthentication({ optionsJSON: publicKey as any });
        } catch {
          throw new Error("The security key prompt was cancelled or timed out. Try again, or use your password.");
        }
        stepUp = await issueStepUpWithKey(STEP_UP_PURPOSE_REVEAL, assertion);
      } else {
        stepUp = await issueStepUp(STEP_UP_PURPOSE_REVEAL, password, totpCode || undefined);
      }
      const res = await revealRecoveryKey(volume.id, reason.trim(), stepUp.token, escrowId);
      setPassword("");
      setTotpCode("");
      setRevealed(res);
      hideTimer.current = window.setTimeout(() => setHidden(true), AUTO_HIDE_MS);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Reveal failed");
    } finally {
      setBusy(false);
    }
  };

  const close = () => {
    // Clear the key from state before unmounting.
    setRevealed(null);
    setHidden(false);
    onClose();
  };

  const canSubmit =
    reason.trim() !== "" &&
    !busy &&
    approvalRequired !== null &&
    !mfaMissing &&
    (isRedirect ? !totpNeeded || totpCode !== "" : method !== null && (useKey || password !== ""));

  return (
    <Modal
      variant={ModalVariant.medium}
      isOpen={volume !== null}
      onClose={close}
      aria-label="Reveal recovery key"
    >
      <ModalHeader
        title="Reveal recovery key"
        description={
          volume
            ? `${volume.node_name} · ${volume.mapping_name || volume.luks_uuid}`
            : undefined
        }
      />
      <ModalBody>
        {!revealed && needsRequest ? (
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              if (!request && reason.trim() !== "" && !busy) void doRequest();
            }}
          >
            <LiveAlert
              id="reveal-approval-explainer"
              variant="info"
              isInline
              message={
                request
                  ? `Waiting for a second person to approve. Requested ${new Date(request.created_at).toLocaleString()}; the request lapses ${new Date(request.expires_at).toLocaleString()}.`
                  : "Revealing a recovery key needs the approval of a second person. The request and the decision are audited."
              }
            />
            <FormGroup label="Reason or ticket number" isRequired fieldId="reveal-request-reason">
              <TextInput
                id="reveal-request-reason"
                value={reason}
                onChange={(_e, v) => setReason(v)}
                isRequired
                readOnlyVariant={request ? "default" : undefined}
                aria-label="Reason for revealing the recovery key"
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "reveal-error" : undefined}
              />
            </FormGroup>
            <LiveAlert id="reveal-error" variant="danger" isInline message={error} />
          </Form>
        ) : !revealed ? (
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              if (canSubmit) void doReveal();
            }}
          >
            <LiveAlert
              id="reveal-explainer"
              variant="info"
              isInline
              message={
                "Revealing is audited with your name and reason" +
                (escrowId ? "." : ", and the key is replaced automatically after the device next connects (when the policy keeps the default).") +
                (request?.status === "approved"
                  ? ` Approved by ${request.approver_name || "a second person"}; the approval is good for one reveal until ${new Date(request.expires_at).toLocaleString()}.`
                  : "")
              }
            />
            <FormGroup label="Reason or ticket number" isRequired fieldId="reveal-reason">
              <TextInput
                id="reveal-reason"
                value={reason}
                onChange={(_e, v) => setReason(v)}
                isRequired
                readOnlyVariant={request ? "default" : undefined}
                aria-label="Reason for revealing the recovery key"
              />
            </FormGroup>
            {mfaMissing ? (
              <LiveAlert
                variant="warning"
                isInline
                message="This action needs a second factor, and your account has none. Open Account security in the user menu, set up an authenticator app or a security key, then try again."
              />
            ) : isRedirect ? (
              <Content component="p">
                {totpNeeded
                  ? "Signed in again. Enter your authenticator code to reveal the key."
                  : "You will sign in again with your identity provider in a pop-up window."}
              </Content>
            ) : useKey ? (
              <Content component="p">
                Your browser will ask for your security key or passkey to confirm it is you.
              </Content>
            ) : (
              <FormGroup label="Your password" isRequired fieldId="reveal-password">
                <TextInput
                  id="reveal-password"
                  type="password"
                  value={password}
                  onChange={(_e, v) => setPassword(v)}
                  isRequired
                  autoComplete="current-password"
                  aria-label="Password for re-authentication"
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "reveal-error" : undefined}
                />
              </FormGroup>
            )}
            {!mfaMissing && (isRedirect ? totpNeeded : !useKey && askTotp) && (
              <FormGroup
                label={
                  <>
                    <abbr title="Time-based One-Time Password">TOTP</abbr> code
                  </>
                }
                fieldId="reveal-totp"
              >
                <TextInput
                  id="reveal-totp"
                  value={totpCode}
                  onChange={(_e, v) => setTotpCode(v)}
                  autoComplete="one-time-code"
                  aria-label="TOTP code"
                />
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem>
                      Required when your account has multi-factor authentication enrolled (the
                      server may require enrollment before any reveal).
                    </HelperTextItem>
                  </HelperText>
                </FormHelperText>
              </FormGroup>
            )}
            {keyAvailable && passwordUsable && (
              <div>
                <Button
                  variant="link"
                  isInline
                  isDisabled={busy}
                  onClick={() => {
                    setError(null);
                    setUsePassword(!usePassword);
                  }}
                >
                  {usePassword ? "Use a security key instead" : "Use your password instead"}
                </Button>
              </div>
            )}
            <LiveAlert id="reveal-error" variant="danger" isInline message={error} />
          </Form>
        ) : (
          <div aria-live="polite">
            {!hidden ? (
              <>
                <p style={{ marginBottom: 8 }}>
                  Recovery key displayed - type it at the boot prompt. Escrow{" "}
                  <code>{revealed.escrow_id.slice(0, 8)}</code>
                  {revealed.keyslot !== null && <>, keyslot {revealed.keyslot}</>}.
                </p>
                <ClipboardCopy
                  isReadOnly
                  hoverTip="Copy"
                  clickTip="Copied"
                  variant="expansion"
                  isExpanded
                  style={{ fontFamily: "monospace" }}
                >
                  {revealed.recovery_key}
                </ClipboardCopy>
                {revealed.qr_image && (
                  <figure style={{ margin: "12px 0 0", textAlign: "center" }}>
                    <img
                      src={revealed.qr_image}
                      alt="Recovery key as a QR code"
                      width={200}
                      height={200}
                    />
                    <figcaption>
                      <Content component="small">
                        Scan to hand the key over without reading it aloud. The code holds the key
                        itself: treat a photo of it like the key.
                      </Content>
                    </figcaption>
                  </figure>
                )}
                {revealed.rotation_pending && (
                  <LiveAlert
                    id="reveal-rotation-note"
                    variant="info"
                    isInline
                    message="This key will be replaced automatically after the device next connects."
                    style={{ marginTop: 12 }}
                  />
                )}
              </>
            ) : (
              <LiveAlert
                id="reveal-hidden"
                variant="info"
                isInline
                message={
                  approvalRequired
                    ? "The key was hidden after two minutes. An approval is good for one reveal: ask for a new one if you still need the key."
                    : "The key was hidden after two minutes. Reveal it again if you still need it (each reveal is audited)."
                }
              />
            )}
          </div>
        )}
      </ModalBody>
      <ModalFooter>
        {!revealed && needsRequest ? (
          <>
            {request ? (
              <>
                <Button variant="secondary" onClick={() => volume && loadRequest(volume.id)} isDisabled={busy}>
                  Check again
                </Button>
                <Button variant="link" isDanger onClick={() => void doWithdraw()} isDisabled={busy}>
                  Withdraw request
                </Button>
              </>
            ) : (
              <Button
                variant="primary"
                onClick={() => void doRequest()}
                isDisabled={reason.trim() === "" || busy}
                isLoading={busy}
              >
                Request approval
              </Button>
            )}
            <Button variant="link" onClick={close} isDisabled={busy}>
              Close
            </Button>
          </>
        ) : !revealed ? (
          <>
            <Button variant="danger" onClick={() => void doReveal()} isDisabled={!canSubmit} isLoading={busy}>
              {isRedirect && !reauthDone
                ? "Re-authenticate and reveal"
                : useKey
                  ? "Confirm with security key and reveal"
                  : "Reveal key"}
            </Button>
            <Button variant="link" onClick={close} isDisabled={busy}>
              Cancel
            </Button>
          </>
        ) : (
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        )}
      </ModalFooter>
    </Modal>
  );
};
