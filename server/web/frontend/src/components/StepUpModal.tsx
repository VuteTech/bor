// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// A confirmation dialog for a privileged action that needs the user to
// prove who they are again: with their password (and authenticator code),
// a security key, or their identity provider. It obtains a single-use
// step-up token for the given purpose and hands it to onConfirm.

import React, { useEffect, useState } from "react";
import { startAuthentication } from "@simplewebauthn/browser";
import {
  Button,
  Content,
  Form,
  FormGroup,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  TextInput,
} from "@patternfly/react-core";

import { LiveAlert } from "./LiveAlert";
import {
  beginStepUp,
  collectStepUp,
  getStepUpMethod,
  issueStepUp,
  issueStepUpWithKey,
  StepUpMethod,
} from "../apiClient/diskEncryptionApi";
import { reauthenticateInPopup } from "../utils/stepUpPopup";

interface Props {
  isOpen: boolean;
  /** The server-side purpose the token is issued for. */
  purpose: string;
  title: string;
  confirmLabel: string;
  /** What is being confirmed. */
  children?: React.ReactNode;
  /** Runs the action with the token. A rejection is shown in the dialog. */
  onConfirm: (stepUpToken: string) => Promise<void>;
  onCancel: () => void;
}

export const StepUpModal: React.FC<Props> = ({ isOpen, purpose, title, confirmLabel, children, onConfirm, onCancel }) => {
  const [method, setMethod] = useState<StepUpMethod | null>(null);
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [usePassword, setUsePassword] = useState(false);
  const [reauthDone, setReauthDone] = useState(false);
  const [totpNeeded, setTotpNeeded] = useState(false);
  // The identity provider reported no second factor and Bor knows none:
  // signing in again would end the same way.
  const [mfaRefused, setMfaRefused] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isRedirect = method?.method === "redirect";
  const keyAvailable = !isRedirect && method?.webauthn === true;
  // With a second factor required, the password alone is not enough: the
  // user needs an authenticator app with it, or a security key instead.
  const passwordUsable = isRedirect || method?.totp !== false || method?.mfa_required !== true;
  const useKey = keyAvailable && (!usePassword || !passwordUsable);
  const mfaMissing = mfaRefused || (method !== null && !passwordUsable && !keyAvailable);
  const askTotp = method?.totp !== false;

  useEffect(() => {
    if (!isOpen) return;
    setMethod(null);
    setPassword("");
    setTotpCode("");
    setUsePassword(false);
    setReauthDone(false);
    setTotpNeeded(false);
    setMfaRefused(false);
    setBusy(false);
    setError(null);
    getStepUpMethod(purpose)
      .then(setMethod)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Re-authentication is not available"));
  }, [isOpen, purpose]);

  const submit = async () => {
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
        const { publicKey } = await beginStepUp(purpose);
        let assertion: unknown;
        try {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          assertion = await startAuthentication({ optionsJSON: publicKey as any });
        } catch {
          throw new Error("The security key prompt was cancelled or timed out. Try again, or use your password.");
        }
        stepUp = await issueStepUpWithKey(purpose, assertion);
      } else {
        stepUp = await issueStepUp(purpose, password, totpCode || undefined);
      }
      setPassword("");
      setTotpCode("");
      await onConfirm(stepUp.token);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "The action failed");
    } finally {
      setBusy(false);
    }
  };

  const canSubmit =
    !busy &&
    !mfaMissing &&
    (isRedirect ? !totpNeeded || totpCode !== "" : method !== null && (useKey || password !== ""));

  return (
    <Modal variant={ModalVariant.small} isOpen={isOpen} onClose={onCancel} aria-label={title}>
      <ModalHeader title={title} />
      <ModalBody>
        <Form
          onSubmit={(e) => {
            e.preventDefault();
            if (canSubmit) void submit();
          }}
        >
          {children}
          {mfaMissing ? (
            <LiveAlert
              variant="warning"
              isInline
              message="This action needs a second factor, and your account has none. Open Account security in the user menu, set up an authenticator app or a security key, then try again."
            />
          ) : isRedirect ? (
            <Content component="p">
              {totpNeeded
                ? "Signed in again. Enter your authenticator code to finish."
                : "You will sign in again with your identity provider in a pop-up window."}
            </Content>
          ) : useKey ? (
            <Content component="p">
              Your browser will ask for your security key or passkey to confirm it is you.
            </Content>
          ) : (
            <FormGroup label="Your password" isRequired fieldId="step-up-password">
              <TextInput
                id="step-up-password"
                type="password"
                value={password}
                onChange={(_e, v) => setPassword(v)}
                isRequired
                autoComplete="current-password"
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "step-up-error" : undefined}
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
              fieldId="step-up-totp"
            >
              <TextInput
                id="step-up-totp"
                value={totpCode}
                onChange={(_e, v) => setTotpCode(v)}
                autoComplete="one-time-code"
              />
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
          <LiveAlert id="step-up-error" variant="danger" isInline message={error} />
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button variant="primary" onClick={() => void submit()} isDisabled={!canSubmit} isLoading={busy}>
          {isRedirect && !reauthDone ? `Re-authenticate and ${confirmLabel.toLowerCase()}` : confirmLabel}
        </Button>
        <Button variant="link" onClick={onCancel} isDisabled={busy}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
};
