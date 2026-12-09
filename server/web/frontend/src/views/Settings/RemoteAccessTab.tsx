// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Settings -> Remote access: the server-wide switch and limits of the
// remote shell of the node page.

import React, { useCallback, useEffect, useState } from "react";
import {
  ActionGroup,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  NumberInput,
  Spinner,
  Switch,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import { useToast } from "../../components/ToastHost";
import {
  CONSENT_LABELS,
  fetchRemoteShellSettings,
  RemoteShellConsent,
  RemoteShellSettings,
  updateRemoteShellSettings,
} from "../../apiClient/remoteShellApi";

const CONSENT_ORDER: RemoteShellConsent[] = ["approval", "approval_password", "notify", "silent"];
const MAX_SESSION_MINUTES = 480;

export const RemoteAccessTab: React.FC = () => {
  const { addToast } = useToast();
  const [settings, setSettings] = useState<RemoteShellSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchRemoteShellSettings()
      .then(setSettings)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Failed to load the settings"));
  }, []);

  const save = useCallback(async () => {
    if (!settings) return;
    setSaving(true);
    setError(null);
    try {
      setSettings(await updateRemoteShellSettings(settings));
      addToast({ variant: "success", title: "Remote access settings saved" });
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to save the settings");
    } finally {
      setSaving(false);
    }
  }, [settings, addToast]);

  if (!settings) {
    return error ? <LiveAlert message={error} variant="danger" isInline /> : <Spinner size="lg" aria-label="Loading" />;
  }

  const locked = settings.disabled_by_config === true;
  const maxMinutes = Math.round(settings.max_session_seconds / 60);
  const idleMinutes = Math.round(settings.idle_timeout_seconds / 60);
  const setMax = (m: number) => {
    const v = Math.min(MAX_SESSION_MINUTES, Math.max(1, m || 1));
    setSettings({
      ...settings,
      max_session_seconds: v * 60,
      idle_timeout_seconds: Math.min(settings.idle_timeout_seconds, v * 60),
    });
  };
  const setIdle = (m: number) =>
    setSettings({ ...settings, idle_timeout_seconds: Math.min(maxMinutes, Math.max(1, m || 1)) * 60 });
  const needsApproval = settings.consent === "approval" || settings.consent === "approval_password";

  return (
    <>
      <LiveAlert message={error} variant="danger" isInline style={{ marginBottom: 16 }} />
      <LiveAlert
        message={
          locked
            ? "The remote shell is disabled in the server configuration (remote_shell.enabled). It cannot be switched on here."
            : null
        }
        variant="info"
        isInline
        style={{ marginBottom: 16 }}
      />
      <Form
        style={{ maxWidth: 640 }}
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <FormGroup label="Remote shell" fieldId="ra-enabled">
          <Switch
            id="ra-enabled"
            label="Operators with the remote_shell:connect permission can open a root terminal on nodes"
            isChecked={settings.enabled}
            isDisabled={locked}
            onChange={(_e, v) => setSettings({ ...settings, enabled: v })}
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                Switching it off ends the sessions that are open. A node can also refuse sessions in its agent
                configuration.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="What the user of the node experiences" fieldId="ra-consent">
          <FormSelect
            id="ra-consent"
            value={settings.consent}
            isDisabled={locked}
            onChange={(_e, v) => setSettings({ ...settings, consent: v as RemoteShellConsent })}
            aria-describedby="ra-consent-help"
          >
            {CONSENT_ORDER.map((c) => (
              <FormSelectOption key={c} value={c} label={CONSENT_LABELS[c]} />
            ))}
          </FormSelect>
          <FormHelperText>
            <HelperText id="ra-consent-help">
              <HelperTextItem variant={needsApproval ? "warning" : "default"}>
                {needsApproval
                  ? "Asking the user is not available yet: with this choice no session can be opened. Choose a mode that starts at once to use the remote shell now."
                  : "A node can demand a stricter mode in its agent configuration; the stricter one applies."}
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="Longest session (minutes)" fieldId="ra-max">
          <NumberInput
            id="ra-max"
            value={maxMinutes}
            min={1}
            max={MAX_SESSION_MINUTES}
            isDisabled={locked}
            onMinus={() => setMax(maxMinutes - 1)}
            onPlus={() => setMax(maxMinutes + 1)}
            onChange={(e) => setMax(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Longest session in minutes"
            minusBtnAriaLabel="Decrease the longest session"
            plusBtnAriaLabel="Increase the longest session"
          />
        </FormGroup>

        <FormGroup label="End a session without input after (minutes)" fieldId="ra-idle">
          <NumberInput
            id="ra-idle"
            value={idleMinutes}
            min={1}
            max={maxMinutes}
            isDisabled={locked}
            onMinus={() => setIdle(idleMinutes - 1)}
            onPlus={() => setIdle(idleMinutes + 1)}
            onChange={(e) => setIdle(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Idle timeout in minutes"
            minusBtnAriaLabel="Decrease the idle timeout"
            plusBtnAriaLabel="Increase the idle timeout"
          />
        </FormGroup>

        <ActionGroup>
          <Button type="submit" variant="primary" isDisabled={locked || saving} isLoading={saving}>
            Save
          </Button>
        </ActionGroup>
      </Form>
    </>
  );
};
