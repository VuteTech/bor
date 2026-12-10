// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Settings -> Remote access, second block: the server-wide switch and
// limits of desktop assistance. How long a request waits, how long an
// approval can be used and the second-administrator approval are those
// of the remote shell above.

import React, { useCallback, useEffect, useState } from "react";
import {
  ActionGroup,
  Button,
  Content,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  NumberInput,
  Spinner,
  Switch,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import { useToast } from "../../components/ToastHost";
import { fetchRemoteDesktopSettings, RemoteDesktopSettings, updateRemoteDesktopSettings } from "../../apiClient/remoteDesktopApi";

const MAX_SESSION_MINUTES = 480;

const clamp = (v: number, low: number, high: number): number => Math.min(high, Math.max(low, v || low));

export const DesktopAssistanceSettings: React.FC = () => {
  const { addToast } = useToast();
  const [settings, setSettings] = useState<RemoteDesktopSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchRemoteDesktopSettings()
      .then(setSettings)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Failed to load the settings"));
  }, []);

  const save = useCallback(async () => {
    if (!settings) return;
    setSaving(true);
    setError(null);
    try {
      setSettings(await updateRemoteDesktopSettings(settings));
      addToast({ variant: "success", title: "Desktop assistance settings saved" });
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
  const setMax = (m: number) => setSettings({ ...settings, max_session_seconds: clamp(m, 1, MAX_SESSION_MINUTES) * 60 });
  const setFps = (v: number) => setSettings({ ...settings, max_fps: clamp(v, 1, 30) });
  const setQuality = (v: number) => setSettings({ ...settings, quality: clamp(v, 30, 90) });

  return (
    <>
      <LiveAlert message={error} variant="danger" isInline style={{ marginBottom: 16 }} />
      <LiveAlert
        message={
          locked
            ? "Desktop assistance is disabled in the server configuration (remote_desktop.enabled). It cannot be switched on here."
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
        <FormGroup label="Desktop assistance" fieldId="rd-enabled">
          <Switch
            id="rd-enabled"
            label="Operators with the remote_desktop:view permission can ask to see the screen of a node"
            isChecked={settings.enabled}
            isDisabled={locked}
            onChange={(_e, v) => setSettings({ ...settings, enabled: v })}
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                The user of the node is always asked: first by Bor, with the operator&apos;s name and reason, then by
                their desktop, which lets them choose the screen. The operator sees the screen and, unless control is
                asked for and given, cannot control it. Nothing is recorded. It works on GNOME and KDE Plasma in a Wayland session. Switching it off ends the
                sessions that are open.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="Control" fieldId="rd-control">
          <Switch
            id="rd-control"
            label="Operators with the remote_desktop:control permission can ask for the mouse and the keyboard"
            isChecked={settings.allow_control}
            isDisabled={locked}
            onChange={(_e, v) => setSettings({ ...settings, allow_control: v })}
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                The request tells the user of the node that control is asked for, and their desktop lets them allow
                viewing only. Switching it off ends the sessions that have control. A node can refuse control in its
                agent configuration.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="Longest session (minutes)" fieldId="rd-max">
          <NumberInput
            id="rd-max"
            value={maxMinutes}
            min={1}
            max={MAX_SESSION_MINUTES}
            isDisabled={locked}
            onMinus={() => setMax(maxMinutes - 1)}
            onPlus={() => setMax(maxMinutes + 1)}
            onChange={(e) => setMax(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Longest desktop session in minutes"
            minusBtnAriaLabel="Shorter desktop sessions"
            plusBtnAriaLabel="Longer desktop sessions"
          />
        </FormGroup>

        <FormGroup label="Picture updates per second, at most" fieldId="rd-fps">
          <NumberInput
            id="rd-fps"
            value={settings.max_fps}
            min={1}
            max={30}
            isDisabled={locked}
            onMinus={() => setFps(settings.max_fps - 1)}
            onPlus={() => setFps(settings.max_fps + 1)}
            onChange={(e) => setFps(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Picture updates per second"
            minusBtnAriaLabel="Fewer picture updates"
            plusBtnAriaLabel="More picture updates"
          />
        </FormGroup>

        <FormGroup label="Picture quality (30 to 90)" fieldId="rd-quality">
          <NumberInput
            id="rd-quality"
            value={settings.quality}
            min={30}
            max={90}
            isDisabled={locked}
            onMinus={() => setQuality(settings.quality - 5)}
            onPlus={() => setQuality(settings.quality + 5)}
            onChange={(e) => setQuality(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Picture quality"
            minusBtnAriaLabel="Lower picture quality"
            plusBtnAriaLabel="Higher picture quality"
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                Used while the picture changes; what stands still is sent again sharper. Lower values and fewer updates
                need less bandwidth.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <Content component="small">
          How long a request waits, how long an approval can be used and the approval by a second administrator are set
          for the remote shell above and apply here too.
        </Content>

        <ActionGroup>
          <Button type="submit" variant="primary" isDisabled={locked || saving} isLoading={saving}>
            Save desktop assistance
          </Button>
        </ActionGroup>
      </Form>
    </>
  );
};
