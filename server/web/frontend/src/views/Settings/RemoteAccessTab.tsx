// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Settings -> Remote access: the server-wide switch, mode and limits of
// the remote shell of the node page, and the node groups that use another
// mode.

import React, { useCallback, useEffect, useState } from "react";
import {
  ActionGroup,
  Button,
  Divider,
  Flex,
  FlexItem,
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
import { fetchNodeGroups, NodeGroup } from "../../apiClient/nodeGroupsApi";
import { DesktopAssistanceSettings } from "./DesktopAssistanceSettings";

const CONSENT_ORDER: RemoteShellConsent[] = ["approval", "approval_password", "notify", "silent"];
const MAX_SESSION_MINUTES = 480;
const MAX_REQUEST_HOURS = 168;
const MAX_GRANT_MINUTES = 1440;

export const RemoteAccessTab: React.FC = () => {
  const { addToast } = useToast();
  const [settings, setSettings] = useState<RemoteShellSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [groups, setGroups] = useState<NodeGroup[]>([]);
  const [groupToAdd, setGroupToAdd] = useState("");

  useEffect(() => {
    fetchRemoteShellSettings()
      .then((loaded) =>
        setSettings({
          ...loaded,
          group_consent: loaded.group_consent ?? [],
          recording_retention_days: loaded.recording_retention_days || 90,
        }),
      )
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Failed to load the settings"));
    // The list of groups only feeds the per-group modes; without it the
    // rest of the page still works.
    fetchNodeGroups()
      .then(setGroups)
      .catch(() => setGroups([]));
  }, []);

  const save = useCallback(async () => {
    if (!settings) return;
    setSaving(true);
    setError(null);
    try {
      const saved = await updateRemoteShellSettings(settings);
      setSettings({ ...saved, group_consent: saved.group_consent ?? [] });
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
  const setRetention = (d: number) =>
    setSettings({ ...settings, recording_retention_days: Math.min(3650, Math.max(1, d || 1)) });
  const requestHours = Math.max(1, Math.round(settings.request_lifetime_seconds / 3600));
  const grantMinutes = Math.round(settings.grant_window_seconds / 60);
  const setRequestHours = (h: number) =>
    setSettings({ ...settings, request_lifetime_seconds: Math.min(MAX_REQUEST_HOURS, Math.max(1, h || 1)) * 3600 });
  const setGrantMinutes = (m: number) =>
    setSettings({ ...settings, grant_window_seconds: Math.min(MAX_GRANT_MINUTES, Math.max(5, m || 5)) * 60 });
  const groupName = (id: string, fallback?: string) => groups.find((g) => g.id === id)?.name ?? fallback ?? id;
  const freeGroups = groups.filter((g) => !settings.group_consent.some((c) => c.node_group_id === g.id));
  const setGroupConsent = (id: string, consent: RemoteShellConsent) =>
    setSettings({
      ...settings,
      group_consent: settings.group_consent.map((c) => (c.node_group_id === id ? { ...c, consent } : c)),
    });
  const addGroup = () => {
    const id = groupToAdd || freeGroups[0]?.id;
    if (!id) return;
    setSettings({
      ...settings,
      group_consent: [...settings.group_consent, { node_group_id: id, consent: "notify" }],
    });
    setGroupToAdd("");
  };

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
              <HelperTextItem>
                {needsApproval
                  ? "The operator files a request; it waits until a user logged in to the node's desktop answers it. A node can demand a stricter mode in its agent configuration."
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

        <FormGroup label="An unanswered request waits for (hours)" fieldId="ra-request">
          <NumberInput
            id="ra-request"
            value={requestHours}
            min={1}
            max={MAX_REQUEST_HOURS}
            isDisabled={locked}
            onMinus={() => setRequestHours(requestHours - 1)}
            onPlus={() => setRequestHours(requestHours + 1)}
            onChange={(e) => setRequestHours(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Request lifetime in hours"
            minusBtnAriaLabel="Decrease the request lifetime"
            plusBtnAriaLabel="Increase the request lifetime"
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                In the modes that ask the user. A request made in the evening can be answered when the user logs in the
                next morning.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="An approval can be used for (minutes)" fieldId="ra-grant">
          <NumberInput
            id="ra-grant"
            value={grantMinutes}
            min={5}
            max={MAX_GRANT_MINUTES}
            isDisabled={locked}
            onMinus={() => setGrantMinutes(grantMinutes - 5)}
            onPlus={() => setGrantMinutes(grantMinutes + 5)}
            onChange={(e) => setGrantMinutes(Number((e.target as HTMLInputElement).value))}
            inputAriaLabel="Approval window in minutes"
            minusBtnAriaLabel="Decrease the approval window"
            plusBtnAriaLabel="Increase the approval window"
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                After the user allowed a request the operator may connect during this time, more than once. The user
                can withdraw the approval at any moment.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="Second administrator" fieldId="ra-four-eyes">
          <Switch
            id="ra-four-eyes"
            label="Another administrator has to approve every access request"
            isChecked={settings.four_eyes}
            isDisabled={locked}
            onChange={(_e, v) => setSettings({ ...settings, four_eyes: v })}
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                The operator files a request, and a holder of the remote_shell:approve permission other than the
                operator approves it under Remote Access. Where the mode asks the user of the node, the user is asked
                after that.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <FormGroup label="Session recording" fieldId="ra-recording">
          <Switch
            id="ra-recording"
            label="Keep what the terminal shows in every session"
            isChecked={settings.recording}
            isDisabled={locked || settings.recording_available === false}
            onChange={(_e, v) => setSettings({ ...settings, recording: v })}
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                {settings.recording_available === false
                  ? "Not available: recordings are encrypted with the escrow key-encryption key, which this server does not have."
                  : "Recordings are stored encrypted and can be played by holders of the remote_shell:audit permission; each playback is audit-logged. What the operator types is not kept. The notice on the node tells the user that the session is recorded."}
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        {settings.recording && (
          <FormGroup label="Keep recordings for (days)" fieldId="ra-retention">
            <NumberInput
              id="ra-retention"
              value={settings.recording_retention_days}
              min={1}
              max={3650}
              isDisabled={locked}
              onMinus={() => setRetention(settings.recording_retention_days - 1)}
              onPlus={() => setRetention(settings.recording_retention_days + 1)}
              onChange={(e) => setRetention(Number((e.target as HTMLInputElement).value))}
              inputAriaLabel="Days a recording is kept"
              minusBtnAriaLabel="Keep recordings for a shorter time"
              plusBtnAriaLabel="Keep recordings for a longer time"
            />
          </FormGroup>
        )}

        <FormGroup label="Node groups with another mode" fieldId="ra-group-add" role="group">
          {settings.group_consent.length === 0 && (
            <FormHelperText>
              <HelperText>
                <HelperTextItem>Every node uses the mode chosen above.</HelperTextItem>
              </HelperText>
            </FormHelperText>
          )}
          {settings.group_consent.map((c) => {
            const name = groupName(c.node_group_id, c.node_group_name);
            return (
              <Flex key={c.node_group_id} alignItems={{ default: "alignItemsCenter" }} style={{ marginBottom: 8 }}>
                <FlexItem style={{ minWidth: 160 }}>{name}</FlexItem>
                <FlexItem grow={{ default: "grow" }}>
                  <FormSelect
                    value={c.consent}
                    isDisabled={locked}
                    aria-label={`Mode for the node group ${name}`}
                    onChange={(_e, v) => setGroupConsent(c.node_group_id, v as RemoteShellConsent)}
                  >
                    {CONSENT_ORDER.map((mode) => (
                      <FormSelectOption key={mode} value={mode} label={CONSENT_LABELS[mode]} />
                    ))}
                  </FormSelect>
                </FlexItem>
                <FlexItem>
                  <Button
                    variant="link"
                    isDanger
                    isDisabled={locked}
                    aria-label={`Remove the mode of the node group ${name}`}
                    onClick={() =>
                      setSettings({
                        ...settings,
                        group_consent: settings.group_consent.filter((g) => g.node_group_id !== c.node_group_id),
                      })
                    }
                  >
                    Remove
                  </Button>
                </FlexItem>
              </Flex>
            );
          })}
          {freeGroups.length > 0 && (
            <Flex alignItems={{ default: "alignItemsCenter" }}>
              <FlexItem grow={{ default: "grow" }}>
                <FormSelect
                  id="ra-group-add"
                  value={groupToAdd || freeGroups[0].id}
                  isDisabled={locked}
                  aria-label="Node group to give a mode of its own"
                  onChange={(_e, v) => setGroupToAdd(v)}
                >
                  {freeGroups.map((g) => (
                    <FormSelectOption key={g.id} value={g.id} label={g.name} />
                  ))}
                </FormSelect>
              </FlexItem>
              <FlexItem>
                <Button variant="secondary" isDisabled={locked} onClick={addGroup}>
                  Add node group
                </Button>
              </FlexItem>
            </Flex>
          )}
          <FormHelperText>
            <HelperText>
              <HelperTextItem>
                For example nothing shown on kiosks, or a password on the workstations of one department. A node in
                several of these groups gets the most restrictive of their modes.
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>

        <ActionGroup>
          <Button type="submit" variant="primary" isDisabled={locked || saving} isLoading={saving}>
            Save
          </Button>
        </ActionGroup>
      </Form>
      <Divider style={{ margin: "2rem 0 1.5rem" }} />
      <DesktopAssistanceSettings />
    </>
  );
};
