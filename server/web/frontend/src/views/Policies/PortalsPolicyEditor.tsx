// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * PortalsPolicyEditor - a `Portals` (Desktop portals) policy: what
 * sandboxed applications may ask for through xdg-desktop-portal, which
 * accesses and portals are switched off for everybody, and which static
 * sandbox permissions are taken away. Content is protojson (camelCase,
 * enum names); see portalsModel.ts.
 */

import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Checkbox,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  Switch,
  Tab,
  TabTitleText,
  Tabs,
  TextInput,
} from "@patternfly/react-core";

import { LiveAlert } from "../../components/LiveAlert";
import { ListEditor } from "./ListEditor";
import {
  OVERRIDE_DEVICES,
  OVERRIDE_SHARED,
  OVERRIDE_SOCKETS,
  PORTAL_DECISIONS,
  PORTAL_INTERFACES,
  PORTAL_LOCKDOWN_SWITCHES,
  PORTAL_PERMISSIONS,
  PortalDecisionName,
  PortalOverride,
  PortalPermissionName,
  PortalRule,
  PortalsContent,
  joinList,
  newPortalOverride,
  newPortalRule,
  overrideProblem,
  parsePortalsContent,
  ruleProblem,
  serializePortalsContent,
  splitList,
  validatePortalsContent,
} from "./portalsModel";

export interface PortalsPolicyEditorProps {
  contentRaw: string;
  onChange: (newRaw: string) => void;
  isDisabled?: boolean;
  onValidityChange?: (ok: boolean) => void;
}

const mono: React.CSSProperties = { fontFamily: "monospace", fontSize: "0.85rem" };
const card: React.CSSProperties = {
  flex: 1,
  border: "1px solid var(--pf-t--global--border--color--default)",
  borderRadius: "var(--pf-t--global--border--radius--small)",
  padding: "0.75rem",
};
const grid: React.CSSProperties = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(16rem, 1fr))", gap: "0.75rem" };
const tabBody: React.CSSProperties = { padding: "1rem 0" };

/** How strongly a section is enforced, stated where the choice is made. */
const Strength: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <p className="bor-text-secondary" style={{ marginBottom: "1rem", maxWidth: "60rem" }}>{children}</p>
);

/**
 * A text field holding a list. The text is kept as typed and split on
 * every change, so separators can be typed freely.
 */
const ListField: React.FC<{
  id: string;
  label: string;
  values: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
  helper?: string;
  isDisabled?: boolean;
}> = ({ id, label, values, onChange, placeholder, helper, isDisabled }) => {
  const [text, setText] = useState(() => joinList(values));
  const last = useRef(values);
  useEffect(() => {
    if (last.current !== values && joinList(values) !== joinList(splitList(text))) setText(joinList(values));
    last.current = values;
  }, [values, text]);
  return (
    <FormGroup label={label} fieldId={id}>
      <TextInput
        id={id}
        value={text}
        onChange={(_ev, v) => { setText(v); onChange(splitList(v)); }}
        placeholder={placeholder}
        isDisabled={isDisabled}
        style={mono}
      />
      {helper && <FormHelperText><HelperText><HelperTextItem>{helper}</HelperTextItem></HelperText></FormHelperText>}
    </FormGroup>
  );
};

export const PortalsPolicyEditor: React.FC<PortalsPolicyEditorProps> = ({ contentRaw, onChange, isDisabled, onValidityChange }) => {
  const idp = useId();
  const [model, setModel] = useState<PortalsContent>(() => parsePortalsContent(contentRaw));
  const lastRaw = useRef(contentRaw);
  const [tab, setTab] = useState<string | number>("rules");

  useEffect(() => {
    if (contentRaw !== lastRaw.current) {
      lastRaw.current = contentRaw;
      setModel(parsePortalsContent(contentRaw));
    }
  }, [contentRaw]);

  const update = useCallback((fn: (m: PortalsContent) => PortalsContent) => {
    setModel((prev) => {
      const next = fn(prev);
      const raw = serializePortalsContent(next);
      lastRaw.current = raw;
      onChange(raw);
      return next;
    });
  }, [onChange]);

  const problem = useMemo(() => validatePortalsContent(model), [model]);
  useEffect(() => { onValidityChange?.(problem === null); }, [problem, onValidityChange]);

  const setRule = (i: number, patch: Partial<PortalRule>) =>
    update((m) => ({ ...m, rules: m.rules.map((r, j) => (j === i ? { ...r, ...patch } : r)) }));
  const setOverride = (i: number, patch: Partial<PortalOverride>) =>
    update((m) => ({ ...m, overrides: m.overrides.map((o, j) => (j === i ? { ...o, ...patch } : o)) }));
  const togglePortal = (name: string, on: boolean) =>
    update((m) => ({ ...m, disabledPortals: on ? [...m.disabledPortals.filter((p) => p !== name), name].sort() : m.disabledPortals.filter((p) => p !== name) }));

  const preGrants = model.rules.some((r) => r.decision === "PORTAL_DECISION_ALLOW");
  const portalWarnings = PORTAL_INTERFACES.filter((p) => p.warning && model.disabledPortals.includes(p.value));

  return (
    <div>
      <LiveAlert id={`${idp}-problem`} variant="warning" isInline message={problem} style={{ marginBottom: "0.75rem" }} />

      <Tabs activeKey={tab} onSelect={(_ev, k) => setTab(k)} aria-label="Desktop portals policy sections">
        <Tab eventKey="rules" title={<TabTitleText>Application permissions</TabTitleText>}>
          <div style={tabBody}>
            <Strength>
              Decide what sandboxed applications (Flatpak) get when they ask the desktop for an access. The decision is written
              into the permission store of every user at login. The desktop&apos;s own settings do not show that an entry is
              managed: a user can change it, and the agent puts it back within seconds and reports the change.
            </Strength>
            <LiveAlert
              id={`${idp}-pregrant`}
              variant="info"
              isInline
              message={preGrants ? "Rules that allow without asking remove the consent dialog: the user is no longer asked before the application gets the access." : null}
              style={{ marginBottom: "0.75rem" }}
            />
            <ListEditor
              items={model.rules}
              isDisabled={isDisabled}
              addLabel="Add an application rule"
              emptyText="No application rules. Users decide in the desktop's consent dialogs."
              removeAriaLabel={(i) => `Remove application rule ${i + 1}`}
              onAdd={() => update((m) => ({ ...m, rules: [...m.rules, newPortalRule()] }))}
              onRemove={(i) => update((m) => ({ ...m, rules: m.rules.filter((_r, j) => j !== i) }))}
              renderItem={(r, i) => {
                const rid = `${idp}-rule-${i}`;
                const p = ruleProblem(r);
                const perm = PORTAL_PERMISSIONS.find((x) => x.value === r.permission);
                return (
                  <div style={card}>
                    <div style={grid}>
                      <FormGroup label="Permission" fieldId={`${rid}-perm`}>
                        <FormSelect id={`${rid}-perm`} value={r.permission} isDisabled={isDisabled} onChange={(_ev, v) => setRule(i, { permission: v as PortalPermissionName })}>
                          {PORTAL_PERMISSIONS.map((o) => <FormSelectOption key={o.value} value={o.value} label={o.label} />)}
                        </FormSelect>
                        <FormHelperText><HelperText><HelperTextItem>{perm?.help}</HelperTextItem></HelperText></FormHelperText>
                      </FormGroup>
                      <FormGroup label="Decision" fieldId={`${rid}-decision`}>
                        <FormSelect id={`${rid}-decision`} value={r.decision} isDisabled={isDisabled} onChange={(_ev, v) => setRule(i, { decision: v as PortalDecisionName })}>
                          {PORTAL_DECISIONS.filter((d) => d.value !== "PORTAL_DECISION_ASK" || perm?.ask || r.decision === d.value).map((o) => (
                            <FormSelectOption key={o.value} value={o.value} label={o.label} />
                          ))}
                        </FormSelect>
                      </FormGroup>
                      <ListField
                        id={`${rid}-apps`}
                        label="Applications"
                        values={r.appIds}
                        onChange={(v) => setRule(i, { appIds: v })}
                        placeholder="all applications"
                        helper="Application IDs separated by commas, for example org.mozilla.firefox. Empty means every sandboxed application, including ones installed later."
                        isDisabled={isDisabled}
                      />
                    </div>
                    <Checkbox
                      id={`${rid}-host`}
                      label="Also applications outside a sandbox"
                      description="Applications without an application ID share one entry, and several portals do not check it. Treat this as a convenience, not as a control."
                      isChecked={r.includeHostApps}
                      isDisabled={isDisabled}
                      onChange={(_ev, c) => setRule(i, { includeHostApps: c })}
                      style={{ marginTop: "0.5rem" }}
                    />
                    <LiveAlert id={`${rid}-error`} message={p} variant="danger" isInline isPlain />
                  </div>
                );
              }}
            />
          </div>
        </Tab>

        <Tab eventKey="global" title={<TabTitleText>All applications</TabTitleText>}>
          <div style={tabBody}>
            <h3 className="pf-v6-c-title pf-m-md" style={{ marginBottom: "0.5rem" }}>Lockdown</h3>
            <Strength>
              Switch an access off for every application. The switches are written as locked <abbr title="GNU Network Object Model Environment">GNOME</abbr> settings:
              users cannot change them and GNOME Settings shows them as unavailable. On other desktops (KDE Plasma) the agent denies the camera and
              the location for every application in the permission store and switches the printing and open-with portals off; saving files cannot be
              disabled there. A lockdown switch goes before every application rule.
            </Strength>
            {PORTAL_LOCKDOWN_SWITCHES.map((s) => (
              <Switch
                key={s.key}
                id={`${idp}-lock-${s.key}`}
                label={s.label}
                isChecked={model.lockdown[s.key]}
                isDisabled={isDisabled}
                onChange={(_ev, c) => update((m) => ({ ...m, lockdown: { ...m.lockdown, [s.key]: c } }))}
                style={{ display: "flex", marginBottom: "0.5rem" }}
                aria-describedby={`${idp}-lock-${s.key}-help`}
              />
            ))}
            <ul className="bor-text-secondary" style={{ margin: "0.25rem 0 1.5rem" }}>
              {PORTAL_LOCKDOWN_SWITCHES.map((s) => <li key={s.key} id={`${idp}-lock-${s.key}-help`}>{s.label}: {s.help.toLowerCase()}.</li>)}
            </ul>

            <h3 className="pf-v6-c-title pf-m-md" style={{ marginBottom: "0.5rem" }}>Portals switched off</h3>
            <Strength>
              A portal that is switched off does not exist for any application: requests fail as on a desktop that does not offer the feature.
              This is how screen sharing or remote control is denied, because those have no per-application setting. Running portal services are restarted
              when the selection changes.
            </Strength>
            <div role="group" aria-label="Portals switched off" style={grid}>
              {PORTAL_INTERFACES.map((p) => (
                <Checkbox
                  key={p.value}
                  id={`${idp}-portal-${p.value}`}
                  label={p.label}
                  description={p.value}
                  isChecked={model.disabledPortals.includes(p.value)}
                  isDisabled={isDisabled}
                  onChange={(_ev, c) => togglePortal(p.value, c)}
                />
              ))}
            </div>
            <LiveAlert
              id={`${idp}-portal-warning`}
              variant="warning"
              isInline
              message={portalWarnings.length ? portalWarnings.map((p) => `${p.label}: ${p.warning}.`).join(" ") : null}
              style={{ marginTop: "0.75rem" }}
            />
          </div>
        </Tab>

        <Tab eventKey="overrides" title={<TabTitleText>Sandbox overrides</TabTitleText>}>
          <div style={tabBody}>
            <Strength>
              Take static permissions away from Flatpak applications, so that an application has to go through a portal instead of holding the access
              outright. An application with access to all devices never asks the camera portal; one with access to the home directory never asks for a file.
              The denials are written to the system-wide override files and restored when changed.
            </Strength>
            <ListEditor
              items={model.overrides}
              isDisabled={isDisabled}
              addLabel="Add a sandbox override"
              emptyText="No sandbox overrides. Applications keep the permissions their packages declare."
              removeAriaLabel={(i) => `Remove sandbox override ${i + 1}`}
              onAdd={() => update((m) => ({ ...m, overrides: [...m.overrides, newPortalOverride()] }))}
              onRemove={(i) => update((m) => ({ ...m, overrides: m.overrides.filter((_o, j) => j !== i) }))}
              renderItem={(o, i) => {
                const oid = `${idp}-ovr-${i}`;
                return (
                  <div style={card}>
                    <div style={grid}>
                      <ListField id={`${oid}-apps`} label="Applications" values={o.appIds} onChange={(v) => setOverride(i, { appIds: v })} placeholder="all applications" helper="Application IDs separated by commas. Empty means all applications." isDisabled={isDisabled} />
                      <ListField id={`${oid}-fs`} label="Filesystem access to remove" values={o.denyFilesystems} onChange={(v) => setOverride(i, { denyFilesystems: v })} placeholder="home, host" helper="home, host, host-os, host-etc, xdg-documents, xdg-download, an absolute path, ..." isDisabled={isDisabled} />
                      <ListField id={`${oid}-dev`} label="Devices to remove" values={o.denyDevices} onChange={(v) => setOverride(i, { denyDevices: v })} placeholder="all" helper={OVERRIDE_DEVICES.join(", ")} isDisabled={isDisabled} />
                      <ListField id={`${oid}-sock`} label="Sockets to remove" values={o.denySockets} onChange={(v) => setOverride(i, { denySockets: v })} placeholder="x11, pulseaudio" helper={OVERRIDE_SOCKETS.join(", ")} isDisabled={isDisabled} />
                      <ListField id={`${oid}-shared`} label="Sharing to stop" values={o.denyShared} onChange={(v) => setOverride(i, { denyShared: v })} placeholder="network" helper={OVERRIDE_SHARED.join(", ")} isDisabled={isDisabled} />
                      <ListField id={`${oid}-talk`} label="Session bus names to block" values={o.denyTalkNames} onChange={(v) => setOverride(i, { denyTalkNames: v })} placeholder="org.freedesktop.secrets" helper="Well-known names; end with .* for a whole subtree" isDisabled={isDisabled} />
                      <ListField id={`${oid}-systalk`} label="System bus names to block" values={o.denySystemTalkNames} onChange={(v) => setOverride(i, { denySystemTalkNames: v })} placeholder="org.freedesktop.UDisks2" isDisabled={isDisabled} />
                    </div>
                    <LiveAlert id={`${oid}-error`} message={overrideProblem(o)} variant="danger" isInline isPlain />
                  </div>
                );
              }}
            />
          </div>
        </Tab>

        <Tab eventKey="enforcement" title={<TabTitleText>Enforcement</TabTitleText>}>
          <div style={tabBody}>
            <FormGroup fieldId={`${idp}-pin`} style={{ marginBottom: "1rem" }}>
              <Switch
                id={`${idp}-pin`}
                label="Pin the portal configuration"
                isChecked={model.pinPortalConfig}
                isDisabled={isDisabled}
                onChange={(_ev, c) => update((m) => ({ ...m, pinPortalConfig: c }))}
                aria-describedby={`${idp}-pin-help`}
              />
              <FormHelperText><HelperText><HelperTextItem id={`${idp}-pin-help`}>
                Without pinning, a user can bring a switched-off portal back with a configuration file in the home directory. With pinning, the portal
                service reads its backends and configuration only from a directory the agent renders, and files in home directories have no effect.
              </HelperTextItem></HelperText></FormHelperText>
            </FormGroup>
            <FormGroup fieldId={`${idp}-user-ovr`} style={{ marginBottom: "1rem" }}>
              <Switch
                id={`${idp}-user-ovr`}
                label="Counter personal Flatpak overrides"
                isChecked={model.enforceUserOverrides}
                isDisabled={isDisabled}
                onChange={(_ev, c) => update((m) => ({ ...m, enforceUserOverrides: c }))}
                aria-describedby={`${idp}-user-ovr-help`}
              />
              <FormHelperText><HelperText><HelperTextItem id={`${idp}-user-ovr-help`}>
                A user&apos;s own override outranks a system-wide one and can give a removed permission back. Off: the agent reports it as not compliant.
                On: the agent writes the denial into the user&apos;s own overrides as well, which changes a file in the home directory and is not undone when the policy is removed.
              </HelperTextItem></HelperText></FormHelperText>
            </FormGroup>
            <FormGroup fieldId={`${idp}-notify`}>
              <Switch
                id={`${idp}-notify`}
                label="Tell users when a change of theirs is put back"
                isChecked={model.notifyUsersOnRestore}
                isDisabled={isDisabled}
                onChange={(_ev, c) => update((m) => ({ ...m, notifyUsersOnRestore: c }))}
                aria-describedby={`${idp}-notify-help`}
              />
              <FormHelperText><HelperText><HelperTextItem id={`${idp}-notify-help`}>
                The desktop does not mark managed permissions, so a toggle a user flips silently returns. With this on, the user gets a desktop notification, at most one per minute.
              </HelperTextItem></HelperText></FormHelperText>
            </FormGroup>
          </div>
        </Tab>
      </Tabs>
    </div>
  );
};
