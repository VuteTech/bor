// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The audit log page of the shared platform, with what Bor records beyond
// it: the events of nodes and policies, and the tamper events that agents
// report, which name a node instead of a user and carry what was found.

import React from "react";
import {
  AuditLogsPage as PlatformAuditLogsPage,
  AuditSectionLabel,
} from "@vutetech/bor-platform-ui";
import type { AuditEventKind, AuditLabelColor } from "@vutetech/bor-platform-ui";

const ACTIONS = ["tamper_detected", "systemd.unit_action", "mac.action", "updates.action"];
// policy.updates_hold and the other policy actions are offered once the log holds them.
const RESOURCE_TYPES = [
  "policies", "nodes", "node-groups", "policy-bindings", "managed_file", "systemd_unit",
  "managed_selinux", "managed_apparmor", "managed_updates",
  // Permission resources, used by access_denied events.
  "policy", "node", "node_group", "binding",
];

const ACTION_COLORS: Record<string, AuditLabelColor> = {
  tamper_detected: "orange",
  "systemd.unit_action": "teal",
  "mac.action": "teal",
  "updates.action": "teal",
};

interface TamperProcess { pid: number; comm: string; user: string }
/**
 * A tamper event names either a managed file (`file`) or a managed resource
 * that is not a file (`resource`, e.g. "unit:bluetooth.service" for a systemd
 * unit changed by hand); `description` says what was found and restored, and
 * `processes` holds the file holders or the journal attribution.
 */
interface TamperDetailsData { file?: string; resource?: string; description?: string; node?: string; processes?: TamperProcess[] }

function parseTamperDetails(raw: string): TamperDetailsData | null {
  try {
    const d = JSON.parse(raw);
    if (d && typeof d === "object" && ("file" in d || "resource" in d || "processes" in d)) return d;
  } catch { /* not JSON */ }
  return null;
}

/**
 * "unit:bluetooth.service" -> "bluetooth.service"; SELinux and AppArmor
 * resources ("selinux:boolean:deny_ptrace", "apparmor:profile:usr.sbin.cupsd")
 * keep their kind so the reader sees which subsystem drifted.
 */
function tamperResourceName(d: TamperDetailsData): string {
  const r = d.resource ?? "";
  if (r.startsWith("unit:")) return r.slice("unit:".length);
  if (r.startsWith("selinux:") || r.startsWith("apparmor:")) return r.replace(/^(selinux|apparmor):/, (_m, k: string) => `${k === "selinux" ? "SELinux" : "AppArmor"} `).replace(/:/g, " ");
  if (r.startsWith("updates:")) return r.replace(/^updates:/, "Software updates ").replace(/:/g, " ");
  return r;
}

function tamperDetailsSummary(d: TamperDetailsData): string {
  const subject = d.resource && !d.file ? `${tamperResourceName(d)}: ` : "";
  if (!d.processes || d.processes.length === 0) {
    return subject + (d.resource && !d.file ? (d.description || "no actor identified") : "no process identified");
  }
  const parts = d.processes.map((p) => `${p.comm} (${p.user})`);
  if (parts.length <= 2) return subject + parts.join(", ");
  return `${subject}${parts[0]}, ${parts[1]} +${parts.length - 2} more`;
}

const tamperDetail = (d: TamperDetailsData): React.ReactNode => (
    <>
      {d.file && (
        <>
          <AuditSectionLabel>Tampered File</AuditSectionLabel>
          <code style={{
            display: "block", fontFamily: "monospace", fontSize: "0.8125rem",
            wordBreak: "break-all", background: "var(--pf-t--global--background--color--secondary--default)",
            padding: "6px 10px", borderRadius: 4,
          }}>
            {d.file}
          </code>
        </>
      )}
      {!d.file && d.resource && (
        <>
          <AuditSectionLabel>{d.resource.startsWith("unit:") ? "Tampered Unit" : "Tampered Resource"}</AuditSectionLabel>
          <code style={{
            display: "block", fontFamily: "monospace", fontSize: "0.8125rem",
            wordBreak: "break-all", background: "var(--pf-t--global--background--color--secondary--default)",
            padding: "6px 10px", borderRadius: 4,
          }}>
            {tamperResourceName(d)}
          </code>
        </>
      )}
      {d.description && (
        <p style={{ fontSize: "0.875rem", margin: "6px 0 0" }}>{d.description}</p>
      )}

      <AuditSectionLabel>{d.file ? "Processes at Detection Time" : "Attributed To"}</AuditSectionLabel>
      {!d.processes || d.processes.length === 0 ? (
        <p style={{ color: "var(--pf-t--global--text--color--subtle)", fontSize: "0.875rem", margin: 0 }}>
          {d.file
            ? "No process identified — the modifying process had already exited."
            : "No actor identified — the journal has no sudo or polkit record naming the unit (a root shell leaves none)."}
        </p>
      ) : (
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8125rem" }}>
          <thead>
            <tr>
              {["PID", "Process", "User"].map((h) => (
                <th key={h} style={{
                  textAlign: "left", padding: "4px 8px",
                  borderBottom: "1px solid var(--pf-t--global--border--color--default)",
                  color: "var(--pf-t--global--text--color--subtle)", fontWeight: 600, fontSize: "0.75rem",
                }}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {d.processes.map((p) => (
              <tr key={p.pid}>
                <td style={{ padding: "5px 8px", fontFamily: "monospace" }}>{p.pid}</td>
                <td style={{ padding: "5px 8px", fontFamily: "monospace" }}>{p.comm}</td>
                <td style={{ padding: "5px 8px" }}>{p.user}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
);

const TAMPER: AuditEventKind = {
  action: "tamper_detected",
  actor: (entry) => `node: ${entry.username}`,
  actorLabel: "Node",
  view: (entry) => {
    const d = parseTamperDetails(entry.details);
    return d ? { summary: tamperDetailsSummary(d), detail: tamperDetail(d) } : null;
  },
};

const KINDS = [TAMPER];

export const AuditLogsPage: React.FC = () => (
  <PlatformAuditLogsPage actions={ACTIONS} resourceTypes={RESOURCE_TYPES} actionColors={ACTION_COLORS} kinds={KINDS} />
);
