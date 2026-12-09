// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * Display helpers shared by the nodes list, its summary panel and the node
 * page, so a node reads the same wherever it is shown.
 */

import React from "react";
import { Label, Tooltip } from "@patternfly/react-core";

import { Node, NodeStatus } from "../../apiClient/nodesApi";
import { macLsmLabel } from "../../apiClient/macApi";

const statusColor = (status: NodeStatus): "green" | "red" | "grey" => {
  switch (status) {
    case "online":  return "green";
    case "offline": return "red";
    default:        return "grey";
  }
};

const statusTooltip = (status: NodeStatus, reason?: string): string => {
  if (reason) return reason;
  switch (status) {
    case "online":  return "Agent stream connected";
    case "offline": return "Agent stream disconnected";
    case "unknown": return "Never connected or enrollment pending";
    default:        return "";
  }
};

/** The status as a labelled pill; the tooltip says why the node has it. */
export const NodeStatusLabel: React.FC<{ node: Pick<Node, "status" | "status_reason"> }> = ({ node }) => (
  <Tooltip content={statusTooltip(node.status, node.status_reason)}>
    <Label color={statusColor(node.status)}>{node.status}</Label>
  </Tooltip>
);

export const osDisplay = (node: Node): string =>
  [node.os_name, node.os_version].filter(Boolean).join(" ") || "";

/** "SELinux (enforcing)", "AppArmor (enabled)", "None" or "" when not reported. */
export const macDisplay = (node: Node): string => {
  const label = macLsmLabel((node.lsm ?? "") as "selinux" | "apparmor" | "none" | "");
  if (!label) return "";
  return node.lsm_mode ? `${label} (${node.lsm_mode})` : label;
};

export const timeAgo = (dateStr?: string): string => {
  if (!dateStr) return "Never";
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "Just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
};

/** "9.12.2026, 10:00:00 (5m ago)", or "Never". */
export const lastSeenDisplay = (node: Node): string =>
  node.last_seen ? `${new Date(node.last_seen).toLocaleString()} (${timeAgo(node.last_seen)})` : "Never";
