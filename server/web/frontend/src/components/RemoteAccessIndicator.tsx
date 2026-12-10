// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The Remote access menu of the masthead: the operator's own requests
// for a terminal or for a view of the screen. A request can be answered hours after it was filed, so
// the answer is announced here, wherever the operator is in the console,
// and is waiting here after the next sign-in.

import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { Dropdown, DropdownGroup, DropdownItem, DropdownList, MenuToggle, MenuToggleElement } from "@patternfly/react-core";
import TerminalIcon from "@patternfly/react-icons/dist/esm/icons/terminal-icon";

import { useToast } from "./ToastHost";
import { fetchMyRemoteShellRequests, kindLabel, RemoteShellRequest, requestUsable } from "../apiClient/remoteShellApi";

const POLL_MS = 30000;

const until = (iso?: string): string =>
  iso ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";

/** One line about a request for the menu. */
export const requestSummary = (r: RemoteShellRequest): string => {
  if (requestUsable(r)) {
    return `Approved by ${r.approver || r.admin_approver || "the user"}, usable until ${until(r.grant_until)}`;
  }
  switch (r.state) {
    case "pending":
      if (r.admin_state === "pending") return "Waiting for another administrator";
      return r.waiting === "shown" ? `Shown to ${r.waiting_user || "a user"}, no answer yet` : "Waiting for a user of the node";
    case "denied":
      return r.admin_state === "denied" ? `Denied by administrator ${r.admin_approver}` : `Denied by ${r.approver || "a user of the node"}`;
    case "withdrawn":
      return `Approval withdrawn by ${r.approver || "the user"}`;
    case "expired":
    case "approved":
      return r.approver ? "The approval ran out" : "Expired without an answer";
    default:
      return "Cancelled";
  }
};

/** What to announce when a request changed from one state to another. */
export const requestAnnouncement = (
  before: string,
  r: RemoteShellRequest,
): { variant: "success" | "warning" | "info"; title: string } | null => {
  if (before === r.state) return null;
  const who = r.approver || "A user";
  switch (r.state) {
    case "approved":
      return { variant: "success", title: `${who} approved remote access to ${r.node_name}` };
    case "denied":
      return { variant: "warning", title: `${who} denied remote access to ${r.node_name}` };
    case "withdrawn":
      return { variant: "warning", title: `${who} withdrew the approval for ${r.node_name}` };
    case "expired":
      return before === "pending"
        ? { variant: "info", title: `Your remote access request for ${r.node_name} expired without an answer` }
        : null;
    default:
      return null;
  }
};

export const RemoteAccessIndicator: React.FC = () => {
  const navigate = useNavigate();
  const { addToast } = useToast();
  const [requests, setRequests] = useState<RemoteShellRequest[]>([]);
  const [isOpen, setIsOpen] = useState(false);
  // The states seen at the last look; null until the first one, which
  // announces nothing: what happened while signed out is in the menu.
  const seen = useRef<Map<string, string> | null>(null);

  const load = useCallback(async () => {
    let list: RemoteShellRequest[];
    try {
      list = (await fetchMyRemoteShellRequests()).requests ?? [];
    } catch {
      return; // the next look tries again
    }
    const previous = seen.current;
    if (previous) {
      for (const r of list) {
        const before = previous.get(r.id);
        const announcement = before === undefined ? null : requestAnnouncement(before, r);
        if (announcement) {
          addToast({ ...announcement, detail: "Open the Remote access menu at the top to go to the node." });
        }
      }
    }
    seen.current = new Map(list.map((r) => [r.id, r.state]));
    setRequests(list);
  }, [addToast]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    const onFocus = () => void load();
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [load]);

  if (requests.length === 0) return null;

  const usable = requests.filter((r) => requestUsable(r));
  const pending = requests.filter((r) => r.state === "pending");
  const rest = requests.filter((r) => !requestUsable(r) && r.state !== "pending" && r.state !== "cancelled");
  const label =
    usable.length > 0
      ? `Remote access: ${usable.length} approved`
      : pending.length > 0
        ? `Remote access: ${pending.length} waiting`
        : "Remote access";

  const item = (r: RemoteShellRequest) => (
    <DropdownItem
      key={r.id}
      description={requestSummary(r)}
      onClick={() => {
        setIsOpen(false);
        if (r.node_id) navigate(`/nodes/${encodeURIComponent(r.node_id)}?tab=${r.kind === "desktop" ? "desktop" : "shell"}`);
      }}
    >
      {r.node_name} - {kindLabel(r.kind, r.control)}
    </DropdownItem>
  );

  return (
    <Dropdown
      isOpen={isOpen}
      onOpenChange={setIsOpen}
      popperProps={{ position: "right" }}
      toggle={(ref: React.Ref<MenuToggleElement>) => (
        <MenuToggle
          ref={ref}
          variant="plainText"
          icon={<TerminalIcon />}
          isExpanded={isOpen}
          onClick={() => setIsOpen((v) => !v)}
          style={{ color: "var(--bor--masthead--text)" }}
        >
          {label}
        </MenuToggle>
      )}
    >
      {usable.length > 0 && (
        <DropdownGroup label="Approved: you can connect">
          <DropdownList>{usable.map(item)}</DropdownList>
        </DropdownGroup>
      )}
      {pending.length > 0 && (
        <DropdownGroup label="Waiting for an answer">
          <DropdownList>{pending.map(item)}</DropdownList>
        </DropdownGroup>
      )}
      {rest.length > 0 && (
        <DropdownGroup label="In the last day">
          <DropdownList>{rest.map(item)}</DropdownList>
        </DropdownGroup>
      )}
    </Dropdown>
  );
};
