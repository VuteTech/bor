// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

/**
 * Reveal requests waiting for the signed-in user's decision: a count for
 * the navigation and a dashboard card. Only people who may approve reveals
 * are asked, and their own requests do not count, because nobody can
 * decide those themselves.
 */

import React, { useEffect, useState } from "react";
import { Link } from "react-router";
import { Badge, Card, CardBody, CardTitle } from "@patternfly/react-core";
import ExclamationTriangleIcon from "@patternfly/react-icons/dist/esm/icons/exclamation-triangle-icon";

import { fetchRevealRequests, RevealRequest } from "../../apiClient/diskEncryptionApi";
import { hasPermission } from "../../apiClient/permissions";

/** Fired on window after a request was filed, decided, withdrawn or used. */
export const REVEAL_REQUESTS_CHANGED_EVENT = "bor:reveal-requests-changed";

const POLL_MS = 60 * 1000;

/** The pending requests the signed-in user can decide; empty for everyone else. */
export function usePendingRevealRequests(): RevealRequest[] {
  const enabled = hasPermission("disk_encryption:approve_reveal") && hasPermission("disk_encryption:view");
  const [pending, setPending] = useState<RevealRequest[]>([]);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    const load = () => {
      fetchRevealRequests({ open: true })
        .then((res) => {
          if (!cancelled) setPending(res.items.filter((r) => r.status === "pending" && !r.mine));
        })
        // A failed refresh keeps the last count.
        .catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, POLL_MS);
    window.addEventListener(REVEAL_REQUESTS_CHANGED_EVENT, load);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener(REVEAL_REQUESTS_CHANGED_EVENT, load);
    };
  }, [enabled]);

  return enabled ? pending : [];
}

/** Count badge for the Disk Encryption navigation item; nothing when zero. */
export const PendingRevealBadge: React.FC = () => {
  const n = usePendingRevealRequests().length;
  if (n === 0) return null;
  return (
    <Badge
      isRead={false}
      screenReaderText={`reveal request${n === 1 ? "" : "s"} waiting for your approval`}
      style={{ marginLeft: 8 }}
    >
      {n}
    </Badge>
  );
};

/** Dashboard card listing the requests that wait for the user's decision. */
export const PendingRevealRequestsCard: React.FC = () => {
  const pending = usePendingRevealRequests();
  if (pending.length === 0) return null;
  return (
    <Card isCompact style={{ margin: "0 0 1.5rem" }}>
      <CardTitle>
        <ExclamationTriangleIcon style={{ color: "var(--pf-t--global--icon--color--status--warning--default)", marginRight: 8 }} />
        {pending.length === 1
          ? "1 recovery key reveal is waiting for your approval"
          : `${pending.length} recovery key reveals are waiting for your approval`}
      </CardTitle>
      <CardBody>
        <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
          {pending.slice(0, 5).map((r) => (
            <li key={r.id}>
              <strong>{r.requester_name}</strong> for <strong>{r.node_name}</strong>: {r.reason}{" "}
              <span className="bor-text-secondary">({new Date(r.created_at).toLocaleString()})</span>
            </li>
          ))}
        </ul>
        {pending.length > 5 && <p className="bor-text-secondary">and {pending.length - 5} more</p>}
        <p style={{ marginTop: "0.75rem" }}>
          <Link to="/disk-encryption">Review on the Disk Encryption page</Link>
        </p>
      </CardBody>
    </Card>
  );
};
