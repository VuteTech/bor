// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// The number of access requests that wait for a second administrator,
// shown beside the Remote Access entry of the sidebar.

import React, { useEffect, useState } from "react";
import { Badge } from "@patternfly/react-core";

import { awaitsAdministrator, fetchRemoteShellOverview } from "../../apiClient/remoteShellApi";

const POLL_MS = 60000;

export const PendingApprovalBadge: React.FC = () => {
  const [count, setCount] = useState(0);

  useEffect(() => {
    let stopped = false;
    const load = () => {
      fetchRemoteShellOverview()
        .then((o) => {
          if (!stopped) setCount(o.can_approve ? o.requests.filter(awaitsAdministrator).length : 0);
        })
        .catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, POLL_MS);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, []);

  if (count === 0) return null;
  return (
    <Badge style={{ marginInlineStart: "0.5rem" }} screenReaderText="requests waiting for approval">
      {count}
    </Badge>
  );
};
