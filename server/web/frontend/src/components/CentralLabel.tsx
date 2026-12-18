// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

import React from "react";
import { Label } from "@patternfly/react-core";
import LockIcon from "@patternfly/react-icons/dist/esm/icons/lock-icon";

/** Why an action on an object of the central site is not offered. */
export const MANAGED_CENTRALLY = "This is managed centrally. Change it at the central site.";

/** Marks an object that comes from the central site and is read-only here. */
export const CentralLabel: React.FC<{ className?: string }> = ({ className }) => (
  <Label color="purple" isCompact icon={<LockIcon />} className={className}>
    Managed centrally
  </Label>
);

/** The same for an icon button of a table. Spread them last. */
export const blockedButton = (managedBy?: string) =>
  managedBy
    ? { isAriaDisabled: true, isDanger: false, title: MANAGED_CENTRALLY }
    : {};

/**
 * Props for a row action that a managed object does not allow. Spread them
 * last: an action in the color of danger would not look disabled.
 */
export const blockedCentrally = (managedBy?: string) =>
  managedBy ? { isAriaDisabled: true, isDanger: false, tooltipProps: { content: MANAGED_CENTRALLY } } : {};
