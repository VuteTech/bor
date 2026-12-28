// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package edition decides which optional capabilities a Bor server runs
// with. The community build runs the Community edition, which enables none
// of them. A distribution that ships its own entry point passes a different
// Edition to app.Run; Enabled is consulted at request time, so an edition
// backed by an expiring license can switch a feature off without a restart.
package edition

import platformedition "dev.vute.tech/Bor/platform/edition"

// Feature identifies an optional capability.
type Feature = platformedition.Feature

const (
	// NodeGroupScopedRBAC lets role bindings be scoped to a single node
	// group (delegated administration). When it is off, only global role
	// bindings can be created and existing node-group-scoped bindings grant
	// nothing.
	NodeGroupScopedRBAC Feature = "node_group_scoped_rbac"
	// ComplianceReports is the license feature of compliance reports. The
	// reports are implemented by a server extension (Bor Enterprise); the
	// web UI shows the Reports page only while the edition enables it.
	ComplianceReports Feature = "reports"
)

// AllFeatures lists every known Feature, in a stable order.
var AllFeatures = []Feature{NodeGroupScopedRBAC, ComplianceReports}

// Edition reports the running edition and its enabled features.
type Edition = platformedition.Edition

// Community is the default edition: no optional features.
type Community = platformedition.Community

// EnabledFeatures returns the features e currently enables, in AllFeatures
// order.
func EnabledFeatures(e Edition) []Feature {
	return platformedition.EnabledFeatures(e, AllFeatures)
}

// Notice is a message about the edition itself that administrators should
// act on, such as a license about to expire.
type Notice = platformedition.Notice

// Notifier is optionally implemented by an Edition that has something to
// tell administrators. The web UI shows the notice to users who hold
// settings:manage; nil means there is nothing to show.
type Notifier = platformedition.Notifier
