// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package notify

import "math"

// AlertTarget describes a single-user desktop alert. Unlike
// NotifyAndReconfigure (which broadcasts a KConfig-update message to every
// session), this targets one user's session bus — used by the session
// access enforcer for schedule warnings.
type AlertTarget struct {
	UID, GID uint32
	User     string
	Summary  string
	Body     string
	// Critical raises urgency to level 2, which bypasses do-not-disturb in
	// GNOME and KDE — used for the final warning and the boundary notice.
	Critical bool
	// ReplaceID, when non-zero, replaces a prior notification so a countdown
	// updates in place instead of stacking. Pass the value returned by the
	// previous SendAlert for the same user.
	ReplaceID uint32
	// TimeoutMS is the expiry hint in milliseconds. 0 (the default) means
	// "never expire until dismissed or replaced" - the right behaviour for a
	// countdown that the next threshold replaces. A negative value leaves
	// the expiry to the notification service.
	TimeoutMS int
	// AppName is the sender the desktop shows above the notification.
	// Empty means the session access name, which the first callers used.
	AppName string
}

// SendAlert shows a desktop notification to one user and returns its id,
// reusable as ReplaceID next time.
//
// The agent runs as root and a user's session bus accepts its owner only,
// so the call goes over a connection opened through systemd-stdio-bridge
// running as that user (see openSessionBus). No notification command has
// to be installed on the node.
func SendAlert(a *AlertTarget) (uint32, error) {
	n := &notification{
		AppName:    a.AppName,
		Icon:       "dialog-warning",
		Summary:    a.Summary,
		Body:       a.Body,
		ReplacesID: a.ReplaceID,
		Urgency:    urgencyNormal,
		TimeoutMS:  clampTimeout(a.TimeoutMS),
	}
	if a.Critical {
		n.Urgency = urgencyCritical
	}
	if n.AppName == "" {
		n.AppName = "Bor Session Access"
	}

	s := session{UID: a.UID, GID: a.GID, User: a.User}
	bus, err := connect(s)
	if err != nil {
		return 0, err
	}
	if bus != nil {
		defer func() { _ = bus.Close() }()
	}
	return deliver(bus, s, n)
}

// clampTimeout fits an expiry in milliseconds into the int32 of the
// notification call; a negative value means the service's default.
func clampTimeout(ms int) int32 {
	switch {
	case ms < 0:
		return -1
	case ms > math.MaxInt32:
		return math.MaxInt32
	}
	return int32(ms)
}
