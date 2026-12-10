// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package models

import "time"

// FactRemoteShell is the node facts kind that carries a node's remote
// shell capability.
const FactRemoteShell = "remote_shell"

// FactRemoteDesktop is the node facts kind that carries a node's
// desktop assistance capability.
const FactRemoteDesktop = "remote_desktop"

// Kinds of remote access. Requests and sessions of both kinds share
// their tables, their life cycle and their approvals.
const (
	// RemoteAccessShell is a terminal as root.
	RemoteAccessShell = "shell"
	// RemoteAccessDesktop shows the screen of the logged-in user.
	RemoteAccessDesktop = "desktop"
)

// Consent modes of the remote shell, from the least to the most
// restrictive.
const (
	RemoteShellConsentSilent           = "silent"
	RemoteShellConsentNotify           = "notify"
	RemoteShellConsentApproval         = "approval"
	RemoteShellConsentApprovalPassword = "approval_password"
)

// States of a remote shell session.
const (
	RemoteShellStateStarting = "starting"
	RemoteShellStateActive   = "active"
	RemoteShellStateEnded    = "ended"
)

// States of a remote shell access request.
const (
	RemoteShellRequestPending   = "pending"
	RemoteShellRequestApproved  = "approved"
	RemoteShellRequestDenied    = "denied"
	RemoteShellRequestCancelled = "cancelled"
	RemoteShellRequestExpired   = "expired"
	RemoteShellRequestWithdrawn = "withdrawn"
)

// States of the second-administrator approval of a request; empty where
// none is required.
const (
	RemoteShellAdminPending  = "pending"
	RemoteShellAdminApproved = "approved"
	RemoteShellAdminDenied   = "denied"
)

// Why a pending request has no answer yet.
const (
	RemoteShellWaitingForUser = "waiting_for_user"
	RemoteShellWaitingCannot  = "cannot_ask"
	RemoteShellWaitingShown   = "shown"
)

// RemoteShellConsentRank orders the consent modes; 0 means unknown.
func RemoteShellConsentRank(consent string) int {
	switch consent {
	case RemoteShellConsentSilent:
		return 1
	case RemoteShellConsentNotify:
		return 2
	case RemoteShellConsentApproval:
		return 3
	case RemoteShellConsentApprovalPassword:
		return 4
	}
	return 0
}

// StricterRemoteShellConsent returns the more restrictive of two modes.
func StricterRemoteShellConsent(a, b string) string {
	if RemoteShellConsentRank(b) > RemoteShellConsentRank(a) {
		return b
	}
	return a
}

// RemoteShellNeedsApproval reports whether a mode waits for the user of
// the node.
func RemoteShellNeedsApproval(consent string) bool {
	return RemoteShellConsentRank(consent) >= RemoteShellConsentRank(RemoteShellConsentApproval)
}

// RemoteShellSettings are the server-wide settings of the remote shell.
type RemoteShellSettings struct {
	Enabled            bool   `json:"enabled"`
	Consent            string `json:"consent"`
	MaxSessionSeconds  int    `json:"max_session_seconds"`
	IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
	// RequestLifetimeSeconds is how long an unanswered access request
	// waits for the user of the node.
	RequestLifetimeSeconds int `json:"request_lifetime_seconds"`
	// GrantWindowSeconds is how long the operator may connect after the
	// user allowed a request.
	GrantWindowSeconds int `json:"grant_window_seconds"`
	// GroupConsent are the node groups that use another mode than
	// Consent. A node in several of them gets the most restrictive.
	GroupConsent []RemoteShellGroupConsent `json:"group_consent"`
	// FourEyes demands that a second administrator approves every
	// access request before it goes any further.
	FourEyes bool `json:"four_eyes"`
	// Recording keeps the terminal output of every session, encrypted.
	Recording bool `json:"recording"`
	// RecordingRetentionDays is how long a recording is kept.
	RecordingRetentionDays int `json:"recording_retention_days"`
	// RecordingAvailable is false when the server has no key to encrypt
	// recordings with. Read-only.
	RecordingAvailable bool `json:"recording_available"`
	// DisabledByConfig is true when the server configuration switches the
	// feature off; the other fields then have no effect. Read-only.
	DisabledByConfig bool `json:"disabled_by_config"`
}

// RemoteShellGroupConsent is the mode of one node group.
type RemoteShellGroupConsent struct {
	NodeGroupID   string `json:"node_group_id"`
	NodeGroupName string `json:"node_group_name,omitempty"`
	Consent       string `json:"consent"`
}

// RemoteShellRequest is an operator's request for access to a node that
// a user of the node has to allow.
type RemoteShellRequest struct {
	ID string `json:"id"`
	// Kind is what is asked for: "shell" or "desktop".
	Kind string `json:"kind"`
	// Control: a desktop request that also asks for the pointer and the
	// keyboard.
	Control     bool       `json:"control,omitempty"`
	NodeID      string     `json:"node_id,omitempty"`
	NodeName    string     `json:"node_name"`
	UserID      string     `json:"user_id,omitempty"`
	Username    string     `json:"username"`
	Reason      string     `json:"reason"`
	Consent     string     `json:"consent"`
	State       string     `json:"state"`
	Approver    string     `json:"approver,omitempty"`
	Waiting     string     `json:"waiting,omitempty"`
	WaitingUser string     `json:"waiting_user,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	GrantUntil  *time.Time `json:"grant_until,omitempty"`
	// AdminState is the second-administrator approval: "" (not
	// required), "pending", "approved" or "denied".
	AdminState     string     `json:"admin_state,omitempty"`
	AdminApprover  string     `json:"admin_approver,omitempty"`
	AdminNote      string     `json:"admin_note,omitempty"`
	AdminDecidedAt *time.Time `json:"admin_decided_at,omitempty"`
}

// RemoteShellOverview is the fleet view: what is open now and what
// happened lately, across the nodes the caller may see.
type RemoteShellOverview struct {
	Sessions []*RemoteShellSession `json:"sessions"`
	Requests []*RemoteShellRequest `json:"requests"`
	// CanApprove and CanTerminate tell the console which buttons to show.
	CanApprove   bool `json:"can_approve"`
	CanTerminate bool `json:"can_terminate"`
}

// Usable reports whether the request allows a connection at now.
func (r *RemoteShellRequest) Usable(now time.Time) bool {
	return r.State == RemoteShellRequestApproved && r.GrantUntil != nil && now.Before(*r.GrantUntil)
}

// RemoteShellCapability is what a node reported about its remote shell
// support (the body of the "remote_shell" node fact).
type RemoteShellCapability struct {
	Enabled            bool   `json:"enabled"`
	MinConsent         string `json:"min_consent,omitempty"`
	MaxDurationSeconds int    `json:"max_duration_seconds,omitempty"`
}

// RemoteDesktopCapability is what a node reported about desktop
// assistance (the body of the "remote_desktop" node fact).
type RemoteDesktopCapability struct {
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Control is false when the node allows viewing only.
	Control bool `json:"control,omitempty"`
}

// RemoteDesktopSettings are the server-wide settings of desktop
// assistance. How long a request waits, how long an approval can be
// used and the second-administrator approval are those of the remote
// shell.
type RemoteDesktopSettings struct {
	Enabled           bool `json:"enabled"`
	MaxSessionSeconds int  `json:"max_session_seconds"`
	// MaxFPS bounds the picture updates per second and Quality is the
	// JPEG quality of a changing picture.
	MaxFPS  int `json:"max_fps"`
	Quality int `json:"quality"`
	// AllowControl lets holders of remote_desktop:control ask for the
	// pointer and the keyboard.
	AllowControl bool `json:"allow_control"`
	// DisabledByConfig is true when the server configuration switches the
	// feature off; the other fields then have no effect. Read-only.
	DisabledByConfig bool `json:"disabled_by_config"`
}

// RemoteShellSession is one session, from the request to its end.
type RemoteShellSession struct {
	ID string `json:"id"`
	// Kind is "shell" or "desktop". A desktop session carries the name
	// of the desktop in Shell and counts picture bytes in BytesOut.
	Kind string `json:"kind"`
	// Control: the user of the node gave the operator of a desktop
	// session the pointer and the keyboard.
	Control        bool   `json:"control,omitempty"`
	RequestID      string `json:"request_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	NodeName       string `json:"node_name"`
	UserID         string `json:"user_id,omitempty"`
	Username       string `json:"username"`
	Reason         string `json:"reason"`
	Consent        string `json:"consent"`
	AppliedConsent string `json:"applied_consent,omitempty"`
	State          string `json:"state"`
	// Recorded tells that the terminal output was being kept, and
	// HasRecording that a recording can be played.
	Recorded     bool       `json:"recorded,omitempty"`
	HasRecording bool       `json:"has_recording,omitempty"`
	EndReason    string     `json:"end_reason,omitempty"`
	EndMessage   string     `json:"end_message,omitempty"`
	Shell        string     `json:"shell,omitempty"`
	BytesIn      int64      `json:"bytes_in"`
	BytesOut     int64      `json:"bytes_out"`
	CreatedAt    time.Time  `json:"created_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
}

// RemoteShellStatus tells the node page whether a terminal can be opened
// on a node, and if not, why.
type RemoteShellStatus struct {
	Available bool `json:"available"`
	// Code names the cause when Available is false: "disabled_by_config",
	// "disabled", "unsupported", "disabled_on_node", "offline", "busy",
	// "approval_required" (file a request, or wait for its answer).
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	// Consent is the mode that would apply: the stricter of the server
	// setting and the node's minimum.
	Consent            string `json:"consent"`
	MaxSessionSeconds  int    `json:"max_session_seconds"`
	IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
	// NeedsApproval is true when a request has to be approved before a
	// terminal can be opened: by the user of the node (Consent), by a
	// second administrator (FourEyes), or both.
	NeedsApproval bool `json:"needs_approval"`
	// FourEyes is true when a second administrator has to approve.
	FourEyes bool `json:"four_eyes,omitempty"`
	// Recorded is true when the terminal output of a session is kept.
	Recorded bool `json:"recorded,omitempty"`
	// Request is the caller's latest access request for the node, when
	// NeedsApproval; it tells the tab what to show.
	Request *RemoteShellRequest `json:"request,omitempty"`
	// Control is true when a desktop request for this node may ask for
	// the pointer and the keyboard: the server setting and the node both
	// allow it. Whether the caller may is a matter of their permission.
	Control bool `json:"control,omitempty"`
	// RetryAfter is when the caller may file a new request after a user
	// of the node denied one.
	RetryAfter *time.Time `json:"retry_after,omitempty"`
	// ActiveSession is the session that currently runs on the node.
	ActiveSession *RemoteShellSession `json:"active_session,omitempty"`
}
