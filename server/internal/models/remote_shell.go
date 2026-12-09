// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package models

import "time"

// FactRemoteShell is the node facts kind that carries a node's remote
// shell capability.
const FactRemoteShell = "remote_shell"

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
	ID          string     `json:"id"`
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

// RemoteShellSession is one terminal session, from the request to its end.
type RemoteShellSession struct {
	ID             string     `json:"id"`
	RequestID      string     `json:"request_id,omitempty"`
	NodeID         string     `json:"node_id,omitempty"`
	NodeName       string     `json:"node_name"`
	UserID         string     `json:"user_id,omitempty"`
	Username       string     `json:"username"`
	Reason         string     `json:"reason"`
	Consent        string     `json:"consent"`
	AppliedConsent string     `json:"applied_consent,omitempty"`
	State          string     `json:"state"`
	EndReason      string     `json:"end_reason,omitempty"`
	EndMessage     string     `json:"end_message,omitempty"`
	Shell          string     `json:"shell,omitempty"`
	BytesIn        int64      `json:"bytes_in"`
	BytesOut       int64      `json:"bytes_out"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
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
	// NeedsApproval is true when Consent asks the user of the node.
	NeedsApproval bool `json:"needs_approval"`
	// Request is the caller's latest access request for the node, when
	// NeedsApproval; it tells the tab what to show.
	Request *RemoteShellRequest `json:"request,omitempty"`
	// RetryAfter is when the caller may file a new request after a user
	// of the node denied one.
	RetryAfter *time.Time `json:"retry_after,omitempty"`
	// ActiveSession is the session that currently runs on the node.
	ActiveSession *RemoteShellSession `json:"active_session,omitempty"`
}
