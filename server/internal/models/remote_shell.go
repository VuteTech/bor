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
	// DisabledByConfig is true when the server configuration switches the
	// feature off; the other fields then have no effect. Read-only.
	DisabledByConfig bool `json:"disabled_by_config"`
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
	// "disabled", "unsupported", "disabled_on_node", "offline",
	// "approval_unavailable", "busy".
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	// Consent is the mode that would apply: the stricter of the server
	// setting and the node's minimum.
	Consent            string `json:"consent"`
	MaxSessionSeconds  int    `json:"max_session_seconds"`
	IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
	// ActiveSession is the session that currently runs on the node.
	ActiveSession *RemoteShellSession `json:"active_session,omitempty"`
}
