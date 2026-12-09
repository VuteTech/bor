// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"net/http"
	"strings"

	"github.com/coder/websocket"
)

// AdminPassword is the password of the run's admin account.
func (s *Stack) AdminPassword() string { return s.adminPassword }

// StepUp re-authenticates with the password and returns a single-use
// step-up token for purpose.
func (a *API) StepUp(ctx context.Context, purpose, password string) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	err := a.Do(ctx, http.MethodPost, "/api/v1/auth/step-up",
		map[string]string{"purpose": purpose, "password": password}, &out)
	return out.Token, err
}

// SetRemoteShell switches the remote shell on or off with a consent mode.
func (a *API) SetRemoteShell(ctx context.Context, enabled bool, consent string) error {
	return a.Do(ctx, http.MethodPut, "/api/v1/settings/remote-shell", map[string]any{
		"enabled": enabled, "consent": consent, "max_session_seconds": 600, "idle_timeout_seconds": 300,
	}, nil)
}

// RemoteShellStatus tells whether a terminal can be opened on a node.
type RemoteShellStatus struct {
	Available     bool                `json:"available"`
	Code          string              `json:"code"`
	Consent       string              `json:"consent"`
	NeedsApproval bool                `json:"needs_approval"`
	Request       *RemoteShellRequest `json:"request"`
}

// RemoteShellRequest is an operator's request for access that a user of
// the node has to allow.
type RemoteShellRequest struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Reason  string `json:"reason"`
	Waiting string `json:"waiting"`
}

// RequestRemoteShell files an access request for a node whose mode asks
// its user.
func (a *API) RequestRemoteShell(ctx context.Context, nodeID, reason string) (*RemoteShellRequest, error) {
	var out RemoteShellRequest
	err := a.Do(ctx, http.MethodPost, "/api/v1/nodes/"+nodeID+"/remote-shell/requests", map[string]string{"reason": reason}, &out)
	return &out, err
}

// CancelRemoteShellRequest withdraws the caller's own request.
func (a *API) CancelRemoteShellRequest(ctx context.Context, requestID string) error {
	return a.Do(ctx, http.MethodDelete, "/api/v1/remote-shell/requests/"+requestID, nil, nil)
}

// MyRemoteShellRequests lists the caller's open and recent requests.
func (a *API) MyRemoteShellRequests(ctx context.Context) ([]RemoteShellRequest, error) {
	var out struct {
		Requests []RemoteShellRequest `json:"requests"`
	}
	err := a.Do(ctx, http.MethodGet, "/api/v1/remote-shell/requests", nil, &out)
	return out.Requests, err
}

// RemoteShellStatus returns the remote shell state of a node.
func (a *API) RemoteShellStatus(ctx context.Context, nodeID string) (*RemoteShellStatus, error) {
	var out RemoteShellStatus
	err := a.Do(ctx, http.MethodGet, "/api/v1/nodes/"+nodeID+"/remote-shell", nil, &out)
	return &out, err
}

// RemoteShellSession is one recorded terminal session.
type RemoteShellSession struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Reason    string `json:"reason"`
	State     string `json:"state"`
	EndReason string `json:"end_reason"`
	Shell     string `json:"shell"`
}

// StartRemoteShell requests a session; stepUpToken may be empty to see
// the request refused.
func (a *API) StartRemoteShell(ctx context.Context, nodeID, reason, stepUpToken string) (*RemoteShellSession, error) {
	var out RemoteShellSession
	headers := map[string]string{}
	if stepUpToken != "" {
		headers["X-Bor-Step-Up"] = stepUpToken
	}
	err := a.DoWithHeaders(ctx, http.MethodPost, "/api/v1/nodes/"+nodeID+"/remote-shell/sessions", headers,
		map[string]any{"reason": reason, "cols": 100, "rows": 30}, &out)
	return &out, err
}

// RemoteShellHistory lists the sessions of a node.
func (a *API) RemoteShellHistory(ctx context.Context, nodeID string) ([]RemoteShellSession, error) {
	var out struct {
		Sessions []RemoteShellSession `json:"sessions"`
	}
	err := a.Do(ctx, http.MethodGet, "/api/v1/nodes/"+nodeID+"/remote-shell/sessions", nil, &out)
	return out.Sessions, err
}

// AttachRemoteShell opens the WebSocket of a session with the API's
// login.
func (a *API) AttachRemoteShell(ctx context.Context, sessionID string) (*websocket.Conn, error) {
	client := *a.http
	client.Timeout = 0 // the connection outlives a request; ctx bounds it
	url := "wss" + strings.TrimPrefix(a.base, "https") + "/api/v1/remote-shell/sessions/" + sessionID + "/attach"
	conn, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: &client})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	return conn, err
}
