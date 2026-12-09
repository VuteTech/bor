// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// desktopTestFacts reports a node that can run a shell and show a screen.
type desktopTestFacts struct{}

func (desktopTestFacts) GetNodeFact(_ context.Context, _, _ string, dest any) (*models.NodeFact, error) {
	switch d := dest.(type) {
	case *models.RemoteShellCapability:
		*d = models.RemoteShellCapability{Enabled: true}
	case *models.RemoteDesktopCapability:
		*d = models.RemoteDesktopCapability{Enabled: true, Available: true}
	}
	return &models.NodeFact{}, nil
}

type desktopTestStepUp struct{}

func (desktopTestStepUp) Consume(token, _, purpose string) error {
	if token != "good" || purpose != services.StepUpPurposeRemoteDesktop {
		return errors.New("invalid")
	}
	return nil
}

func newDesktopTestHandler() (*RemoteDesktopHandler, *shellTestStore) {
	store := &shellTestStore{}
	settings := shellTestSettings{"remote_desktop.enabled": "true"}
	svc := services.NewRemoteShellService(store, settings, desktopTestFacts{}, shellTestSender{}, nil, false).
		WithDesktopAssistance(false, nil)
	node := &models.Node{ID: "n1", Name: "alpha", StatusCached: models.NodeStatusOnline, NodeGroupIDs: []string{"g1", "g2"}}
	return NewRemoteDesktopHandler(fakeNodeLookup{node: node}, svc, desktopTestStepUp{}, false), store
}

func desktopRequest(body string, grants map[string]authz.Scope) *http.Request {
	r := systemdNodeRequest(http.MethodPost, "/api/v1/nodes/n1/remote-desktop/requests", body, grants)
	return r.WithContext(context.WithValue(r.Context(), userContextKey, &services.Claims{UserID: "u1", Username: "u1"}))
}

func TestRemoteDesktopHandler_Request(t *testing.T) {
	const body = `{"reason":"the printer dialog shows an error"}`
	all := map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_desktop:view": authz.GlobalScope()}
	tests := []struct {
		name     string
		body     string
		grants   map[string]authz.Scope
		wantCode int
		wantErr  string
	}{
		{name: "files a request", body: body, grants: all, wantCode: http.StatusCreated},
		{name: "reason missing", body: `{"reason":" "}`, grants: all, wantCode: http.StatusBadRequest, wantErr: "invalid_reason"},
		{name: "node not visible", body: body,
			grants: map[string]authz.Scope{"remote_desktop:view": authz.GlobalScope()}, wantCode: http.StatusNotFound},
		{name: "the shell permission does not show a screen", body: body,
			grants:   map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_shell:connect": authz.GlobalScope()},
			wantCode: http.StatusForbidden},
		{name: "permission for one of the node's two groups", body: body,
			grants:   map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_desktop:view": authz.GroupScope("g1")},
			wantCode: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newDesktopTestHandler()
			w := httptest.NewRecorder()
			h.Request(w, desktopRequest(tt.body, tt.grants))
			if w.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d (%s)", w.Code, tt.wantCode, w.Body.String())
			}
			var resp map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &resp)
			if tt.wantErr != "" && resp["code"] != tt.wantErr {
				t.Errorf("code = %v, want %s", resp["code"], tt.wantErr)
			}
			if tt.wantCode == http.StatusCreated && resp["kind"] != models.RemoteAccessDesktop {
				t.Errorf("kind = %v, want %s", resp["kind"], models.RemoteAccessDesktop)
			}
		})
	}
}

// A screen is never shown without the approval of the user of the node,
// and never without re-authentication.
func TestRemoteDesktopHandler_StartNeedsStepUpAndApproval(t *testing.T) {
	all := map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_desktop:view": authz.GlobalScope()}
	tests := []struct {
		name     string
		token    string
		wantCode int
		wantErr  string
	}{
		{name: "without step-up", wantCode: http.StatusForbidden, wantErr: "step_up_required"},
		{name: "with a step-up token of another purpose", token: "bad", wantCode: http.StatusForbidden, wantErr: "step_up_required"},
		{name: "without an approval", token: "good", wantCode: http.StatusConflict, wantErr: "approval_required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newDesktopTestHandler()
			req := desktopRequest("", all)
			if tt.token != "" {
				req.Header.Set(StepUpHeader, tt.token)
			}
			w := httptest.NewRecorder()
			h.Start(w, req)
			var resp map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &resp)
			if w.Code != tt.wantCode || resp["code"] != tt.wantErr {
				t.Fatalf("status = %d code = %v, want %d %s (%s)", w.Code, resp["code"], tt.wantCode, tt.wantErr, w.Body.String())
			}
			if len(store.sessions) != 0 {
				t.Errorf("a session was recorded")
			}
		})
	}
}
