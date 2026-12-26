// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

func stepUpRequest(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	claims := &services.Claims{UserID: "u1", Username: "alice"}
	return r.WithContext(context.WithValue(r.Context(), userContextKey, claims))
}

func stepUpUsers(source string) func(context.Context, string) (*models.User, error) {
	return func(_ context.Context, id string) (*models.User, error) {
		return &models.User{ID: id, Username: "alice", Source: source}, nil
	}
}

// Security key re-authentication is refused for accounts that belong to an
// identity provider, and reported as unavailable when WebAuthn is off.
func TestStepUpHandler_SecurityKeyGates(t *testing.T) {
	svc := services.NewStepUpService(nil, nil, "test-secret", true)
	const begin = `{"purpose":"reveal_recovery_key"}`
	const finish = `{"purpose":"reveal_recovery_key","assertion":{"id":"x"}}`
	tests := []struct {
		name   string
		source string
		path   string
		body   string
		want   int
	}{
		{"begin, federated account", models.SourceFederated, "/begin", begin, http.StatusForbidden},
		{"finish, federated account", models.SourceFederated, "", finish, http.StatusForbidden},
		{"begin, WebAuthn not configured", models.SourceLocal, "/begin", begin, http.StatusConflict},
		{"finish, WebAuthn not configured", models.SourceLocal, "", finish, http.StatusConflict},
		{"begin, invalid body", models.SourceLocal, "/begin", `{`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewStepUpHandler(svc).WithExternalStepUp(stepUpUsers(tt.source), nil)
			w := httptest.NewRecorder()
			r := stepUpRequest(http.MethodPost, "/api/v1/auth/step-up"+tt.path, tt.body)
			if tt.path == "/begin" {
				h.Begin(w, r)
			} else {
				h.ServeHTTP(w, r)
			}
			if w.Code != tt.want {
				t.Errorf("status = %d, want %d (%s)", w.Code, tt.want, w.Body.String())
			}
		})
	}
}

func TestStepUpHandler_MethodWithoutSecurityKey(t *testing.T) {
	svc := services.NewStepUpService(nil, nil, "test-secret", true)
	h := NewStepUpHandler(svc).WithExternalStepUp(stepUpUsers(models.SourceLocal), nil)
	w := httptest.NewRecorder()
	h.Method(w, stepUpRequest(http.MethodGet, "/api/v1/auth/step-up/method?purpose=reveal_recovery_key", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var resp models.StepUpMethodResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Method != "password" || resp.WebAuthn {
		t.Errorf("method = %+v, want password without a security key", resp)
	}
	// The dialog needs both to tell the user to enroll a second factor
	// instead of asking for a code they cannot have.
	if resp.TOTP || !resp.MFARequired {
		t.Errorf("method = %+v, want no authenticator app and a required second factor", resp)
	}
}

// A sign-in at the identity provider without a second factor opens remote
// sessions; for a recovery key the web UI is told that repeating it cannot
// help.
func TestStepUpHandler_Collect(t *testing.T) {
	svc := services.NewStepUpService(nil, nil, "test-secret", true)
	hold := func(user, purpose string) string {
		pending, err := svc.HoldFederated(user, purpose, false)
		if err != nil {
			t.Fatal(err)
		}
		return pending
	}
	tests := []struct {
		name    string
		pending string
		want    int
		body    string
	}{
		{"nothing held", "", http.StatusUnauthorized, "re-authenticate first"},
		{"not a held step-up", "x", http.StatusUnauthorized, "re-authenticate first"},
		{"held for another user", hold("u2", services.StepUpPurposeRemoteShell), http.StatusUnauthorized, "re-authenticate first"},
		{"recovery key without a second factor", hold("u1", services.StepUpPurposeRevealRecoveryKey), http.StatusForbidden, "mfa_required"},
		{"remote shell without a second factor", hold("u1", services.StepUpPurposeRemoteShell), http.StatusOK, "token"},
		{"remote desktop without a second factor", hold("u1", services.StepUpPurposeRemoteDesktop), http.StatusOK, "token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewStepUpHandler(svc).WithExternalStepUp(stepUpUsers(models.SourceFederated), nil)
			r := stepUpRequest(http.MethodPost, "/api/v1/auth/step-up/collect", `{}`)
			if tt.pending != "" {
				r.AddCookie(&http.Cookie{Name: PendingStepUpCookieName, Value: tt.pending})
			}
			w := httptest.NewRecorder()
			h.Collect(w, r)
			if w.Code != tt.want || !strings.Contains(w.Body.String(), tt.body) {
				t.Errorf("got %d %s, want %d with %q", w.Code, w.Body.String(), tt.want, tt.body)
			}
		})
	}
}
