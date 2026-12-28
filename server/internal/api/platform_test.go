// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/services"
)

func TestPolicyRevisionAction(t *testing.T) {
	tests := []struct {
		method, path, want string
	}{
		{http.MethodPut, "/api/v1/policies/all/abc/revision", "revision_save"},
		{http.MethodDelete, "/api/v1/policies/all/abc/revision", "revision_discard"},
		{http.MethodPost, "/api/v1/policies/all/abc/revision/publish", "revision_publish"},
		{http.MethodDelete, "/api/v1/policies/all/abc", ""},
		{http.MethodPut, "/api/v1/policies/all/abc/state", ""},
		{http.MethodDelete, "/api/v1/nodes/abc/revision", ""},
	}
	for _, tt := range tests {
		if got := policyRevisionAction(tt.method, tt.path); got != tt.want {
			t.Errorf("policyRevisionAction(%s, %s) = %q, want %q", tt.method, tt.path, got, tt.want)
		}
	}
}

// The names are in the browsers of signed-in users and in the web UI.
func TestCookieNames(t *testing.T) {
	for want, got := range map[string]string{
		"bor_session":         SessionCookieName,
		"bor_refresh":         RefreshCookieName,
		"bor_csrf":            CSRFCookieName,
		"bor_pending_login":   PendingLoginCookieName,
		"bor_pending_step_up": PendingStepUpCookieName,
	} {
		if got != want {
			t.Errorf("cookie %q, want %q", got, want)
		}
	}
}

func TestAuditOfPolicies(t *testing.T) {
	sink := &captureSink{}
	svc := services.NewAuditService(nil)
	svc.AddSink(sink)
	h := AuditMiddleware(svc, false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	body := `{"name":"Office","recovery_key":"rk-1","content":"{\"wifi\":{\"ssid\":\"Guest\",\"psk\":\"correct horse\"},\"wg\":{\"presharedKey\":\"wg-secret\",\"cak\":\"mac-secret\"}}"}`
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/api/v1/policies/all/abc/revision", strings.NewReader(body)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/api/v1/policies/all/abc/revision", http.NoBody))
	if len(sink.events) != 2 {
		t.Fatalf("%d events, want 2", len(sink.events))
	}
	saved, discarded := sink.events[0], sink.events[1]
	if saved.Action != "revision_save" || discarded.Action != "revision_discard" {
		t.Errorf("actions %q and %q", saved.Action, discarded.Action)
	}
	if saved.OccurredAt.IsZero() {
		t.Error("the event has no time")
	}
	details := saved.Payload.Details()
	for _, secret := range []string{"rk-1", "correct horse", "wg-secret", "mac-secret"} {
		if strings.Contains(details, secret) {
			t.Errorf("secret %q is in the audit details: %s", secret, details)
		}
	}
	for _, kept := range []string{"Office", "Guest"} {
		if !strings.Contains(details, kept) {
			t.Errorf("%q was lost from the audit details: %s", kept, details)
		}
	}
}
