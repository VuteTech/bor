// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The handlers ignore slashes at the end of the path. The checks that pick
// the permission of an action must see the same action, or a path with a
// slash at the end gets the action with the permission to view.
func TestActionPathsIgnoreTrailingSlash(t *testing.T) {
	const volumes, requests = "/api/v1/disk-encryption/volumes/v1", "/api/v1/disk-encryption/reveal-requests/r1"
	for _, tt := range []struct {
		name   string
		check  func(*http.Request) bool
		method string
		path   string
		want   bool
	}{
		{"reveal", IsRevealPath, http.MethodPost, volumes + "/reveal", true},
		{"reveal with slash", IsRevealPath, http.MethodPost, volumes + "/reveal/", true},
		{"reveal with slashes", IsRevealPath, http.MethodPost, volumes + "/reveal//", true},
		{"reveal, GET", IsRevealPath, http.MethodGet, volumes + "/reveal/", false},
		{"volume", IsRevealPath, http.MethodPost, volumes + "/", false},
		{"rotate with slash", IsRotatePath, http.MethodPost, volumes + "/rotate/", true},
		{"approve with slash", IsRevealDecisionPath, http.MethodPost, requests + "/approve/", true},
		{"deny with slash", IsRevealDecisionPath, http.MethodPost, requests + "/deny/", true},
		{"cancel", IsRevealDecisionPath, http.MethodPost, requests + "/cancel/", false},
	} {
		r := httptest.NewRequest(tt.method, tt.path, http.NoBody)
		if got := tt.check(r); got != tt.want {
			t.Errorf("%s: %s %s = %v, want %v", tt.name, tt.method, tt.path, got, tt.want)
		}
	}
}
