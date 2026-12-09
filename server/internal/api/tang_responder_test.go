// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTangResponderAllowedNetworks(t *testing.T) {
	if _, err := NewTangResponderHandler(nil, []string{"10.0.0.0/8", "not-a-network"}, false); err == nil {
		t.Error("an invalid network was accepted")
	}
	h, err := NewTangResponderHandler(nil, []string{" 10.20.0.0/16", "192.168.5.7", "fd00::/8", ""}, false)
	if err != nil {
		t.Fatal(err)
	}
	open, err := NewTangResponderHandler(nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		remote string
		want   bool
	}{
		{"10.20.3.4:5555", true},
		{"10.21.3.4:5555", false},
		{"192.168.5.7:1", true},
		{"192.168.5.8:1", false},
		{"[fd00::1]:443", true},
		{"[2001:db8::1]:443", false},
		{"[::ffff:10.20.3.4]:80", true},
		{"garbage", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodPost, "/rec/kid", http.NoBody)
		r.RemoteAddr = tt.remote
		if got := h.allowedPeer(r); got != tt.want {
			t.Errorf("allowedPeer(%s) = %v, want %v", tt.remote, got, tt.want)
		}
		if !open.allowedPeer(r) {
			t.Errorf("an empty allowlist refused %s", tt.remote)
		}
	}
}
