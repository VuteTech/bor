// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package config

import (
	"fmt"
	"testing"
)

func TestLoad_ProxyProtocolFrom(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", "[]"},
		{"192.0.2.5, 10.1.2.3/8,2001:db8::5", "[192.0.2.5/32 10.0.0.0/8 2001:db8::5/128]"},
		{"balancer.example.com", ""},
	} {
		t.Setenv("BOR_PROXY_PROTOCOL_FROM", tc.env)
		cfg, err := Load()
		if tc.want == "" {
			if err == nil {
				t.Errorf("%q was accepted", tc.env)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(cfg.Server.ProxyProtocolFrom); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.env, got, tc.want)
		}
	}
}
