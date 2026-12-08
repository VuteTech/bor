// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"errors"
	"testing"
)

func TestNextFreeAddress(t *testing.T) {
	for _, tc := range []struct {
		name, pool string
		taken      []string
		want       string
		wantErr    error
	}{
		{"first", "10.90.0.0/24", nil, "10.90.0.2", nil},
		{"skips taken", "10.90.0.0/24", []string{"10.90.0.2", "10.90.0.3"}, "10.90.0.4", nil},
		{"fills a gap", "10.90.0.0/24", []string{"10.90.0.2", "10.90.0.4"}, "10.90.0.3", nil},
		{"small pool", "10.90.0.0/30", nil, "10.90.0.2", nil},
		{"small pool full", "10.90.0.0/30", []string{"10.90.0.2"}, "", ErrPoolExhausted},
		{"ipv6", "fd00:90::/64", []string{"fd00:90::2"}, "fd00:90::3", nil},
		{"ipv6 small", "fd00:90::/126", []string{"fd00:90::2", "fd00:90::3"}, "", ErrPoolExhausted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			taken := map[string]bool{}
			for _, a := range tc.taken {
				taken[a] = true
			}
			got, err := nextFreeAddress(tc.pool, taken)
			if !errors.Is(err, tc.wantErr) || got != tc.want {
				t.Fatalf("got %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
	if _, err := nextFreeAddress("not a pool", nil); err == nil {
		t.Error("an invalid pool was accepted")
	}
	if !addressInPool("10.90.0.9", "10.90.0.0/24") || addressInPool("10.91.0.9", "10.90.0.0/24") || addressInPool("", "10.90.0.0/24") {
		t.Error("addressInPool is wrong")
	}
	if got := withPrefix("10.90.0.9", "10.90.0.0/24"); got != "10.90.0.9/24" {
		t.Errorf("withPrefix = %q", got)
	}
}
