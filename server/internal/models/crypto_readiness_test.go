// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package models

import "testing"

func TestCryptoReadiness(t *testing.T) {
	cases := []struct {
		group, key, want string
	}{
		{"", "", ReadinessUnknown},
		{"", "ML-DSA-87", ReadinessUnknown},
		{"P384", "ECDSA P-384", ReadinessClassical},
		{"X25519", "ML-DSA-87", ReadinessClassical},
		{"SecP384r1MLKEM1024", "ECDSA P-384", ReadinessPQKeyExchange},
		{"X25519MLKEM768", "", ReadinessPQKeyExchange},
		{"SecP384r1MLKEM1024", "ML-DSA-87", ReadinessPostQuantum},
		{"SecP384r1MLKEM1024", "ML-DSA-65", ReadinessPostQuantum},
	}
	for _, tc := range cases {
		if got := CryptoReadiness(tc.group, tc.key); got != tc.want {
			t.Errorf("CryptoReadiness(%q, %q) = %q, want %q", tc.group, tc.key, got, tc.want)
		}
	}
}
