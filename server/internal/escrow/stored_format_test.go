// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package escrow_test

import (
	"encoding/base64"
	"testing"

	"github.com/VuteTech/Bor/server/internal/escrow/escrowtest"
)

// The values below were written by the named releases. If this test fails,
// existing installations lose data: fix the code, never the values.
func TestOpenStoredRecoveryKey(t *testing.T) {
	keyring := escrowtest.Keyring(t)
	for release, stored := range map[string]struct{ wrapped, ciphertext string }{
		"0.10.1": {
			"0Ln2vZ4a6y5qilTTv2fEHKXJuD1uFTppw2ug40Hv5ADWIK7kgDvqNR9jn5M8x7T9KYN+yR1GGt1vCizl",
			"geDNXF1dgE1X87OE5IDLZlKf8XI2uUOQpiI7kqsXz0cjquVzQTrIgGY=",
		},
		"0.11.0": {
			"/GIEA4Hid6KkPF01VUSFI/+zOB1BxkOMH+x5mPItG8ayBuWuXmEP6wVykDtiSa24ZICdO3dlodMOFblK",
			"xibSN+AjXmUDetg5Q1ibgM33Gn9XU4Lit4DDYOZCc8RiVojqwr+IEng=",
		},
	} {
		wrapped, err := base64.StdEncoding.DecodeString(stored.wrapped)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err := base64.StdEncoding.DecodeString(stored.ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		if key, err := keyring.Open(wrapped, ciphertext, "file-1", "vol-1", "luks-1", "escrow-1"); err != nil || string(key) != "123456-123456" {
			t.Errorf("%s: %q, %v", release, key, err)
		}
	}
}
