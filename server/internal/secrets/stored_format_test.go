// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"encoding/base64"
	"testing"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow/escrowtest"
)

// The values below were written by the named releases. If this test fails,
// existing installations lose data: fix the code, never the values.
func TestGetStoredSecret(t *testing.T) {
	wrapped, err := base64.StdEncoding.DecodeString("303VX4EJ2/HKyeeFx281H/OCB5wlK3WZ+srbcXeOejmBzQQFc5c93xJH+6+68DETpkNy+64yMfmDejnG")
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString("+l9lZpyKLBsTL4FNMoWBnrue9aCygJROT0AZ9IUxaMltGemCOzi5")
	if err != nil {
		t.Fatal(err)
	}
	row := &database.SecretRow{ID: "secret-1", Version: 3, KEKID: "file-1", WrappedDEK: wrapped, Ciphertext: ciphertext}
	v, err := NewBuiltinBackend(escrowtest.Keyring(t)).Get(t.Context(), row)
	if err != nil || string(v.Reveal()) != "vault-value" {
		t.Errorf("0.11.0: %q, %v", v.Reveal(), err)
	}
}
