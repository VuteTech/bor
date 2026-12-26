// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"testing"

	"github.com/VuteTech/Bor/server/internal/escrow/escrowtest"
)

// The values below were written by the named releases. If this test fails,
// existing installations lose data: fix the code, never the values.
func TestOpenStoredExtensionSecrets(t *testing.T) {
	h := &host{name: "sso", deps: &Deps{SecretRoot: "upgrade-test-root", Keyring: escrowtest.Keyring(t)}}
	for release, stored := range map[string]string{
		"0.10.1": "zDWNqv_dUdbxtvZBVmbMPw9UiuX4saDZv0qvdgHt7GIdl5PW8wIMyTM",
		"0.11.0": "pWJZ9Y_q7TlSzunJSMEwglnN9FQCZMb0yw0qQuDNtDu6iAtYiGZPUpU",
	} {
		if v, err := h.Secrets().Open(stored); err != nil || string(v) != "client-secret" {
			t.Errorf("%s: %q, %v", release, v, err)
		}
	}
	const protected = "kek1:file-1:qdHZtswlw0wReAoKz8iQNB37zsmjkdIR8wFa9DZL6J0YDYP9w5Gi9o8DiS7FNAru4G/XGySkVKEPxQgc:" +
		"/QJ2GTpRSLbH3Sk/qz/ZLDJ2tQz7OqbwrLpjIvlxtL5zXOcfImHtTpU"
	if v, current, err := h.SecretStore().Unprotect(protected, "connection-1"); err != nil || !current || string(v) != "client-secret" {
		t.Errorf("0.11.0 with a key-encryption key: %q, current %t, %v", v, current, err)
	}
}
