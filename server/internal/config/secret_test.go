// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Without a configured secret the server keeps the one it generated: the
// next start signs with the same secret and reads what it protects.
func TestResolveJWTSecret_KeepsTheGeneratedSecret(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pki", "server-secret")

	first := resolveJWTSecret(defaultJWTSecret, file)
	if len(first) < 32 {
		t.Fatalf("generated secret has %d characters", len(first))
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatalf("the secret was not kept: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode of the secret file = %v, want 0600", info.Mode().Perm())
	}
	if second := resolveJWTSecret(defaultJWTSecret, file); second != first {
		t.Error("the next start got another secret")
	}

	// A configured secret wins and the file is not read.
	const configured = "0123456789abcdef0123456789abcdef"
	if got := resolveJWTSecret(configured, file); got != configured {
		t.Errorf("configured secret = %q", got)
	}

	// A damaged file is replaced.
	if err = os.WriteFile(file, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveJWTSecret(defaultJWTSecret, file); len(got) < 32 || got == first {
		t.Errorf("a damaged file gave %q", got)
	}
}
