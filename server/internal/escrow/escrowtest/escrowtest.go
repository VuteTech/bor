// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package escrowtest has the key-encryption key that protects the stored
// values in the tests of other packages.
package escrowtest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/VuteTech/Bor/server/internal/escrow"
)

// Keyring returns a service with the key "file-1", which is the bytes 0 to
// 31. The values that earlier releases stored in tests are sealed with it.
func Keyring(t testing.TB) *escrow.Service {
	t.Helper()
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i)
	}
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, kek, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper, err := escrow.NewFileWrapper(escrow.FileKEKConfig{Path: path, ID: "file-1"})
	if err != nil {
		t.Fatal(err)
	}
	return escrow.NewService(wrapper)
}
