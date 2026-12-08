// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package escrow

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testFileWrapper(t *testing.T, id string) KeyWrapper {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, bytes.Repeat([]byte{byte(len(id))}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := NewFileWrapper(FileKEKConfig{Path: path, ID: id})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestPKCS11KEKConfigCheck(t *testing.T) {
	full := PKCS11KEKConfig{Lib: "/lib.so", TokenLabel: "t", KeyLabel: "bor-kek"}
	tests := []struct {
		name   string
		mutate func(c *PKCS11KEKConfig)
		ok     bool
	}{
		{"complete", func(*PKCS11KEKConfig) {}, true},
		{"with previous", func(c *PKCS11KEKConfig) { c.PreviousKeyLabels = []string{"bor-kek-2025"} }, true},
		{"no library", func(c *PKCS11KEKConfig) { c.Lib = "" }, false},
		{"no token", func(c *PKCS11KEKConfig) { c.TokenLabel = "" }, false},
		{"no key label", func(c *PKCS11KEKConfig) { c.KeyLabel = "" }, false},
		{"colon in label", func(c *PKCS11KEKConfig) { c.KeyLabel = "a:b" }, false},
		{"space in previous label", func(c *PKCS11KEKConfig) { c.PreviousKeyLabels = []string{"old key"} }, false},
		{"previous equals current", func(c *PKCS11KEKConfig) { c.PreviousKeyLabels = []string{"bor-kek"} }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := full
			tc.mutate(&c)
			if err := c.check(); (err == nil) != tc.ok {
				t.Fatalf("check() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
	var missing *PKCS11KEKConfig
	if missing.check() == nil {
		t.Fatal("a nil configuration must be refused")
	}
}

func TestWithPrevious(t *testing.T) {
	oldW, newW := testFileWrapper(t, "file-1"), testFileWrapper(t, "token-key")
	if got := WithPrevious(newW, nil); got != newW {
		t.Fatal("without a previous wrapper the current one is returned")
	}
	oldSvc := NewService(oldW)
	wrapped, ct, kekID, err := oldSvc.Seal([]byte("recovery"), "vol", "uuid", "id")
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService(WithPrevious(newW, oldW))
	if svc.KEKID() != "token-key" {
		t.Fatalf("KEKID = %q, want the current key", svc.KEKID())
	}
	got, err := svc.Open(wrapped, ct, kekID, "vol", "uuid", "id")
	if err != nil || string(got) != "recovery" {
		t.Fatalf("a record of the previous key must stay readable: %q, %v", got, err)
	}
	w2, ct2, id2, err := svc.Rewrap(wrapped, ct, kekID, "vol", "uuid", "id")
	if err != nil || id2 != "token-key" {
		t.Fatalf("Rewrap: id %q, %v", id2, err)
	}
	// After the rewrap the previous key is no longer needed.
	got, err = NewService(newW).Open(w2, ct2, id2, "vol", "uuid", "id")
	if err != nil || string(got) != "recovery" {
		t.Fatalf("the rewrapped record must open with the current key alone: %q, %v", got, err)
	}
	if _, err = svc.Open(wrapped, ct, "file-9", "vol", "uuid", "id"); !errors.Is(err, ErrUnknownKEK) {
		t.Fatalf("a key that neither wrapper knows: %v, want ErrUnknownKEK", err)
	}
	// A record of the current key that fails to open is not retried
	// with the previous one.
	w2[len(w2)-1] ^= 1
	if _, err = svc.Open(w2, ct2, id2, "vol", "uuid", "id"); err == nil || errors.Is(err, ErrUnknownKEK) {
		t.Fatalf("a damaged record: %v", err)
	}
}
