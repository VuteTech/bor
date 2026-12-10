// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// sha256PasswordHash builds a hash the way releases before the move to
// PBKDF2-SHA512 stored it.
func sha256PasswordHash(t *testing.T, password string) string {
	t.Helper()
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, password, salt, 600_000, 32)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$pbkdf2$sha256$600000$%s$%s", enc.EncodeToString(salt), enc.EncodeToString(key))
}

func TestPasswordHashing(t *testing.T) {
	const password = "correct horse battery"
	current, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(current, "$pbkdf2$sha512$210000$") {
		t.Fatalf("new hash = %q, want PBKDF2-SHA512", current)
	}
	old := sha256PasswordHash(t, password)

	tests := []struct {
		name     string
		stored   string
		password string
		wantErr  bool
		outdated bool
	}{
		{"current hash", current, password, false, false},
		{"current hash, wrong password", current, "wrong", true, false},
		{"SHA-256 hash of an earlier release", old, password, false, true},
		{"SHA-256 hash, wrong password", old, "wrong", true, true},
		{"unknown hash function", strings.Replace(current, "sha512", "md5", 1), password, true, true},
		{"not a PBKDF2 hash", "$2a$12$abcdefghijklmnopqrstuv", password, true, true},
		{"empty", "", password, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyPassword(tt.stored, tt.password)
			if (err != nil) != tt.wantErr {
				t.Errorf("verifyPassword error = %v, wantErr %v", err, tt.wantErr)
			}
			if got := passwordHashOutdated(tt.stored); got != tt.outdated {
				t.Errorf("passwordHashOutdated = %v, want %v", got, tt.outdated)
			}
		})
	}
}
