// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/server/internal/database"
)

func TestAESEncryptDecrypt_Roundtrip(t *testing.T) {
	key := deriveAESKey("test-passphrase")
	plaintext := []byte("JBSWY3DPEHPK3PXP")

	ct, err := aesEncrypt(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	pt, err := aesDecrypt(key, ct)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Errorf("roundtrip = %q, want %q", pt, plaintext)
	}
}

func TestAESDecrypt_WrongKeyFails(t *testing.T) {
	ct, err := aesEncrypt(deriveAESKey("key-a"), []byte("secret"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := aesDecrypt(deriveAESKey("key-b"), ct); err == nil {
		t.Error("decrypt with wrong key should fail")
	}
}

func TestDeriveAESKey_DistinctFromLegacy(t *testing.T) {
	current := deriveAESKey("passphrase")
	legacy := deriveLegacyAESKey("passphrase")
	if len(current) != 32 || len(legacy) != 32 {
		t.Fatalf("key lengths = %d, %d, want 32", len(current), len(legacy))
	}
	if bytes.Equal(current, legacy) {
		t.Error("HKDF-derived key must differ from legacy SHA-256 key")
	}
	if previous := deriveSHA256AESKey("passphrase"); len(previous) != 32 || bytes.Equal(current, previous) {
		t.Error("HKDF-SHA384 key must differ from the HKDF-SHA256 key")
	}
}

// TestDecryptSecret_CurrentAndLegacyKeys verifies that decryptSecret handles
// both current (HKDF) and legacy (raw SHA-256) ciphertexts, and rejects
// ciphertexts encrypted under an unrelated key. mfaRepo is nil, so the
// legacy-migration write is skipped (nil-guarded), keeping this a pure
// crypto test.
func TestDecryptSecret_CurrentAndLegacyKeys(t *testing.T) {
	svc := &MFAService{
		aesKey:          deriveAESKey("mfa-secret"),
		previousAESKeys: [][]byte{deriveSHA256AESKey("mfa-secret"), deriveLegacyAESKey("mfa-secret")},
	}
	ctx := context.Background()

	tests := []struct {
		name    string
		key     []byte
		wantErr bool
	}{
		{"current key", svc.aesKey, false},
		{"HKDF-SHA256 key", deriveSHA256AESKey("mfa-secret"), false},
		{"legacy key", deriveLegacyAESKey("mfa-secret"), false},
		{"unrelated key", deriveAESKey("other-secret"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enc, err := aesEncrypt(tt.key, []byte("JBSWY3DPEHPK3PXP"))
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}
			row := &database.UserMFARow{UserID: "user-1", TOTPSecret: enc}
			secret, err := svc.decryptSecret(ctx, row)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("decryptSecret: %v", err)
			}
			if secret != "JBSWY3DPEHPK3PXP" {
				t.Errorf("secret = %q, want %q", secret, "JBSWY3DPEHPK3PXP")
			}
		})
	}
}

// xorKeyring is a keyring for tests: it checks the associated data and
// the key id like the real one.
type xorKeyring struct{ id string }

func (k xorKeyring) Configured() bool { return true }
func (k xorKeyring) KEKID() string    { return k.id }

func (k xorKeyring) Seal(plaintext []byte, a, b, c string) (wrapped, ciphertext []byte, kekID string, err error) {
	ct := make([]byte, len(plaintext))
	for i := range plaintext {
		ct[i] = plaintext[i] ^ 0x5a
	}
	return []byte(a + "|" + b + "|" + c), ct, k.id, nil
}

func (k xorKeyring) Open(wrapped, ciphertext []byte, kekID, a, b, c string) ([]byte, error) {
	if string(wrapped) != a+"|"+b+"|"+c || (kekID != k.id && kekID != "old") {
		return nil, errors.New("wrong key or associated data")
	}
	out := make([]byte, len(ciphertext))
	for i := range ciphertext {
		out[i] = ciphertext[i] ^ 0x5a
	}
	return out, nil
}

func TestTOTPSecretUnderTheKeyring(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	ctx := context.Background()
	jwt := &MFAService{aesKey: deriveAESKey("jwt-1"), previousAESKeys: [][]byte{deriveSHA256AESKey("jwt-1"), deriveLegacyAESKey("jwt-1")}}
	old, err := jwt.encryptSecret("u1", []byte(secret))
	if err != nil || strings.HasPrefix(old, totpKeyringPrefix) {
		t.Fatalf("without a keyring: %v %q", err, old)
	}

	svc := (&MFAService{aesKey: deriveAESKey("jwt-1"), previousAESKeys: [][]byte{deriveSHA256AESKey("jwt-1"), deriveLegacyAESKey("jwt-1")}}).WithKeyring(xorKeyring{id: "k1"})
	// A secret from before is still read.
	if got, derr := svc.decryptSecret(ctx, &database.UserMFARow{UserID: "u1", TOTPSecret: old}); derr != nil || got != secret {
		t.Fatalf("old secret: %v", derr)
	}
	enc, err := svc.encryptSecret("u1", []byte(secret))
	if err != nil || !strings.HasPrefix(enc, totpKeyringPrefix+"k1:") || strings.Contains(enc, secret) {
		t.Fatalf("with a keyring: %v %q", err, enc)
	}
	if got, derr := svc.decryptSecret(ctx, &database.UserMFARow{UserID: "u1", TOTPSecret: enc}); derr != nil || got != secret {
		t.Fatalf("round trip: %v", derr)
	}
	// It no longer depends on the JWT secret.
	rotated := (&MFAService{aesKey: deriveAESKey("jwt-2"), previousAESKeys: [][]byte{deriveSHA256AESKey("jwt-2"), deriveLegacyAESKey("jwt-2")}}).WithKeyring(xorKeyring{id: "k1"})
	if got, derr := rotated.decryptSecret(ctx, &database.UserMFARow{UserID: "u1", TOTPSecret: enc}); derr != nil || got != secret {
		t.Errorf("after a change of the JWT secret: %v", derr)
	}
	// A row copied onto another user is refused.
	if _, derr := svc.decryptSecret(ctx, &database.UserMFARow{UserID: "u2", TOTPSecret: enc}); derr == nil {
		t.Error("a secret copied from another user was accepted")
	}
	// Without the key it fails closed instead of guessing.
	if _, derr := jwt.decryptSecret(ctx, &database.UserMFARow{UserID: "u1", TOTPSecret: enc}); derr == nil {
		t.Error("a keyring secret was read without the keyring")
	}
	for _, bad := range []string{"kek1:", "kek1:k1:x", "kek1:k1:!!:!!", "kek1:k1:AAAA:AAAA:AAAA"} {
		if _, derr := svc.decryptSecret(ctx, &database.UserMFARow{UserID: "u1", TOTPSecret: bad}); derr == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
