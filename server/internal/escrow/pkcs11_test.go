// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build pkcs11

package escrow

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// These tests need a PKCS#11 token, for example SoftHSM:
//
//	BOR_TEST_PKCS11_LIB=/usr/lib/softhsm/libsofthsm2.so
//	BOR_TEST_PKCS11_TOKEN_LABEL=bor-test
//	BOR_TEST_PKCS11_PIN=123456
//
// They create keys on the token and leave them there.
func testTokenConfig(t *testing.T, label string, previous ...string) *PKCS11KEKConfig {
	t.Helper()
	lib := os.Getenv("BOR_TEST_PKCS11_LIB")
	if lib == "" {
		t.Skip("BOR_TEST_PKCS11_LIB is not set")
	}
	return &PKCS11KEKConfig{
		Lib: lib, TokenLabel: os.Getenv("BOR_TEST_PKCS11_TOKEN_LABEL"), PIN: os.Getenv("BOR_TEST_PKCS11_PIN"),
		KeyLabel: label, PreviousKeyLabels: previous,
	}
}

func uniqueLabel(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

func TestPKCS11WrapperRoundTrip(t *testing.T) {
	label := uniqueLabel("kek")
	w, err := NewPKCS11Wrapper(testTokenConfig(t, label))
	if err != nil {
		t.Fatalf("NewPKCS11Wrapper: %v", err)
	}
	if w.KEKID() != "pkcs11-"+label {
		t.Fatalf("KEKID = %q", w.KEKID())
	}
	dek := bytes.Repeat([]byte{7}, 32)
	wrapped, err := w.Wrap(dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("the wrapped key contains the key")
	}
	again, err := w.Wrap(dek)
	if err != nil || bytes.Equal(wrapped, again) {
		t.Fatalf("every wrap uses a fresh nonce: %v", err)
	}
	got, err := w.Unwrap(w.KEKID(), wrapped)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap: %v", err)
	}

	// A second wrapper finds the same key on the token instead of
	// generating another one.
	w2, err := NewPKCS11Wrapper(testTokenConfig(t, label))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got, err = w2.Unwrap(w2.KEKID(), wrapped); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap after reopening: %v", err)
	}

	tampered := append([]byte(nil), wrapped...)
	tampered[len(tampered)-1] ^= 1
	if _, err = w.Unwrap(w.KEKID(), tampered); err == nil {
		t.Fatal("a modified wrapped key must not unwrap")
	}
	if _, err = w.Unwrap(w.KEKID(), wrapped[:4]); err == nil {
		t.Fatal("a truncated wrapped key must not unwrap")
	}
	if _, err = w.Unwrap("pkcs11-other", wrapped); !errors.Is(err, ErrUnknownKEK) {
		t.Fatalf("unknown key id: %v, want ErrUnknownKEK", err)
	}
}

func TestPKCS11WrapperPreviousKey(t *testing.T) {
	oldLabel, newLabel := uniqueLabel("kek-old"), uniqueLabel("kek-new")
	oldW, err := NewPKCS11Wrapper(testTokenConfig(t, oldLabel))
	if err != nil {
		t.Fatal(err)
	}
	oldSvc := NewService(oldW)
	wrapped, ct, kekID, err := oldSvc.Seal([]byte("recovery"), "vol", "uuid", "id")
	if err != nil {
		t.Fatal(err)
	}

	// Without the previous label the record is unreadable.
	alone, err := NewPKCS11Wrapper(testTokenConfig(t, newLabel))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewService(alone).Open(wrapped, ct, kekID, "vol", "uuid", "id"); !errors.Is(err, ErrUnknownKEK) {
		t.Fatalf("err = %v, want ErrUnknownKEK", err)
	}

	both, err := NewPKCS11Wrapper(testTokenConfig(t, newLabel, oldLabel))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(both)
	w2, ct2, id2, err := svc.Rewrap(wrapped, ct, kekID, "vol", "uuid", "id")
	if err != nil || id2 != "pkcs11-"+newLabel {
		t.Fatalf("Rewrap: id %q, %v", id2, err)
	}
	got, err := NewService(alone).Open(w2, ct2, id2, "vol", "uuid", "id")
	if err != nil || string(got) != "recovery" {
		t.Fatalf("open after rewrap: %q, %v", got, err)
	}

	// A previous key is never generated: a wrong label is an error.
	if _, err = NewPKCS11Wrapper(testTokenConfig(t, newLabel, uniqueLabel("absent"))); err == nil {
		t.Fatal("a previous key that is not on the token must be refused")
	}
}

func TestPKCS11WrapperFromKeyFile(t *testing.T) {
	file := testFileWrapper(t, "file-1")
	wrapped, ct, kekID, err := NewService(file).Seal([]byte("recovery"), "vol", "uuid", "id")
	if err != nil {
		t.Fatal(err)
	}
	token, err := NewPKCS11Wrapper(testTokenConfig(t, uniqueLabel("kek")))
	if err != nil {
		t.Fatal(err)
	}
	w2, ct2, id2, err := NewService(WithPrevious(token, file)).Rewrap(wrapped, ct, kekID, "vol", "uuid", "id")
	if err != nil {
		t.Fatalf("Rewrap from the key file to the token: %v", err)
	}
	got, err := NewService(token).Open(w2, ct2, id2, "vol", "uuid", "id")
	if err != nil || string(got) != "recovery" {
		t.Fatalf("open with the token alone: %q, %v", got, err)
	}
}

func TestPKCS11WrapperUnknownToken(t *testing.T) {
	// A wrong PIN is not tested here: the tests above leave the token
	// logged in for this process, and a token ignores a second login.
	cfg := testTokenConfig(t, uniqueLabel("kek"))
	cfg.TokenLabel = "no-such-token"
	if _, err := NewPKCS11Wrapper(cfg); err == nil {
		t.Fatal("an unknown token must be refused")
	}
}
