// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build pkcs11

package pki

import (
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"testing"
)

// Needs a token, see scripts/test-pkcs11.sh.
func TestEnsureCAWithHSM(t *testing.T) {
	lib, label, pin := os.Getenv("BOR_TEST_PKCS11_LIB"), os.Getenv("BOR_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("BOR_TEST_PKCS11_PIN")
	if lib == "" {
		t.Skip("BOR_TEST_PKCS11_LIB is not set")
	}
	certPath := filepath.Join(t.TempDir(), "ca", "ca.crt")

	// The token has no key yet: the first start generates it.
	cert, key, err := EnsureCAWithHSM(certPath, lib, label, "bor-ca-test", pin, 0)
	if err != nil {
		t.Fatalf("EnsureCAWithHSM() on an empty token: %v", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		t.Fatal("the CA certificate does not belong to the key on the token")
	}
	chain, err := LoadCAChain(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = chain.Validate(key); err != nil {
		t.Errorf("the CA in the token cannot issue certificates: %v", err)
	}

	// The next start finds the same key and certificate.
	again, sameKey, err := EnsureCAWithHSM(certPath, lib, label, "bor-ca-test", pin, 0)
	if err != nil {
		t.Fatalf("second start: %v", err)
	}
	if !again.Equal(cert) || !pub.Equal(sameKey.Public()) {
		t.Error("second start: another CA")
	}
}
