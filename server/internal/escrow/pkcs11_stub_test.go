// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build !pkcs11

package escrow

import (
	"errors"
	"testing"
)

func TestPKCS11WrapperNotCompiled(t *testing.T) {
	_, err := NewPKCS11Wrapper(&PKCS11KEKConfig{Lib: "/lib.so", TokenLabel: "t", KeyLabel: "bor-kek"})
	if !errors.Is(err, ErrPKCS11NotCompiled) {
		t.Fatalf("err = %v, want ErrPKCS11NotCompiled", err)
	}
	if _, err = NewPKCS11Wrapper(&PKCS11KEKConfig{}); err == nil || errors.Is(err, ErrPKCS11NotCompiled) {
		t.Fatalf("an incomplete configuration is reported as such: %v", err)
	}
}
