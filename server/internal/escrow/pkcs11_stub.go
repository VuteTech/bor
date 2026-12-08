// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build !pkcs11

package escrow

import "errors"

// ErrPKCS11NotCompiled is returned by NewPKCS11Wrapper in builds without
// the pkcs11 build tag.
var ErrPKCS11NotCompiled = errors.New(
	"escrow: PKCS#11 support is not compiled in: " +
		"rebuild the server with 'make server-pkcs11' (build tag pkcs11, CGO enabled)",
)

// NewPKCS11Wrapper is not available in this build.
func NewPKCS11Wrapper(cfg *PKCS11KEKConfig) (KeyWrapper, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	return nil, ErrPKCS11NotCompiled
}
