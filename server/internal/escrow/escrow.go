// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package escrow is the envelope encryption of the shared platform for
// this product: LUKS recovery keys, named secrets and the private keys of
// modules are sealed under the server's key-encryption key. The product
// is given here once, so the rest of the server need not name it.
package escrow

import (
	platform "dev.vute.tech/Bor/platform/escrow"

	"github.com/VuteTech/Bor/server/internal/product"
)

// The types below are those of the shared platform.

// Service is the type of the same name of the platform package.
type Service = platform.Service

// KeyWrapper is the type of the same name of the platform package.
type KeyWrapper = platform.KeyWrapper

// FileKEKConfig is the type of the same name of the platform package.
type FileKEKConfig = platform.FileKEKConfig

// PKCS11KEKConfig is the type of the same name of the platform package.
type PKCS11KEKConfig = platform.PKCS11KEKConfig

// The errors of the platform package.
var (
	ErrNoKEK      = platform.ErrNoKEK
	ErrUnknownKEK = platform.ErrUnknownKEK
)

// NewService returns the escrow service. A nil wrapper is allowed: every
// operation then fails closed with ErrNoKEK.
func NewService(wrapper KeyWrapper) *Service { return platform.NewService(product.Brand, wrapper) }

// NewFileWrapper loads the key-encryption key from a file.
func NewFileWrapper(cfg FileKEKConfig) (KeyWrapper, error) { //nolint:gocritic // hugeParam: the signature the callers know
	cfg.Product = product.Brand
	return platform.NewFileWrapper(cfg)
}

// NewPKCS11Wrapper uses a key-encryption key on a PKCS#11 token.
func NewPKCS11Wrapper(cfg *PKCS11KEKConfig) (KeyWrapper, error) {
	c := *cfg
	c.Product = product.Brand
	return platform.NewPKCS11Wrapper(&c)
}

// WithPrevious returns a wrapper that wraps with current and also unwraps
// what previous wrapped.
func WithPrevious(current, previous KeyWrapper) KeyWrapper {
	return platform.WithPrevious(current, previous)
}

// ParsePreviousKEKFiles parses "id=path" entries.
func ParsePreviousKEKFiles(entries []string) (map[string]string, error) {
	return platform.ParsePreviousKEKFiles(entries)
}
