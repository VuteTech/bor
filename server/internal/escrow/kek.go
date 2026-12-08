// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package escrow

import (
	"errors"
	"fmt"
	"regexp"
)

// PKCS11KEKConfig configures NewPKCS11Wrapper.
type PKCS11KEKConfig struct {
	// Lib is the path of the PKCS#11 library of the token.
	Lib string
	// TokenLabel selects the token; PIN logs in to it.
	TokenLabel string
	PIN        string
	// KeyLabel is the label of the AES-256 key-encryption key.
	KeyLabel string
	// PreviousKeyLabels are keys of the same token that were the
	// key-encryption key before. Records wrapped with them stay readable
	// until they have been rewrapped.
	PreviousKeyLabels []string
}

// A label is part of the key id stored on every record, and ids are used
// as fields of colon-separated values elsewhere.
var pkcs11LabelRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// PKCS11KEKID returns the key id stored on records that the token key
// with the given label wraps.
func PKCS11KEKID(label string) string { return "pkcs11-" + label }

func (c *PKCS11KEKConfig) check() error {
	if c == nil || c.Lib == "" || c.TokenLabel == "" || c.KeyLabel == "" {
		return errors.New("escrow: a PKCS#11 key-encryption key needs the library, the token label and the key label")
	}
	seen := map[string]bool{}
	for _, l := range append([]string{c.KeyLabel}, c.PreviousKeyLabels...) {
		if !pkcs11LabelRE.MatchString(l) {
			return fmt.Errorf("escrow: PKCS#11 key label %q: use letters, digits, '.', '_' and '-' (at most 64)", l)
		}
		if seen[l] {
			return fmt.Errorf("escrow: PKCS#11 key label %q is listed twice", l)
		}
		seen[l] = true
	}
	return nil
}

// chainWrapper wraps with one key-encryption key and still reads what
// another wrapper wrapped: the way from a key file to a key on a token.
type chainWrapper struct {
	current  KeyWrapper
	previous KeyWrapper
}

// WithPrevious returns a KeyWrapper that wraps with current and unwraps
// records of previous as well, so they can be rewrapped under current.
func WithPrevious(current, previous KeyWrapper) KeyWrapper {
	if previous == nil {
		return current
	}
	return &chainWrapper{current: current, previous: previous}
}

// KEKID implements KeyWrapper.
func (w *chainWrapper) KEKID() string { return w.current.KEKID() }

// Wrap implements KeyWrapper.
func (w *chainWrapper) Wrap(dek []byte) ([]byte, error) { return w.current.Wrap(dek) }

// Unwrap implements KeyWrapper.
func (w *chainWrapper) Unwrap(kekID string, wrapped []byte) ([]byte, error) {
	dek, err := w.current.Unwrap(kekID, wrapped)
	if errors.Is(err, ErrUnknownKEK) {
		return w.previous.Unwrap(kekID, wrapped)
	}
	return dek, err
}
