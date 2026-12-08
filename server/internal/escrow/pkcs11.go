// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build pkcs11

package escrow

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"

	"github.com/eclipse-keypont/crypto11"
)

// pkcs11Wrapper wraps DEKs with AES-256-GCM under keys that never leave
// a PKCS#11 token: the token encrypts and decrypts, the server only sees
// the per-record keys.
type pkcs11Wrapper struct {
	currentID string
	keys      map[string]cipher.AEAD // kek_id -> AES-GCM on the token
}

// NewPKCS11Wrapper opens the token and returns a KeyWrapper whose
// key-encryption key is the AES-256 key with cfg.KeyLabel. A key that
// does not exist yet is generated on the token (not extractable). The
// PKCS#11 session pool stays open for the lifetime of the process.
func NewPKCS11Wrapper(cfg *PKCS11KEKConfig) (KeyWrapper, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	ctx, err := crypto11.Configure(&crypto11.Config{Path: cfg.Lib, TokenLabel: cfg.TokenLabel, Pin: cfg.PIN})
	if err != nil {
		return nil, fmt.Errorf("escrow: PKCS#11 configure (lib=%s token=%s): %w", cfg.Lib, cfg.TokenLabel, err)
	}
	w := &pkcs11Wrapper{currentID: PKCS11KEKID(cfg.KeyLabel), keys: map[string]cipher.AEAD{}}
	open := func(label string, create bool) error {
		found, findErr := ctx.FindKeys(nil, []byte(label))
		if findErr != nil {
			return fmt.Errorf("escrow: PKCS#11 key %q: %w", label, findErr)
		}
		if len(found) > 1 {
			return fmt.Errorf("escrow: token %q holds %d secret keys with the label %q: the key-encryption key must be the only one", cfg.TokenLabel, len(found), label)
		}
		var key *crypto11.SecretKey
		if len(found) == 1 {
			key = found[0]
		}
		if key == nil {
			if !create {
				return fmt.Errorf("escrow: previous PKCS#11 key %q is not on token %q", label, cfg.TokenLabel)
			}
			log.Printf("escrow: key %q not found on PKCS#11 token %q: generating an AES-256 key-encryption key there. "+
				"It cannot be exported: without a backup of the token, everything it protects is lost with the token", label, cfg.TokenLabel)
			id := make([]byte, 16)
			if _, rerr := io.ReadFull(rand.Reader, id); rerr != nil {
				return rerr
			}
			if key, findErr = ctx.GenerateSecretKeyWithLabel(id, []byte(label), 256, crypto11.CipherAES); findErr != nil {
				return fmt.Errorf("escrow: generate PKCS#11 key %q: %w", label, findErr)
			}
		}
		aead, gcmErr := key.NewGCM()
		if gcmErr != nil {
			return fmt.Errorf("escrow: PKCS#11 key %q cannot do AES-GCM: %w", label, gcmErr)
		}
		w.keys[PKCS11KEKID(label)] = aead
		return nil
	}
	if err = open(cfg.KeyLabel, true); err != nil {
		_ = ctx.Close()
		return nil, err
	}
	for _, label := range cfg.PreviousKeyLabels {
		if err = open(label, false); err != nil {
			_ = ctx.Close()
			return nil, err
		}
	}
	// Prove that the token does what is needed before anything depends
	// on it: a key without the encrypt and decrypt usage, or a token
	// without AES-GCM, would otherwise fail at the first secret.
	probe := make([]byte, 32)
	wrapped, err := w.Wrap(probe)
	if err == nil {
		_, err = w.Unwrap(w.currentID, wrapped)
	}
	if err != nil {
		_ = ctx.Close()
		return nil, fmt.Errorf("escrow: PKCS#11 key %q failed a wrap and unwrap test: %w", cfg.KeyLabel, err)
	}
	return w, nil
}

// KEKID implements KeyWrapper.
func (w *pkcs11Wrapper) KEKID() string { return w.currentID }

// Wrap implements KeyWrapper.
func (w *pkcs11Wrapper) Wrap(dek []byte) ([]byte, error) {
	aead := w.keys[w.currentID]
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	// crypto11 panics on a token error inside Seal.
	var out []byte
	err := guard(func() { out = aead.Seal(nonce, nonce, dek, []byte(dekAADPrefix+"|"+w.currentID)) })
	if err != nil {
		return nil, fmt.Errorf("escrow: wrap DEK on the PKCS#11 token: %w", err)
	}
	return out, nil
}

// Unwrap implements KeyWrapper.
func (w *pkcs11Wrapper) Unwrap(kekID string, wrapped []byte) ([]byte, error) {
	aead, ok := w.keys[kekID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKEK, kekID)
	}
	if len(wrapped) < aead.NonceSize() {
		return nil, errors.New("escrow: wrapped DEK is too short")
	}
	var (
		dek     []byte
		openErr error
	)
	err := guard(func() {
		dek, openErr = aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], []byte(dekAADPrefix+"|"+kekID))
	})
	if err == nil {
		err = openErr
	}
	if err != nil {
		return nil, fmt.Errorf("escrow: unwrap DEK (kek %q): %w", kekID, err)
	}
	return dek, nil
}

// guard turns a panic of the PKCS#11 layer into an error.
func guard(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("PKCS#11 operation failed: %v", r)
		}
	}()
	f()
	return nil
}
