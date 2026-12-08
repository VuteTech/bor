// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/VuteTech/Bor/server/internal/database"
)

// Names of the backends.
const (
	BackendBuiltin      = "builtin"
	BackendVaultTransit = "vault-transit"
	BackendVaultKV      = "vault-kv"
)

// Backend protects the value of a secret. It fills and reads the
// protected columns of the record; the store owns everything else.
type Backend interface {
	Name() string
	// Put protects v for the record, which carries its id and version.
	Put(ctx context.Context, rec *database.SecretRow, v Value) error
	// Get returns the value of the record.
	Get(ctx context.Context, rec *database.SecretRow) (Value, error)
	// Delete removes what the backend keeps outside the database.
	Delete(ctx context.Context, rec *database.SecretRow) error
	// Rewrap protects the value again under the newest key, without
	// exposing it where the backend can avoid that. It reports whether
	// the record changed.
	Rewrap(ctx context.Context, rec *database.SecretRow) (bool, error)
	// Health reports whether the backend can be used.
	Health(ctx context.Context) error
}

// ErrNoKey is returned when the server has no key-encryption key.
var ErrNoKey = errors.New("the server has no key to encrypt secrets with: " +
	"set BOR_MASTER_KEY_FILE (security.master_key_file) and restart the server")

// Sealer encrypts and decrypts with the server's key-encryption key.
// *escrow.Service implements it.
type Sealer interface {
	Configured() bool
	KEKID() string
	Seal(plaintext []byte, volumeID, luksUUID, escrowID string) (wrappedDEK, ciphertext []byte, kekID string, err error)
	Open(wrappedDEK, ciphertext []byte, kekID, volumeID, luksUUID, escrowID string) ([]byte, error)
}

// aadScope separates secrets from everything else the key-encryption
// key protects. The id and the version of the secret complete the
// associated data, so a row cannot be copied onto another secret or
// rolled back to an older value.
const aadScope = "bor-secret-v1"

type builtinBackend struct {
	sealer Sealer
}

// NewBuiltinBackend keeps values in the database, each encrypted with
// its own key (AES-256-GCM) that the key-encryption key wraps.
func NewBuiltinBackend(s Sealer) Backend { return &builtinBackend{sealer: s} }

func (b *builtinBackend) Name() string { return BackendBuiltin }

func (b *builtinBackend) ready() error {
	if b.sealer == nil || !b.sealer.Configured() {
		return ErrNoKey
	}
	return nil
}

func (b *builtinBackend) Put(_ context.Context, rec *database.SecretRow, v Value) error {
	if err := b.ready(); err != nil {
		return err
	}
	wrapped, ct, kekID, err := b.sealer.Seal(v.Reveal(), aadScope, rec.ID, strconv.Itoa(rec.Version))
	if err != nil {
		return fmt.Errorf("failed to encrypt the secret: %w", err)
	}
	rec.WrappedDEK, rec.Ciphertext, rec.KEKID, rec.ExternalRef = wrapped, ct, kekID, ""
	return nil
}

func (b *builtinBackend) Get(_ context.Context, rec *database.SecretRow) (Value, error) {
	if err := b.ready(); err != nil {
		return Value{}, err
	}
	plain, err := b.sealer.Open(rec.WrappedDEK, rec.Ciphertext, rec.KEKID, aadScope, rec.ID, strconv.Itoa(rec.Version))
	if err != nil {
		return Value{}, fmt.Errorf("failed to decrypt the secret: %w", err)
	}
	return NewValueBytes(plain), nil
}

func (b *builtinBackend) Delete(context.Context, *database.SecretRow) error { return nil }

func (b *builtinBackend) Rewrap(ctx context.Context, rec *database.SecretRow) (bool, error) {
	if err := b.ready(); err != nil {
		return false, err
	}
	if rec.KEKID == b.sealer.KEKID() {
		return false, nil
	}
	v, err := b.Get(ctx, rec)
	if err != nil {
		return false, err
	}
	defer v.Wipe()
	if err := b.Put(ctx, rec, v); err != nil {
		return false, err
	}
	return true, nil
}

func (b *builtinBackend) Health(context.Context) error { return b.ready() }
