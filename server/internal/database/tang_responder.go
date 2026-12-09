// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrTangKeyNotFound is returned when no responder key matches.
var ErrTangKeyNotFound = errors.New("tang key not found")

// TangKeyRow is a responder key with its sealed private scalar. It never
// leaves the database/services layer.
type TangKeyRow struct {
	ID         string
	NodeID     string // empty for a signing key
	NodeName   string
	Thumbprint string
	PublicJWK  []byte
	KEKID      string
	WrappedDEK []byte
	Ciphertext []byte
	Status     string
	DisabledAt *time.Time
	LastUsedAt *time.Time
	UseCount   int64
}

// TangResponderRepository stores the built-in Tang responder's keys.
type TangResponderRepository struct {
	db *DB
}

// NewTangResponderRepository creates a TangResponderRepository.
func NewTangResponderRepository(db *DB) *TangResponderRepository {
	return &TangResponderRepository{db: db}
}

// LatestSigningKey returns the newest signing key.
func (r *TangResponderRepository) LatestSigningKey(ctx context.Context) (*TangKeyRow, error) {
	var k TangKeyRow
	err := r.db.QueryRowContext(ctx, `
		SELECT id, thumbprint, public_jwk, kek_id, wrapped_dek, ciphertext
		FROM tang_signing_keys ORDER BY created_at DESC LIMIT 1`).
		Scan(&k.ID, &k.Thumbprint, &k.PublicJWK, &k.KEKID, &k.WrappedDEK, &k.Ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTangKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("tang: get signing key: %w", err)
	}
	return &k, nil
}

// InsertSigningKey stores a signing key.
func (r *TangResponderRepository) InsertSigningKey(ctx context.Context, k *TangKeyRow) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO tang_signing_keys (id, thumbprint, public_jwk, kek_id, wrapped_dek, ciphertext)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		k.ID, k.Thumbprint, k.PublicJWK, k.KEKID, k.WrappedDEK, k.Ciphertext)
	if err != nil {
		return fmt.Errorf("tang: insert signing key: %w", err)
	}
	return nil
}

const tangNodeKeyColumns = `k.id, k.node_id, n.name, k.thumbprint, k.public_jwk, k.kek_id, k.wrapped_dek,
	k.ciphertext, k.status, k.disabled_at, k.last_used_at, k.use_count`

func scanTangNodeKey(row *sql.Row) (*TangKeyRow, error) {
	var (
		k                    TangKeyRow
		disabledAt, lastUsed sql.NullTime
	)
	err := row.Scan(&k.ID, &k.NodeID, &k.NodeName, &k.Thumbprint, &k.PublicJWK, &k.KEKID, &k.WrappedDEK,
		&k.Ciphertext, &k.Status, &disabledAt, &lastUsed, &k.UseCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTangKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("tang: get node key: %w", err)
	}
	if disabledAt.Valid {
		k.DisabledAt = &disabledAt.Time
	}
	if lastUsed.Valid {
		k.LastUsedAt = &lastUsed.Time
	}
	return &k, nil
}

// NodeKeyByNode returns a node's exchange key.
func (r *TangResponderRepository) NodeKeyByNode(ctx context.Context, nodeID string) (*TangKeyRow, error) {
	return scanTangNodeKey(r.db.QueryRowContext(ctx,
		`SELECT `+tangNodeKeyColumns+` FROM tang_node_keys k JOIN nodes n ON n.id = k.node_id WHERE k.node_id = $1`, nodeID))
}

// NodeKeyByThumbprint returns the exchange key a recovery request names.
func (r *TangResponderRepository) NodeKeyByThumbprint(ctx context.Context, thumbprint string) (*TangKeyRow, error) {
	return scanTangNodeKey(r.db.QueryRowContext(ctx,
		`SELECT `+tangNodeKeyColumns+` FROM tang_node_keys k JOIN nodes n ON n.id = k.node_id WHERE k.thumbprint = $1`, thumbprint))
}

// InsertNodeKey stores a node's exchange key. When the node already has
// one (a concurrent call won), nothing is written and false is returned.
func (r *TangResponderRepository) InsertNodeKey(ctx context.Context, k *TangKeyRow) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO tang_node_keys (id, node_id, thumbprint, public_jwk, kek_id, wrapped_dek, ciphertext)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (node_id) DO NOTHING`,
		k.ID, k.NodeID, k.Thumbprint, k.PublicJWK, k.KEKID, k.WrappedDEK, k.Ciphertext)
	if err != nil {
		return false, fmt.Errorf("tang: insert node key: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecordUse counts one answered recovery request.
func (r *TangResponderRepository) RecordUse(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE tang_node_keys SET use_count = use_count + 1, last_used_at = NOW() WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("tang: record use: %w", err)
	}
	return nil
}

// DisableNodeKey stops a node's key from answering. It reports whether an
// active key was disabled.
func (r *TangResponderRepository) DisableNodeKey(ctx context.Context, nodeID, reason string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE tang_node_keys SET status = 'disabled', disabled_reason = $2, disabled_at = NOW()
		WHERE node_id = $1 AND status = 'active'`, nodeID, reason)
	if err != nil {
		return false, fmt.Errorf("tang: disable node key: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
