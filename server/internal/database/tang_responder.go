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
	CreatedAt  time.Time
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
		SELECT id, thumbprint, public_jwk, kek_id, wrapped_dek, ciphertext, created_at
		FROM tang_signing_keys ORDER BY created_at DESC, id DESC LIMIT 1`).
		Scan(&k.ID, &k.Thumbprint, &k.PublicJWK, &k.KEKID, &k.WrappedDEK, &k.Ciphertext, &k.CreatedAt)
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

// EnableNodeKey lets a disabled key answer again. It reports whether a
// disabled key was enabled.
func (r *TangResponderRepository) EnableNodeKey(ctx context.Context, nodeID string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE tang_node_keys SET status = 'active', disabled_reason = '', disabled_at = NULL
		WHERE node_id = $1 AND status = 'disabled'`, nodeID)
	if err != nil {
		return false, fmt.Errorf("tang: enable node key: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetNodeLost stamps a node as lost and closes any re-enrollment window.
func (r *TangResponderRepository) SetNodeLost(ctx context.Context, nodeID string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE nodes SET lost_at = NOW(), reenroll_until = NULL WHERE id = $1`, nodeID)
	if err != nil {
		return fmt.Errorf("mark node lost: %w", err)
	}
	return nil
}

// RestoreLostNode clears the lost stamp and opens the window in which the
// machine may enroll again into this node record. It reports whether the
// node was marked as lost.
func (r *TangResponderRepository) RestoreLostNode(ctx context.Context, nodeID string, until time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE nodes SET lost_at = NULL, reenroll_until = $2 WHERE id = $1 AND lost_at IS NOT NULL`, nodeID, until)
	if err != nil {
		return false, fmt.Errorf("restore lost node: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// NodeLostState returns when a node was marked as lost and until when it
// may enroll again; nil for either that does not apply.
func (r *TangResponderRepository) NodeLostState(ctx context.Context, nodeID string) (lostAt, reenrollUntil *time.Time, err error) {
	var lost, until sql.NullTime
	err = r.db.QueryRowContext(ctx,
		`SELECT lost_at, reenroll_until FROM nodes WHERE id = $1`, nodeID).Scan(&lost, &until)
	if err != nil {
		return nil, nil, fmt.Errorf("node lost state: %w", err)
	}
	if lost.Valid {
		lostAt = &lost.Time
	}
	if until.Valid && until.Time.After(time.Now()) {
		reenrollUntil = &until.Time
	}
	return lostAt, reenrollUntil, nil
}

// ClaimReenrollment uses up the re-enrollment window of the node with the
// given name and returns its id. The window is single-use: the statement
// clears it. ok is false when no window is open.
func (r *TangResponderRepository) ClaimReenrollment(ctx context.Context, nodeName string) (nodeID string, ok bool, err error) {
	err = r.db.QueryRowContext(ctx, `
		UPDATE nodes SET reenroll_until = NULL
		WHERE name = $1 AND lost_at IS NULL AND reenroll_until > NOW()
		RETURNING id`, nodeName).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("claim re-enrollment: %w", err)
	}
	return nodeID, true, nil
}

// CountNodeKeys returns how many nodes have an exchange key and how many
// of those are disabled.
func (r *TangResponderRepository) CountNodeKeys(ctx context.Context) (total, disabled int, err error) {
	err = r.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'disabled') FROM tang_node_keys`).Scan(&total, &disabled)
	if err != nil {
		return 0, 0, fmt.Errorf("tang: count node keys: %w", err)
	}
	return total, disabled, nil
}

// ListKeysForRewrap returns signing and node keys that are not wrapped
// with currentKEK, at most limit of each kind. NodeID is empty for a
// signing key.
func (r *TangResponderRepository) ListKeysForRewrap(ctx context.Context, currentKEK string, limit int) ([]TangKeyRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		(SELECT id, '' AS node_id, kek_id, wrapped_dek, ciphertext FROM tang_signing_keys
		  WHERE kek_id <> $1 ORDER BY created_at LIMIT $2)
		UNION ALL
		(SELECT id, node_id::text, kek_id, wrapped_dek, ciphertext FROM tang_node_keys
		  WHERE kek_id <> $1 ORDER BY created_at LIMIT $2)`, currentKEK, limit)
	if err != nil {
		return nil, fmt.Errorf("tang: list keys for rewrap: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []TangKeyRow
	for rows.Next() {
		var k TangKeyRow
		if err := rows.Scan(&k.ID, &k.NodeID, &k.KEKID, &k.WrappedDEK, &k.Ciphertext); err != nil {
			return nil, fmt.Errorf("tang: scan key for rewrap: %w", err)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// UpdateKeyWrapping stores a rewrapped key. The row is changed only while
// it still has the wrapping that was read, so a concurrent replica cannot
// overwrite a newer one.
func (r *TangResponderRepository) UpdateKeyWrapping(ctx context.Context, k *TangKeyRow, oldKEKID string) error {
	query := `UPDATE tang_node_keys SET kek_id = $2, wrapped_dek = $3, ciphertext = $4 WHERE id = $1 AND kek_id = $5`
	if k.NodeID == "" {
		query = `UPDATE tang_signing_keys SET kek_id = $2, wrapped_dek = $3, ciphertext = $4 WHERE id = $1 AND kek_id = $5`
	}
	if _, err := r.db.ExecContext(ctx, query, k.ID, k.KEKID, k.WrappedDEK, k.Ciphertext, oldKEKID); err != nil {
		return fmt.Errorf("tang: store rewrapped key: %w", err)
	}
	return nil
}
