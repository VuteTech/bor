// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"fmt"
	"time"
)

// UsedTokenRepository remembers the single-use tokens that were used.
type UsedTokenRepository struct {
	db *DB
}

// NewUsedTokenRepository creates a UsedTokenRepository.
func NewUsedTokenRepository(db *DB) *UsedTokenRepository {
	return &UsedTokenRepository{db: db}
}

// MarkUsed records the token id as used until expiresAt. It returns false
// when it already was, on this or any other server.
func (r *UsedTokenRepository) MarkUsed(ctx context.Context, id string, expiresAt time.Time) (bool, error) {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM used_tokens WHERE expires_at < NOW() - INTERVAL '1 hour'`); err != nil {
		return false, fmt.Errorf("used tokens: remove expired: %w", err)
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO used_tokens (id, expires_at) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`, id, expiresAt)
	if err != nil {
		return false, fmt.Errorf("used tokens: record: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("used tokens: record: %w", err)
	}
	return n > 0, nil
}

// IsUsed reports whether the token id was used.
func (r *UsedTokenRepository) IsUsed(ctx context.Context, id string) (bool, error) {
	var used bool
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM used_tokens WHERE id = $1)`, id).Scan(&used); err != nil {
		return false, fmt.Errorf("used tokens: look up: %w", err)
	}
	return used, nil
}
