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

// LoginAttemptRepository counts failed sign-in attempts per account name in
// the login_attempts table.
type LoginAttemptRepository struct {
	db *DB
}

// NewLoginAttemptRepository creates a new LoginAttemptRepository.
func NewLoginAttemptRepository(db *DB) *LoginAttemptRepository {
	return &LoginAttemptRepository{db: db}
}

// LockedUntil returns until when the account is closed, or the zero time
// when it is open.
func (r *LoginAttemptRepository) LockedUntil(ctx context.Context, account string) (time.Time, error) {
	var until time.Time
	err := r.db.QueryRowContext(ctx,
		`SELECT locked_until FROM login_attempts WHERE account = $1 AND locked_until > now()`, account).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read the sign-in lock: %w", err)
	}
	return until, nil
}

// RecordFailure counts one failed attempt. Failures older than window are
// forgotten; with limit failures inside the window the account is closed
// for lock, and the returned time says until when (zero: still open).
func (r *LoginAttemptRepository) RecordFailure(ctx context.Context, account string, limit int, window, lock time.Duration) (time.Time, error) {
	windowSeconds := window.Seconds()
	// Rows nobody needs any more: the name is whatever was typed, so the
	// table must not grow with every guess.
	if _, err := r.db.ExecContext(ctx,
		`DELETE FROM login_attempts
		 WHERE first_failure_at < now() - make_interval(secs => $1)
		   AND (locked_until IS NULL OR locked_until < now())`, windowSeconds); err != nil {
		return time.Time{}, fmt.Errorf("prune sign-in attempts: %w", err)
	}

	var failures int
	err := r.db.QueryRowContext(ctx,
		`INSERT INTO login_attempts (account, failures, first_failure_at)
		 VALUES ($1, 1, now())
		 ON CONFLICT (account) DO UPDATE SET
		   failures = CASE
		     WHEN login_attempts.first_failure_at < now() - make_interval(secs => $2) THEN 1
		     ELSE login_attempts.failures + 1 END,
		   first_failure_at = CASE
		     WHEN login_attempts.first_failure_at < now() - make_interval(secs => $2) THEN now()
		     ELSE login_attempts.first_failure_at END
		 RETURNING failures`, account, windowSeconds).Scan(&failures)
	if err != nil {
		return time.Time{}, fmt.Errorf("count the failed sign-in: %w", err)
	}
	if failures < limit {
		return time.Time{}, nil
	}

	// Closed: the count starts again when the lock is over.
	var until time.Time
	err = r.db.QueryRowContext(ctx,
		`UPDATE login_attempts
		 SET locked_until = now() + make_interval(secs => $2), failures = 0, first_failure_at = now()
		 WHERE account = $1
		 RETURNING locked_until`, account, lock.Seconds()).Scan(&until)
	if err != nil {
		return time.Time{}, fmt.Errorf("close the account: %w", err)
	}
	return until, nil
}

// Reset forgets the failed attempts of an account.
func (r *LoginAttemptRepository) Reset(ctx context.Context, account string) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM login_attempts WHERE account = $1`, account); err != nil {
		return fmt.Errorf("reset sign-in attempts: %w", err)
	}
	return nil
}
