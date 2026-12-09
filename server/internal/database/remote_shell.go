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

	"github.com/VuteTech/Bor/server/internal/models"
)

// RemoteShellRepository stores remote shell sessions.
type RemoteShellRepository struct {
	db *DB
}

// NewRemoteShellRepository creates a RemoteShellRepository.
func NewRemoteShellRepository(db *DB) *RemoteShellRepository {
	return &RemoteShellRepository{db: db}
}

const remoteShellColumns = `id, COALESCE(node_id::text, ''), node_name, COALESCE(user_id::text, ''), username,
	reason, consent, applied_consent, state, end_reason, end_message, shell, bytes_in, bytes_out,
	created_at, started_at, ended_at`

func scanRemoteShellSession(row interface{ Scan(dest ...any) error }) (*models.RemoteShellSession, error) {
	s := &models.RemoteShellSession{}
	var started, ended sql.NullTime
	if err := row.Scan(&s.ID, &s.NodeID, &s.NodeName, &s.UserID, &s.Username, &s.Reason, &s.Consent,
		&s.AppliedConsent, &s.State, &s.EndReason, &s.EndMessage, &s.Shell, &s.BytesIn, &s.BytesOut,
		&s.CreatedAt, &started, &ended); err != nil {
		return nil, err
	}
	if started.Valid {
		s.StartedAt = &started.Time
	}
	if ended.Valid {
		s.EndedAt = &ended.Time
	}
	return s, nil
}

// Create records a requested session in the starting state.
func (r *RemoteShellRepository) Create(ctx context.Context, s *models.RemoteShellSession) error {
	var userID any
	if s.UserID != "" {
		userID = s.UserID
	}
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO remote_shell_sessions (id, node_id, node_name, user_id, username, reason, consent, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING created_at`,
		s.ID, s.NodeID, s.NodeName, userID, s.Username, s.Reason, s.Consent, models.RemoteShellStateStarting,
	).Scan(&s.CreatedAt)
	if err != nil {
		return fmt.Errorf("remote shell: create session: %w", err)
	}
	s.State = models.RemoteShellStateStarting
	return nil
}

// Get returns a session, or nil when there is none with that id.
func (r *RemoteShellRepository) Get(ctx context.Context, id string) (*models.RemoteShellSession, error) {
	s, err := scanRemoteShellSession(r.db.QueryRowContext(ctx,
		`SELECT `+remoteShellColumns+` FROM remote_shell_sessions WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remote shell: get session: %w", err)
	}
	return s, nil
}

// MarkActive records that the node started the shell.
func (r *RemoteShellRepository) MarkActive(ctx context.Context, id, appliedConsent, shell string) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_sessions SET state = $2, applied_consent = $3, shell = $4, started_at = $5
		WHERE id = $1 AND state = $6`,
		id, models.RemoteShellStateActive, appliedConsent, shell, time.Now(), models.RemoteShellStateStarting); err != nil {
		return fmt.Errorf("remote shell: mark session active: %w", err)
	}
	return nil
}

// End closes a session that is not ended yet.
func (r *RemoteShellRepository) End(ctx context.Context, id, reason, message string, bytesIn, bytesOut int64) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_sessions SET state = $2, end_reason = $3, end_message = $4,
		  bytes_in = $5, bytes_out = $6, ended_at = $7
		WHERE id = $1 AND state <> $2`,
		id, models.RemoteShellStateEnded, reason, message, bytesIn, bytesOut, time.Now()); err != nil {
		return fmt.Errorf("remote shell: end session: %w", err)
	}
	return nil
}

// EndOpen closes every session that is not ended, and returns them as
// they were. A starting server calls it: a session does not survive the
// process that relays it.
func (r *RemoteShellRepository) EndOpen(ctx context.Context, reason string) ([]*models.RemoteShellSession, error) {
	open, err := r.list(ctx, `WHERE state <> $1 ORDER BY created_at`, models.RemoteShellStateEnded)
	if err != nil {
		return nil, err
	}
	if len(open) == 0 {
		return nil, nil
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE remote_shell_sessions SET state = $1, end_reason = $2, ended_at = $3 WHERE state <> $1`,
		models.RemoteShellStateEnded, reason, time.Now()); err != nil {
		return nil, fmt.Errorf("remote shell: end open sessions: %w", err)
	}
	return open, nil
}

// OpenForNode returns the session of a node that is not ended, or nil.
func (r *RemoteShellRepository) OpenForNode(ctx context.Context, nodeID string) (*models.RemoteShellSession, error) {
	list, err := r.list(ctx, `WHERE node_id = $1 AND state <> $2 ORDER BY created_at DESC LIMIT 1`,
		nodeID, models.RemoteShellStateEnded)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// CountOpen returns how many sessions are not ended.
func (r *RemoteShellRepository) CountOpen(ctx context.Context) (int, error) {
	var n int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remote_shell_sessions WHERE state <> $1`,
		models.RemoteShellStateEnded).Scan(&n); err != nil {
		return 0, fmt.Errorf("remote shell: count open sessions: %w", err)
	}
	return n, nil
}

// ListForNode returns the latest sessions of a node, newest first. A
// non-empty userID keeps only that operator's sessions.
func (r *RemoteShellRepository) ListForNode(ctx context.Context, nodeID, userID string, limit int) ([]*models.RemoteShellSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if userID != "" {
		return r.list(ctx, `WHERE node_id = $1 AND user_id = $2 ORDER BY created_at DESC LIMIT $3`, nodeID, userID, limit)
	}
	return r.list(ctx, `WHERE node_id = $1 ORDER BY created_at DESC LIMIT $2`, nodeID, limit)
}

func (r *RemoteShellRepository) list(ctx context.Context, where string, args ...any) ([]*models.RemoteShellSession, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+remoteShellColumns+` FROM remote_shell_sessions `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("remote shell: list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*models.RemoteShellSession
	for rows.Next() {
		s, err := scanRemoteShellSession(rows)
		if err != nil {
			return nil, fmt.Errorf("remote shell: scan session: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
