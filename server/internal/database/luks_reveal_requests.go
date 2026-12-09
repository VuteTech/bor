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

	"github.com/lib/pq"

	"github.com/VuteTech/Bor/server/internal/models"
)

// Errors returned by the reveal-request queries.
var (
	ErrRevealRequestNotFound = errors.New("reveal request not found")
	// ErrRevealRequestOpen: the person already has a pending or approved
	// request for the volume.
	ErrRevealRequestOpen = errors.New("you already have an open reveal request for this volume")
	// ErrRevealRequestNotPending: the request was decided, cancelled or
	// expired, or the decision came from the person who asked.
	ErrRevealRequestNotPending = errors.New("the reveal request is no longer pending")
	// ErrRevealNotApproved: no approved, unexpired request covers the reveal.
	ErrRevealNotApproved = errors.New("revealing this key needs an approved request")
)

const revealRequestColumns = `q.id, q.volume_id, q.escrow_id, q.requester_id, q.requester_name, q.reason,
	q.status, q.approver_id, q.approver_name, q.decision_note, q.created_at, q.decided_at, q.expires_at,
	q.used_at, v.node_name, v.mapping_name, v.luks_uuid`

const revealRequestFrom = ` FROM luks_reveal_requests q JOIN luks_volumes v ON v.id = q.volume_id`

func scanRevealRequest(s luksRowScanner) (*models.LuksRevealRequest, error) {
	var (
		q                        models.LuksRevealRequest
		escrowID, approverID     sql.NullString
		approverName             sql.NullString
		decidedAt, usedAt        sql.NullTime
		nodeName, mapping, lUUID string
	)
	if err := s.Scan(&q.ID, &q.VolumeID, &escrowID, &q.RequesterID, &q.RequesterName, &q.Reason,
		&q.Status, &approverID, &approverName, &q.DecisionNote, &q.CreatedAt, &decidedAt, &q.ExpiresAt,
		&usedAt, &nodeName, &mapping, &lUUID); err != nil {
		return nil, err
	}
	q.EscrowID, q.ApproverID, q.ApproverName = escrowID.String, approverID.String, approverName.String
	if decidedAt.Valid {
		t := decidedAt.Time
		q.DecidedAt = &t
	}
	if usedAt.Valid {
		t := usedAt.Time
		q.UsedAt = &t
	}
	q.NodeName, q.MappingName, q.LuksUUID = nodeName, mapping, lUUID
	return &q, nil
}

func nullable(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// CreateRevealRequest stores a pending request and returns its id.
func (r *LuksRepository) CreateRevealRequest(ctx context.Context, q *models.LuksRevealRequest) (string, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO luks_reveal_requests (volume_id, escrow_id, requester_id, requester_name, reason, status, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'pending', $6) RETURNING id`,
		q.VolumeID, nullable(q.EscrowID), q.RequesterID, q.RequesterName, q.Reason, q.ExpiresAt).Scan(&id)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return "", ErrRevealRequestOpen
	}
	if err != nil {
		return "", fmt.Errorf("luks: create reveal request: %w", err)
	}
	return id, nil
}

// GetRevealRequest returns one request with its volume's names.
func (r *LuksRepository) GetRevealRequest(ctx context.Context, id string) (*models.LuksRevealRequest, error) {
	q, err := scanRevealRequest(r.db.QueryRowContext(ctx,
		`SELECT `+revealRequestColumns+revealRequestFrom+` WHERE q.id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRevealRequestNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("luks: get reveal request: %w", err)
	}
	return q, nil
}

// ListRevealRequests returns the newest requests. openOnly keeps the
// pending and approved ones; volumeID narrows to one volume when set.
func (r *LuksRepository) ListRevealRequests(ctx context.Context, openOnly bool, volumeID string, limit int) ([]*models.LuksRevealRequest, error) {
	where := "TRUE"
	args := []interface{}{}
	if openOnly {
		where += " AND q.status IN ('pending','approved')"
	}
	if volumeID != "" {
		args = append(args, volumeID)
		where += fmt.Sprintf(" AND q.volume_id = $%d", len(args))
	}
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+revealRequestColumns+revealRequestFrom+` WHERE `+where+
			fmt.Sprintf(` ORDER BY q.created_at DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("luks: list reveal requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*models.LuksRevealRequest{}
	for rows.Next() {
		q, err := scanRevealRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("luks: scan reveal request: %w", err)
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// DecideRevealRequest approves or denies a pending request. The person who
// asked can never decide their own request. expiresAt bounds an approval.
func (r *LuksRepository) DecideRevealRequest(ctx context.Context, id, approverID, approverName, status, note string, expiresAt time.Time) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE luks_reveal_requests
		SET status = $4, approver_id = $2, approver_name = $3, decision_note = $5, decided_at = NOW(), expires_at = $6
		WHERE id = $1 AND status = 'pending' AND expires_at > NOW() AND requester_id <> $2`,
		id, approverID, approverName, status, note, expiresAt)
	if err != nil {
		return fmt.Errorf("luks: decide reveal request: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRevealRequestNotPending
	}
	return nil
}

// CancelRevealRequest withdraws the requester's own open request.
func (r *LuksRepository) CancelRevealRequest(ctx context.Context, id, requesterID string) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE luks_reveal_requests SET status = 'cancelled', decided_at = NOW()
		WHERE id = $1 AND requester_id = $2 AND status IN ('pending','approved')`, id, requesterID)
	if err != nil {
		return fmt.Errorf("luks: cancel reveal request: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRevealRequestNotPending
	}
	return nil
}

// ConsumeRevealRequest marks the requester's approved request for the
// volume and key as used and returns it. An approval is good for one reveal.
func (r *LuksRepository) ConsumeRevealRequest(ctx context.Context, volumeID, requesterID, escrowID string) (*models.LuksRevealRequest, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `
		UPDATE luks_reveal_requests SET status = 'used', used_at = NOW()
		WHERE id = (
		  SELECT id FROM luks_reveal_requests
		  WHERE volume_id = $1 AND requester_id = $2 AND status = 'approved' AND expires_at > NOW()
		    AND COALESCE(escrow_id::text, '') = $3
		  ORDER BY decided_at DESC LIMIT 1 FOR UPDATE)
		RETURNING id`, volumeID, requesterID, escrowID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRevealNotApproved
	}
	if err != nil {
		return nil, fmt.Errorf("luks: consume reveal request: %w", err)
	}
	return r.GetRevealRequest(ctx, id)
}

// ExpireRevealRequests closes pending requests nobody decided and approvals
// nobody used in time. Returns the expired ids.
func (r *LuksRepository) ExpireRevealRequests(ctx context.Context) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		UPDATE luks_reveal_requests SET status = 'expired'
		WHERE status IN ('pending','approved') AND expires_at <= NOW() RETURNING id`)
	if err != nil {
		return nil, fmt.Errorf("luks: expire reveal requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("luks: scan expired reveal request: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// CountPendingRevealRequests counts the requests waiting for a decision.
func (r *LuksRepository) CountPendingRevealRequests(ctx context.Context) (int, error) {
	var n int
	if err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM luks_reveal_requests WHERE status = 'pending' AND expires_at > NOW()`).Scan(&n); err != nil {
		return 0, fmt.Errorf("luks: count reveal requests: %w", err)
	}
	return n, nil
}

// RecordManualUnlock stores the boot in which a volume was unlocked by
// hand. It reports false when that boot is already on record.
func (r *LuksRepository) RecordManualUnlock(ctx context.Context, volumeID, bootID string, recoveryOnly bool) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE luks_volumes
		SET manual_unlock_at = NOW(), manual_unlock_boot_id = $2, manual_unlock_recovery = $3
		WHERE id = $1 AND manual_unlock_boot_id IS DISTINCT FROM $2`, volumeID, bootID, recoveryOnly)
	if err != nil {
		return false, fmt.Errorf("luks: record manual unlock: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
