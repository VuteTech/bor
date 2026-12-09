// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
)

// ErrNoPolicyRevision is returned when a policy has no pending revision,
// or is no longer released when the revision is published.
var ErrNoPolicyRevision = errors.New("the policy has no pending revision")

// GetRevision returns the pending revision of a policy, or nil.
func (r *PolicyRepository) GetRevision(ctx context.Context, policyID string) (*models.PolicyRevision, error) {
	rev := &models.PolicyRevision{}
	err := r.db.QueryRowContext(ctx, `
		SELECT policy_id, description, content, base_version, created_by, updated_by, created_at, updated_at
		FROM policy_revisions WHERE policy_id = $1`, policyID).
		Scan(&rev.PolicyID, &rev.Description, &rev.Content, &rev.BaseVersion,
			&rev.CreatedBy, &rev.UpdatedBy, &rev.CreatedAt, &rev.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get policy revision: %w", err)
	}
	return rev, nil
}

// SaveRevision creates the pending revision of a policy or replaces its
// description and content. The first author and the base version stay.
func (r *PolicyRepository) SaveRevision(ctx context.Context, rev *models.PolicyRevision) error {
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO policy_revisions (policy_id, description, content, base_version, created_by, updated_by)
		VALUES ($1, $2, $3, $4, $5, $5)
		ON CONFLICT (policy_id) DO UPDATE
		SET description = EXCLUDED.description, content = EXCLUDED.content,
		    updated_by = EXCLUDED.updated_by, updated_at = now()
		RETURNING base_version, created_by, updated_by, created_at, updated_at`,
		rev.PolicyID, rev.Description, rev.Content, rev.BaseVersion, rev.UpdatedBy).
		Scan(&rev.BaseVersion, &rev.CreatedBy, &rev.UpdatedBy, &rev.CreatedAt, &rev.UpdatedAt)
	if err != nil {
		return fmt.Errorf("failed to save policy revision: %w", err)
	}
	return nil
}

// DeleteRevision discards the pending revision. It reports whether there
// was one.
func (r *PolicyRepository) DeleteRevision(ctx context.Context, policyID string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM policy_revisions WHERE policy_id = $1`, policyID)
	if err != nil {
		return false, fmt.Errorf("failed to delete policy revision: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// PublishRevision makes the pending revision the released content of its
// policy and removes the revision, in one transaction. The policy must
// still be released.
func (r *PolicyRepository) PublishRevision(ctx context.Context, policyID string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	res, err := tx.ExecContext(ctx, `
		UPDATE policies p
		SET description = v.description, content = v.content::jsonb, version = p.version + 1, updated_at = $2
		FROM policy_revisions v
		WHERE p.id = $1 AND v.policy_id = p.id AND p.status = 'released'`, policyID, time.Now())
	if err != nil {
		return fmt.Errorf("failed to publish policy revision: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoPolicyRevision
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM policy_revisions WHERE policy_id = $1`, policyID); err != nil {
		return fmt.Errorf("failed to remove the published revision: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit the published revision: %w", err)
	}
	return nil
}

// RevisionTimes returns, for every policy with a pending revision, when
// that revision was last saved.
func (r *PolicyRepository) RevisionTimes(ctx context.Context) (map[string]time.Time, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT policy_id, updated_at FROM policy_revisions`)
	if err != nil {
		return nil, fmt.Errorf("failed to list policy revisions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, fmt.Errorf("failed to scan policy revision: %w", err)
		}
		out[id] = at
	}
	return out, rows.Err()
}

// RevisionReference is a pending revision whose content refers to
// something by a marker, such as a secret.
type RevisionReference struct {
	PolicyName string
	PolicyType string
	Content    string
}

// RevisionsContaining returns the pending revisions whose content holds
// the given text.
func (r *PolicyRepository) RevisionsContaining(ctx context.Context, text string) ([]RevisionReference, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%"
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.name, p.type, v.content FROM policy_revisions v JOIN policies p ON p.id = v.policy_id
		WHERE v.content LIKE $1 ORDER BY lower(p.name)`, like)
	if err != nil {
		return nil, fmt.Errorf("failed to list policy revisions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []RevisionReference
	for rows.Next() {
		var ref RevisionReference
		if err := rows.Scan(&ref.PolicyName, &ref.PolicyType, &ref.Content); err != nil {
			return nil, fmt.Errorf("failed to scan policy revision: %w", err)
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}
