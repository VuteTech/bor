// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"fmt"
	"strings"

	"dev.vute.tech/Bor/platform/secrets"
	"dev.vute.tech/Bor/platform/store"
)

// ErrSecretNotFound is returned when a secret does not exist.
var ErrSecretNotFound = secrets.ErrNotFound

// ErrSecretNameTaken is returned when another secret has the name.
var ErrSecretNameTaken = secrets.ErrNameTaken

// SecretRow is a stored secret.
type SecretRow = secrets.Record

// SecretRepository stores secrets: the repository of the shared platform
// with where the policies of Bor refer to secrets.
type SecretRepository struct {
	*store.SecretRepository
	db *DB
}

// NewSecretRepository creates a SecretRepository.
func NewSecretRepository(db *DB) *SecretRepository {
	return &SecretRepository{SecretRepository: store.NewSecretRepository(db, "node_group_id"), db: db}
}

// SecretUser is a policy whose content refers to secrets.
type SecretUser = secrets.Referrer

// Referrers returns the policies whose content holds a
// reference with the given prefix.
func (r *SecretRepository) Referrers(ctx context.Context, prefix string) ([]SecretUser, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix) + "%"
	rows, err := r.db.QueryContext(ctx, `SELECT id, name, type, content FROM policies WHERE content::text LIKE $1 ORDER BY lower(name)`, like)
	if err != nil {
		return nil, fmt.Errorf("secret users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SecretUser
	for rows.Next() {
		var u SecretUser
		if err := rows.Scan(&u.ID, &u.Name, &u.Type, &u.Content); err != nil {
			return nil, fmt.Errorf("secret users: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ReferrerGroups returns the node groups a policy is bound to with an
// enabled binding.
func (r *SecretRepository) ReferrerGroups(ctx context.Context, policyID string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT group_id::text FROM policy_bindings WHERE policy_id = $1 AND state = 'enabled'`, policyID)
	if err != nil {
		return nil, fmt.Errorf("secret users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, fmt.Errorf("secret users: %w", err)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// SetPolicyContent replaces the content of a policy without a new
// version: what the policy does is unchanged, only where its secrets
// are kept.
func (r *SecretRepository) SetPolicyContent(ctx context.Context, policyID, content string) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE policies SET content = $2 WHERE id = $1`, policyID, content); err != nil {
		return fmt.Errorf("policy content: %w", err)
	}
	return nil
}
