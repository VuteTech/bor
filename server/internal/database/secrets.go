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

	"github.com/lib/pq"
)

// ErrSecretNotFound is returned when a secret does not exist.
var ErrSecretNotFound = errors.New("secret not found")

// ErrSecretNameTaken is returned when another secret has the name.
var ErrSecretNameTaken = errors.New("another secret already has this name")

// SecretRow is a stored secret. The columns that hold the protected
// value are not serialised.
type SecretRow struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Description string     `json:"description"`
	Backend     string     `json:"backend"`
	External    bool       `json:"external"`
	ExternalRef string     `json:"external_ref,omitempty"`
	Version     int        `json:"version"`
	Scoped      bool       `json:"scoped"`
	GroupIDs    []string   `json:"node_group_ids"`
	CreatedBy   string     `json:"created_by"`
	UpdatedBy   string     `json:"updated_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`

	WrappedDEK []byte `json:"-"`
	Ciphertext []byte `json:"-"`
	KEKID      string `json:"-"`
}

// SecretRepository stores secrets.
type SecretRepository struct {
	db *DB
}

// NewSecretRepository creates a SecretRepository.
func NewSecretRepository(db *DB) *SecretRepository {
	return &SecretRepository{db: db}
}

//nolint:gosec // G101: a list of column names, not a credential
const secretColumns = `s.id, s.name, s.kind, s.description, s.backend, s.external, s.external_ref, s.version, s.scoped,
	s.created_by, s.updated_by, s.created_at, s.updated_at, s.last_used_at, s.wrapped_dek, s.ciphertext, s.kek_id,
	COALESCE((SELECT array_agg(c.node_group_id::text ORDER BY c.node_group_id) FROM secret_scopes c WHERE c.secret_id = s.id), '{}')`

type secretScanner interface {
	Scan(dest ...any) error
}

func scanSecret(sc secretScanner) (*SecretRow, error) {
	var (
		s    SecretRow
		used sql.NullTime
	)
	if err := sc.Scan(&s.ID, &s.Name, &s.Kind, &s.Description, &s.Backend, &s.External, &s.ExternalRef, &s.Version, &s.Scoped,
		&s.CreatedBy, &s.UpdatedBy, &s.CreatedAt, &s.UpdatedAt, &used, &s.WrappedDEK, &s.Ciphertext, &s.KEKID, pq.Array(&s.GroupIDs)); err != nil {
		return nil, err
	}
	if used.Valid {
		s.LastUsedAt = &used.Time
	}
	if s.GroupIDs == nil {
		s.GroupIDs = []string{}
	}
	return &s, nil
}

// Get returns one secret.
func (r *SecretRepository) Get(ctx context.Context, id string) (*SecretRow, error) {
	s, err := scanSecret(r.db.QueryRowContext(ctx, `SELECT `+secretColumns+` FROM secrets s WHERE s.id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	return s, nil
}

// List returns every secret, by name.
func (r *SecretRepository) List(ctx context.Context) ([]*SecretRow, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+secretColumns+` FROM secrets s ORDER BY lower(s.name)`)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*SecretRow{}
	for rows.Next() {
		s, serr := scanSecret(rows)
		if serr != nil {
			return nil, fmt.Errorf("secrets: %w", serr)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func secretNameError(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrSecretNameTaken
	}
	return err
}

func setSecretScopes(ctx context.Context, tx *sql.Tx, id string, groupIDs []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM secret_scopes WHERE secret_id = $1`, id); err != nil {
		return err
	}
	for _, g := range groupIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO secret_scopes (secret_id, node_group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, g); err != nil {
			return err
		}
	}
	return nil
}

// Create stores a new secret under the id it already carries (the id
// is part of what the value is encrypted for) and its node groups. It
// sets the times of the row to those the database recorded.
func (r *SecretRepository) Create(ctx context.Context, s *SecretRow) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tx.QueryRowContext(ctx, `
		INSERT INTO secrets (id, name, kind, description, backend, external, external_ref, version, scoped,
		  created_by, updated_by, wrapped_dek, ciphertext, kek_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11, $12, $13)
		RETURNING created_at, updated_at`,
		s.ID, s.Name, s.Kind, s.Description, s.Backend, s.External, s.ExternalRef, s.Version, s.Scoped,
		s.CreatedBy, s.WrappedDEK, s.Ciphertext, s.KEKID).Scan(&s.CreatedAt, &s.UpdatedAt); err != nil {
		return fmt.Errorf("secret: %w", secretNameError(err))
	}
	if err = setSecretScopes(ctx, tx, s.ID, s.GroupIDs); err != nil {
		return fmt.Errorf("secret scopes: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	return nil
}

// UpdateMeta changes the name, kind, description and node groups, and
// sets the time of the change on the row.
func (r *SecretRepository) UpdateMeta(ctx context.Context, s *SecretRow) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	err = tx.QueryRowContext(ctx, `
		UPDATE secrets SET name = $2, kind = $3, description = $4, scoped = $5, updated_by = $6, updated_at = now()
		WHERE id = $1
		RETURNING updated_at`, s.ID, s.Name, s.Kind, s.Description, s.Scoped, s.UpdatedBy).Scan(&s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSecretNotFound
	}
	if err != nil {
		return fmt.Errorf("secret: %w", secretNameError(err))
	}
	if err = setSecretScopes(ctx, tx, s.ID, s.GroupIDs); err != nil {
		return fmt.Errorf("secret scopes: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	return nil
}

// ReplaceValue stores a new protected value as the next version and
// sets the time of the change on the row. It fails with
// ErrSecretNotFound when the version changed in between.
func (r *SecretRepository) ReplaceValue(ctx context.Context, s *SecretRow, fromVersion int) error {
	err := r.db.QueryRowContext(ctx, `
		UPDATE secrets SET wrapped_dek = $2, ciphertext = $3, kek_id = $4, external_ref = $5, backend = $6,
		  version = $7, updated_by = $8, updated_at = now()
		WHERE id = $1 AND version = $9
		RETURNING updated_at`,
		s.ID, s.WrappedDEK, s.Ciphertext, s.KEKID, s.ExternalRef, s.Backend, s.Version, s.UpdatedBy, fromVersion).Scan(&s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSecretNotFound
	}
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	return nil
}

// Rewrapped stores a value that was encrypted again under a newer key,
// without a new version.
func (r *SecretRepository) Rewrapped(ctx context.Context, s *SecretRow) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE secrets SET wrapped_dek = $2, ciphertext = $3, kek_id = $4 WHERE id = $1 AND version = $5`,
		s.ID, s.WrappedDEK, s.Ciphertext, s.KEKID, s.Version); err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	return nil
}

// Delete removes a secret.
func (r *SecretRepository) Delete(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM secrets WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSecretNotFound
	}
	return nil
}

// Touch records that a secret was used. One write an hour is enough.
func (r *SecretRepository) Touch(ctx context.Context, id string) {
	_, _ = r.db.ExecContext(ctx, `
		UPDATE secrets SET last_used_at = now()
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 hour')`, id)
}

// SecretUser is a policy whose content refers to secrets.
type SecretUser struct {
	PolicyID string
	Name     string
	Type     string
	Content  string
}

// PoliciesWithReferences returns the policies whose content holds a
// reference with the given prefix.
func (r *SecretRepository) PoliciesWithReferences(ctx context.Context, prefix string) ([]SecretUser, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix) + "%"
	rows, err := r.db.QueryContext(ctx, `SELECT id, name, type, content FROM policies WHERE content::text LIKE $1 ORDER BY lower(name)`, like)
	if err != nil {
		return nil, fmt.Errorf("secret users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SecretUser
	for rows.Next() {
		var u SecretUser
		if err := rows.Scan(&u.PolicyID, &u.Name, &u.Type, &u.Content); err != nil {
			return nil, fmt.Errorf("secret users: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// PolicyGroups returns the node groups a policy is bound to with an
// enabled binding.
func (r *SecretRepository) PolicyGroups(ctx context.Context, policyID string) ([]string, error) {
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
