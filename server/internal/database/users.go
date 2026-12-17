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

// UserRepository handles user database operations
type UserRepository struct {
	db *DB
}

// NewUserRepository creates a new UserRepository
func NewUserRepository(db *DB) *UserRepository {
	return &UserRepository{db: db}
}

// Create inserts a new user into the database
func (r *UserRepository) Create(ctx context.Context, user *models.User) error {
	query := `
		INSERT INTO users (username, password_hash, email, full_name, source, federation_provider, enabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id`

	now := time.Now()
	user.CreatedAt = now
	user.UpdatedAt = now

	err := r.db.QueryRowContext(ctx, query,
		user.Username, user.PasswordHash, user.Email, user.FullName,
		user.Source, user.FederationProvider, user.Enabled, user.CreatedAt, user.UpdatedAt,
	).Scan(&user.ID)
	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}

	return nil
}

// GetByID retrieves a user by ID
func (r *UserRepository) GetByID(ctx context.Context, id string) (*models.User, error) {
	query := `
		SELECT id, username, password_hash, email, full_name, source, federation_provider, enabled, disabled_by, created_at, updated_at
		FROM users WHERE id = $1`

	user := &models.User{}
	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&user.ID, &user.Username, &user.PasswordHash, &user.Email,
		&user.FullName, &user.Source, &user.FederationProvider, &user.Enabled, &user.DisabledBy,
		&user.CreatedAt, &user.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get user by id: %w", err)
	}

	return user, nil
}

// GetByUsername retrieves a user by username
func (r *UserRepository) GetByUsername(ctx context.Context, username string) (*models.User, error) {
	query := `
		SELECT id, username, password_hash, email, full_name, source, federation_provider, enabled, disabled_by, created_at, updated_at
		FROM users WHERE username = $1`

	user := &models.User{}
	err := r.db.QueryRowContext(ctx, query, username).Scan(
		&user.ID, &user.Username, &user.PasswordHash, &user.Email,
		&user.FullName, &user.Source, &user.FederationProvider, &user.Enabled, &user.DisabledBy,
		&user.CreatedAt, &user.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get user by username: %w", err)
	}

	return user, nil
}

// List returns all users with optional pagination
func (r *UserRepository) List(ctx context.Context, limit, offset int) ([]*models.User, error) {
	query := `
		SELECT id, username, password_hash, email, full_name, source, federation_provider, enabled, disabled_by, created_at, updated_at
		FROM users ORDER BY username LIMIT $1 OFFSET $2`

	rows, err := r.db.QueryContext(ctx, query, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to list users: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var users []*models.User
	for rows.Next() {
		user := &models.User{}
		err := rows.Scan(
			&user.ID, &user.Username, &user.PasswordHash, &user.Email,
			&user.FullName, &user.Source, &user.FederationProvider, &user.Enabled, &user.DisabledBy,
			&user.CreatedAt, &user.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan user: %w", err)
		}
		users = append(users, user)
	}

	return users, rows.Err()
}

// ListByEmail returns the users with this email address (case-insensitive).
func (r *UserRepository) ListByEmail(ctx context.Context, email string) ([]*models.User, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, username, password_hash, email, full_name, source, federation_provider, enabled, disabled_by, created_at, updated_at
		FROM users WHERE email <> '' AND lower(email) = lower($1) ORDER BY created_at`, email)
	if err != nil {
		return nil, fmt.Errorf("failed to list users by email: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var users []*models.User
	for rows.Next() {
		u := &models.User{}
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Email, &u.FullName, &u.Source,
			&u.FederationProvider, &u.Enabled, &u.DisabledBy, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan user: %w", err)
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// ConvertToFederated makes a local or LDAP account a federated account of
// connection: its password stops working and any link approval is used up.
func (r *UserRepository) ConvertToFederated(ctx context.Context, id, connection string) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE users SET source = 'federated', federation_provider = $2, password_hash = '',
		       sso_link_allowed_until = NULL, updated_at = NOW()
		WHERE id = $1 AND source IN ('local', 'ldap')`, id, connection)
	if err != nil {
		return fmt.Errorf("failed to convert user: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("user not found or already federated")
	}
	return nil
}

// SetSSOLinkAllowedUntil records (or with nil clears) an administrator's
// approval to link the account to a single sign-on identity by email.
func (r *UserRepository) SetSSOLinkAllowedUntil(ctx context.Context, id string, until *time.Time) error {
	result, err := r.db.ExecContext(ctx, `UPDATE users SET sso_link_allowed_until = $2 WHERE id = $1`, id, until)
	if err != nil {
		return fmt.Errorf("failed to update link approval: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// SSOLinkAllowedUntil returns the link approval, or nil.
func (r *UserRepository) SSOLinkAllowedUntil(ctx context.Context, id string) (*time.Time, error) {
	var until sql.NullTime
	err := r.db.QueryRowContext(ctx, `SELECT sso_link_allowed_until FROM users WHERE id = $1`, id).Scan(&until)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("failed to read link approval: %w", err)
	}
	if !until.Valid {
		return nil, nil
	}
	return &until.Time, nil
}

// UpdateUsername renames a user.
func (r *UserRepository) UpdateUsername(ctx context.Context, id, username string) error {
	result, err := r.db.ExecContext(ctx, `UPDATE users SET username = $1, updated_at = NOW() WHERE id = $2`, username, id)
	if err != nil {
		return fmt.Errorf("failed to rename user: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// Update updates user fields
func (r *UserRepository) Update(ctx context.Context, id string, req *models.UpdateUserRequest) error {
	query := `
		UPDATE users SET updated_at = NOW()`
	args := []interface{}{}
	argIdx := 1

	if req.Email != nil {
		query += fmt.Sprintf(", email = $%d", argIdx)
		args = append(args, *req.Email)
		argIdx++
	}
	if req.FullName != nil {
		query += fmt.Sprintf(", full_name = $%d", argIdx)
		args = append(args, *req.FullName)
		argIdx++
	}
	if req.Enabled != nil {
		// Who decides here takes the account over from the central server.
		query += fmt.Sprintf(", disabled_by = '', enabled = $%d", argIdx)
		args = append(args, *req.Enabled)
		argIdx++
	}

	query += fmt.Sprintf(" WHERE id = $%d", argIdx)
	args = append(args, id)

	result, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// UpdatePassword updates a user's password hash
func (r *UserRepository) UpdatePassword(ctx context.Context, id, passwordHash string) error {
	query := `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`

	result, err := r.db.ExecContext(ctx, query, passwordHash, id)
	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// Delete removes a user
func (r *UserRepository) Delete(ctx context.Context, id string) error {
	query := `DELETE FROM users WHERE id = $1`

	result, err := r.db.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// GetTokensValidAfter returns the token-invalidation cut-off for a user. A zero
// time means no cut-off is set (all non-expired tokens are valid).
func (r *UserRepository) GetTokensValidAfter(ctx context.Context, id string) (time.Time, error) {
	var validAfter sql.NullTime
	err := r.db.QueryRowContext(ctx, `SELECT tokens_valid_after FROM users WHERE id = $1`, id).Scan(&validAfter)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, fmt.Errorf("user not found")
		}
		return time.Time{}, fmt.Errorf("failed to get tokens_valid_after: %w", err)
	}
	if validAfter.Valid {
		return validAfter.Time, nil
	}
	return time.Time{}, nil
}

// InvalidateTokens sets the token-invalidation cut-off for a user to NOW(),
// revoking every access/refresh token issued before this call.
func (r *UserRepository) InvalidateTokens(ctx context.Context, id string) error {
	// The server's clock, not the database's: tokens carry the server's
	// issue time, and a session started right after a revocation must
	// compare as later even when the clocks differ slightly.
	_, err := r.db.ExecContext(ctx, `UPDATE users SET tokens_valid_after = $2 WHERE id = $1`, id, time.Now())
	if err != nil {
		return fmt.Errorf("failed to invalidate tokens: %w", err)
	}
	return nil
}

// UserSourceEnabledCount holds a (source, enabled, count) aggregate for metrics.
type UserSourceEnabledCount struct {
	Source  string
	Enabled bool
	Count   int
}

// CountBySourceAndEnabled returns user counts grouped by source and enabled flag.
func (r *UserRepository) CountBySourceAndEnabled(ctx context.Context) ([]UserSourceEnabledCount, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT source, enabled, COUNT(*) FROM users GROUP BY source, enabled ORDER BY source, enabled`)
	if err != nil {
		return nil, fmt.Errorf("failed to count users by source and enabled: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []UserSourceEnabledCount
	for rows.Next() {
		var c UserSourceEnabledCount
		if err := rows.Scan(&c.Source, &c.Enabled, &c.Count); err != nil {
			return nil, fmt.Errorf("failed to scan user count: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// IsBlocked says whether the central server keeps the account disabled,
// because one of its external identities is disabled there.
func (r *UserRepository) IsBlocked(ctx context.Context, id string) (bool, error) {
	var blocked bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_external_identities i
		JOIN blocked_identities b ON b.identity_hash = `+identityHash+` WHERE i.user_id = $1)`, id).Scan(&blocked)
	if err != nil {
		return false, fmt.Errorf("failed to check for a disabled identity: %w", err)
	}
	return blocked, nil
}
