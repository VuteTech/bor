// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"path"
	"sort"
	"strings"
)

// ExternalIdentityRepository links identities at external identity
// providers to Bor users.
type ExternalIdentityRepository struct {
	db *DB
}

// NewExternalIdentityRepository creates a new ExternalIdentityRepository.
func NewExternalIdentityRepository(db *DB) *ExternalIdentityRepository {
	return &ExternalIdentityRepository{db: db}
}

// FindUserID returns the Bor user linked to (provider, subject), or "" when
// there is no link.
func (r *ExternalIdentityRepository) FindUserID(ctx context.Context, provider, subject string) (string, error) {
	var userID string
	err := r.db.QueryRowContext(ctx,
		`SELECT user_id FROM user_external_identities WHERE provider = $1 AND subject = $2`,
		provider, subject).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to look up external identity: %w", err)
	}
	return userID, nil
}

// ErrIdentityOfProviderExists says that the user has another identity at the
// provider already.
var ErrIdentityOfProviderExists = errors.New("the user has another identity at this provider")

// LinkFirst records that (provider, subject) is userID, like Link, but only
// when the user has no other subject at this provider yet: otherwise
// ErrIdentityOfProviderExists. The user row is locked meanwhile, so that
// two sign-ins cannot both be the first.
func (r *ExternalIdentityRepository) LinkFirst(ctx context.Context, provider, subject, userID string) (err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	var locked string
	if err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&locked); err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	var other bool
	if err = tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM user_external_identities WHERE user_id = $1 AND provider = $2 AND subject <> $3)`,
		userID, provider, subject).Scan(&other); err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	if other {
		err = ErrIdentityOfProviderExists
		return err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO user_external_identities (provider, subject, user_id) VALUES ($1, $2, $3)
		 ON CONFLICT (provider, subject) DO UPDATE SET user_id = EXCLUDED.user_id
		 WHERE user_external_identities.user_id = EXCLUDED.user_id`,
		provider, subject, userID)
	if err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		err = errors.New("external identity is already linked to another user")
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	return nil
}

// LinkAndConvert links (provider, subject) to a local or directory account
// and makes that account a federated one of connection, in one transaction.
// Done one after the other, a failure of the second step left an account
// whose password was gone and that no identity led to: its owner was
// locked out.
func (r *ExternalIdentityRepository) LinkAndConvert(ctx context.Context, provider, subject, userID, connection string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO user_external_identities (provider, subject, user_id) VALUES ($1, $2, $3)
		 ON CONFLICT (provider, subject) DO UPDATE SET user_id = EXCLUDED.user_id
		 WHERE user_external_identities.user_id = EXCLUDED.user_id`,
		provider, subject, userID)
	if err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("external identity is already linked to another user")
	}
	res, err = tx.ExecContext(ctx, `
		UPDATE users SET source = 'federated', federation_provider = $2, password_hash = '',
		       sso_link_allowed_until = NULL, updated_at = NOW()
		WHERE id = $1 AND source IN ('local', 'ldap')`, userID, connection)
	if err != nil {
		return fmt.Errorf("failed to convert user: %w", err)
	}
	if n, rowsErr := res.RowsAffected(); rowsErr != nil || n == 0 {
		return fmt.Errorf("user not found or already federated")
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	return nil
}

// Link records that (provider, subject) is userID. Linking an identity that
// is already linked to a different user fails.
func (r *ExternalIdentityRepository) Link(ctx context.Context, provider, subject, userID string) error {
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO user_external_identities (provider, subject, user_id) VALUES ($1, $2, $3)
		 ON CONFLICT (provider, subject) DO UPDATE SET user_id = EXCLUDED.user_id
		 WHERE user_external_identities.user_id = EXCLUDED.user_id`,
		provider, subject, userID)
	if err != nil {
		return fmt.Errorf("failed to link external identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("external identity is already linked to another user")
	}
	return nil
}

// directoryProvider is the provider of entries of an LDAP directory. Their
// identifiers are unique by themselves, so it does not name the directory.
const directoryProvider = "ldap"

// ErrIdentityDisabled says that an identity belongs to a disabled account.
var ErrIdentityDisabled = errors.New("the identity belongs to a disabled account")

// LinkDirectory records that the LDAP account userID is the directory entry
// entryID, and no other. An entry that got a new name gets a new account;
// the link follows, unless the former account is disabled.
func (r *ExternalIdentityRepository) LinkDirectory(ctx context.Context, entryID, userID string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to link the directory entry: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var disabled bool
	err = tx.QueryRowContext(ctx, `SELECT NOT u.enabled FROM user_external_identities i JOIN users u ON u.id = i.user_id
		WHERE i.provider = $1 AND i.subject = $2 AND i.user_id <> $3 FOR UPDATE OF i`, directoryProvider, entryID, userID).Scan(&disabled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to look up the directory entry: %w", err)
	}
	if disabled {
		return ErrIdentityDisabled
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_external_identities WHERE provider = $1 AND user_id = $2 AND subject <> $3`,
		directoryProvider, userID, entryID); err != nil {
		return fmt.Errorf("failed to link the directory entry: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO user_external_identities (provider, subject, user_id, last_login_at) VALUES ($1, $2, $3, NOW())
		ON CONFLICT (provider, subject) DO UPDATE SET user_id = EXCLUDED.user_id, last_login_at = NOW()`,
		directoryProvider, entryID, userID); err != nil {
		return fmt.Errorf("failed to link the directory entry: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("failed to link the directory entry: %w", err)
	}
	return nil
}

// TouchLogin records a successful login through the identity.
func (r *ExternalIdentityRepository) TouchLogin(ctx context.Context, provider, subject string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE user_external_identities SET last_login_at = NOW() WHERE provider = $1 AND subject = $2`,
		provider, subject)
	if err != nil {
		return fmt.Errorf("failed to record external login: %w", err)
	}
	return nil
}

// RunModuleMigrations applies the *.up.sql files in dir of fsys for a
// server extension module, in name order, each in its own transaction, and
// records them in ext_schema_migrations under the module's name.
func (db *DB) RunModuleMigrations(module string, fsys fs.FS, dir string) error {
	if module == "" {
		return fmt.Errorf("module name is required")
	}
	return db.WithStartupLock(context.Background(), func() error {
		return db.runModuleMigrations(module, fsys, dir)
	})
}

func (db *DB) runModuleMigrations(module string, fsys fs.FS, dir string) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return fmt.Errorf("failed to read %s migrations: %w", module, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".up.sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		version := strings.TrimSuffix(name, ".up.sql")
		var exists bool
		if err := db.QueryRow(
			`SELECT EXISTS(SELECT 1 FROM ext_schema_migrations WHERE module = $1 AND version = $2)`,
			module, version).Scan(&exists); err != nil {
			return fmt.Errorf("failed to check %s migration %s: %w", module, version, err)
		}
		if exists {
			continue
		}
		content, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return fmt.Errorf("failed to read %s migration %s: %w", module, name, err)
		}
		if err := db.applyModuleMigration(module, version, string(content)); err != nil {
			return err
		}
		log.Printf("Applied %s migration: %s", module, version)
	}
	return nil
}

func (db *DB) applyModuleMigration(module, version, content string) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin %s migration %s: %w", module, version, err)
	}
	if _, err := tx.Exec(content); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("failed to execute %s migration %s: %w", module, version, err)
	}
	if _, err := tx.Exec(`INSERT INTO ext_schema_migrations (module, version) VALUES ($1, $2)`, module, version); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("failed to record %s migration %s: %w", module, version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit %s migration %s: %w", module, version, err)
	}
	return nil
}
