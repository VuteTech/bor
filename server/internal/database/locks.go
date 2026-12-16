// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"log"
	"time"
)

// startupLock serializes the work servers do at start on a shared
// database: migrations and the first administrator.
const startupLock = "bor:startup"

// WithStartupLock runs fn while no other server process on the same
// database does. fn may use the database; the lock has a connection of
// its own.
func (db *DB) WithStartupLock(ctx context.Context, fn func() error) error {
	_, err := db.withAdvisoryLock(ctx, startupLock, true, fn)
	return err
}

// TryLock runs fn unless another server process on the same database
// holds the lock name, and reports whether it ran.
func (db *DB) TryLock(ctx context.Context, name string, fn func()) (ran bool, err error) {
	return db.withAdvisoryLock(ctx, "bor:job:"+name, false, func() error { fn(); return nil })
}

// withAdvisoryLock holds a session-level advisory lock on a dedicated
// connection while fn runs. PostgreSQL drops the lock with the
// connection, so a crashed server never leaves one behind.
func (db *DB) withAdvisoryLock(ctx context.Context, name string, wait bool, fn func() error) (ran bool, err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, fmt.Errorf("lock %s: %w", name, err)
	}
	defer func() { _ = conn.Close() }()

	if wait {
		_, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, name)
	} else {
		var got bool
		err = conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, name).Scan(&got)
		if err == nil && !got {
			return false, nil
		}
	}
	if err != nil {
		return false, fmt.Errorf("lock %s: %w", name, err)
	}
	defer unlockAdvisory(conn, name)
	return true, fn()
}

// unlockAdvisory releases the lock before the connection goes back to the
// pool. A connection that cannot release it is discarded.
func unlockAdvisory(conn *sql.Conn, name string) {
	// The caller's context may be over already.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, name); err != nil {
		log.Printf("database: releasing lock %s: %v", name, err)
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}
