// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/lib/pq"
)

// ErrReadOnly says that the database answers but accepts no changes, like
// a standby after a failover.
var ErrReadOnly = errors.New("database: read-only")

// healthTimeout limits a health check and each of its network operations.
const healthTimeout = 2 * time.Second

// HealthCheck asks the database whether it can be used. It has a
// connection of its own: a busy pool, or a database without free
// connections, does not make a working server look broken.
type HealthCheck struct {
	db *sql.DB
}

// NewHealthCheck prepares the check. It connects with the first one.
func (db *DB) NewHealthCheck() (*HealthCheck, error) {
	connector, err := pq.NewConnector(db.dsn)
	if err != nil {
		return nil, fmt.Errorf("database: health check: %w", err)
	}
	connector.Dialer(deadlineDialer{})
	check := sql.OpenDB(connector)
	check.SetMaxOpenConns(1)
	return &HealthCheck{db: check}, nil
}

// Check returns nil when the database answers and accepts changes, and
// ErrReadOnly when it only answers.
func (h *HealthCheck) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	var readOnly string
	if err := h.db.QueryRowContext(ctx, `SELECT current_setting('transaction_read_only')`).Scan(&readOnly); err != nil {
		return fmt.Errorf("database: health check: %w", err)
	}
	if readOnly != "off" {
		return ErrReadOnly
	}
	return nil
}

// Close ends the connection of the check.
func (h *HealthCheck) Close() error { return h.db.Close() }

// deadlineDialer opens connections that give up on a peer that does not
// answer. The driver itself waits for the answer to a query also after
// the context of the query has ended.
type deadlineDialer struct{}

func (d deadlineDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d deadlineDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

func (deadlineDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: healthTimeout}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return deadlineConn{conn}, nil
}

type deadlineConn struct{ net.Conn }

func (c deadlineConn) Read(p []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(healthTimeout)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c deadlineConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(healthTimeout)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}
