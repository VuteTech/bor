// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package database provides PostgreSQL repositories and migrations for Bor.
// The connection and the repositories of users, roles, user groups and
// what belongs to them are those of the shared platform; this package
// gives them the product and adds the repositories of Bor's own objects.
package database

import (
	"database/sql"
	"embed"
	"io/fs"

	"dev.vute.tech/Bor/platform/store"

	"github.com/VuteTech/Bor/server/internal/product"
)

//go:embed migrations/*.up.sql
var migrationFiles embed.FS

// settingsTable is the table of key and value settings.
const settingsTable = "agent_settings"

// DB wraps the database connection.
type DB = store.DB

// Config holds database connection configuration.
type Config = store.Config

// HealthCheck asks the database whether it can be used.
type HealthCheck = store.HealthCheck

// ErrReadOnly says that the database answers but accepts no changes.
var ErrReadOnly = store.ErrReadOnly

func options() store.Options {
	return store.Options{Product: product.Brand, SettingsTable: settingsTable}
}

// New creates a new database connection.
func New(cfg *Config) (*DB, error) { return store.Open(cfg, options()) }

// Wrap returns a DB over a connection that was opened elsewhere, as tests
// do.
func Wrap(conn *sql.DB) (*DB, error) { return store.Wrap(conn, options()) }

// RunMigrations executes all pending SQL migrations in order. Servers that
// start together on one database take turns.
func RunMigrations(db *DB) error { return db.Migrate(migrationFiles, "migrations") }

// RunModuleMigrations applies the *.up.sql files in dir of fsys for a
// server extension module.
func RunModuleMigrations(db *DB, module string, fsys fs.FS, dir string) error {
	return db.MigrateModule(module, fsys, dir)
}
