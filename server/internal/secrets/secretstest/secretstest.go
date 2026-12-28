// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package secretstest has a secrets manager in memory for the tests of
// other packages.
package secretstest

import (
	"testing"

	platform "dev.vute.tech/Bor/platform/secrets/secretstest"

	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/internal/secrets"
)

// Repo is a secrets repository in memory.
type Repo = platform.Repo

// NewStore returns a secrets manager with the builtin backend and a
// fresh key, and its repository.
func NewStore(t *testing.T) (store *secrets.Store, repo *Repo) {
	t.Helper()
	return platform.NewStore(t, product.Brand, secrets.Terms)
}
