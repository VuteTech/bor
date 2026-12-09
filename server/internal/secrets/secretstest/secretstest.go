// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package secretstest provides a secrets manager that keeps everything
// in memory, for the tests of the packages that use one.
package secretstest

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/secrets"
)

// Repo is a secrets repository in memory.
type Repo struct {
	mu       sync.Mutex
	Rows     map[string]*database.SecretRow
	Policies []database.SecretUser
	Groups   map[string][]string
}

func copyRow(s *database.SecretRow) *database.SecretRow {
	cp := *s
	cp.GroupIDs = append([]string(nil), s.GroupIDs...)
	return &cp
}

// Get implements secrets.Repo.
func (r *Repo) Get(_ context.Context, id string) (*database.SecretRow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.Rows[id]
	if !ok {
		return nil, database.ErrSecretNotFound
	}
	return copyRow(s), nil
}

// List implements secrets.Repo.
func (r *Repo) List(context.Context) ([]*database.SecretRow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*database.SecretRow, 0, len(r.Rows))
	for _, s := range r.Rows {
		out = append(out, copyRow(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r *Repo) taken(name, except string) bool {
	for id, s := range r.Rows {
		if id != except && strings.EqualFold(s.Name, name) {
			return true
		}
	}
	return false
}

// Create implements secrets.Repo.
func (r *Repo) Create(_ context.Context, s *database.SecretRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.taken(s.Name, "") {
		return database.ErrSecretNameTaken
	}
	s.CreatedAt = time.Now()
	s.UpdatedAt = s.CreatedAt
	r.Rows[s.ID] = copyRow(s)
	return nil
}

// UpdateMeta implements secrets.Repo.
func (r *Repo) UpdateMeta(_ context.Context, s *database.SecretRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.Rows[s.ID]
	if !ok {
		return database.ErrSecretNotFound
	}
	if r.taken(s.Name, s.ID) {
		return database.ErrSecretNameTaken
	}
	cp := copyRow(old)
	cp.Name, cp.Kind, cp.Description, cp.Scoped, cp.UpdatedBy = s.Name, s.Kind, s.Description, s.Scoped, s.UpdatedBy
	cp.GroupIDs = append([]string(nil), s.GroupIDs...)
	s.UpdatedAt = time.Now()
	cp.UpdatedAt = s.UpdatedAt
	r.Rows[s.ID] = cp
	return nil
}

// ReplaceValue implements secrets.Repo.
func (r *Repo) ReplaceValue(_ context.Context, s *database.SecretRow, from int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.Rows[s.ID]; !ok || old.Version != from {
		return database.ErrSecretNotFound
	}
	s.UpdatedAt = time.Now()
	r.Rows[s.ID] = copyRow(s)
	return nil
}

// Rewrapped implements secrets.Repo.
func (r *Repo) Rewrapped(_ context.Context, s *database.SecretRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Rows[s.ID] = copyRow(s)
	return nil
}

// Delete implements secrets.Repo.
func (r *Repo) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.Rows[id]; !ok {
		return database.ErrSecretNotFound
	}
	delete(r.Rows, id)
	return nil
}

// Touch implements secrets.Repo.
func (r *Repo) Touch(context.Context, string) {}

// PoliciesWithReferences implements secrets.Repo.
func (r *Repo) PoliciesWithReferences(_ context.Context, prefix string) ([]database.SecretUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []database.SecretUser
	for _, p := range r.Policies {
		if strings.Contains(p.Content, prefix) {
			out = append(out, p)
		}
	}
	return out, nil
}

// PolicyGroups implements secrets.Repo.
func (r *Repo) PolicyGroups(_ context.Context, id string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Groups[id], nil
}

// NewStore returns a secrets manager with the builtin backend and a
// fresh key, and its repository.
func NewStore(t *testing.T) (*secrets.Store, *Repo) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := escrow.NewFileWrapper(escrow.FileKEKConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	repo := &Repo{Rows: map[string]*database.SecretRow{}, Groups: map[string][]string{}}
	st, err := secrets.NewStore(repo, secrets.BackendBuiltin, secrets.NewBuiltinBackend(escrow.NewService(w)))
	if err != nil {
		t.Fatal(err)
	}
	return st, repo
}
