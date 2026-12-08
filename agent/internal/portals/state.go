// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package portals

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DefaultStateFile records what Bor changed for the desktop portals type.
const DefaultStateFile = "/var/lib/bor/agent/portals-state.json"

// StorePrior is what a permission store entry held before Bor set it.
type StorePrior struct {
	// Had is false when the application had no entry.
	Had   bool     `json:"had"`
	Prior []string `json:"prior,omitempty"`
}

// KeyPrior is what a key of a key file held before Bor set it.
type KeyPrior struct {
	Had   bool   `json:"had"`
	Prior string `json:"prior,omitempty"`
}

// FileState is what Bor changed in one key file.
type FileState struct {
	// Created is true when the file did not exist before.
	Created bool `json:"created,omitempty"`
	// Keys maps "group\x1fkey" to the value Bor replaced.
	Keys map[string]KeyPrior `json:"keys,omitempty"`
	// Tokens maps "group\x1fkey\x1ftoken" to the list entries Bor removed
	// when it added the denial of token.
	Tokens map[string][]string `json:"tokens,omitempty"`
}

// Empty reports whether nothing is recorded for the file.
func (f *FileState) Empty() bool {
	return f == nil || (len(f.Keys) == 0 && len(f.Tokens) == 0)
}

// Clone returns a copy of f that shares nothing with it.
func (f *FileState) Clone() *FileState {
	out := &FileState{Keys: map[string]KeyPrior{}, Tokens: map[string][]string{}}
	if f == nil {
		return out
	}
	out.Created = f.Created
	for k, v := range f.Keys {
		out.Keys[k] = v
	}
	for k, v := range f.Tokens {
		out.Tokens[k] = append([]string(nil), v...)
	}
	return out
}

// Union returns the record of everything f or later holds. Where both
// record the same entry, f's older record of the prior value is kept.
func (f *FileState) Union(later *FileState) *FileState {
	out := f.Clone()
	if later == nil {
		return out
	}
	out.Created = out.Created || later.Created
	for k, v := range later.Keys {
		if _, ok := out.Keys[k]; !ok {
			out.Keys[k] = v
		}
	}
	for k, v := range later.Tokens {
		if _, ok := out.Tokens[k]; !ok {
			out.Tokens[k] = append([]string(nil), v...)
		}
	}
	return out
}

// State is the persistent record of the type.
type State struct {
	// Store maps a uid to "table\x1fid\x1fapp" and the entry's prior value.
	Store map[string]map[string]StorePrior `json:"store,omitempty"`
	// Files maps a key file path to what Bor changed in it.
	Files map[string]*FileState `json:"files,omitempty"`
	// Rendered lists the files Bor wrote as a whole.
	Rendered []string `json:"rendered,omitempty"`
	// ConfigChangedAt is when the portal configuration last changed, in
	// microseconds since the epoch. A portal service started before it
	// still runs with the old configuration.
	ConfigChangedAt int64 `json:"config_changed_at,omitempty"`
}

// Empty reports whether nothing is recorded.
func (s *State) Empty() bool {
	return len(s.Store) == 0 && len(s.Files) == 0 && len(s.Rendered) == 0
}

// LoadState reads the state file; a missing file is an empty state.
func LoadState(path string) (*State, error) {
	st := &State{}
	data, err := os.ReadFile(path) //nolint:gosec // G304: path comes from the agent configuration
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read portals state: %w", err)
	}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, fmt.Errorf("parse portals state %s: %w", path, err)
	}
	return st, nil
}

// SaveState writes the state file atomically; an empty state removes it.
func SaveState(path string, st *State) error {
	if st.Empty() {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove portals state: %w", err)
		}
		return nil
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write portals state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace portals state: %w", err)
	}
	return nil
}

// Sep joins the parts of a state key.
const Sep = "\x1f"
