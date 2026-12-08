// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

// FirefoxManagedComment is the comment written into policies.json when the
// file is under Bor management. Firefox ignores unknown root-level keys,
// so this is safe to include and serves as a human-visible marker.
const FirefoxManagedComment = "This file is managed by Bor. Do not edit manually. Changes will be overwritten by policy enforcement."

// SyncFirefoxPoliciesFromProto merges the given policies by binding
// priority and writes policies.json to targetPath. When policies is empty,
// restores the original. The settings that policies of the same priority
// disagree about are returned; they are not written.
func SyncFirefoxPoliciesFromProto(targetPath string, policies []BrowserEntry) ([]prioritymerge.Conflict, error) {
	if len(policies) == 0 {
		return nil, RestoreOriginal(targetPath)
	}
	if err := BackupOriginal(targetPath); err != nil {
		return nil, fmt.Errorf("failed to backup Firefox policies: %w", err)
	}
	data, conflicts, err := marshalFirefoxPolicies(policies)
	if err != nil {
		return nil, err
	}
	return conflicts, WriteFileAtomically(targetPath, data)
}

// SyncFirefoxFlatpakPoliciesFromProto writes merged Firefox policies to the
// Flatpak extension directory. No backup/restore — Bor owns this file.
func SyncFirefoxFlatpakPoliciesFromProto(targetPath string, policies []BrowserEntry) error {
	if len(policies) == 0 {
		if err := os.Remove(targetPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove Flatpak Firefox policies: %w", err)
		}
		return nil
	}
	data, _, err := marshalFirefoxPolicies(policies)
	if err != nil {
		return err
	}
	return WriteFileAtomically(targetPath, data)
}

// marshalFirefoxPolicies merges the given policies and marshals them into
// the policies.json format Firefox expects: {"_comment": "...", "policies": {...}}.
func marshalFirefoxPolicies(policies []BrowserEntry) ([]byte, []prioritymerge.Conflict, error) {
	policiesMap, conflicts, err := mergeBrowserPolicies(FirefoxItemSetting, policies)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to merge Firefox policies: %w", err)
	}

	managed := struct {
		Comment  string                 `json:"_comment"`
		Policies map[string]interface{} `json:"policies"`
	}{
		Comment:  FirefoxManagedComment,
		Policies: policiesMap,
	}

	data, err := json.MarshalIndent(managed, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal Firefox policies: %w", err)
	}
	return append(data, '\n'), conflicts, nil
}

// WriteFileAtomically writes data to a temporary file and then renames it
// to the target path for an atomic update. Parent directories are created
// if they do not exist. The file is written with mode 0644.
func WriteFileAtomically(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: policy directories must be world-readable
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".bor-tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to close temp file: %w", err)
	}

	if err := os.Chmod(tmpName, 0o644); err != nil { //nolint:gosec // G302: policy files must be world-readable
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to set permissions: %w", err)
	}

	if err := os.Rename(tmpName, targetPath); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to rename temp file to %s: %w", targetPath, err)
	}

	return nil
}
