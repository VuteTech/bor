// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package policy implements policy enforcement for the Bor agent.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

// ChromeManagedFilename is the filename Bor writes in each Chrome/Chromium
// policy directory. Chrome logs warnings for unknown policy keys, so Bor
// does not add a _comment key — only real policy keys are written.
const ChromeManagedFilename = "bor_managed.json"

// SyncChromeFromProto merges the Chrome policies by binding priority and syncs
// the result to each Chrome managed-policy directory as bor_managed.json.
// The settings that policies of the same priority disagree about are
// returned; they are not written.
// When policies is empty or all nil, bor_managed.json is removed from every dir.
func SyncChromeFromProto(policies []BrowserEntry, dirPaths []string) ([]prioritymerge.Conflict, error) {
	merged, conflicts, err := mergeBrowserPolicies(ChromeItemSetting, policies)
	if err != nil {
		return nil, fmt.Errorf("failed to merge Chrome policies: %w", err)
	}

	if len(merged) == 0 {
		// No policies — remove managed file from all dirs.
		for _, dir := range dirPaths {
			if dir == "" {
				continue
			}
			_ = removeChromeManaged(dir)
		}
		return conflicts, nil
	}

	data, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal merged Chrome policies: %w", err)
	}
	data = append(data, '\n')

	for _, dir := range dirPaths {
		if dir == "" {
			continue
		}
		if err := writeChromeManaged(dir, data); err != nil {
			return nil, err
		}
	}
	return conflicts, nil
}

// writeChromeManaged creates dir (mode 0755) if needed and atomically writes
// data as bor_managed.json inside it.
func writeChromeManaged(dirPath string, data []byte) error {
	if err := os.MkdirAll(dirPath, 0o755); err != nil { //nolint:gosec // G301: Chrome policy directories must be world-readable
		return fmt.Errorf("failed to create Chrome policy directory %s: %w", dirPath, err)
	}
	target := filepath.Join(dirPath, ChromeManagedFilename)
	if err := WriteFileAtomically(target, data); err != nil {
		return fmt.Errorf("failed to write Chrome policies to %s: %w", target, err)
	}
	return nil
}

// removeChromeManaged removes bor_managed.json from dirPath if it exists.
// A missing file is not an error.
func removeChromeManaged(dirPath string) error {
	target := filepath.Join(dirPath, ChromeManagedFilename)
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove Chrome managed file %s: %w", target, err)
	}
	return nil
}
