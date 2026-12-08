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

// EdgeManagedFilename is the filename Bor writes in the Edge policy directory.
const EdgeManagedFilename = "bor_managed.json"

// SyncEdgeFromProto merges the Edge policies by binding priority and syncs the
// result to each Edge managed-policy directory as bor_managed.json. The
// settings that policies of the same priority disagree about are returned;
// they are not written.
// When policies is empty or all nil, bor_managed.json is removed from every dir.
func SyncEdgeFromProto(policies []BrowserEntry, dirPaths []string) ([]prioritymerge.Conflict, error) {
	merged, conflicts, err := mergeBrowserPolicies(EdgeItemSetting, policies)
	if err != nil {
		return nil, fmt.Errorf("failed to merge Edge policies: %w", err)
	}

	if len(merged) == 0 {
		for _, dir := range dirPaths {
			if dir == "" {
				continue
			}
			_ = removeEdgeManaged(dir)
		}
		return conflicts, nil
	}

	data, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal merged Edge policies: %w", err)
	}
	data = append(data, '\n')

	for _, dir := range dirPaths {
		if dir == "" {
			continue
		}
		if err := writeEdgeManaged(dir, data); err != nil {
			return nil, err
		}
	}
	return conflicts, nil
}

func writeEdgeManaged(dirPath string, data []byte) error {
	if err := os.MkdirAll(dirPath, 0o755); err != nil { //nolint:gosec // G301: Edge policy directories must be world-readable
		return fmt.Errorf("failed to create Edge policy directory %s: %w", dirPath, err)
	}
	target := filepath.Join(dirPath, EdgeManagedFilename)
	if err := WriteFileAtomically(target, data); err != nil {
		return fmt.Errorf("failed to write Edge policies to %s: %w", target, err)
	}
	return nil
}

func removeEdgeManaged(dirPath string) error {
	target := filepath.Join(dirPath, EdgeManagedFilename)
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove Edge managed file %s: %w", target, err)
	}
	return nil
}
