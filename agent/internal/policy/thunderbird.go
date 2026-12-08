// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

// ThunderbirdManagedComment is written into policies.json when the file is
// under Bor management. Thunderbird ignores unknown root-level keys, so this
// is safe to include and serves as a human-visible marker.
const ThunderbirdManagedComment = "This file is managed by Bor. Do not edit manually. Changes will be overwritten by policy enforcement."

// SyncThunderbirdPoliciesFromProto merges the given policies by binding
// priority and writes policies.json to targetPath. When policies is empty,
// restores the original. The settings that policies of the same priority
// disagree about are returned; they are not written.
func SyncThunderbirdPoliciesFromProto(targetPath string, policies []BrowserEntry) ([]prioritymerge.Conflict, error) {
	if len(policies) == 0 {
		return nil, RestoreOriginal(targetPath)
	}
	if err := BackupOriginal(targetPath); err != nil {
		return nil, fmt.Errorf("failed to backup Thunderbird policies: %w", err)
	}
	data, conflicts, err := marshalThunderbirdPolicies(policies)
	if err != nil {
		return nil, err
	}
	return conflicts, WriteFileAtomically(targetPath, data)
}

// SyncThunderbirdFlatpakPoliciesFromProto writes merged Thunderbird policies
// to the Flatpak extension directory. No backup/restore — Bor owns this file.
func SyncThunderbirdFlatpakPoliciesFromProto(targetPath string, policies []BrowserEntry) error {
	if len(policies) == 0 {
		if err := os.Remove(targetPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove Flatpak Thunderbird policies: %w", err)
		}
		return nil
	}
	data, _, err := marshalThunderbirdPolicies(policies)
	if err != nil {
		return err
	}
	return WriteFileAtomically(targetPath, data)
}

// marshalThunderbirdPolicies merges the given policies and marshals them into
// the policies.json format Thunderbird expects: {"_comment": "...", "policies": {...}}.
func marshalThunderbirdPolicies(policies []BrowserEntry) ([]byte, []prioritymerge.Conflict, error) {
	policiesMap, conflicts, err := mergeBrowserPolicies(ThunderbirdItemSetting, policies)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to merge Thunderbird policies: %w", err)
	}

	managed := struct {
		Comment  string                 `json:"_comment"`
		Policies map[string]interface{} `json:"policies"`
	}{
		Comment:  ThunderbirdManagedComment,
		Policies: policiesMap,
	}

	data, err := json.MarshalIndent(managed, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal Thunderbird policies: %w", err)
	}
	return append(data, '\n'), conflicts, nil
}
