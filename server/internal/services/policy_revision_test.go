// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"testing"

	"github.com/VuteTech/Bor/server/internal/models"
)

func TestRevisionBase(t *testing.T) {
	policy := &models.Policy{ID: "p1", Description: "live", Content: `{"a":1}`, Version: 4}

	fresh := revisionBase(policy, nil)
	if fresh.PolicyID != "p1" || fresh.Description != "live" || fresh.Content != `{"a":1}` || fresh.BaseVersion != 4 {
		t.Errorf("a new revision must start as a copy of the released policy, got %+v", fresh)
	}
	if !revisionUnchanged(policy, fresh) {
		t.Error("an untouched copy must count as unchanged")
	}

	pending := &models.PolicyRevision{PolicyID: "p1", Description: "edited", Content: `{"a":2}`, BaseVersion: 3}
	if got := revisionBase(policy, pending); got != pending {
		t.Error("a pending revision must be edited in place, not replaced by the released content")
	}
	if revisionUnchanged(policy, pending) {
		t.Error("an edited revision must count as changed")
	}
}

func TestSecondPersonMissing(t *testing.T) {
	rev := &models.PolicyRevision{UpdatedBy: "alice"}
	tests := []struct {
		name     string
		required bool
		rev      *models.PolicyRevision
		actor    string
		want     bool
	}{
		{"rule off, same person", false, rev, "alice", false},
		{"rule on, same person", true, rev, "alice", true},
		{"rule on, another person", true, rev, "bob", false},
		{"rule on, unknown publisher", true, rev, "", true},
		{"rule on, unknown author", true, &models.PolicyRevision{}, "bob", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := secondPersonMissing(tt.required, tt.rev, tt.actor); got != tt.want {
				t.Errorf("secondPersonMissing = %v, want %v", got, tt.want)
			}
		})
	}
}
