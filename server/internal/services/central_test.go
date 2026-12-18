// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/VuteTech/Bor/server/internal/models"
)

func TestPriorityForAgent(t *testing.T) {
	// From the one that loses to the one that wins.
	type source struct {
		priority int
		central  bool
	}
	order := []source{
		{math.MinInt32, false}, {-5, false}, {0, false}, {10, false}, {900_000, false},
		{-5, true}, {0, true}, {10, true}, {5000, true}, {1_000_000_000, true},
	}
	last := math.MinInt64
	for _, s := range order {
		got := priorityForAgent("Firefox", s.priority, s.central)
		if got <= last || got > math.MaxInt32 || got < math.MinInt32 {
			t.Errorf("%+v: %d does not go after %d", s, got, last)
		}
		last = got
	}
	if local := priorityForAgent("Firefox", math.MaxInt32, false); local >= priorityForAgent("Firefox", math.MinInt32, true) {
		t.Error("a local priority reaches a central one")
	}

	// Polkit: the first file wins, so the lowest priority does.
	polkit := []source{
		{-7, true}, {10, true}, {20, true}, {999, true}, {1000, true}, {8999, true},
		{-7, false}, {10, false}, {20, false}, {999, false},
	}
	names := make([]string, 0, len(polkit))
	for _, s := range polkit {
		names = append(names, fmt.Sprintf("%03d-bor-x.rules", priorityForAgent("Polkit", s.priority, s.central)))
	}
	if !slices.IsSorted(names) {
		t.Errorf("the rules files are in the wrong order: %v", names)
	}
}

func TestCentralFirst(t *testing.T) {
	local := &models.Policy{ID: "local", Type: "SessionAccess", Priority: 5_000_000}
	other := &models.Policy{ID: "other", Type: "Firefox", Priority: 5_000_000}
	if apply, replaced := centralFirst([]*models.Policy{local, other}); len(apply) != 2 || replaced != nil || other.Priority != 5_000_000 {
		t.Errorf("without a central policy something changed: %v %v", apply, replaced)
	}
	firefox := &models.Policy{ID: "central firefox", Type: "Firefox", Central: true}
	if apply, replaced := centralFirst([]*models.Policy{local, other, firefox}); len(apply) != 3 || replaced != nil {
		t.Errorf("login times were replaced by another type: %v %v", apply, replaced)
	}
	if other.Priority >= firefox.Priority {
		t.Errorf("the local policy has %d, the central one %d", other.Priority, firefox.Priority)
	}
	login := &models.Policy{ID: "central login", Type: "SessionAccess", Central: true}
	apply, replaced := centralFirst([]*models.Policy{local, login, other})
	if len(apply) != 2 || len(replaced) != 1 || replaced[0] != local {
		t.Errorf("apply %v, replaced %v", apply, replaced)
	}
}
