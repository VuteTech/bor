// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package bindingconflict

import (
	"fmt"
	"sort"

	"github.com/VuteTech/Bor/server/internal/models"
)

// Query describes the binding to check: policy bound to the group at the
// priority. ExcludeBindingID names the binding being edited, if any.
type Query struct {
	Policy           *models.Policy
	GroupID          string
	Priority         int
	ExcludeBindingID string
	// Central says that the binding goes before every one that is not.
	Central bool
}

// Detect returns the policies that conflict with the binding in q.
//
// bindings is every binding; shared maps a node group to the number of
// nodes it has in common with q.GroupID; lookup returns a policy with its
// content. A binding counts when it is enabled, its policy is released
// and of the same type, its priority equals q.Priority, both or neither
// are central, and its group is
// q.GroupID or shares a node with it.
func Detect(q Query, bindings []*models.PolicyBindingWithDetails, shared map[string]int,
	lookup func(policyID string) (*models.Policy, error)) ([]models.BindingConflict, error) {
	if q.Policy == nil {
		return nil, fmt.Errorf("policy is required")
	}
	ownKeys, ownOK := Keys(q.Policy.Type, q.Policy.Content)

	out := []models.BindingConflict{}
	policies := map[string]*models.Policy{}
	for _, b := range bindings {
		if b.ID == q.ExcludeBindingID || b.PolicyID == q.Policy.ID ||
			b.State != models.BindingStateEnabled || b.PolicyState != models.PolicyStateReleased ||
			b.Central != q.Central || b.Priority != q.Priority {
			continue
		}
		nodes := shared[b.GroupID]
		if b.GroupID != q.GroupID && nodes == 0 {
			continue
		}
		other, seen := policies[b.PolicyID]
		if !seen {
			var err error
			other, err = lookup(b.PolicyID)
			if err != nil {
				return nil, fmt.Errorf("failed to load policy %s: %w", b.PolicyID, err)
			}
			policies[b.PolicyID] = other
		}
		if other == nil || other.Type != q.Policy.Type {
			continue
		}
		keys := []string{}
		otherKeys, otherOK := Keys(other.Type, other.Content)
		if ownOK && otherOK {
			keys = Differing(ownKeys, otherKeys)
			if len(keys) == 0 {
				continue
			}
		}
		out = append(out, models.BindingConflict{
			PolicyID:      b.PolicyID,
			PolicyName:    b.PolicyName,
			GroupID:       b.GroupID,
			GroupName:     b.GroupName,
			Priority:      b.Priority,
			Keys:          keys,
			AffectedNodes: nodes,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].PolicyName != out[j].PolicyName {
			return out[i].PolicyName < out[j].PolicyName
		}
		return out[i].GroupName < out[j].GroupName
	})
	return out, nil
}
