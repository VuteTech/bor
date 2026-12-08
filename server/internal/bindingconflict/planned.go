// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package bindingconflict

import (
	"fmt"

	"github.com/VuteTech/Bor/server/internal/export"
	"github.com/VuteTech/Bor/server/internal/models"
)

// DetectPlanned returns the conflicts the bindings of an import bundle
// would run into: with the enabled bindings of released policies on the
// server, as Detect finds them, and with the other bindings of the same
// bundle. An import creates drafts and disabled bindings, so a conflict
// with the server arises once the imported policy is released and its
// binding enabled; two bindings of the bundle conflict once both are.
//
// bindings is every binding on the server; shared returns, for a node
// group, the number of nodes every group has in common with it.
func DetectPlanned(planned []export.PlannedBinding, bindings []*models.PolicyBindingWithDetails,
	shared func(groupID string) (map[string]int, error),
	lookup func(policyID string) (*models.Policy, error)) ([]export.ConflictWarning, error) {
	// A server binding whose priority the bundle changes is judged by its
	// new priority, as a binding of the bundle.
	changed := map[string]bool{}
	for i := range planned {
		if id := planned[i].ExistingBindingID; id != "" {
			changed[id] = true
		}
	}
	live := make([]*models.PolicyBindingWithDetails, 0, len(bindings))
	for _, b := range bindings {
		if !changed[b.ID] {
			live = append(live, b)
		}
	}

	counts := map[string]map[string]int{}
	var out []export.ConflictWarning
	for i := range planned {
		p := &planned[i]
		if p.Policy == nil {
			continue
		}
		nodes, ok := counts[p.GroupID]
		if !ok {
			var err error
			if nodes, err = shared(p.GroupID); err != nil {
				return nil, fmt.Errorf("failed to count shared nodes of group %s: %w", p.GroupID, err)
			}
			counts[p.GroupID] = nodes
		}
		conflicts, err := Detect(Query{Policy: p.Policy, GroupID: p.GroupID, Priority: p.Priority}, live, nodes, lookup)
		if err != nil {
			return nil, err
		}
		ownKeys, ownOK := Keys(p.Policy.Type, p.Policy.Content)
		for j := range planned {
			o := &planned[j]
			if i == j || o.Policy == nil || o.Priority != p.Priority || o.Policy.Type != p.Policy.Type ||
				o.Policy.Name == p.Policy.Name {
				continue
			}
			if o.GroupID != p.GroupID && nodes[o.GroupID] == 0 {
				continue
			}
			keys := []string{}
			otherKeys, otherOK := Keys(o.Policy.Type, o.Policy.Content)
			if ownOK && otherOK {
				if keys = Differing(ownKeys, otherKeys); len(keys) == 0 {
					continue
				}
			}
			conflicts = append(conflicts, models.BindingConflict{
				PolicyID:      o.Policy.ID,
				PolicyName:    o.Policy.Name,
				GroupID:       o.GroupID,
				GroupName:     o.GroupName,
				Priority:      o.Priority,
				Keys:          keys,
				AffectedNodes: nodes[o.GroupID],
				InBundle:      true,
			})
		}
		if len(conflicts) > 0 {
			out = append(out, export.ConflictWarning{
				Doc: p.Doc, Name: p.Name, PolicyName: p.Policy.Name, GroupName: p.GroupName, Conflicts: conflicts,
			})
		}
	}
	return out, nil
}
