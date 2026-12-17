// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"errors"

	"github.com/VuteTech/Bor/server/internal/models"
)

// ErrManaged refuses a change of an object that comes from another server.
var ErrManaged = errors.New("this is managed centrally and can only be changed at the central site")

// typeLoginTimes is the only type of which central policies replace the
// others instead of going before them.
const typeLoginTimes = "SessionAccess"

// Agents know one priority per policy, so central policies get priorities
// out of the reach of the others. For most types the highest number wins.
const (
	centralBase = 1_000_000
	centralMax  = 1_000_000_000
	localMax    = 900_000
	centralMin  = localMax + 1 - centralBase

	// The number of a Polkit policy starts the name of its rules file, and
	// the first file in the order of the names wins. A minus sign sorts
	// before every digit, and with four digits each the order among the
	// central policies is kept.
	polkitBase = 1000
	polkitMax  = 8999
)

// centralFirst sets the priorities for the agent of a node that gets
// policies, and takes out those that a central one replaces. Without a
// central policy nothing changes.
func centralFirst(policies []*models.Policy) (apply, replaced []*models.Policy) {
	central, loginTimes := false, false
	for _, p := range policies {
		central = central || p.Central
		loginTimes = loginTimes || (p.Central && p.Type == typeLoginTimes)
	}
	if !central {
		return policies, nil
	}
	for _, p := range policies {
		// Login times have no priorities: what several policies allow adds
		// up, so a local one could allow more than the central one.
		if loginTimes && p.Type == typeLoginTimes && !p.Central {
			replaced = append(replaced, p)
			continue
		}
		p.Priority = priorityForAgent(p.Type, p.Priority, p.Central)
		apply = append(apply, p)
	}
	return apply, replaced
}

func priorityForAgent(policyType string, priority int, central bool) int {
	switch {
	case policyType == "Polkit" && central:
		return -(polkitBase + min(max(priority, 0), polkitMax))
	case policyType == "Polkit":
		return max(priority, 0)
	case central:
		return centralBase + min(max(priority, centralMin), centralMax)
	default:
		return min(priority, localMax)
	}
}
