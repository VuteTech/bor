// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"testing"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestPriorityConflict binds two Firefox policies to one node at the same
// priority. They disagree on one setting: the node applies neither value
// for it, keeps the settings only one of them sets, and reports an error
// on both policies until one binding gets a higher priority. The server
// names the conflict before the second binding exists.
func TestPriorityConflict(t *testing.T) {
	ctx := testCtx(t)
	agent, group := newAgent(t, ctx, "conflict", harness.AgentOptions{})

	nameA, nameB := stack.ID+"-conflict-a", stack.ID+"-conflict-b"
	polA, err := stack.API.CreateReleasedPolicy(ctx, nameA, "Firefox", map[string]any{
		"DisableTelemetry":      true,
		"DisableFirefoxStudies": true,
	})
	if err != nil {
		t.Fatalf("create policy A: %v", err)
	}
	polB, err := stack.API.CreateReleasedPolicy(ctx, nameB, "Firefox", map[string]any{
		"DisableTelemetry": false,
		"DisablePocket":    true,
	})
	if err != nil {
		t.Fatalf("create policy B: %v", err)
	}
	if _, err = stack.API.Bind(ctx, polA.ID, group.ID, 50); err != nil {
		t.Fatalf("bind A: %v", err)
	}
	waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
		return ok && firefoxPolicy(c)["DisableTelemetry"] == true
	})
	waitCompliant(t, ctx, agent, polA.ID)

	t.Run("the server warns before the binding exists", func(t *testing.T) {
		conflicts, cerr := stack.API.BindingConflicts(ctx, polB.ID, group.ID, 50, "")
		if cerr != nil {
			t.Fatalf("conflicts: %v", cerr)
		}
		if len(conflicts) != 1 {
			t.Fatalf("conflicts = %+v, want one", conflicts)
		}
		c := conflicts[0]
		if c.PolicyID != polA.ID || c.GroupID != group.ID || c.Priority != 50 || c.AffectedNodes != 1 ||
			len(c.Keys) != 1 || c.Keys[0] != "DisableTelemetry" {
			t.Errorf("conflict = %+v", c)
		}
		if other, oerr := stack.API.BindingConflicts(ctx, polB.ID, group.ID, 60, ""); oerr != nil || len(other) != 0 {
			t.Errorf("at another priority: conflicts %+v, err %v", other, oerr)
		}
	})

	bindingB, err := stack.API.Bind(ctx, polB.ID, group.ID, 50)
	if err != nil {
		t.Fatalf("bind B: %v", err)
	}

	t.Run("neither value is applied", func(t *testing.T) {
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			p := firefoxPolicy(c)
			_, telemetry := p["DisableTelemetry"]
			return ok && !telemetry && p["DisableFirefoxStudies"] == true && p["DisablePocket"] == true
		})
		for _, id := range []string{polA.ID, polB.ID} {
			for _, want := range []string{"DisableTelemetry", "conflicting values from policies", nameA, nameB, "at the same priority 50", "raise one binding's priority"} {
				waitComplianceStatus(t, ctx, agent, id, "error", want)
			}
		}
	})

	t.Run("a higher priority resolves it", func(t *testing.T) {
		if err = stack.API.SetBindingPriority(ctx, bindingB.ID, 60); err != nil {
			t.Fatalf("set priority: %v", err)
		}
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			p := firefoxPolicy(c)
			return ok && p["DisableTelemetry"] == false && p["DisableFirefoxStudies"] == true && p["DisablePocket"] == true
		})
		waitCompliant(t, ctx, agent, polA.ID)
		waitCompliant(t, ctx, agent, polB.ID)
		if conflicts, cerr := stack.API.BindingConflicts(ctx, polB.ID, group.ID, 60, bindingB.ID); cerr != nil || len(conflicts) != 0 {
			t.Errorf("after the change: conflicts %+v, err %v", conflicts, cerr)
		}
	})
}
