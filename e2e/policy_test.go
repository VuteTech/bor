// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

const firefoxPolicies = "/etc/firefox/policies/policies.json"

// firefoxPolicy decodes policies.json and returns its "policies" object.
func firefoxPolicy(content string) map[string]any {
	var doc struct {
		Policies map[string]any `json:"policies"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	return doc.Policies
}

// TestFirefoxLifecycle covers the core loop on one node: a released and
// bound policy is written and reported compliant, a local edit is undone,
// and removing the binding removes the policy again.
func TestFirefoxLifecycle(t *testing.T) {
	ctx := testCtx(t)
	agent, group := newAgent(t, ctx, "firefox", harness.AgentOptions{})

	pol, err := stack.API.CreateReleasedPolicy(ctx, stack.ID+"-firefox", "Firefox", map[string]any{
		"DisableTelemetry": true,
		"Homepage":         map[string]any{"URL": "https://getbor.dev/", "Locked": true},
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	binding, err := stack.API.Bind(ctx, pol.ID, group.ID, 50)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}

	t.Run("enforce", func(t *testing.T) {
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			p := firefoxPolicy(c)
			return ok && p["DisableTelemetry"] == true && p["Homepage"] != nil
		})
		waitCompliant(t, ctx, agent, pol.ID)
	})

	t.Run("tamper is restored", func(t *testing.T) {
		// The watcher ignores events for two seconds after the agent's own
		// write; a change inside that window is treated as the agent's.
		time.Sleep(3 * time.Second)
		if err := agent.WriteFile(ctx, firefoxPolicies, `{"policies":{"DisableTelemetry":false}}`); err != nil {
			t.Fatalf("tamper: %v", err)
		}
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			return ok && firefoxPolicy(c)["DisableTelemetry"] == true
		})
	})

	t.Run("unbind removes the policy", func(t *testing.T) {
		if err := stack.API.Unbind(ctx, binding.ID); err != nil {
			t.Fatalf("unbind: %v", err)
		}
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			return !ok || firefoxPolicy(c)["DisableTelemetry"] == nil
		})
	})
}

// TestPolkitRules checks that a Polkit policy becomes a rules file holding
// its action and is reported compliant.
func TestPolkitRules(t *testing.T) {
	ctx := testCtx(t)
	agent, group := newAgent(t, ctx, "polkit", harness.AgentOptions{})

	pol, err := stack.API.CreateReleasedPolicy(ctx, stack.ID+"-polkit", "Polkit", map[string]any{
		"file_prefix": "60-bor-e2e",
		"rules": []map[string]any{{
			"description": "Deny mounting removable drives outside wheel",
			"action_ids":  []string{"org.freedesktop.udisks2.filesystem-mount"},
			"subject":     map[string]any{"in_group": "wheel", "negate_group": true},
			"result":      "POLKIT_RESULT_NO",
		}},
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err = stack.API.Bind(ctx, pol.ID, group.ID, 50); err != nil {
		t.Fatalf("bind: %v", err)
	}

	var rules []string
	if err = harness.Eventually(ctx, 90*time.Second, time.Second, func() (bool, string) {
		rules = agent.Glob(ctx, "/etc/polkit-1/rules.d/*-bor-*.rules")
		return len(rules) == 1, strings.Join(rules, ",")
	}); err != nil {
		t.Fatalf("rules file: %v", err)
	}
	content, err := agent.ReadFile(ctx, rules[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"org.freedesktop.udisks2.filesystem-mount", "polkit.Result.NO", "wheel"} {
		if !strings.Contains(content, want) {
			t.Errorf("%s does not contain %q:\n%s", rules[0], want, content)
		}
	}
	waitCompliant(t, ctx, agent, pol.ID)
}

// TestDconfKeysAndLocks checks the dconf keyfile, the lock file and the
// compiled database.
func TestDconfKeysAndLocks(t *testing.T) {
	ctx := testCtx(t)
	agent, group := newAgent(t, ctx, "dconf", harness.AgentOptions{})

	pol, err := stack.API.CreateReleasedPolicy(ctx, stack.ID+"-dconf", "Dconf", map[string]any{
		"db_name": "local",
		"entries": []map[string]any{{
			"schema_id": "org.gnome.desktop.screensaver",
			"key":       "lock-enabled",
			"value":     "true",
			"lock":      true,
		}},
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err := stack.API.Bind(ctx, pol.ID, group.ID, 50); err != nil {
		t.Fatalf("bind: %v", err)
	}

	waitFile(t, ctx, agent, "/etc/dconf/db/local.d/00-bor", func(c string, ok bool) bool {
		return ok && strings.Contains(c, "[org/gnome/desktop/screensaver]") && strings.Contains(c, "lock-enabled=true")
	})
	waitFile(t, ctx, agent, "/etc/dconf/db/local.d/locks/bor", func(c string, ok bool) bool {
		return ok && strings.Contains(c, "/org/gnome/desktop/screensaver/lock-enabled")
	})
	if !agent.Exists(ctx, "/etc/dconf/db/local") {
		t.Error("compiled dconf database /etc/dconf/db/local is missing (dconf update did not run)")
	}
	waitCompliant(t, ctx, agent, pol.ID)
}
