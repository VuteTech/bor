// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

// homepageURL returns Homepage.URL of a Firefox policies.json.
func homepageURL(content string) string {
	home, _ := firefoxPolicy(content)["Homepage"].(map[string]any)
	url, _ := home["URL"].(string)
	return url
}

func httpStatus(err error) int {
	var apiErr *harness.APIError
	if errors.As(err, &apiErr) {
		return apiErr.Status
	}
	return 0
}

// waitComplianceStatus waits until the node reports the policy with the
// given status and a message that contains msgPart.
func waitComplianceStatus(t *testing.T, ctx context.Context, a *harness.Agent, policyID, status, msgPart string) { //nolint:revive // see newAgent
	t.Helper()
	if err := harness.Eventually(ctx, 90*time.Second, time.Second, func() (bool, string) {
		c, err := stack.API.ComplianceFor(ctx, a.Name, policyID)
		if err != nil {
			return false, err.Error()
		}
		if c == nil {
			return false, "no compliance result"
		}
		msg := ""
		if c.Message != nil {
			msg = *c.Message
		}
		return c.Status == status && strings.Contains(msg, msgPart), c.Status + ": " + msg
	}); err != nil {
		t.Fatalf("compliance of %s on %s: %v", policyID, a.Name, err)
	}
}

// TestSecrets follows a stored secret through a policy: the node gets
// the value where the policy holds a reference, a new value reaches the
// node without a new release, a node outside the scope of the secret
// keeps what it has and reports an error, and the value shows up
// nowhere but on the node.
func TestSecrets(t *testing.T) {
	ctx := testCtx(t)
	agent, group := newAgent(t, ctx, "secrets", harness.AgentOptions{})

	first := "https://first-" + stack.ID + ".example/start"
	second := "https://second-" + stack.ID + ".example/start"
	secret, err := stack.API.CreateSecret(ctx, stack.ID+"-homepage", first)
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}

	pol, err := stack.API.CreateReleasedPolicy(ctx, stack.ID+"-secrets", "Firefox", map[string]any{
		"DisableTelemetry": true,
		"Homepage":         map[string]any{"URL": secret.Ref(), "Locked": true},
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err = stack.API.Bind(ctx, pol.ID, group.ID, 50); err != nil {
		t.Fatalf("bind: %v", err)
	}

	t.Run("the node gets the value", func(t *testing.T) {
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			return ok && homepageURL(c) == first
		})
		waitCompliant(t, ctx, agent, pol.ID)
	})

	t.Run("a new value reaches the node", func(t *testing.T) {
		changed, err := stack.API.ReplaceSecretValue(ctx, secret.ID, second)
		if err != nil {
			t.Fatalf("replace value: %v", err)
		}
		if changed.Version != secret.Version+1 {
			t.Errorf("version = %d, want %d", changed.Version, secret.Version+1)
		}
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			return ok && homepageURL(c) == second
		})
		waitCompliant(t, ctx, agent, pol.ID)
	})

	t.Run("the value survives a server restart", func(t *testing.T) {
		if err := stack.RestartServer(ctx); err != nil {
			t.Fatalf("restart server: %v", err)
		}
		waitOnline(t, ctx, agent)
		third := "https://third-" + stack.ID + ".example/start"
		if _, err := stack.API.ReplaceSecretValue(ctx, secret.ID, third); err != nil {
			t.Fatalf("replace value: %v", err)
		}
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			return ok && homepageURL(c) == third
		})
		// Back to the value the next steps expect.
		if _, err := stack.API.ReplaceSecretValue(ctx, secret.ID, second); err != nil {
			t.Fatalf("replace value: %v", err)
		}
		waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
			return ok && homepageURL(c) == second
		})
	})

	t.Run("a node outside the scope keeps its settings", func(t *testing.T) {
		other, err := stack.API.CreateGroup(ctx, stack.ID+"-secrets-other")
		if err != nil {
			t.Fatalf("create group: %v", err)
		}
		if err = stack.API.ScopeSecret(ctx, secret.ID, other.ID); err != nil {
			t.Fatalf("scope secret: %v", err)
		}
		waitComplianceStatus(t, ctx, agent, pol.ID, "error", "did not send the content")
		// The policy arrived without content; what the node had stays.
		content, err := agent.ReadFile(ctx, firefoxPolicies)
		if err != nil || homepageURL(content) != second || firefoxPolicy(content)["DisableTelemetry"] != true {
			t.Fatalf("the settings must stay in force: %v\n%s", err, content)
		}
		if strings.Contains(content, harness.SecretRefPrefix) {
			t.Fatalf("the reference reached the node:\n%s", content)
		}

		if err = stack.API.ScopeSecret(ctx, secret.ID); err != nil {
			t.Fatalf("open secret: %v", err)
		}
		waitCompliant(t, ctx, agent, pol.ID)
		content, err = agent.ReadFile(ctx, firefoxPolicies)
		if err != nil || homepageURL(content) != second {
			t.Fatalf("after the scope is open again: %v\n%s", err, content)
		}
	})

	t.Run("a value the policy type refuses is not accepted", func(t *testing.T) {
		// As text in the policy this address is refused at release; a
		// secret must not bring it in either.
		refused := "javascript:alert('third-" + stack.ID + "')"
		if _, err := stack.API.ReplaceSecretValue(ctx, secret.ID, refused); httpStatus(err) != http.StatusBadRequest {
			t.Fatalf("replace with a refused address: %v, want HTTP 400", err)
		}
		got, err := stack.API.GetSecret(ctx, secret.ID)
		if err != nil {
			t.Fatalf("get secret: %v", err)
		}
		// first, second, third, second.
		if got.Version != 4 {
			t.Errorf("version = %d, want 4: a refused value must not become a version", got.Version)
		}
		// A secret nothing uses takes the value, but a policy that
		// refers to it is not released.
		unused, err := stack.API.CreateSecret(ctx, stack.ID+"-refused", refused)
		if err != nil {
			t.Fatalf("create secret: %v", err)
		}
		_, err = stack.API.CreateReleasedPolicy(ctx, stack.ID+"-secrets-refused", "Firefox", map[string]any{
			"Homepage": map[string]any{"URL": unused.Ref()},
		})
		if httpStatus(err) != http.StatusBadRequest {
			t.Errorf("release with a refused address in a secret: %v, want HTTP 400", err)
		}
		content, err := agent.ReadFile(ctx, firefoxPolicies)
		if err != nil || homepageURL(content) != second {
			t.Fatalf("the node must be untouched: %v\n%s", err, content)
		}
		waitCompliant(t, ctx, agent, pol.ID)
	})

	t.Run("the server guards the secret", func(t *testing.T) {
		got, err := stack.API.GetSecret(ctx, secret.ID)
		if err != nil {
			t.Fatalf("get secret: %v", err)
		}
		if got.UsedCount != 1 {
			t.Errorf("used_count = %d, want 1", got.UsedCount)
		}
		if err = stack.API.DeleteSecret(ctx, secret.ID); httpStatus(err) != http.StatusConflict {
			t.Errorf("delete a secret in use: %v, want HTTP 409", err)
		}
		if _, err = stack.API.Raw(ctx, http.MethodGet, "/api/v1/secrets/"+secret.ID+"/value"); httpStatus(err) != http.StatusMethodNotAllowed {
			t.Errorf("read a value: %v, want HTTP 405", err)
		}
		_, err = stack.API.CreateReleasedPolicy(ctx, stack.ID+"-secrets-unknown", "Firefox", map[string]any{
			"Homepage": map[string]any{"URL": harness.SecretRefPrefix + "00000000-0000-4000-8000-000000000000"},
		})
		if httpStatus(err) != http.StatusBadRequest {
			t.Errorf("a policy with an unknown secret: %v, want HTTP 400", err)
		}
	})

	t.Run("the value is nowhere but on the node", func(t *testing.T) {
		values := []string{"first-" + stack.ID, "second-" + stack.ID, "third-" + stack.ID}
		places := map[string]string{"the server log": stack.ServerLogs(ctx), "the agent log": agent.Log(ctx)}
		for _, path := range []string{
			"/api/v1/secrets", "/api/v1/secrets/" + secret.ID, "/api/v1/policies/all/" + pol.ID,
			"/api/v1/audit-logs?per_page=100",
		} {
			body, err := stack.API.Raw(ctx, http.MethodGet, path)
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			places["GET "+path] = body
		}
		dump, err := stack.DatabaseDump(ctx)
		if err != nil {
			t.Fatalf("dump the database: %v", err)
		}
		places["the database"] = dump
		for place, text := range places {
			if text == "" {
				t.Errorf("%s is empty: nothing was checked", place)
			}
			for _, v := range values {
				if strings.Contains(text, v) {
					t.Errorf("%s contains the value of the secret (%s)", place, v)
				}
			}
		}
		if !strings.Contains(places["the database"], secret.ID) {
			t.Error("the dump does not hold the secret at all: the check proves nothing")
		}
	})
}
