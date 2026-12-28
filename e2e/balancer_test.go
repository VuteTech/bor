// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestClientAddressBehindBalancer runs an agent and the web interface
// through a TCP load balancer that tells the client address with the PROXY
// protocol: gRPC and mutual TLS have to work as without it, and the server
// has to record and limit the clients, not the balancer.
func TestClientAddressBehindBalancer(t *testing.T) {
	ctx := testCtx(t)
	lb, err := stack.StartBalancer(ctx, "lb")
	if err != nil {
		t.Fatalf("start the balancer: %v", err)
	}
	api := lb.Server.API
	group, err := api.CreateGroup(ctx, "balanced")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := stack.StartAgent(ctx, "lb-agent", group.ID, harness.AgentOptions{Server: lb.Server})
	if err != nil {
		t.Fatalf("enroll through the balancer: %v", err)
	}
	agentIP, err := stack.Address(ctx, agent.Name)
	if err != nil || agentIP == "" {
		t.Fatalf("address of the agent: %q, %v", agentIP, err)
	}
	count := func(where string) string {
		n, err := stack.Query(ctx, lb.Database, "SELECT COUNT(*) FROM audit_logs WHERE "+where)
		if err != nil {
			return err.Error()
		}
		return n
	}
	recorded := func(t *testing.T, action, address string) {
		t.Helper()
		if err := harness.Eventually(ctx, 30*time.Second, time.Second, func() (bool, string) {
			n := count("action = '" + action + "' AND ip_address LIKE '" + address + "'")
			return n != "0", n + " records"
		}); err != nil {
			t.Errorf("audit record %s from %s: %v", action, address, err)
		}
	}

	t.Run("policy stream", func(t *testing.T) {
		pol, err := api.CreateReleasedPolicy(ctx, "balanced", "Firefox", map[string]any{"DisableTelemetry": true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := api.Bind(ctx, pol.ID, group.ID, 50); err != nil {
			t.Fatal(err)
		}
		applied := func(c string, ok bool) bool { return ok && firefoxPolicy(c)["DisableTelemetry"] == true }
		waitFile(t, ctx, agent, firefoxPolicies, applied)
		// The report of a local change carries the address of the node.
		time.Sleep(3 * time.Second)
		if err := agent.WriteFile(ctx, firefoxPolicies, `{"policies":{}}`); err != nil {
			t.Fatal(err)
		}
		waitFile(t, ctx, agent, firefoxPolicies, applied)
		recorded(t, "tamper_detected", agentIP+":%")
	})

	t.Run("sign-in", func(t *testing.T) {
		// The guesses are for a name without an account: ten wrong
		// passwords for admin would close that account for every address,
		// which is another limit than the one per address checked here.
		var status string
		for range 11 {
			var err error
			status, err = stack.RT.Exec(ctx, agent.Name, "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{http_version}",
				"-H", "Content-Type: application/json", "-d", `{"username":"somebody","password":"wrong"}`,
				"https://"+lb.Server.Address+":8443/api/v1/auth/login")
			if err != nil {
				t.Fatalf("sign in from the node: %v\n%s", err, status)
			}
		}
		if status != "429 2" {
			t.Errorf("the eleventh attempt got %q, want 429 over HTTP/2", status)
		}
		recorded(t, "auth.login", agentIP)
		if n := count("ip_address LIKE '" + lb.IP + "%'"); n != "0" {
			t.Errorf("audit records from the address of the balancer: %s", n)
		}
		// Another client of the same balancer is not affected. Not checked
		// for its address: some container runtimes let connections from the
		// host come from the container itself.
		if err := lb.API.Login(ctx, "admin", stack.AdminPassword()); err != nil {
			t.Errorf("sign in from another address: %v", err)
		}
	})
}
