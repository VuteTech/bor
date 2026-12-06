// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestCertificateRenewalAndRevocation renews the agent certificate, checks
// that the replaced certificate is revoked once the new one is in use, then
// revokes the node and checks that its open stream is closed.
func TestCertificateRenewalAndRevocation(t *testing.T) {
	ctx := testCtx(t)
	// renew_before above the 90-day lifetime: the agent renews at start.
	agent, _ := newAgent(t, ctx, "certs", harness.AgentOptions{RenewBefore: "2400h", DeferStart: true})

	enrolled, err := agent.Credentials(ctx)
	if err != nil {
		t.Fatalf("read enrollment credentials: %v", err)
	}
	if err = stack.CallPolicyPort(ctx, enrolled); err != nil {
		t.Fatalf("enrollment certificate refused before renewal: %v", err)
	}

	if err = agent.StartDaemon(ctx); err != nil {
		t.Fatal(err)
	}
	if err = agent.WaitForLog(ctx, "Certificate renewed", time.Minute); err != nil {
		t.Fatal(err)
	}
	waitOnline(t, ctx, agent)

	renewed, err := agent.Credentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldSerial, _ := enrolled.Serial()
	newSerial, _ := renewed.Serial()
	if oldSerial == newSerial {
		t.Fatalf("certificate serial unchanged after renewal (%s)", oldSerial)
	}

	t.Run("replaced certificate is revoked", func(t *testing.T) {
		if err := harness.Eventually(ctx, time.Minute, time.Second, func() (bool, string) {
			err := stack.CallPolicyPort(ctx, enrolled)
			return status.Code(err) == codes.Unauthenticated, errString(err)
		}); err != nil {
			t.Fatalf("old certificate %s still accepted: %v", oldSerial, err)
		}
		if err := stack.CallPolicyPort(ctx, renewed); err != nil {
			t.Fatalf("renewed certificate %s refused: %v", newSerial, err)
		}
	})

	t.Run("revocation closes the open stream", func(t *testing.T) {
		node, err := stack.API.NodeByName(ctx, agent.Name)
		if err != nil || node == nil {
			t.Fatalf("node lookup: %v", err)
		}
		if err := stack.API.RevokeNode(ctx, node.ID); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		// Open streams re-check their certificate every minute.
		if err := agent.WaitForLog(ctx, "client certificate revoked", 2*time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := stack.CallPolicyPort(ctx, renewed); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("revoked certificate: got %v, want Unauthenticated", err)
		}
	})
}

// TestReconnectAfterServerRestart restarts the server under a connected
// agent and checks that a policy bound afterwards still reaches it.
func TestReconnectAfterServerRestart(t *testing.T) {
	ctx := testCtx(t)
	agent, group := newAgent(t, ctx, "restart", harness.AgentOptions{})

	if err := stack.RestartServer(ctx); err != nil {
		t.Fatalf("restart server: %v", err)
	}
	if err := agent.WaitForLog(ctx, "Policy stream disconnected", time.Minute); err != nil {
		t.Fatal(err)
	}

	pol, err := stack.API.CreateReleasedPolicy(ctx, stack.ID+"-after-restart", "Firefox", map[string]any{
		"DisablePocket": true,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err := stack.API.Bind(ctx, pol.ID, group.ID, 50); err != nil {
		t.Fatalf("bind: %v", err)
	}
	waitFile(t, ctx, agent, firefoxPolicies, func(c string, ok bool) bool {
		return ok && firefoxPolicy(c)["DisablePocket"] == true
	})
	waitCompliant(t, ctx, agent, pol.ID)
	if n := strings.Count(agent.Log(ctx), "Connecting to policy stream"); n < 2 {
		t.Errorf("agent connected %d times, want a reconnect", n)
	}
}

func errString(err error) string {
	if err == nil {
		return "accepted"
	}
	return err.Error()
}
