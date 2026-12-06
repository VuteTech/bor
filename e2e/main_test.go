// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

// Package e2e holds end-to-end tests: a real Bor server, PostgreSQL and
// enrolled agents in containers, driven through the REST API.
//
//	cd e2e && go test -tags e2e -v -timeout 30m ./...
//
// See doc/development/e2e-tests.md.
package e2e

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

// stack is shared by all tests of the run. Tests isolate themselves with
// their own node groups and agents.
var stack *harness.Stack

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	workDir, err := os.MkdirTemp("", "bor-e2e-")
	if err != nil {
		log.Printf("e2e: %v", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	stack, err = harness.Start(ctx, workDir)
	if err != nil {
		log.Printf("e2e: start stack: %v", err)
		return 1
	}
	defer stack.Close()
	return m.Run()
}

// testCtx returns a context bounded by the test's deadline.
func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// newAgent creates a node group and enrolls one agent into it. On failure
// the test's log carries the agent and server output.
func newAgent(t *testing.T, ctx context.Context, name string, opts harness.AgentOptions) (*harness.Agent, *harness.Group) { //nolint:revive // t first is the test-helper convention
	t.Helper()
	group, err := stack.API.CreateGroup(ctx, fmt.Sprintf("%s-%s", stack.ID, name))
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	agent, err := stack.StartAgent(ctx, name, group.ID, opts)
	if err != nil {
		t.Fatalf("start agent: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent %s log:\n%s", agent.Name, agent.Log(context.Background()))
			t.Logf("server log (tail):\n%s", tail(stack.ServerLogs(context.Background()), 80))
		}
	})
	if !opts.DeferStart {
		waitOnline(t, ctx, agent)
	}
	return agent, group
}

// waitOnline waits until the node is registered and its stream is up.
func waitOnline(t *testing.T, ctx context.Context, a *harness.Agent) { //nolint:revive // see newAgent
	t.Helper()
	if err := harness.Eventually(ctx, 90*time.Second, time.Second, func() (bool, string) {
		n, err := stack.API.NodeByName(ctx, a.Name)
		if err != nil {
			return false, err.Error()
		}
		if n == nil {
			return false, "node not registered"
		}
		// degraded is online with a non-compliant policy.
		return n.Status == "online" || n.Status == "degraded", "status " + n.Status
	}); err != nil {
		t.Fatalf("node %s not online: %v", a.Name, err)
	}
}

// waitCompliant waits until the node reports the policy compliant.
func waitCompliant(t *testing.T, ctx context.Context, a *harness.Agent, policyID string) { //nolint:revive // see newAgent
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
		return c.Status == "compliant", c.Status + ": " + msg
	}); err != nil {
		t.Fatalf("compliance of %s on %s: %v", policyID, a.Name, err)
	}
}

// waitFile waits until path on the node satisfies ok.
func waitFile(t *testing.T, ctx context.Context, a *harness.Agent, path string, ok func(content string, exists bool) bool) { //nolint:revive // see newAgent
	t.Helper()
	var content string
	if err := harness.Eventually(ctx, 90*time.Second, time.Second, func() (bool, string) {
		var err error
		content, err = a.ReadFile(ctx, path)
		exists := err == nil
		if ok(content, exists) {
			return true, ""
		}
		if !exists {
			return false, "missing"
		}
		return false, "content: " + tail(content, 20)
	}); err != nil {
		t.Fatalf("%s on %s: %v", path, a.Name, err)
	}
}

func tail(s string, lines int) string {
	parts := strings.Split(s, "\n")
	if len(parts) <= lines {
		return s
	}
	return strings.Join(parts[len(parts)-lines:], "\n")
}
