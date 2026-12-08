// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/agent/internal/policyclient"
)

func resetWithheld(t *testing.T) {
	t.Helper()
	reset := func() {
		withheldState.mu.Lock()
		withheldState.good = map[string]*policyclient.PolicyInfo{}
		withheldState.held = map[string]heldPolicy{}
		withheldState.seen = map[string]bool{}
		withheldState.mu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestAdmitPolicy_KeepsEarlierContent(t *testing.T) {
	resetWithheld(t)
	v1 := &policyclient.PolicyInfo{ID: "p1", Name: "Browser", Type: "Chrome", Content: `{"a":1}`, Version: 1, Priority: 10}
	if got, ok := admitPolicy(v1, false); !ok || got != v1 {
		t.Fatalf("a policy with content = %+v, %v", got, ok)
	}
	if _, withheld := withheldReport("p1"); withheld || policyTypeFrozen("Chrome") {
		t.Fatal("a policy with content must not be reported as withheld")
	}

	// The next version comes without content: the earlier content stays,
	// with the priority of the new binding, and the type is not frozen.
	v2 := &policyclient.PolicyInfo{ID: "p1", Name: "Browser", Type: "Chrome", Version: 2, Priority: 20, Withheld: true}
	got, ok := admitPolicy(v2, false)
	if !ok || got.Content != `{"a":1}` || got.Version != 1 || got.Priority != 20 {
		t.Fatalf("withheld policy = %+v, %v", got, ok)
	}
	if v1.Priority != 10 {
		t.Fatal("the earlier policy was modified")
	}
	msg, withheld := withheldReport("p1")
	if !withheld || !strings.Contains(msg, "received earlier") || policyTypeFrozen("Chrome") {
		t.Fatalf("report = %q, %v, frozen %v", msg, withheld, policyTypeFrozen("Chrome"))
	}

	// Content again: back to normal.
	v3 := &policyclient.PolicyInfo{ID: "p1", Type: "Chrome", Content: `{"a":2}`, Version: 3}
	if got, ok = admitPolicy(v3, false); !ok || got != v3 {
		t.Fatalf("recovered policy = %+v, %v", got, ok)
	}
	if _, withheld = withheldReport("p1"); withheld {
		t.Fatal("a recovered policy is still reported as withheld")
	}
}

func TestAdmitPolicy_FreezesTheTypeWithoutEarlierContent(t *testing.T) {
	resetWithheld(t)
	p := &policyclient.PolicyInfo{ID: "p1", Name: "Browser", Type: "Chrome", Version: 4, Withheld: true}
	if got, ok := admitPolicy(p, true); ok || got != nil {
		t.Fatalf("a policy without any content = %+v, %v", got, ok)
	}
	msg, withheld := withheldReport("p1")
	if !withheld || !strings.Contains(msg, "left unchanged") {
		t.Fatalf("report = %q, %v", msg, withheld)
	}
	if !policyTypeFrozen("Chrome") || policyTypeFrozen("Edge") {
		t.Fatal("exactly the type of the policy must be frozen")
	}
	if syncAllChrome(context.Background(), nil, nil) {
		t.Fatal("a frozen type must not be synced")
	}

	// The Network type deals with such a policy itself.
	n := &policyclient.PolicyInfo{ID: "n1", Type: "Network", Withheld: true}
	if got, ok := admitPolicy(n, true); !ok || got != n {
		t.Fatalf("Network policy without content = %+v, %v", got, ok)
	}

	// The policy is still part of the next snapshot: still frozen.
	snapshotReceived()
	if !policyTypeFrozen("Chrome") {
		t.Fatal("the end of the snapshot thawed a policy that is part of it")
	}
	// A snapshot without it: the policy is no longer bound.
	snapshotReceived()
	if policyTypeFrozen("Chrome") {
		t.Fatal("a policy that left the snapshot keeps its type frozen")
	}

	// Deleting the policy thaws the type and names it.
	admitPolicy(p, false)
	if thawed := forgetPolicy("p1"); thawed != "Chrome" || policyTypeFrozen("Chrome") {
		t.Fatalf("forgetPolicy = %q, frozen %v", thawed, policyTypeFrozen("Chrome"))
	}
	if thawed := forgetPolicy("unknown"); thawed != "" {
		t.Fatalf("forgetPolicy of an unknown policy = %q", thawed)
	}
}

func TestSnapshotReceived_ForgetsUnboundPolicies(t *testing.T) {
	resetWithheld(t)
	admitPolicy(&policyclient.PolicyInfo{ID: "kept", Type: "Chrome", Content: "{}"}, true)
	admitPolicy(&policyclient.PolicyInfo{ID: "gone", Type: "Chrome", Content: "{}"}, false)
	snapshotReceived()
	// "gone" is no longer bound: when it comes back without content
	// there is no earlier content to fall back on.
	if _, ok := admitPolicy(&policyclient.PolicyInfo{ID: "gone", Type: "Chrome", Withheld: true}, false); ok {
		t.Fatal("content of a policy that was unbound was kept")
	}
	if got, ok := admitPolicy(&policyclient.PolicyInfo{ID: "kept", Type: "Chrome", Withheld: true}, false); !ok || got.Content != "{}" {
		t.Fatal("content of a policy of the snapshot was lost")
	}
}
