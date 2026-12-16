// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"fmt"
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestCryptoInventory checks that the server records the cryptography of
// the agent's connection, receives the agent's node facts and serves the
// classified inventory built from them.
func TestCryptoInventory(t *testing.T) {
	ctx := testCtx(t)
	agent, _ := newAgent(t, ctx, "cryptoinv", harness.AgentOptions{})
	waitOnline(t, ctx, agent)

	var node *harness.Node
	if err := harness.Eventually(ctx, 90*time.Second, time.Second, func() (bool, string) {
		var err error
		node, err = stack.API.NodeByName(ctx, agent.Name)
		if err != nil || node == nil {
			return false, fmt.Sprint(err)
		}
		return node.TLSGroup != "", "no connection cryptography recorded"
	}); err != nil {
		t.Fatal(err)
	}
	if node.TLSGroup != "SecP384r1MLKEM1024" || node.CryptoReadiness != "pq_key_exchange" {
		t.Fatalf("connection: group %q, key %q, readiness %q", node.TLSGroup, node.CertKeyAlgorithm, node.CryptoReadiness)
	}

	// The server lists the connection of the agent by itself, before the
	// agent has reported anything.
	var assets []harness.CryptoAsset
	var policy, library bool
	if err := harness.Eventually(ctx, 2*time.Minute, 2*time.Second, func() (bool, string) {
		var err error
		assets, err = stack.API.NodeCryptoInventory(ctx, node.ID)
		if err != nil {
			return false, err.Error()
		}
		for _, a := range assets {
			policy = policy || a.Component == "crypto-policies"
			library = library || (a.Component == "openssl" && a.Usage == "library")
		}
		return policy && library, fmt.Sprintf("crypto policy: %v, OpenSSL: %v", policy, library)
	}); err != nil {
		t.Fatalf("incomplete inventory: %v: %+v", err, assets)
	}
	for _, a := range assets {
		if a.Status == "" {
			t.Errorf("asset not classified: %+v", a)
		}
	}

	// The system facts arrive with the first heartbeat after the stream
	// opens; re-read the node for them.
	var facts []harness.NodeFact
	node, err := stack.API.NodeByName(ctx, agent.Name)
	if err != nil {
		t.Fatal(err)
	}

	if node.OSName == nil || *node.OSName == "" || node.AgentVersion == nil || *node.AgentVersion == "" {
		t.Fatalf("system facts not applied to the node: %+v", node)
	}

	// Every kind the agent collects in the container arrives through the
	// same report, the MAC and Software updates inventories included.
	want := []string{"system", "hardware", "crypto", "mac", "updates"}
	if err = harness.Eventually(ctx, 2*time.Minute, 2*time.Second, func() (bool, string) {
		var ferr error
		facts, ferr = stack.API.NodeFacts(ctx, node.ID)
		if ferr != nil {
			return false, ferr.Error()
		}
		kinds := map[string]bool{}
		for _, f := range facts {
			kinds[f.Kind] = f.SHA256 != ""
		}
		for _, k := range want {
			if !kinds[k] {
				return false, fmt.Sprintf("no %s facts with a fingerprint (have %+v)", k, facts)
			}
		}
		return true, ""
	}); err != nil {
		t.Fatal(err)
	}
}
