// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"testing"

	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
)

func TestNodesWithFinding(t *testing.T) {
	rsa := cryptoinventory.Asset{Category: "ssh", Component: "sshd", Usage: "signature", Algorithm: "rsa", Parameter: "2048"}
	ed := cryptoinventory.Asset{Category: "ssh", Component: "sshd", Usage: "signature", Algorithm: "ed25519", Parameter: "Ed25519"}
	nodes := []cryptoinventory.NodeInventory{
		{NodeID: "a", Assets: []cryptoinventory.Asset{rsa, ed}},
		{NodeID: "b", Assets: []cryptoinventory.Asset{ed}},
	}
	got := nodesWithFinding(nodes, "ssh|sshd|signature|rsa|2048")
	if len(got) != 1 || got[0].NodeID != "a" {
		t.Fatalf("got %+v", got)
	}
	if got := nodesWithFinding(nodes, "ssh|sshd|signature|dsa|1024"); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
