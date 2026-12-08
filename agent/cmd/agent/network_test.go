// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"testing"

	"github.com/VuteTech/Bor/agent/internal/policy"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

func TestNetworkWithheld(t *testing.T) {
	entries := []policy.NetworkEntry{
		{ID: "a", Policy: &pb.NetworkPolicy{}},
		{ID: "b"},
	}
	if got := networkWithheld(entries); len(got) != 1 || got[0] != "b" {
		t.Errorf("withheld = %v", got)
	}
	if got := networkWithheld(entries[:1]); len(got) != 0 {
		t.Errorf("withheld = %v", got)
	}
}
