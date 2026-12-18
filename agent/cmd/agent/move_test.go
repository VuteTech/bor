// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
)

func TestMoveOrdersThatAreRefused(t *testing.T) {
	good := policyclient.MoveOrder{ID: "0b1f", Address: "bor.example", EnrollmentPort: 8443, PolicyPort: 8444, Token: "t"}
	change := func(f func(o *policyclient.MoveOrder)) *policyclient.MoveOrder {
		o := good
		f(&o)
		return &o
	}
	for name, c := range map[string]struct {
		allow bool
		order *policyclient.MoveOrder
		want  string
	}{
		"switched off":      {false, &good, "agent.allow_move"},
		"path as ID":        {true, change(func(o *policyclient.MoveOrder) { o.ID = "../x" }), "incomplete"},
		"no token":          {true, change(func(o *policyclient.MoveOrder) { o.Token = "" }), "incomplete"},
		"no port":           {true, change(func(o *policyclient.MoveOrder) { o.PolicyPort = 0 }), "incomplete"},
		"address with path": {true, change(func(o *policyclient.MoveOrder) { o.Address = "bor.example/x" }), "incomplete"},
		"nobody listens":    {true, change(func(o *policyclient.MoveOrder) { o.Address, o.EnrollmentPort = "127.0.0.1", 1 }), "enrollment at 127.0.0.1:1"},
	} {
		dir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Agent.ClientID, cfg.Agent.AllowMove, cfg.Enrollment.DataDir = "pc", c.allow, dir
		site, err := newNodeMover(cfg).enrollElsewhere(c.order)
		if err == nil || site != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: site %v, error %v", name, site, err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "server.json")); statErr == nil {
			t.Errorf("%s: the agent changed servers", name)
		}
	}
}
