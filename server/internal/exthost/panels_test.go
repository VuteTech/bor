// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"testing"

	"github.com/VuteTech/Bor/server/pkg/ext"
)

func TestPanelsNeedTheirPermission(t *testing.T) {
	reg := &Registry{}
	h := &host{reg: reg, name: "a"}
	for _, p := range []ext.SettingsPanel{
		{ID: "ca", Title: "CA", DataURL: "/api/v1/ext/a/ca"},
		{ID: "sites", Title: "Sites", DataURL: "/api/v1/ext/a/sites", Resource: "site", Action: "view"},
	} {
		if err := h.RegisterSettingsPanel(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.RegisterSettingsPanel(ext.SettingsPanel{ID: "x", Title: "X", DataURL: "/api/v1/ext/a/x", Resource: "site"}); err == nil {
		t.Error("a panel with half a permission was accepted")
	}
	for held, want := range map[string]string{"settings:manage": "ca", "site:view": "sites", "node:view": ""} {
		got := ""
		for _, p := range reg.visiblePanels(func(resource, action string) bool { return resource+":"+action == held }) {
			got += p["id"]
		}
		if got != want {
			t.Errorf("with %s: panels %q, want %q", held, got, want)
		}
	}
}
