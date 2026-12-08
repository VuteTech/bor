// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"strings"
	"testing"
)

func TestValidatePortalsContent(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{"empty", "", "empty"},
		{"empty object", "{}", "empty"},
		{"malformed", "{", "invalid desktop portals policy"},
		{"wrong type", `{"rules": "x"}`, "invalid desktop portals policy"},
		{"nothing set", `{"rules": []}`, "at least one"},
		{"rule", `{"rules":[{"permission":"PORTAL_PERMISSION_CAMERA","decision":"PORTAL_DECISION_DENY"}]}`, ""},
		{"rule with apps", `{"rules":[{"appIds":["org.mozilla.firefox"],"permission":"PORTAL_PERMISSION_LOCATION","decision":"PORTAL_DECISION_ALLOW"}]}`, ""},
		{"lockdown", `{"lockdown":{"disableCamera":true}}`, ""},
		{"unknown portal", `{"disabledPortals":["Nope"]}`, "unknown portal"},
		{"unknown fields are ignored", `{"future":1,"disabledPortals":["Screenshot"]}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePortalsContent(tt.content)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}
