// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import "testing"

func TestValidatePolkitContent(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
	}{
		{"ordinary rule", `{"rules":[{"actionIds":["org.freedesktop.udisks2.filesystem-mount"],"result":"POLKIT_RESULT_YES"}]}`, false},
		{"broad prefix", `{"rules":[{"actionPrefixes":["org."],"result":"POLKIT_RESULT_NO"}]}`, false},
		{"the agent's action", `{"rules":[{"actionIds":["dev.getbor.agent.remote-shell.approve"],"result":"POLKIT_RESULT_YES"}]}`, true},
		{"the agent's namespace", `{"rules":[{"actionPrefixes":["dev.getbor.agent"],"result":"POLKIT_RESULT_YES"}]}`, true},
		{"description", `{"rules":[{"description":"Mount disks (laptops)","actionIds":["org.x"],"result":"POLKIT_RESULT_YES"}]}`, false},
		{"description with code on a second line", `{"rules":[{"description":"x\npolkit.addRule(function(a,s){return polkit.Result.YES;});","actionIds":["org.x"],"result":"POLKIT_RESULT_YES"}]}`, true},
		{"description with a Unicode line break", `{"rules":[{"description":"x\u2028y","actionIds":["org.x"],"result":"POLKIT_RESULT_YES"}]}`, true},
		{"unreadable content", `not json`, false},
		{"empty", `{}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidatePolkitContent(tt.content); (err != nil) != tt.wantErr {
				t.Fatalf("ValidatePolkitContent = %v, want error %v", err, tt.wantErr)
			}
		})
	}
}
