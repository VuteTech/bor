// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/VuteTech/Bor/server/internal/models"
)

func TestWriteJSONArray(t *testing.T) {
	entries := []*models.AuditLog{{ID: "a", Action: "auth.login"}, {ID: "b", Action: "policy.update"}}
	tests := []struct {
		name    string
		entries []*models.AuditLog
	}{
		{"no entries", nil},
		{"one entry", entries[:1]},
		{"two entries", entries},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := writeJSONArray(&buf, func(emit func(*models.AuditLog) error) error {
				for _, e := range tt.entries {
					if err := emit(e); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("writeJSONArray: %v", err)
			}
			var got []*models.AuditLog
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatalf("the output is not a JSON array: %v\n%s", err, buf.String())
			}
			if len(got) != len(tt.entries) {
				t.Fatalf("%d entries, want %d", len(got), len(tt.entries))
			}
			for i := range got {
				if got[i].ID != tt.entries[i].ID {
					t.Errorf("entry %d is %q, want %q", i, got[i].ID, tt.entries[i].ID)
				}
			}
		})
	}
}
