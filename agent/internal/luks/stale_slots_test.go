// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import "testing"

// Only a slot that is still what the rotation left is wiped later, and
// only while the slot that rotation confirmed is there unchanged.
func TestStaleSlotsToWipe(t *testing.T) {
	header := &Header{Keyslots: []*Keyslot{
		{Index: 0, Fingerprint: "passphrase"},
		{Index: 1, Fingerprint: "old"},
		{Index: 2, Fingerprint: "new"},
	}}
	tests := []struct {
		name string
		vs   VolumeState
		want []int
	}{
		{"the old slot is still there",
			VolumeState{StaleSlots: []StaleSlot{{1, "old"}}, StaleKeptSlot: 2, StaleKeptFingerprint: "new"}, []int{1}},
		{"the number holds another key now",
			VolumeState{StaleSlots: []StaleSlot{{1, "other"}}, StaleKeptSlot: 2, StaleKeptFingerprint: "new"}, nil},
		{"the old slot is gone",
			VolumeState{StaleSlots: []StaleSlot{{5, "old"}}, StaleKeptSlot: 2, StaleKeptFingerprint: "new"}, nil},
		{"the confirmed slot changed",
			VolumeState{StaleSlots: []StaleSlot{{1, "old"}}, StaleKeptSlot: 2, StaleKeptFingerprint: "replaced"}, nil},
		{"the confirmed slot is never wiped",
			VolumeState{StaleSlots: []StaleSlot{{2, "new"}}, StaleKeptSlot: 2, StaleKeptFingerprint: "new"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := staleSlotsToWipe(header, &tt.vs)
			if len(got) != len(tt.want) {
				t.Fatalf("to wipe: %v, want slots %v", got, tt.want)
			}
			for i := range got {
				if got[i].Index != tt.want[i] {
					t.Errorf("to wipe: %v, want slots %v", got, tt.want)
				}
			}
		})
	}
}
