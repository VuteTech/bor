// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package diskencmerge

import (
	"reflect"
	"sort"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

func source(name string, priority int32, p *pb.DiskEncryptionPolicy) Source {
	return Source{Source: prioritymerge.Source{ID: name, Name: name, Priority: priority}, Policy: p}
}

func TestMergeEmpty(t *testing.T) {
	if merged, conflicts := Merge(nil); merged != nil || conflicts != nil {
		t.Errorf("Merge(nil) = %v, %v", merged, conflicts)
	}
	if merged, _ := Merge([]Source{source("a", 1, nil)}); merged != nil {
		t.Errorf("Merge of a nil policy = %v", merged)
	}
}

func TestMergeHigherPriorityWins(t *testing.T) {
	no, days90, days180 := false, uint32(90), uint32(180)
	low := &pb.DiskEncryptionPolicy{
		RequireEncryption: true,
		VolumeScope:       pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_ALL_FIXED,
		Tang:              &pb.TangProtector{Enabled: true, Servers: []*pb.TangServer{{Url: "http://tang-low.corp"}}},
		Recovery:          &pb.RecoveryKeyPolicy{Escrow: true, RotationIntervalDays: &days90, ServerAssistedRotation: &no},
	}
	high := &pb.DiskEncryptionPolicy{
		RequireTpm2: true,
		VolumeScope: pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_SYSTEM,
		Tang:        &pb.TangProtector{Enabled: true, Servers: []*pb.TangServer{{Url: "http://tang-high.corp"}}},
		Recovery:    &pb.RecoveryKeyPolicy{RotationIntervalDays: &days180, RotateAfterReveal: &no},
	}
	// The order of the sources must not matter.
	for _, sources := range [][]Source{
		{source("low", 1, low), source("high", 9, high)},
		{source("high", 9, high), source("low", 1, low)},
	} {
		merged, conflicts := Merge(sources)
		if len(conflicts) != 0 {
			t.Fatalf("unexpected conflicts: %+v", conflicts)
		}
		if !merged.GetRequireEncryption() || !merged.GetRequireTpm2() {
			t.Error("require_* flags must be OR-ed")
		}
		if merged.GetVolumeScope() != pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_SYSTEM {
			t.Errorf("volume scope = %v, want the higher-priority SYSTEM", merged.GetVolumeScope())
		}
		if n := len(merged.GetTang().GetServers()); n != 1 || merged.GetTang().GetServers()[0].GetUrl() != "http://tang-high.corp" {
			t.Errorf("tang = %v, want the higher-priority list only", merged.GetTang())
		}
		rec := merged.GetRecovery()
		if !rec.GetEscrow() || rec.GetRotationIntervalDays() != 90 {
			t.Errorf("recovery = %v, want escrow OR-ed and the smallest interval", rec)
		}
		if rec.RotateAfterReveal == nil || rec.GetRotateAfterReveal() || rec.ServerAssistedRotation == nil || rec.GetServerAssistedRotation() {
			t.Errorf("recovery switches = %v", rec)
		}
	}
}

func TestMergeTieIsConflict(t *testing.T) {
	yes, no := true, false
	a := &pb.DiskEncryptionPolicy{
		RequireEncryption: true,
		VolumeScope:       pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_SYSTEM,
		MinVolumeKeyBits:  512,
		Tang:              &pb.TangProtector{Enabled: true, Servers: []*pb.TangServer{{Url: "http://tang-a.corp"}}},
		Recovery:          &pb.RecoveryKeyPolicy{Escrow: true, RotateAfterReveal: &yes},
		PassphraseMode:    pb.PassphraseMode_PASSPHRASE_MODE_KEEP,
		AdoptExisting:     &yes,
	}
	b := &pb.DiskEncryptionPolicy{
		VolumeScope:      pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_ALL_FIXED,
		MinVolumeKeyBits: 512,
		Tang:             &pb.TangProtector{Enabled: true, Servers: []*pb.TangServer{{Url: "http://tang-b.corp"}}},
		Recovery:         &pb.RecoveryKeyPolicy{RotateAfterReveal: &no},
		PassphraseMode:   pb.PassphraseMode_PASSPHRASE_MODE_KEEP,
		AdoptExisting:    &no,
	}
	low := &pb.DiskEncryptionPolicy{VolumeScope: pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_ALL_FIXED}

	merged, conflicts := Merge([]Source{source("b", 5, b), source("low", 1, low), source("a", 5, a)})

	if merged.GetVolumeScope() != pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_UNSPECIFIED || merged.GetTang() != nil ||
		merged.GetRecovery().RotateAfterReveal != nil || merged.AdoptExisting != nil {
		t.Errorf("settings in conflict must stay unset, got %v", merged)
	}
	if merged.GetMinVolumeKeyBits() != 512 || merged.GetPassphraseMode() != pb.PassphraseMode_PASSPHRASE_MODE_KEEP {
		t.Errorf("settings both policies agree on must apply, got %v", merged)
	}
	if !merged.GetRequireEncryption() || !merged.GetRecovery().GetEscrow() {
		t.Errorf("OR-ed switches must apply, got %v", merged)
	}
	var keys []string
	for _, c := range conflicts {
		if c.Schema != ItemSchema || c.Priority != 5 || len(c.Policies) != 2 || c.Policies[0].ID != "a" || c.Policies[1].ID != "b" {
			t.Errorf("conflict = %+v", c)
		}
		keys = append(keys, c.Key)
	}
	sort.Strings(keys)
	want := []string{"adopt_existing", "recovery.rotate_after_reveal", "tang", "volume_scope"}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("conflict keys = %v, want %v", keys, want)
	}
}
