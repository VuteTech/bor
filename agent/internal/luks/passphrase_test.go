// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// A volume with two passphrase slots (0, 4), a TPM2 slot (1) and the
// escrowed recovery slot (2).
func TestRemovePassphrases(t *testing.T) {
	removePol := &pb.DiskEncryptionPolicy{
		Recovery:       &pb.RecoveryKeyPolicy{Escrow: true},
		Tpm2:           &pb.Tpm2Protector{Enabled: true},
		PassphraseMode: pb.PassphraseMode_PASSPHRASE_MODE_REMOVE,
	}
	auto := &Unlocks{BootID: "boot", Methods: map[string]pb.LuksUnlockMethod{testUUID: pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC}}
	manual := &Unlocks{BootID: "boot", Methods: map[string]pb.LuksUnlockMethod{testUUID: pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_MANUAL}}

	tests := []struct {
		name       string
		pol        *pb.DiskEncryptionPolicy
		unlocks    *Unlocks
		tpmHealthy bool
		escrowed   bool
		rotating   bool
		wantKilled []int
		wantStatus pb.ComplianceStatus
		wantMsg    string
	}{
		{"all conditions hold", removePol, auto, true, true, false, []int{0, 4}, pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, "2 passphrase slot(s) removed"},
		{"the boot needed a typed key", removePol, manual, true, true, false, nil, pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "did not unlock the volume automatically"},
		{"the boot log cannot tell", removePol, nil, true, true, false, nil, pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "did not unlock the volume automatically"},
		{"the TPM does not unseal now", removePol, auto, false, true, false, nil, pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "no automatic protector"},
		{"nothing escrowed yet", removePol, auto, true, false, false, nil, pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "no recovery key is escrowed"},
		{"rotation under way", removePol, auto, true, true, true, nil, pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "rotation is under way"},
		{"policy without escrow", &pb.DiskEncryptionPolicy{PassphraseMode: pb.PassphraseMode_PASSPHRASE_MODE_REMOVE}, auto, true, true, false, nil,
			pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT, "does not escrow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			present := map[int]bool{0: true, 1: true, 2: true, 4: true}
			var killed []int
			header := func() string {
				var ks []string
				for _, i := range []int{0, 1, 2, 4} {
					if present[i] {
						ks = append(ks, slot(i, "argon2id", "sha256", fmt.Sprintf("c2FsdD%d=", i)))
					}
				}
				tokens := []string{`"0": {"type": "systemd-tpm2", "keyslots": ["1"], "tpm2-pcrs": [7]}`}
				if tt.escrowed {
					tokens = append(tokens,
						`"1": {"type": "systemd-recovery", "keyslots": ["2"]}`,
						`"3": {"type": "bor-escrow", "keyslots": [], "bor": {"v": 1, "escrow_id": "esc-1", "keyslot": "2", "server": "bor.example.com"}}`)
				}
				return string(headerFixture(strings.Join(ks, ","), strings.Join(tokens, ",")))
			}
			origRun := runCommand
			t.Cleanup(func() { runCommand = origRun })
			runCommand = func(_ context.Context, req *runRequest) (*runResult, error) {
				switch {
				case slices.Contains(req.Args, "luksDump"):
					return &runResult{Stdout: header()}, nil
				case slices.Contains(req.Args, "--token-only"):
					if tt.tpmHealthy {
						return &runResult{}, nil
					}
					return &runResult{}, errors.New("exit status 1")
				case slices.Contains(req.Args, "luksKillSlot"):
					var n int
					if _, err := fmt.Sscanf(req.Args[len(req.Args)-1], "%d", &n); err != nil {
						t.Fatalf("luksKillSlot %v", req.Args)
					}
					delete(present, n)
					killed = append(killed, n)
					return &runResult{}, nil
				}
				t.Fatalf("unexpected command %s %v", req.Name, req.Args)
				return nil, nil
			}
			dir := t.TempDir()
			cfg := &Config{Cryptsetup: "cryptsetup", Clevis: "clevis", RunDir: filepath.Join(dir, "run"), StateFile: filepath.Join(dir, "state.json")}
			h, err := DumpHeader(context.Background(), "cryptsetup", "/dev/test", testUUID)
			if err != nil {
				t.Fatal(err)
			}
			vi := &VolumeInfo{Volume: &Volume{LuksUUID: testUUID, DevicePath: "/dev/test"}, Header: h}
			state := &State{Volumes: map[string]*VolumeState{}}
			if tt.rotating {
				state.Volume(testUUID).Step = RotationStepSlotAdded
			}
			items := removePassphrases(context.Background(), cfg, tt.pol, vi, h, &Inventory{Unlocks: tt.unlocks}, state)
			if len(items) != 1 || items[0].SchemaID != "luks:passphrase" || items[0].Status != tt.wantStatus ||
				!strings.Contains(items[0].Message, tt.wantMsg) {
				t.Errorf("items = %+v", items)
			}
			slices.Sort(killed)
			if !slices.Equal(killed, tt.wantKilled) {
				t.Errorf("killed %v, want %v", killed, tt.wantKilled)
			}
			if present[1] != true || present[2] != true {
				t.Error("a protector or the recovery slot was wiped")
			}

			// The wiped slots travel with the next report until acknowledged.
			req := &pb.ReportDiskEncryptionStateRequest{Volumes: []*pb.LuksVolumeState{{LuksUuid: testUUID}}}
			attached := AttachRemovedSlots(cfg, req)
			if attached != (len(tt.wantKilled) > 0) || len(req.Volumes[0].RemovedPassphraseSlots) != len(tt.wantKilled) {
				t.Errorf("attached = %v, slots = %v", attached, req.Volumes[0].RemovedPassphraseSlots)
			}
			if attached {
				AckRemovedSlots(cfg, req)
				again := &pb.ReportDiskEncryptionStateRequest{Volumes: []*pb.LuksVolumeState{{LuksUuid: testUUID}}}
				if AttachRemovedSlots(cfg, again) {
					t.Error("acknowledged slots were reported again")
				}
			}
		})
	}
}

// The last passphrase is not wiped when nothing but the recovery slot
// would remain.
func TestRemovePassphrasesKeepsLastProtector(t *testing.T) {
	h := &Header{Keyslots: []*Keyslot{
		{Index: 0, Kind: pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_PASSWORD},
		{Index: 2, Kind: pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_BOR_RECOVERY},
	}}
	if err := CanWipeSlot(h, 0, 2); err == nil {
		t.Error("the only protector besides the recovery slot may be wiped")
	}
}
