// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"fmt"
	"log"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Removing user passphrases is the one step of this policy type that takes
// a way to unlock away from the person at the keyboard. It therefore runs
// last and only on evidence, never on configuration alone.

// passphraseRemovalBlocker returns why the passphrase slots of a volume
// must stay for now, or "" when every condition holds:
//
//   - the policy escrows recovery keys and the volume has the escrowed
//     slot, with no rotation under way;
//   - this boot unlocked the volume without anybody typing (the boot
//     journal says so), which proves the automatic protector works in the
//     initramfs and not only in the running system;
//   - an automatic protector unlocks right now.
func passphraseRemovalBlocker(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy,
	vi *VolumeInfo, header *Header, inv *Inventory, state *State) string {
	if !pol.GetRecovery().GetEscrow() {
		return "the policy does not escrow a recovery key"
	}
	if len(header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_BOR_RECOVERY)) == 0 {
		return "no recovery key is escrowed for this volume yet"
	}
	if state.Volume(vi.LuksUUID).Step != "" {
		return "a recovery key rotation is under way"
	}
	if inv.Unlocks.Method(vi.LuksUUID) != pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC {
		return "this boot did not unlock the volume automatically (or the boot log cannot tell); " +
			"the passphrase stays until a boot unlocks without it"
	}
	if !automaticProtectorWorks(ctx, cfg, vi, header) {
		return "no automatic protector (TPM2 or Tang) unlocks the volume right now"
	}
	return ""
}

// automaticProtectorWorks reports whether a TPM2 enrollment or a Clevis
// binding of the volume unlocks in the current state.
func automaticProtectorWorks(ctx context.Context, cfg *Config, vi *VolumeInfo, header *Header) bool {
	if len(header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_TPM2)) > 0 && TPM2Healthy(ctx, cfg, vi.DevicePath) {
		return true
	}
	for _, ks := range header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS) {
		pass, err := ClevisPass(ctx, cfg, vi.DevicePath, ks.Index)
		if err == nil {
			Zero(pass)
			return true
		}
	}
	return false
}

// removePassphrases wipes the passphrase slots Bor does not manage, once
// passphraseRemovalBlocker allows it. Every wiped slot is remembered in the
// state file until the server was told, so the removal is audited.
func removePassphrases(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy,
	vi *VolumeInfo, header *Header, inv *Inventory, state *State) []Item {
	slots := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_PASSWORD)
	if len(slots) == 0 {
		return []Item{{
			SchemaID: "luks:passphrase", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
			Message: "no passphrase slots",
		}}
	}
	if why := passphraseRemovalBlocker(ctx, cfg, pol, vi, header, inv, state); why != "" {
		return []Item{{
			SchemaID: "luks:passphrase", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			Message: fmt.Sprintf("%d passphrase slot(s) kept: %s", len(slots), why),
		}}
	}
	confirmed := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_BOR_RECOVERY)[0].Index
	vs := state.Volume(vi.LuksUUID)
	removed := 0
	for _, ks := range slots {
		// The header is read again before every wipe: the guard counts
		// what is on the disk now.
		current, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID)
		if err == nil {
			err = CanWipeSlot(current, ks.Index, confirmed)
		}
		if err == nil {
			err = KillSlot(ctx, cfg, vi.DevicePath, ks.Index)
		}
		if err != nil {
			log.Printf("luks: remove passphrase slot %d on %s: %v", ks.Index, vi.LuksUUID, err)
			return []Item{{
				SchemaID: "luks:passphrase", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message: fmt.Sprintf("removing passphrase slot %d failed: %v", ks.Index, err),
			}}
		}
		vs.RemovedSlots = append(vs.RemovedSlots, ks.Index)
		if serr := state.Save(cfg); serr != nil {
			log.Printf("luks: save state: %v", serr)
		}
		log.Printf("luks: passphrase slot %d on %s removed (policy removes user passphrases)", ks.Index, vi.LuksUUID)
		removed++
	}
	if fresh, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID); err == nil {
		vi.Header = fresh
	}
	return []Item{{
		SchemaID: "luks:passphrase", Key: vi.LuksUUID,
		Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
		Message: fmt.Sprintf("%d passphrase slot(s) removed", removed),
	}}
}

// AttachRemovedSlots adds the wiped passphrase slots the server has not
// acknowledged yet to a report. Call AckRemovedSlots after the report was
// delivered.
func AttachRemovedSlots(cfg *Config, req *pb.ReportDiskEncryptionStateRequest) bool {
	state, err := LoadState(cfg)
	if err != nil {
		return false
	}
	attached := false
	for _, v := range req.GetVolumes() {
		vs, ok := state.Volumes[v.GetLuksUuid()]
		if !ok || len(vs.RemovedSlots) == 0 {
			continue
		}
		for _, slot := range vs.RemovedSlots {
			v.RemovedPassphraseSlots = append(v.RemovedPassphraseSlots, uint32(slot)) //nolint:gosec // keyslot index 0..31
		}
		attached = true
	}
	return attached
}

// AckRemovedSlots forgets the wiped slots a delivered report carried.
func AckRemovedSlots(cfg *Config, req *pb.ReportDiskEncryptionStateRequest) {
	state, err := LoadState(cfg)
	if err != nil {
		return
	}
	for _, v := range req.GetVolumes() {
		if len(v.GetRemovedPassphraseSlots()) == 0 {
			continue
		}
		if vs, ok := state.Volumes[v.GetLuksUuid()]; ok {
			vs.RemovedSlots = nil
		}
	}
	if err := state.Save(cfg); err != nil {
		log.Printf("luks: save state: %v", err)
	}
}
