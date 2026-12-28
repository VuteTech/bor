// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// VolumeInfo pairs a discovered volume with its parsed header.
type VolumeInfo struct {
	*Volume
	Header *Header
	// HeaderErr records why the header could not be read.
	HeaderErr error
}

// LuksVersionNumber returns 1 or 2, best-effort (2 when unknown).
func (vi *VolumeInfo) LuksVersionNumber() int {
	// The dm uuid prefix distinguishes CRYPT-LUKS1- from CRYPT-LUKS2-; the
	// discovery keeps only the parsed UUID, so LUKS1 detection happens via
	// the header dump failing the JSON parse. cryptsetup reports LUKS1
	// headers without a JSON area.
	if vi.Header == nil {
		return 1
	}
	return 2
}

// Inventory is the read-only snapshot of the node's disk encryption state.
type Inventory struct {
	Platform *Platform
	Volumes  []*VolumeInfo
	Mounts   []*Mount
	// ExternallyManaged names the vendor FDE stack owning the TPM, or "".
	ExternallyManaged string
	// Unlocks tells how the volumes were unlocked in this boot.
	Unlocks *Unlocks
}

// ByUUID finds a volume by LUKS UUID.
func (inv *Inventory) ByUUID(uuid string) *VolumeInfo {
	for _, vi := range inv.Volumes {
		if vi.LuksUUID == uuid {
			return vi
		}
	}
	return nil
}

// InScope filters the volumes to the policy's scope (plain swap excluded:
// it has no header to manage).
func (inv *Inventory) InScope(pol *pb.DiskEncryptionPolicy) []*VolumeInfo {
	scoped := ScopeVolumes(volumesOf(inv.Volumes), pol.GetVolumeScope(), pol.GetMountpoints())
	inScope := map[string]bool{}
	for _, v := range scoped {
		if v.LuksUUID != "" {
			inScope[v.LuksUUID] = true
		}
	}
	var out []*VolumeInfo
	for _, vi := range inv.Volumes {
		if vi.LuksUUID != "" && inScope[vi.LuksUUID] {
			out = append(out, vi)
		}
	}
	return out
}

func volumesOf(vis []*VolumeInfo) []*Volume {
	out := make([]*Volume, 0, len(vis))
	for _, vi := range vis {
		out = append(out, vi.Volume)
	}
	return out
}

// BuildInventory discovers volumes, reads headers and collects platform
// facts. Read-only: safe to run without any policy bound.
func BuildInventory(ctx context.Context, cfg *Config) (*Inventory, error) {
	volumes, mounts, err := Discover()
	if err != nil {
		return nil, err
	}
	inv := &Inventory{
		Platform:          CollectPlatform(ctx, cfg),
		Mounts:            mounts,
		ExternallyManaged: ExternallyManagedBy(),
	}
	inv.Unlocks = DetectUnlocks(ctx, volumes)
	for _, v := range volumes {
		vi := &VolumeInfo{Volume: v}
		if v.LuksUUID != "" && lookPath(cfg.CryptsetupBinary()) == nil {
			header, err := DumpHeader(ctx, cfg.CryptsetupBinary(), v.DevicePath, v.LuksUUID)
			if err != nil {
				vi.HeaderErr = err
				log.Printf("luks: header of %s (%s): %v", v.MappingName, v.DevicePath, err)
			} else {
				vi.Header = header
			}
		}
		inv.Volumes = append(inv.Volumes, vi)
	}
	return inv, nil
}

// ToProtoReport builds the inventory report.
func (inv *Inventory) ToProtoReport(clientID string, pol *pb.DiskEncryptionPolicy) *pb.ReportDiskEncryptionStateRequest {
	req := &pb.ReportDiskEncryptionStateRequest{
		ClientId: clientID,
		Platform: inv.Platform.ToProto(),
	}
	for _, vi := range inv.Volumes {
		if vi.LuksUUID == "" {
			continue // plain swap is not escrow-relevant
		}
		state := &pb.LuksVolumeState{
			LuksUuid:            vi.LuksUUID,
			MappingName:         vi.MappingName,
			Mountpoints:         vi.Mountpoints,
			IsSystem:            vi.IsSystem,
			LuksVersion:         uint32(vi.LuksVersionNumber()), //nolint:gosec // 1 or 2
			ExternallyManagedBy: inv.ExternallyManaged,
			UnlockMethod:        inv.Unlocks.Method(vi.LuksUUID),
		}
		if inv.Unlocks != nil {
			state.UnlockBootId = inv.Unlocks.BootID
		}
		if vi.Header != nil {
			state.Cipher = vi.Header.Cipher
			state.VolumeKeyBits = uint32(vi.Header.VolumeKeyBits) //nolint:gosec // small positive
			state.Keyslots = vi.Header.ToProto()
			state.JsonAreaFreeBytes = uint32(vi.Header.JSONAreaFree) //nolint:gosec // bounded by json_size
		}
		req.Volumes = append(req.Volumes, state)
	}
	// Unencrypted in-scope mounts (only meaningful with a policy).
	if pol != nil && pol.GetRequireEncryption() {
		for _, m := range ScopeMounts(inv.Mounts, pol.GetVolumeScope(), pol.GetMountpoints()) {
			// RAM-backed swap writes nothing to disk and is not a finding.
			if m.Volume == nil && !m.InMemory {
				req.UnencryptedSystemMounts = append(req.UnencryptedSystemMounts, &pb.UnencryptedMount{
					Mountpoint: m.Mountpoint,
					Source:     m.Source,
					Fstype:     m.Fstype,
				})
			}
		}
	}
	return req
}

// Enforce applies the effective policy to every in-scope volume: recovery escrow/rotation, TPM2 enrollment/reseal, Tang bindings and
// bootstrap-slot retirement. It returns the per-volume items; the caller
// re-reads the inventory afterwards for the phase-B report.
func Enforce(ctx context.Context, cfg *Config, client EscrowClient, pol *pb.DiskEncryptionPolicy,
	tasks []*pb.DiskEncryptionTask, inv *Inventory, serverName string) []Item {
	var items []Item

	state, err := LoadState(cfg)
	if err != nil {
		log.Printf("luks: load state: %v", err)
		state = &State{Volumes: map[string]*VolumeState{}}
	}

	rotationRequested := map[string]pb.RecoveryKeyReason{}
	for _, t := range tasks {
		if t.GetKind() == pb.DiskEncryptionTask_ROTATE_RECOVERY_KEY {
			rotationRequested[strings.ToLower(t.GetLuksUuid())] = t.GetReason()
		}
	}

	for _, vi := range inv.InScope(pol) {
		if vi.Header == nil {
			items = append(items, Item{
				SchemaID: "luks:recovery", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message: "the LUKS header could not be read",
			})
			continue
		}
		items = append(items, enforceVolume(ctx, cfg, client, pol, vi, rotationRequested, inv, state, serverName)...)
	}
	return items
}

// enforceVolume runs the per-volume mutations.
func enforceVolume(ctx context.Context, cfg *Config, client EscrowClient, pol *pb.DiskEncryptionPolicy,
	vi *VolumeInfo, rotations map[string]pb.RecoveryKeyReason, inv *Inventory, state *State, serverName string) []Item {
	var items []Item
	header := vi.Header

	wantRecovery := pol.GetRecovery().GetEscrow()
	wantTPM2 := pol.GetTpm2().GetEnabled() && inv.ExternallyManaged == ""
	wantTang := pol.GetTang().GetEnabled()

	// ── Credential ───────────────────────────────────────────────
	needsMutation := wantRecovery || wantTPM2 || wantTang
	var cred *Credential
	rotationID := ""
	if needsMutation {
		serverAssisted := effectiveServerAssisted(pol)
		cred, rotationID = ResolveCredential(ctx, cfg, client, vi.Volume, header, serverAssisted,
			needsClevisBind(pol, header, inv))
		if cred == nil {
			// A resumable rotation needs no credential; try it first.
			vs := state.Volume(vi.LuksUUID)
			if vs.Step == RotationStepSlotAdded {
				if err := resumeRotation(ctx, cfg, client, vi.Volume, header, vs, state); err == nil {
					items = append(items,
						Item{
							SchemaID: "luks:recovery", Key: vi.LuksUUID,
							Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
							Message: "recovery key escrowed (resumed after restart)",
						},
						Item{
							SchemaID: "luks:adoption", Key: vi.LuksUUID,
							Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
						})
					return items
				}
			}
			if credentialNeeded(ctx, cfg, pol, vi, header, inv, state, rotations) {
				items = append(items, Item{
					SchemaID: "luks:adoption", Key: vi.LuksUUID,
					Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
					Message: "adoption required - no unlock credential (run `bor-agent luks adopt`, see doc/policy-types/disk-encryption.md#adopt-existing-machines)",
				})
				return items
			}
			// Everything is in place, so the run changes no keyslot. A
			// machine away from its Tang servers is in this state on every
			// sync and is not a finding.
			items = append(items, Item{SchemaID: "luks:adoption", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
				Message: "no unlock credential available right now; none is needed"})
		} else {
			defer func() {
				if cred.Key != nil {
					Zero(cred.Key)
				}
			}()
			items = append(items, Item{SchemaID: "luks:adoption", Key: vi.LuksUUID,
				Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, Message: "credential: " + cred.Source})
		}
	}

	// ── Recovery key ─────────────────────────────────────────────
	if wantRecovery {
		borSlots := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_BOR_RECOVERY)
		reason, taskPending := rotations[strings.ToLower(vi.LuksUUID)]
		needRotation := len(borSlots) == 0 || taskPending || rotationID != "" ||
			state.Volume(vi.LuksUUID).Step == RotationStepSlotAdded
		if reason == pb.RecoveryKeyReason_RECOVERY_KEY_REASON_UNSPECIFIED {
			if len(borSlots) == 0 {
				reason = pb.RecoveryKeyReason_RECOVERY_KEY_REASON_INITIAL
			} else if rotationID != "" {
				reason = pb.RecoveryKeyReason_RECOVERY_KEY_REASON_AFTER_RELEASE
			}
		}
		if needRotation {
			credCopy := &Credential{TokenType: cred.TokenType, Source: cred.Source}
			if cred.Key != nil {
				credCopy.Key = append([]byte(nil), cred.Key...)
			}
			newKey, rotErr := RotateRecoveryKey(ctx, cfg, client, vi.Volume, header, credCopy, reason, rotationID, serverName, state)
			if rotErr != nil {
				log.Printf("luks: recovery rotation on %s: %v", vi.LuksUUID, rotErr)
				items = append(items, Item{
					SchemaID: "luks:recovery", Key: vi.LuksUUID,
					Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
					Message: "recovery key escrow failed: " + rotErr.Error(),
				})
			} else {
				items = append(items, Item{
					SchemaID: "luks:recovery", Key: vi.LuksUUID,
					Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
					Message: "recovery key escrowed",
				})
				// The rotation wiped the old Bor recovery slots, so a key the
				// server released for it no longer opens the volume. The
				// protector steps below continue with the key just enrolled.
				if newKey != nil {
					defer Zero(newKey)
					cred = &Credential{Key: newKey, Source: "recovery key enrolled in this sync"}
				}
				// The header changed; re-read it for the following steps.
				if fresh, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID); err == nil {
					header = fresh
					vi.Header = fresh
				}
			}
		} else {
			items = append(items, Item{
				SchemaID: "luks:recovery", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
				Message: "recovery key escrowed",
			})
		}
	}

	// An old recovery slot that a rotation could not wipe is tried again
	// on every sync. While it is there the rotation is not done: its key
	// still opens the volume.
	if wantRecovery {
		hadStale := len(state.Volume(vi.LuksUUID).StaleSlots) > 0
		if left := retireStaleRecoverySlots(ctx, cfg, vi.Volume, header, state.Volume(vi.LuksUUID), state); len(left) > 0 {
			for i := range items {
				if items[i].SchemaID == "luks:recovery" && items[i].Key == vi.LuksUUID &&
					items[i].Status == pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
					items[i].Status = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
					items[i].Message = fmt.Sprintf("recovery key escrowed, but the old recovery key is still enrolled (keyslots %v could not be wiped); the agent tries again at every sync", left)
				}
			}
		} else if hadStale {
			if fresh, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID); err == nil {
				header = fresh
				vi.Header = fresh
			}
		}
	}

	// ── TPM2 and Tang ────────────────────────────────────────────
	switch {
	case CombinedWanted(pol):
		items = append(items, enforceCombined(ctx, cfg, pol, vi, header, cred, inv, state)...)
		if fresh, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID); err == nil {
			header = fresh
			vi.Header = fresh
		}
	case pol.GetTpm2().GetEnabled():
		items = append(items, enforceTPM2(ctx, cfg, pol, vi, header, cred, inv, state)...)
	}
	if wantTang && !CombinedWanted(pol) {
		items = append(items, enforceTang(ctx, cfg, pol, vi, header, cred)...)
		if fresh, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID); err == nil {
			header = fresh
			vi.Header = fresh
		}
	}

	// ── Bootstrap retirement ─────────────────────
	// The provisioning key is read again here: the credential above may
	// have come from another source, or have been replaced by the recovery
	// key enrolled in this run. The file stays until its slot is wiped, so
	// a later run retires what an earlier one could not.
	if needsMutation {
		bootstrapKey, err := readBootstrapKey(cfg, vi.LuksUUID)
		if err != nil {
			log.Printf("luks: bootstrap key for %s: %v", vi.LuksUUID, err)
		}
		if bootstrapKey != nil {
			items = append(items, retireBootstrap(ctx, cfg, pol, vi, header, &Credential{Key: bootstrapKey, Source: "bootstrap"})...)
			Zero(bootstrapKey)
		}
	}

	// ── User passphrases ─────────────────────────────────────────
	if pol.GetPassphraseMode() == pb.PassphraseMode_PASSPHRASE_MODE_REMOVE {
		if fresh, err := DumpHeader(ctx, cfg.CryptsetupBinary(), vi.DevicePath, vi.LuksUUID); err == nil {
			header = fresh
			vi.Header = fresh
		}
		items = append(items, removePassphrases(ctx, cfg, pol, vi, header, inv, state)...)
	}

	_ = state.Save(cfg)
	return items
}

// effectiveServerAssisted mirrors the server-side default (unset = true).
func effectiveServerAssisted(pol *pb.DiskEncryptionPolicy) bool {
	rec := pol.GetRecovery()
	if rec == nil || rec.ServerAssistedRotation == nil {
		return true
	}
	return rec.GetServerAssistedRotation()
}

// enforceTPM2 enrolls or reseals the TPM2 slot.
func enforceTPM2(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy, vi *VolumeInfo,
	header *Header, cred *Credential, inv *Inventory, state *State) []Item {
	t := pol.GetTpm2()
	switch {
	case inv.ExternallyManaged != "":
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			Message: "TPM enrollment managed by " + inv.ExternallyManaged,
		}}
	case !inv.Platform.TPM2Present:
		status := pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE
		if pol.GetRequireTpm2() {
			status = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		}
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status: status, Message: "no TPM 2.0 present",
		}}
	}
	switch backend, reason := EffectiveTPMBackend(t, inv.Platform); backend {
	case pb.TpmBackend_TPM_BACKEND_CLEVIS:
		return enforceClevisTPM2(ctx, cfg, pol, vi, header, cred, state)
	case pb.TpmBackend_TPM_BACKEND_SYSTEMD:
	default:
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			Message: reason,
		}}
	}

	pcrs := PCRList(t)
	tpmSlots := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_TPM2)
	autoReseal := t.AutoReseal == nil || t.GetAutoReseal()

	var current *Keyslot
	var stale []int
	for _, s := range tpmSlots {
		if current == nil && PCRsMatch(s, pcrs) {
			current = s
		} else {
			stale = append(stale, s.Index)
		}
	}

	healthy := false
	if current != nil {
		healthy = TPM2Healthy(ctx, cfg, vi.DevicePath)
	}

	needEnroll := current == nil || (!healthy && autoReseal && resealAllowed(vi.LuksUUID, state))
	if !needEnroll {
		if current != nil && !healthy {
			return []Item{{
				SchemaID: "luks:tpm2", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				Message: "the TPM2 enrollment does not unseal in the current PCR state and auto_reseal is off or rate-limited",
			}}
		}
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
			Message: fmt.Sprintf("TPM2 enrolled (PCR %s)", pcrArg(pcrs)),
		}}
	}

	// Enroll the new slot; the stale slots are wiped in the same call, only
	// after the enrollment succeeded.
	wipe := stale
	if current != nil && !healthy {
		wipe = append(wipe, current.Index)
	}
	if cred == nil {
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			Message: "TPM2 enrollment needs an unlock credential; none was available",
		}}
	}
	credCopy := &Credential{TokenType: cred.TokenType, Source: cred.Source}
	if cred.Key != nil {
		credCopy.Key = append([]byte(nil), cred.Key...)
	}
	if credCopy.TokenType == "systemd-tpm2" && !healthy {
		// The stale TPM cannot unlock its own re-enrollment.
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			Message: "TPM2 reseal needs a non-TPM credential; none was available",
		}}
	}
	if err := EnrollTPM2(ctx, cfg, vi.DevicePath, credCopy, pcrs, wipe); err != nil {
		return []Item{{
			SchemaID: "luks:tpm2", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			Message: "TPM2 enrollment failed: " + err.Error(),
		}}
	}
	if current != nil && !healthy {
		markResealed(vi.LuksUUID, state)
		log.Printf("luks: TPM2 re-enrolled on %s after a PCR change (luks.tpm_reseal)", vi.LuksUUID)
	}
	return []Item{{
		SchemaID: "luks:tpm2", Key: vi.LuksUUID,
		Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
		Message: fmt.Sprintf("TPM2 enrolled (PCR %s)", pcrArg(pcrs)),
	}}
}

// EffectiveTPMBackend resolves the tool that manages the TPM2 keyslot on
// this node: systemd-cryptenroll where the initramfs opens systemd TPM2
// enrollments (dracut), the Clevis tpm2 pin on initramfs-tools, whose
// cryptroot scripts ignore systemd tokens. UNSPECIFIED with a reason means
// no backend can unlock at boot here.
func EffectiveTPMBackend(t *pb.Tpm2Protector, p *Platform) (backend pb.TpmBackend, reason string) {
	gen := p.InitramfsGenerator
	switch t.GetBackend() {
	case pb.TpmBackend_TPM_BACKEND_CLEVIS:
		if gen == "dracut" || gen == "initramfs-tools" {
			return pb.TpmBackend_TPM_BACKEND_CLEVIS, ""
		}
		return pb.TpmBackend_TPM_BACKEND_UNSPECIFIED, gen + " systems are not supported with the Clevis TPM2 backend"
	case pb.TpmBackend_TPM_BACKEND_SYSTEMD:
		if gen == "dracut" {
			return pb.TpmBackend_TPM_BACKEND_SYSTEMD, ""
		}
		return pb.TpmBackend_TPM_BACKEND_UNSPECIFIED, gen + " systems cannot unlock systemd TPM2 enrollments at boot; use the automatic or the Clevis backend"
	}
	switch gen {
	case "dracut":
		return pb.TpmBackend_TPM_BACKEND_SYSTEMD, ""
	case "initramfs-tools":
		return pb.TpmBackend_TPM_BACKEND_CLEVIS, ""
	}
	return pb.TpmBackend_TPM_BACKEND_UNSPECIFIED, gen + " systems cannot unlock a TPM2 keyslot at boot yet"
}

// enforceClevisTPM2 binds or re-binds the Clevis tpm2 slot: bind new ->
// verify -> unbind stale, the same ordering as a Tang re-bind, so the
// volume never loses its working TPM slot to a failed bind.
func enforceClevisTPM2(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy, vi *VolumeInfo,
	header *Header, cred *Credential, state *State) []Item {
	item := func(status pb.ComplianceStatus, msg string) []Item {
		return []Item{{SchemaID: "luks:tpm2", Key: vi.LuksUUID, Status: status, Message: msg}}
	}
	if !ClevisAvailable(cfg) {
		return item(pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			"clevis is not installed; install clevis-luks and clevis-tpm2 (and clevis-initramfs or clevis-dracut for unlocking at boot)")
	}
	t := pol.GetTpm2()
	pcrs := PCRList(t)
	autoReseal := t.AutoReseal == nil || t.GetAutoReseal()

	var current *Keyslot
	var stale []*Keyslot
	for _, s := range header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS) {
		if !IsClevisTPM2Slot(s) {
			continue
		}
		if current == nil && ClevisTPM2BindingCurrent(s, pcrs) {
			current = s
		} else {
			stale = append(stale, s)
		}
	}

	healthy := false
	if current != nil {
		// The binding is healthy when the TPM unseals it in the current
		// PCR state.
		if pass, err := ClevisPass(ctx, cfg, vi.DevicePath, current.Index); err == nil {
			Zero(pass)
			healthy = true
		}
	}
	ok := fmt.Sprintf("TPM2 bound with Clevis (PCR %s)", pcrArg(pcrs))
	reseal := current != nil && !healthy
	if reseal && (!autoReseal || !resealAllowed(vi.LuksUUID, state)) {
		return item(pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			"the TPM2 binding does not unseal in the current PCR state and auto_reseal is off or rate-limited")
	}
	if current != nil && healthy && len(stale) == 0 {
		return item(pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, ok)
	}

	if current == nil || reseal {
		if header.JSONAreaFree > 0 && header.JSONAreaFree < 2048 {
			return item(pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				fmt.Sprintf("only %d bytes left in the LUKS2 metadata area; re-format with --luks2-metadata-size to bind the TPM", header.JSONAreaFree))
		}
		if cred == nil || cred.Key == nil {
			return item(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				"binding the TPM needs a key credential (clevis reads it from stdin); none was available")
		}
		slot, err := ClevisBindTPM2(ctx, cfg, vi.DevicePath, append([]byte(nil), cred.Key...), pcrs)
		if err != nil {
			return item(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, "TPM2 bind failed: "+err.Error())
		}
		// Verify the new binding end to end before touching other slots.
		pass, err := ClevisPass(ctx, cfg, vi.DevicePath, slot)
		if err != nil {
			return item(pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, "the new TPM2 binding did not verify: "+err.Error())
		}
		Zero(pass)
		if reseal {
			stale = append(stale, current)
			markResealed(vi.LuksUUID, state)
			log.Printf("luks: TPM2 re-bound on %s after a PCR change (luks.tpm_reseal)", vi.LuksUUID)
		}
	}
	for _, s := range stale {
		if err := ClevisUnbind(ctx, cfg, vi.DevicePath, s.Index); err != nil {
			log.Printf("luks: unbind stale clevis tpm2 slot %d on %s: %v", s.Index, vi.LuksUUID, err)
		}
	}
	return item(pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT, ok)
}

// credentialNeeded reports whether this run has to change a keyslot, which
// takes an unlock credential. It is asked only when none could be found:
// a TPM protector that is wanted and usable then counts as needing work,
// because a healthy one would have served as the credential.
func credentialNeeded(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy, vi *VolumeInfo,
	header *Header, inv *Inventory, state *State, rotations map[string]pb.RecoveryKeyReason) bool {
	if pol.GetRecovery().GetEscrow() {
		_, taskPending := rotations[strings.ToLower(vi.LuksUUID)]
		if taskPending || !hasBorRecoverySlot(header) || state.Volume(vi.LuksUUID).Step == RotationStepSlotAdded {
			return true
		}
	}
	if needsClevisBind(pol, header, inv) {
		return true
	}
	tpmUsable := inv.Platform.TPM2Present && inv.ExternallyManaged == ""
	if CombinedWanted(pol) {
		if !tpmUsable {
			return false // reported by the protector itself
		}
		tang, pcrs := pol.GetTang(), PCRList(pol.GetTpm2())
		for _, s := range header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS) {
			if CombinedBindingCurrent(s, tang.GetServers(), tang.GetThreshold(), pcrs) {
				return !ClevisTPM2ShareUnseals(ctx, cfg, s)
			}
		}
		return true
	}
	if pol.GetTpm2().GetEnabled() && tpmUsable {
		backend, _ := EffectiveTPMBackend(pol.GetTpm2(), inv.Platform)
		return backend != pb.TpmBackend_TPM_BACKEND_UNSPECIFIED
	}
	return false
}

// needsClevisBind reports whether this run has to create a Clevis binding,
// which takes a key on stdin: a TPM2 token credential is not enough then.
func needsClevisBind(pol *pb.DiskEncryptionPolicy, header *Header, inv *Inventory) bool {
	clevisSlots := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS)
	missing := func(current func(*Keyslot) bool) bool {
		for _, s := range clevisSlots {
			if current(s) {
				return false
			}
		}
		return true
	}
	tang, pcrs := pol.GetTang(), PCRList(pol.GetTpm2())
	if CombinedWanted(pol) {
		return missing(func(s *Keyslot) bool {
			return CombinedBindingCurrent(s, tang.GetServers(), tang.GetThreshold(), pcrs)
		})
	}
	if tang.GetEnabled() && missing(func(s *Keyslot) bool {
		return TangBindingCurrent(s, tang.GetServers(), tang.GetThreshold())
	}) {
		return true
	}
	if pol.GetTpm2().GetEnabled() && inv.Platform.TPM2Present && inv.ExternallyManaged == "" {
		if backend, _ := EffectiveTPMBackend(pol.GetTpm2(), inv.Platform); backend == pb.TpmBackend_TPM_BACKEND_CLEVIS {
			return missing(func(s *Keyslot) bool { return ClevisTPM2BindingCurrent(s, pcrs) })
		}
	}
	return false
}

// enforceCombined keeps one Clevis binding that unlocks only with the TPM
// and Tang together, and removes every keyslot that would unlock with one
// of them alone. Order: bind new -> verify -> remove the others, so a
// failed bind never costs the volume a working protector.
func enforceCombined(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy, vi *VolumeInfo,
	header *Header, cred *Credential, inv *Inventory, state *State) []Item {
	result := func(status pb.ComplianceStatus, msg string) []Item {
		return []Item{
			{SchemaID: "luks:tang", Key: vi.LuksUUID, Status: status, Message: msg},
			{SchemaID: "luks:tpm2", Key: vi.LuksUUID, Status: status, Message: "part of the combined TPM2 and Tang binding"},
		}
	}
	const (
		nonCompliant = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		failed       = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	)
	switch {
	case inv.ExternallyManaged != "":
		return result(nonCompliant, "the combined TPM2 and Tang binding needs the TPM, which is managed by "+inv.ExternallyManaged)
	case !inv.Platform.TPM2Present:
		return result(nonCompliant, "the combined TPM2 and Tang binding needs a TPM 2.0; none is present")
	}
	if backend, reason := EffectiveTPMBackend(&pb.Tpm2Protector{Backend: pb.TpmBackend_TPM_BACKEND_CLEVIS}, inv.Platform); backend != pb.TpmBackend_TPM_BACKEND_CLEVIS {
		return result(pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE, reason)
	}
	if !ClevisAvailable(cfg) {
		return result(nonCompliant,
			"clevis is not installed; install clevis-luks and clevis-tpm2 (and clevis-initramfs or clevis-dracut for unlocking at boot)")
	}
	t, tang := pol.GetTpm2(), pol.GetTang()
	pcrs := PCRList(t)
	autoReseal := t == nil || t.AutoReseal == nil || t.GetAutoReseal()

	// Every other Clevis binding and every systemd TPM2 enrollment unlocks
	// with one factor alone, so none of them may stay.
	var current *Keyslot
	var staleClevis []*Keyslot
	for _, s := range header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS) {
		if current == nil && CombinedBindingCurrent(s, tang.GetServers(), tang.GetThreshold(), pcrs) {
			current = s
		} else {
			staleClevis = append(staleClevis, s)
		}
	}
	standaloneTPM := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_TPM2)

	// Only the TPM half is probed: an unreachable Tang server is the
	// normal state of a machine off the network, not a reason to re-bind.
	reseal := current != nil && !ClevisTPM2ShareUnseals(ctx, cfg, current)
	if reseal && (!autoReseal || !resealAllowed(vi.LuksUUID, state)) {
		return result(nonCompliant,
			"the TPM half of the combined binding does not unseal in the current PCR state and auto_reseal is off or rate-limited")
	}

	left := 0
	unbind := func(slots []*Keyslot) {
		for _, s := range slots {
			if err := ClevisUnbind(ctx, cfg, vi.DevicePath, s.Index); err != nil {
				log.Printf("luks: unbind clevis slot %d on %s: %v", s.Index, vi.LuksUUID, err)
				left++
			}
		}
	}
	if current == nil || reseal {
		if cred == nil || cred.Key == nil {
			return result(failed,
				"binding the TPM and Tang needs a key credential (clevis reads it from stdin); none was available - request a recovery key rotation for this volume")
		}
		if reseal {
			staleClevis = append(staleClevis, current)
		}
		// A combined token is large, and the default LUKS2 metadata area
		// often has no room for the old and the new binding at once. Then
		// the old bindings go first, but only while every Tang server
		// answers, so that the bind that follows can be expected to work.
		madeRoom := false
		if need := combinedTokenBytes(len(tang.GetServers())); header.JSONAreaFree > 0 && header.JSONAreaFree < need {
			if len(staleClevis) == 0 {
				return result(nonCompliant,
					fmt.Sprintf("only %d bytes left in the LUKS2 metadata area; re-format with --luks2-metadata-size to bind the TPM and Tang", header.JSONAreaFree))
			}
			if !tangReachable(ctx, tang.GetServers()) {
				return result(failed,
					"the LUKS2 metadata area has no room for the new binding next to the old one; the old one is removed first only while every Tang server answers")
			}
			unbind(staleClevis)
			staleClevis, madeRoom = nil, true
		}
		note := ""
		if madeRoom {
			note = " (the previous binding was removed first to make room; the next run binds again)"
		}
		slot, err := ClevisBindCombined(ctx, cfg, vi.DevicePath, append([]byte(nil), cred.Key...),
			tang.GetServers(), tang.GetThreshold(), pcrs)
		if err != nil {
			return result(failed, "the combined TPM2 and Tang bind failed: "+err.Error()+note)
		}
		// Verify the new binding end to end before touching other slots.
		pass, err := ClevisPass(ctx, cfg, vi.DevicePath, slot)
		if err != nil {
			// An unverified binding would count as current on the next
			// run; take it off again.
			if unbindErr := ClevisUnbind(ctx, cfg, vi.DevicePath, slot); unbindErr != nil {
				log.Printf("luks: unbind unverified clevis slot %d on %s: %v", slot, vi.LuksUUID, unbindErr)
			}
			return result(failed, "the new combined TPM2 and Tang binding did not verify: "+err.Error()+note)
		}
		Zero(pass)
		if reseal {
			markResealed(vi.LuksUUID, state)
			log.Printf("luks: TPM2 and Tang re-bound on %s after a PCR change (luks.tpm_reseal)", vi.LuksUUID)
		}
	}

	unbind(staleClevis)
	for _, s := range standaloneTPM {
		if err := KillSlot(ctx, cfg, vi.DevicePath, s.Index); err != nil {
			log.Printf("luks: remove standalone TPM2 slot %d on %s: %v", s.Index, vi.LuksUUID, err)
			left++
		}
	}
	if left > 0 {
		return result(nonCompliant,
			fmt.Sprintf("%d keyslot(s) that unlock with the TPM or Tang alone could not be removed", left))
	}
	return result(pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
		fmt.Sprintf("TPM2 (PCR %s) and Tang (%d server(s)) bound together", pcrArg(pcrs), len(tang.GetServers())))
}

// resealAllowed rate-limits auto-reseal to once per boot.
func resealAllowed(uuid string, state *State) bool {
	return state.Volume(uuid).LastResealBoot != bootID()
}

func markResealed(uuid string, state *State) {
	state.Volume(uuid).LastResealBoot = bootID()
}

// bootID reads the kernel boot id.
func bootID() string {
	data, err := readFile("proc/sys/kernel/random/boot_id")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func readFile(rel string) ([]byte, error) {
	return os.ReadFile(rooted(rel)) //nolint:gosec // fixed procfs path (test-rooted)
}

// enforceTang reconciles the volume's Clevis bindings with the policy's
// server set: bind new -> verify -> unbind stale.
func enforceTang(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy, vi *VolumeInfo,
	header *Header, cred *Credential) []Item {
	tang := pol.GetTang()
	if !ClevisAvailable(cfg) {
		// Missing tooling is NON_COMPLIANT, not INAPPLICABLE: a required
		// security control is absent.
		return []Item{{
			SchemaID: "luks:tang", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			Message: "clevis is not installed; install clevis-luks and clevis-dracut",
		}}
	}

	clevisSlots := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS)
	var current *Keyslot
	var stale []*Keyslot
	for _, s := range clevisSlots {
		if IsClevisTPM2Slot(s) {
			// The TPM2 protector owns plain tpm2 bindings.
			continue
		}
		if current == nil && TangBindingCurrent(s, tang.GetServers(), tang.GetThreshold()) {
			current = s
		} else {
			stale = append(stale, s)
		}
	}
	if current != nil && len(stale) == 0 {
		return []Item{{
			SchemaID: "luks:tang", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
			Message: fmt.Sprintf("Tang binding current (%d server(s))", len(tang.GetServers())),
		}}
	}

	if current == nil {
		// LUKS2 JSON area budget: Clevis tokens embed the advertisement.
		if header.JSONAreaFree > 0 && header.JSONAreaFree < 2048 {
			return []Item{{
				SchemaID: "luks:tang", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				Message: fmt.Sprintf("only %d bytes left in the LUKS2 metadata area; re-format with --luks2-metadata-size to bind Tang", header.JSONAreaFree),
			}}
		}
		var credCopy []byte
		if cred != nil {
			credCopy = cred.Key
		}
		if credCopy == nil {
			return []Item{{
				SchemaID: "luks:tang", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message: "binding Tang needs a key credential (clevis reads it from stdin); none was available",
			}}
		}
		slot, err := ClevisBind(ctx, cfg, vi.DevicePath, append([]byte(nil), credCopy...), tang.GetServers(), tang.GetThreshold())
		if err != nil {
			return []Item{{
				SchemaID: "luks:tang", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message: "Tang bind failed: " + err.Error(),
			}}
		}
		// Verify the new binding end to end before touching stale slots.
		pass, err := ClevisPass(ctx, cfg, vi.DevicePath, slot)
		if err != nil {
			return []Item{{
				SchemaID: "luks:tang", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message: "the new Tang binding did not verify: " + err.Error(),
			}}
		}
		Zero(pass)
	}

	for _, s := range stale {
		if err := ClevisUnbind(ctx, cfg, vi.DevicePath, s.Index); err != nil {
			log.Printf("luks: unbind stale clevis slot %d on %s: %v", s.Index, vi.LuksUUID, err)
		} else {
			log.Printf("luks: re-bound Tang on %s (stale slot %d removed)", vi.LuksUUID, s.Index)
		}
	}
	return []Item{{
		SchemaID: "luks:tang", Key: vi.LuksUUID,
		Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
		Message: fmt.Sprintf("Tang bound to %d server(s)", len(tang.GetServers())),
	}}
}

// retireBootstrap wipes the provisioning slot once the automatic protectors
// are in place (invariant 3: never before the escrowed recovery slot is
// confirmed), then deletes the bootstrap file.
func retireBootstrap(ctx context.Context, cfg *Config, pol *pb.DiskEncryptionPolicy, vi *VolumeInfo,
	header *Header, cred *Credential) []Item {
	if cred.Key == nil {
		return nil
	}
	borSlots := header.SlotsOfKind(pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_BOR_RECOVERY)
	if pol.GetRecovery().GetEscrow() && len(borSlots) == 0 {
		return []Item{{
			SchemaID: "luks:bootstrap", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
			Message: "the bootstrap slot stays until a recovery key is escrowed",
		}}
	}
	keyCopy := append([]byte(nil), cred.Key...)
	slot, err := TestKeyAnySlot(ctx, cfg, vi.DevicePath, header, keyCopy)
	Zero(keyCopy)
	if err != nil {
		// The bootstrap slot is already gone; just consume the file.
		ConsumeBootstrapKey(cfg, vi.LuksUUID)
		return []Item{{
			SchemaID: "luks:bootstrap", Key: vi.LuksUUID,
			Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
		}}
	}
	confirmed := -1
	if len(borSlots) > 0 {
		confirmed = borSlots[0].Index
	}
	if confirmed >= 0 {
		if err := CanWipeSlot(header, slot, confirmed); err != nil {
			return []Item{{
				SchemaID: "luks:bootstrap", Key: vi.LuksUUID,
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
				Message: err.Error(),
			}}
		}
	}
	if err := KillSlot(ctx, cfg, vi.DevicePath, slot); err != nil {
		return []Item{{
			SchemaID: "luks:bootstrap", Key: vi.LuksUUID,
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
			Message: "wiping the bootstrap slot failed: " + err.Error(),
		}}
	}
	ConsumeBootstrapKey(cfg, vi.LuksUUID)
	log.Printf("luks: bootstrap slot %d on %s consumed and wiped", slot, vi.LuksUUID)
	return []Item{{
		SchemaID: "luks:bootstrap", Key: vi.LuksUUID,
		Status: pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
	}}
}

// EnforceInitramfs handles the initramfs modes: VERIFY_ONLY checks and reports; MANAGE
// writes the dracut drop-in, adds Bor's crypttab option tokens and rebuilds
// (rate-limited). Returns the items and the managed file paths written.
func EnforceInitramfs(ctx context.Context, pol *pb.DiskEncryptionPolicy, inv *Inventory) (items []Item, managedPaths []string) {
	wantTPM2 := pol.GetTpm2().GetEnabled() && inv.Platform.TPM2Present && inv.ExternallyManaged == ""
	wantTang := pol.GetTang().GetEnabled()
	if !wantTPM2 && !wantTang {
		return nil, nil
	}
	// The backend decides what the TPM2 protector needs in the initramfs;
	// without a usable backend luks:tpm2 already says so.
	wantClevisTPM2 := false
	switch {
	case CombinedWanted(pol):
		// The combined binding is a Clevis binding whatever the backend.
		wantClevisTPM2 = inv.Platform.TPM2Present && inv.ExternallyManaged == ""
		wantTPM2 = false
	case wantTPM2:
		backend, _ := EffectiveTPMBackend(pol.GetTpm2(), inv.Platform)
		wantClevisTPM2 = backend == pb.TpmBackend_TPM_BACKEND_CLEVIS
		wantTPM2 = backend == pb.TpmBackend_TPM_BACKEND_SYSTEMD
	}
	switch inv.Platform.InitramfsGenerator {
	case "dracut":
	case "initramfs-tools":
		check := VerifyInitramfsTools(ctx, wantClevisTPM2, wantTang)
		item := initramfsCheckItem(check)
		if pol.GetInitramfsMode() == pb.InitramfsMode_INITRAMFS_MODE_MANAGE &&
			item.Status == pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT {
			item.Message += "; Bor does not rebuild the initramfs on initramfs-tools systems"
		}
		return []Item{item}, nil
	default:
		return []Item{{
			SchemaID: "luks:initramfs", Key: "initramfs",
			Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE,
			Message: "boot-time unlock support is not verified on " + inv.Platform.InitramfsGenerator + " systems",
		}}, nil
	}
	if !wantTPM2 && !wantClevisTPM2 && !wantTang {
		return nil, nil
	}

	inScope := inv.InScope(pol)
	var mappingNames []string
	tangOnRoot := false
	for _, vi := range inScope {
		mappingNames = append(mappingNames, vi.MappingName)
		if wantTang && vi.IsSystem {
			tangOnRoot = true
		}
	}

	manage := pol.GetInitramfsMode() == pb.InitramfsMode_INITRAMFS_MODE_MANAGE
	deferred := false
	if manage {
		changed := false
		if c, err := WriteDracutDropIn(DracutDropInContent(wantTPM2 || wantClevisTPM2, tangOnRoot)); err != nil {
			return []Item{{
				SchemaID: "luks:initramfs", Key: "initramfs",
				Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
				Message: "writing the dracut drop-in failed: " + err.Error(),
			}}, nil
		} else if c {
			changed = true
		}
		managedPaths = append(managedPaths, DracutDropInPath, CrypttabPath)
		if wantTPM2 {
			for _, name := range mappingNames {
				c, err := EnsureCrypttabOptions(rooted(strings.TrimPrefix(CrypttabPath, "/")), name, []string{"tpm2-device=auto"})
				if err != nil {
					log.Printf("luks: crypttab options for %s: %v", name, err)
					continue
				}
				changed = changed || c
			}
		}
		rebuildMu.Lock()
		rebuildPending = rebuildPending || changed
		pending := rebuildPending
		rebuildMu.Unlock()
		if pending {
			err := RebuildInitramfs(ctx)
			switch {
			case err == nil:
				rebuildMu.Lock()
				rebuildPending = false
				rebuildMu.Unlock()
			case errors.Is(err, errRebuildRateLimited):
				// The image is still verified below; the rebuild runs on a
				// later sync.
				log.Printf("%v; the rebuild is retried on a later sync", err)
				deferred = true
			default:
				return append(items, Item{
					SchemaID: "luks:initramfs", Key: "initramfs",
					Status:  pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
					Message: err.Error(),
				}), managedPaths
			}
		}
	}

	item := initramfsCheckItem(VerifyInitramfs(ctx, wantTPM2, wantClevisTPM2, wantTang, tangOnRoot, mappingNames))
	if deferred && item.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		item.Message += "; an initramfs rebuild is pending (rate-limited)"
	}
	return append(items, item), managedPaths
}

// initramfsCheckItem turns a verification result into the luks:initramfs
// compliance item.
func initramfsCheckItem(check *InitramfsCheck) Item {
	item := Item{SchemaID: "luks:initramfs", Key: "initramfs"}
	switch check.Status {
	case "ok":
		item.Status = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		item.Message = "boot-time unlock support present (takes effect at next boot)"
	case "unknown":
		item.Status = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
		item.Message = strings.Join(check.Missing, "; ")
	default:
		item.Status = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		item.Message = strings.Join(check.Missing, "; ")
	}
	return item
}
