// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package diskencmerge merges the Disk encryption policies bound to a
// node into its one effective configuration. The server and the agent
// both use it, so that they always agree on what is in force.
package diskencmerge

import (
	"sort"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
	"google.golang.org/protobuf/proto"
)

// ItemSchema is the compliance item schema of the settings that take one
// value per node. The key is the proto field name of the setting.
const ItemSchema = "luks:setting"

// Source is one bound Disk encryption policy with its binding.
type Source struct {
	Source prioritymerge.Source
	Policy *pb.DiskEncryptionPolicy
}

// scope is the volume scope together with its mount point list.
type scope struct {
	scope       pb.LuksVolumeScope
	mountpoints []string
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func same[V comparable](a, b V) bool { return a == b }

// Merge merges the bound policies. require_* and recovery.escrow are
// OR-ed and rotation_interval_days takes the smallest non-zero value.
// Every other setting comes from the policy with the highest binding
// priority that sets it; a setting that policies of the same priority set
// differently stays unset and is returned as a conflict. Tang server lists
// are not unioned: a union would silently widen who can unlock the disk.
// Merge returns nil when there is no policy.
func Merge(sources []Source) (*pb.DiskEncryptionPolicy, []prioritymerge.Conflict) {
	sorted := make([]Source, 0, len(sources))
	for _, s := range sources {
		if s.Policy != nil {
			sorted = append(sorted, s)
		}
	}
	if len(sorted) == 0 {
		return nil, nil
	}
	sort.SliceStable(sorted, func(i, j int) bool { return prioritymerge.Less(sorted[i].Source, sorted[j].Source) })

	scopes := prioritymerge.New(ItemSchema, func(a, b scope) bool {
		return a.scope == b.scope && sameStrings(a.mountpoints, b.mountpoints)
	})
	keyBits := prioritymerge.New(ItemSchema, same[uint32])
	ciphers := prioritymerge.New(ItemSchema, sameStrings)
	tpm2 := prioritymerge.New(ItemSchema, func(a, b *pb.Tpm2Protector) bool { return proto.Equal(a, b) })
	tang := prioritymerge.New(ItemSchema, func(a, b *pb.TangProtector) bool { return proto.Equal(a, b) })
	bools := prioritymerge.New(ItemSchema, same[bool])
	passphrase := prioritymerge.New(ItemSchema, same[pb.PassphraseMode])
	initramfs := prioritymerge.New(ItemSchema, same[pb.InitramfsMode])

	out := &pb.DiskEncryptionPolicy{}
	var smallestRotation *uint32
	for _, s := range sorted {
		p, src := s.Policy, s.Source
		out.RequireEncryption = out.RequireEncryption || p.GetRequireEncryption()
		out.RequireTpm2 = out.RequireTpm2 || p.GetRequireTpm2()
		out.RequireSecureBoot = out.RequireSecureBoot || p.GetRequireSecureBoot()
		if p.GetVolumeScope() != pb.LuksVolumeScope_LUKS_VOLUME_SCOPE_UNSPECIFIED {
			scopes.Set("volume_scope", src, scope{scope: p.GetVolumeScope(), mountpoints: p.GetMountpoints()})
		}
		if p.GetMinVolumeKeyBits() != 0 {
			keyBits.Set("min_volume_key_bits", src, p.GetMinVolumeKeyBits())
		}
		if len(p.GetAllowedCiphers()) > 0 {
			ciphers.Set("allowed_ciphers", src, p.GetAllowedCiphers())
		}
		if p.GetTpm2() != nil {
			tpm2.Set("tpm2", src, p.GetTpm2())
		}
		if p.GetTang() != nil {
			tang.Set("tang", src, p.GetTang())
		}
		if rec := p.GetRecovery(); rec != nil {
			if out.Recovery == nil {
				out.Recovery = &pb.RecoveryKeyPolicy{}
			}
			out.Recovery.Escrow = out.Recovery.Escrow || rec.GetEscrow()
			if rec.RotationIntervalDays != nil {
				d := rec.GetRotationIntervalDays()
				if d != 0 && (smallestRotation == nil || d < *smallestRotation) {
					smallestRotation = &d
				}
			}
			if rec.RotateAfterReveal != nil {
				bools.Set("recovery.rotate_after_reveal", src, rec.GetRotateAfterReveal())
			}
			if rec.ServerAssistedRotation != nil {
				bools.Set("recovery.server_assisted_rotation", src, rec.GetServerAssistedRotation())
			}
		}
		out.EnsurePackages = out.EnsurePackages || p.GetEnsurePackages()
		if p.GetPassphraseMode() != pb.PassphraseMode_PASSPHRASE_MODE_UNSPECIFIED {
			passphrase.Set("passphrase_mode", src, p.GetPassphraseMode())
		}
		if p.GetInitramfsMode() != pb.InitramfsMode_INITRAMFS_MODE_UNSPECIFIED {
			initramfs.Set("initramfs_mode", src, p.GetInitramfsMode())
		}
		if p.AdoptExisting != nil {
			bools.Set("adopt_existing", src, p.GetAdoptExisting())
		}
	}

	if v, _, ok := scopes.Lookup("volume_scope"); ok {
		out.VolumeScope, out.Mountpoints = v.scope, v.mountpoints
	}
	if v, _, ok := keyBits.Lookup("min_volume_key_bits"); ok {
		out.MinVolumeKeyBits = v
	}
	if v, _, ok := ciphers.Lookup("allowed_ciphers"); ok {
		out.AllowedCiphers = v
	}
	if v, _, ok := tpm2.Lookup("tpm2"); ok {
		out.Tpm2 = v
	}
	if v, _, ok := tang.Lookup("tang"); ok {
		out.Tang = v
	}
	if v, _, ok := bools.Lookup("recovery.rotate_after_reveal"); ok {
		out.Recovery.RotateAfterReveal = &v
	}
	if v, _, ok := bools.Lookup("recovery.server_assisted_rotation"); ok {
		out.Recovery.ServerAssistedRotation = &v
	}
	if v, _, ok := passphrase.Lookup("passphrase_mode"); ok {
		out.PassphraseMode = v
	}
	if v, _, ok := initramfs.Lookup("initramfs_mode"); ok {
		out.InitramfsMode = v
	}
	if v, _, ok := bools.Lookup("adopt_existing"); ok {
		out.AdoptExisting = &v
	}
	if out.Recovery != nil && smallestRotation != nil {
		out.Recovery.RotationIntervalDays = smallestRotation
	}

	var conflicts []prioritymerge.Conflict
	conflicts = append(conflicts, scopes.Conflicts()...)
	conflicts = append(conflicts, keyBits.Conflicts()...)
	conflicts = append(conflicts, ciphers.Conflicts()...)
	conflicts = append(conflicts, tpm2.Conflicts()...)
	conflicts = append(conflicts, tang.Conflicts()...)
	conflicts = append(conflicts, bools.Conflicts()...)
	conflicts = append(conflicts, passphrase.Conflicts()...)
	conflicts = append(conflicts, initramfs.Conflicts()...)
	return out, conflicts
}
