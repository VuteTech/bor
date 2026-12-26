// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/pkg/ext"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// maxMovedVolumes bounds the volumes of one node.
const maxMovedVolumes = 64

// ExportVolumes returns the volumes of a node that moved to another server,
// with their recovery keys. Volumes without a key are left out.
func (s *DiskEncryptionService) ExportVolumes(ctx context.Context, nodeID, to string) (out []ext.MovedVolume, err error) {
	defer func() {
		if err != nil {
			for i := range out {
				zeroBytes(out[i].RecoveryKey)
			}
			out = nil
		}
	}()
	volumes, err := s.repo.ListVolumesByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	for _, v := range volumes {
		if v.ActiveKey == nil || len(out) == maxMovedVolumes {
			continue
		}
		if !s.escrowSvc.Configured() {
			return out, ErrEscrowNotConfigured
		}
		row, err := s.repo.GetActiveKeyRow(ctx, v.ID)
		if errors.Is(err, database.ErrRecoveryKeyNotFound) {
			continue
		}
		if err != nil {
			return out, err
		}
		key, err := s.escrowSvc.Open(row.WrappedDEK, row.Ciphertext, row.KEKID, row.VolumeID, row.VolumeUUID, row.ID)
		if err != nil {
			return out, fmt.Errorf("open recovery key: %w", err)
		}
		m := ext.MovedVolume{LuksUUID: v.LuksUUID, MappingName: v.MappingName, Mountpoints: v.Mountpoints, IsSystem: v.IsSystem,
			LuksVersion: v.LuksVersion, Cipher: v.Cipher, VolumeKeyBits: v.VolumeKeyBits,
			EscrowID: row.ID, RecoveryKey: key, KeyslotFingerprint: row.KeyslotFingerprint}
		if row.Keyslot != nil {
			m.Keyslot = *row.Keyslot
		}
		out = append(out, m)
		s.emitAudit(ctx, v.NodeName, "recoverykey.handed_over", true, "luks_volume", v.ID, map[string]interface{}{
			"luks_uuid": v.LuksUUID, "escrow_id": row.ID, "to": to,
		})
	}
	return out, nil
}

// ImportVolumes takes in the recovery keys of a node that came from another
// server and requests their rotation, which the agent does when a policy
// with key escrow applies to it.
func (s *DiskEncryptionService) ImportVolumes(ctx context.Context, nodeID, from string, since time.Time, volumes []ext.MovedVolume) error {
	if !s.escrowSvc.Configured() {
		return ext.ErrNoEscrow
	}
	if len(volumes) > maxMovedVolumes {
		return fmt.Errorf("%w: more than %d volumes", ext.ErrInvalidVolume, maxMovedVolumes)
	}
	node, err := s.nodeSvc.GetNode(ctx, nodeID)
	if err != nil {
		return err
	}
	if node == nil {
		return ext.ErrNoSuchNode
	}
	for i := range volumes {
		if err := validateMovedVolume(&volumes[i]); err != nil {
			return fmt.Errorf("%w: %w", ext.ErrInvalidVolume, err)
		}
	}
	reason := pb.RecoveryKeyReason_RECOVERY_KEY_REASON_ADMIN_REQUEST.String()
	imported := false
	for i := range volumes {
		v := &volumes[i]
		luksUUID := strings.ToLower(v.LuksUUID)
		mountpoints := v.Mountpoints
		if mountpoints == nil {
			mountpoints = []string{}
		}
		volumeID, err := s.repo.ImportKey(ctx, node.ID, node.Name, &models.LuksVolume{LuksUUID: luksUUID, MappingName: v.MappingName,
			Mountpoints: mountpoints, IsSystem: v.IsSystem, LuksVersion: v.LuksVersion, Cipher: v.Cipher, VolumeKeyBits: v.VolumeKeyBits},
			since, v.EscrowID, reason, func(volumeID string) (*database.ImportedKey, error) {
				dek, ciphertext, kekID, sealErr := s.escrowSvc.Seal(v.RecoveryKey, volumeID, luksUUID, v.EscrowID)
				if sealErr != nil {
					return nil, fmt.Errorf("seal recovery key: %w", sealErr)
				}
				return &database.ImportedKey{EscrowID: v.EscrowID, KEKID: kekID, WrappedDEK: dek, Ciphertext: ciphertext,
					Keyslot: v.Keyslot, Fingerprint: v.KeyslotFingerprint}, nil
			})
		if err != nil {
			return err
		}
		if volumeID == "" {
			continue
		}
		imported = true
		s.emitAudit(ctx, node.Name, "recoverykey.taken_over", true, "luks_volume", volumeID, map[string]interface{}{
			"luks_uuid": luksUUID, "escrow_id": v.EscrowID, "from": from,
		})
	}
	if imported {
		s.pushTask(node.Name)
	}
	return nil
}

func validateMovedVolume(v *ext.MovedVolume) error {
	if !luksUUIDRE.MatchString(v.LuksUUID) {
		return diskEncInvalid("invalid LUKS UUID")
	}
	if id, err := uuid.Parse(v.EscrowID); err != nil || id.String() != v.EscrowID {
		return diskEncInvalid("escrow_id must be a UUID")
	}
	if !ValidateRecoveryKeyFormat(string(v.RecoveryKey)) {
		return diskEncInvalid("recovery key does not match the 8x8 modhex format")
	}
	if v.LuksVersion < 1 || v.LuksVersion > 2 || v.Keyslot < 0 || v.Keyslot > 31 {
		return diskEncInvalid("invalid volume")
	}
	return nil
}
