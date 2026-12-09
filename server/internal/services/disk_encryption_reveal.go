// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Reveal approval: with DiskEncryptionConfig.RequireRevealApproval a reveal
// needs a request that a second person approved. A pending request waits a
// day for a decision; an approval is good for one reveal within an hour.
const (
	revealRequestPendingTTL = 24 * time.Hour
	revealApprovalTTL       = time.Hour
	revealTextMax           = 500
)

// Errors of the reveal-request flow, re-exported for the HTTP layer.
var (
	ErrRevealRequestNotFound   = database.ErrRevealRequestNotFound
	ErrRevealRequestOpen       = database.ErrRevealRequestOpen
	ErrRevealRequestNotPending = database.ErrRevealRequestNotPending
	ErrRevealNotApproved       = database.ErrRevealNotApproved
	// ErrRevealSelfApproval: the person who asked cannot decide.
	ErrRevealSelfApproval = errors.New("a reveal request has to be decided by a second person")
)

// RevealApprovalRequired reports whether reveals need a second person.
func (s *DiskEncryptionService) RevealApprovalRequired() bool {
	return s.cfg.RequireRevealApproval
}

// RequestReveal files a request to reveal a volume's key.
func (s *DiskEncryptionService) RequestReveal(ctx context.Context, actor, actorID string, req *models.CreateRevealRequestRequest) (*models.LuksRevealRequest, error) {
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, diskEncInvalid("a reason is required to reveal a recovery key")
	}
	if len(reason) > revealTextMax {
		return nil, diskEncInvalid("the reason is too long")
	}
	if !isUUID(req.VolumeID) {
		return nil, database.ErrLuksVolumeNotFound
	}
	if req.EscrowID != "" && !isUUID(req.EscrowID) {
		return nil, database.ErrRecoveryKeyNotFound
	}
	volume, err := s.repo.GetVolume(ctx, req.VolumeID)
	if err != nil {
		return nil, err
	}
	if req.EscrowID != "" {
		row, kerr := s.repo.GetKeyRowByID(ctx, req.EscrowID)
		if kerr != nil || row.VolumeID != volume.ID {
			return nil, database.ErrRecoveryKeyNotFound
		}
	} else if volume.ActiveKey == nil {
		return nil, database.ErrRecoveryKeyNotFound
	}
	id, err := s.repo.CreateRevealRequest(ctx, &models.LuksRevealRequest{
		VolumeID:      volume.ID,
		EscrowID:      req.EscrowID,
		RequesterID:   actorID,
		RequesterName: actor,
		Reason:        reason,
		ExpiresAt:     time.Now().Add(revealRequestPendingTTL),
	})
	if err != nil {
		return nil, err
	}
	s.emitAudit(ctx, actor, "recoverykey.reveal_request", true, "luks_volume", volume.ID, map[string]interface{}{
		"request_id": id,
		"luks_uuid":  volume.LuksUUID,
		"node":       volume.NodeName,
		"escrow_id":  req.EscrowID,
		"reason":     reason,
	})
	return s.repo.GetRevealRequest(ctx, id)
}

// ListRevealRequests returns the newest reveal requests.
func (s *DiskEncryptionService) ListRevealRequests(ctx context.Context, openOnly bool, volumeID string) ([]*models.LuksRevealRequest, error) {
	if volumeID != "" && !isUUID(volumeID) {
		return []*models.LuksRevealRequest{}, nil
	}
	return s.repo.ListRevealRequests(ctx, openOnly, volumeID, 200)
}

// DecideRevealRequest approves or denies a pending request on behalf of a
// second person.
func (s *DiskEncryptionService) DecideRevealRequest(ctx context.Context, actor, actorID, requestID string, approve bool, note string) (*models.LuksRevealRequest, error) {
	note = strings.TrimSpace(note)
	if len(note) > revealTextMax {
		return nil, diskEncInvalid("the note is too long")
	}
	q, err := s.revealRequest(ctx, requestID)
	if err != nil {
		return nil, err
	}
	action, status := "recoverykey.reveal_deny", models.RevealRequestDenied
	expires := q.ExpiresAt
	if approve {
		action, status = "recoverykey.reveal_approve", models.RevealRequestApproved
		expires = time.Now().Add(revealApprovalTTL)
	}
	details := map[string]interface{}{
		"request_id": q.ID,
		"luks_uuid":  q.LuksUUID,
		"node":       q.NodeName,
		"requester":  q.RequesterName,
		"reason":     q.Reason,
		"note":       note,
	}
	if q.RequesterID == actorID {
		details["error"] = ErrRevealSelfApproval.Error()
		s.emitAudit(ctx, actor, action, false, "luks_volume", q.VolumeID, details)
		return nil, ErrRevealSelfApproval
	}
	if err := s.repo.DecideRevealRequest(ctx, q.ID, actorID, actor, status, note, expires); err != nil {
		return nil, err
	}
	s.emitAudit(ctx, actor, action, true, "luks_volume", q.VolumeID, details)
	return s.repo.GetRevealRequest(ctx, q.ID)
}

// CancelRevealRequest withdraws the caller's own open request.
func (s *DiskEncryptionService) CancelRevealRequest(ctx context.Context, actor, actorID, requestID string) error {
	q, err := s.revealRequest(ctx, requestID)
	if err != nil {
		return err
	}
	if err := s.repo.CancelRevealRequest(ctx, q.ID, actorID); err != nil {
		return err
	}
	s.emitAudit(ctx, actor, "recoverykey.reveal_cancel", true, "luks_volume", q.VolumeID, map[string]interface{}{
		"request_id": q.ID,
		"luks_uuid":  q.LuksUUID,
		"node":       q.NodeName,
	})
	return nil
}

func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}

// revealRequest loads a request by the id a client sent.
func (s *DiskEncryptionService) revealRequest(ctx context.Context, id string) (*models.LuksRevealRequest, error) {
	if !isUUID(id) {
		return nil, ErrRevealRequestNotFound
	}
	return s.repo.GetRevealRequest(ctx, id)
}

// recoveryKeyOnly reports whether the Bor recovery key is the only key of
// the volume a person can type: there is a Bor recovery slot and no
// passphrase, foreign recovery key or unidentified slot.
func recoveryKeyOnly(vol *pb.LuksVolumeState) bool {
	bor := false
	for _, ks := range vol.GetKeyslots() {
		switch ks.GetKind() {
		case pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_BOR_RECOVERY:
			bor = true
		case pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_TPM2, pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS,
			pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_FIDO2, pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_PKCS11:
		default:
			return false
		}
	}
	return bor
}

// typedRecoveryKey picks the key that was most likely typed at the boot
// being reported: the active key, or the key it replaced when that happened
// within the last day and the replaced key had been revealed. The second
// case covers a report that arrives after the rotation the reveal started.
func typedRecoveryKey(keys []*models.LuksRecoveryKeyMeta, now time.Time) *models.LuksRecoveryKeyMeta {
	var active, previous *models.LuksRecoveryKeyMeta
	for _, k := range keys {
		if k.Status == models.RecoveryKeyStatusActive {
			active = k
		}
	}
	if active == nil {
		return nil
	}
	for _, k := range keys {
		if k.ID != active.ID && k.ConfirmedAt != nil && k.CreatedAt.Before(active.CreatedAt) &&
			(previous == nil || k.CreatedAt.After(previous.CreatedAt)) {
			previous = k
		}
	}
	if active.RevealCount == 0 && previous != nil && previous.RevealCount > 0 &&
		active.ConfirmedAt != nil && now.Sub(*active.ConfirmedAt) < 24*time.Hour {
		return previous
	}
	return active
}

// detectRecoveryUse records a boot in which the volume was unlocked by hand
// and, when only the Bor recovery key can have been typed, raises
// recoverykey.use_detected and schedules a new key. A key that was typed
// without ever being revealed is known outside the audited path: that
// event is recorded as a failure.
func (s *DiskEncryptionService) detectRecoveryUse(ctx context.Context, node *models.Node, volumeID string, vol *pb.LuksVolumeState) {
	bootID := vol.GetUnlockBootId()
	if vol.GetUnlockMethod() != pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_MANUAL || bootID == "" || len(bootID) > 64 {
		return
	}
	recoveryOnly := recoveryKeyOnly(vol)
	fresh, err := s.repo.RecordManualUnlock(ctx, volumeID, bootID, recoveryOnly)
	if err != nil {
		log.Printf("WARNING: disk_encryption: record manual unlock of volume %s: %v", volumeID, err)
		return
	}
	if !fresh || !recoveryOnly {
		return
	}
	details := map[string]interface{}{
		"luks_uuid": strings.ToLower(vol.GetLuksUuid()),
		"boot_id":   bootID,
	}
	volume, err := s.repo.GetVolume(ctx, volumeID)
	if err != nil {
		log.Printf("WARNING: disk_encryption: recovery use on volume %s: %v", volumeID, err)
		return
	}
	keys, err := s.repo.ListKeysByVolume(ctx, volumeID)
	if err != nil {
		log.Printf("WARNING: disk_encryption: keys of volume %s: %v", volumeID, err)
	}
	typed := typedRecoveryKey(keys, time.Now())
	revealed := typed != nil && typed.RevealCount > 0
	if typed != nil {
		details["escrow_id"] = typed.ID
		if revealed {
			details["last_revealed_by"] = typed.LastRevealedBy
		}
	}
	details["revealed"] = revealed
	if revealed {
		details["detail"] = "the recovery key was typed at the boot prompt"
	} else {
		details["detail"] = "the recovery key was typed at the boot prompt but was never revealed here: somebody holds it outside the audited path"
	}
	// A typed key that was already replaced needs no further rotation.
	stillActive := typed != nil && typed.Status == models.RecoveryKeyStatusActive
	if stillActive && volume.RotationRequestedAt == nil && effectiveRotateAfterReveal(s.policyForVolumeNode(ctx, volume)) {
		if err := s.repo.SetRotationRequested(ctx, volumeID, pb.RecoveryKeyReason_RECOVERY_KEY_REASON_AFTER_USE.String()); err != nil {
			log.Printf("WARNING: disk_encryption: schedule rotation after use for volume %s: %v", volumeID, err)
		} else {
			details["rotation_scheduled"] = true
		}
	}
	log.Printf("disk_encryption: recovery key used at boot on node %s volume %s (revealed=%v)", node.Name, vol.GetLuksUuid(), revealed)
	s.emitAudit(ctx, node.Name, "recoverykey.use_detected", revealed, "luks_volume", volumeID, details)
}
