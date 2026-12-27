// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/VuteTech/Bor/server/internal/database"
)

// memoryMFAStore keeps the rows in memory.
type memoryMFAStore map[string]*database.UserMFARow

func (m memoryMFAStore) GetByUserID(_ context.Context, userID string) (*database.UserMFARow, error) {
	row, ok := m[userID]
	if !ok {
		return nil, nil
	}
	copied := *row
	return &copied, nil
}

func (m memoryMFAStore) Upsert(_ context.Context, row *database.UserMFARow) error {
	copied := *row
	m[row.UserID] = &copied
	return nil
}

func (m memoryMFAStore) UpdateSecret(_ context.Context, userID, encSecret string) error {
	m[userID].TOTPSecret = encSecret
	return nil
}

func (m memoryMFAStore) Delete(_ context.Context, userID string) error {
	delete(m, userID)
	return nil
}

func (m memoryMFAStore) SetEnabled(_ context.Context, userID string, enabled bool, backupCodes []string) error {
	m[userID].TOTPEnabled, m[userID].BackupCodes = enabled, backupCodes
	return nil
}

// A session alone must not be enough to replace the authenticator app of
// its user: starting a setup again used to switch the active one off.
func TestBeginSetup_KeepsAnActiveAuthenticator(t *testing.T) {
	store := memoryMFAStore{}
	svc := NewMFAService(nil, nil, "0123456789abcdef0123456789abcdef")
	svc.mfaRepo = store
	ctx := t.Context()

	// A setup that was started and left can be started again.
	if _, err := svc.BeginSetup(ctx, "u1", "alice"); err != nil {
		t.Fatalf("BeginSetup() error = %v", err)
	}
	setup, err := svc.BeginSetup(ctx, "u1", "alice")
	if err != nil {
		t.Fatalf("second BeginSetup() before the first finished: %v", err)
	}
	code, err := totp.GenerateCodeCustom(setup.Secret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.FinishSetup(ctx, "u1", code); err != nil {
		t.Fatalf("FinishSetup() error = %v", err)
	}
	active := *store["u1"]

	if _, err = svc.BeginSetup(ctx, "u1", "alice"); !errors.Is(err, ErrTOTPAlreadyEnabled) {
		t.Fatalf("BeginSetup() with an active authenticator: error = %v, want ErrTOTPAlreadyEnabled", err)
	}
	after := store["u1"]
	if !after.TOTPEnabled || after.TOTPSecret != active.TOTPSecret || len(after.BackupCodes) != len(active.BackupCodes) {
		t.Error("the active authenticator was changed")
	}
}
