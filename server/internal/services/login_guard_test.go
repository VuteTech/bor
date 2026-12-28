// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"testing"
	"time"
)

// memoryAttempts is a LoginAttemptStore with a clock the test moves.
type memoryAttempts struct {
	now      time.Time
	failures map[string]int
	first    map[string]time.Time
	locked   map[string]time.Time
	fail     error
}

func newMemoryAttempts() *memoryAttempts {
	return &memoryAttempts{
		now:      time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		failures: map[string]int{},
		first:    map[string]time.Time{},
		locked:   map[string]time.Time{},
	}
}

func (m *memoryAttempts) LockedUntil(_ context.Context, account string) (time.Time, error) {
	if m.fail != nil {
		return time.Time{}, m.fail
	}
	if until := m.locked[account]; until.After(m.now) {
		return until, nil
	}
	return time.Time{}, nil
}

func (m *memoryAttempts) RecordFailure(_ context.Context, account string, limit int, window, lock time.Duration) (time.Time, error) {
	if m.fail != nil {
		return time.Time{}, m.fail
	}
	if first, ok := m.first[account]; !ok || first.Before(m.now.Add(-window)) {
		m.first[account] = m.now
		m.failures[account] = 0
	}
	m.failures[account]++
	if m.failures[account] < limit {
		return time.Time{}, nil
	}
	m.failures[account] = 0
	m.first[account] = m.now
	m.locked[account] = m.now.Add(lock)
	return m.locked[account], nil
}

func (m *memoryAttempts) Reset(_ context.Context, account string) error {
	delete(m.failures, account)
	delete(m.first, account)
	delete(m.locked, account)
	return m.fail
}

func TestLoginGuardClosesAfterTheLimit(t *testing.T) {
	ctx := context.Background()
	store := newMemoryAttempts()
	var lockedAccount string
	guard := NewLoginGuard(store, 3, 15*time.Minute).
		OnLock(func(_ context.Context, account string, _ time.Time) { lockedAccount = account })

	for range 2 {
		guard.Failed(ctx, "Alice")
	}
	if err := guard.Check(ctx, "alice"); err != nil {
		t.Fatalf("closed before the limit: %v", err)
	}
	// The name counts without its case and the spaces around it.
	guard.Failed(ctx, " ALICE ")
	if err := guard.Check(ctx, "alice"); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("Check after the limit = %v, want ErrAccountLocked", err)
	}
	if lockedAccount != "alice" {
		t.Errorf("lock reported for %q, want alice", lockedAccount)
	}
	if err := guard.Check(ctx, "bob"); err != nil {
		t.Errorf("another account is closed too: %v", err)
	}

	store.now = store.now.Add(16 * time.Minute)
	if err := guard.Check(ctx, "alice"); err != nil {
		t.Errorf("still closed after the lock time: %v", err)
	}
}

func TestLoginGuardForgetsOldFailuresAndSuccess(t *testing.T) {
	ctx := context.Background()
	store := newMemoryAttempts()
	guard := NewLoginGuard(store, 3, 15*time.Minute)

	guard.Failed(ctx, "alice")
	guard.Failed(ctx, "alice")
	store.now = store.now.Add(16 * time.Minute)
	guard.Failed(ctx, "alice")
	if err := guard.Check(ctx, "alice"); err != nil {
		t.Fatalf("failures outside the window were counted: %v", err)
	}

	guard.Failed(ctx, "alice")
	guard.Succeeded(ctx, "alice")
	guard.Failed(ctx, "alice")
	guard.Failed(ctx, "alice")
	if err := guard.Check(ctx, "alice"); err != nil {
		t.Fatalf("failures before a completed sign-in were counted: %v", err)
	}
}

func TestLoginGuardOffAndStoreErrors(t *testing.T) {
	ctx := context.Background()
	var off *LoginGuard
	off.Failed(ctx, "alice")
	off.Succeeded(ctx, "alice")
	if err := off.Check(ctx, "alice"); err != nil {
		t.Errorf("nil guard: %v", err)
	}
	if NewLoginGuard(newMemoryAttempts(), 0, time.Minute) != nil {
		t.Error("a limit of 0 must switch the guard off")
	}

	// A store that cannot be read does not stop a sign-in.
	store := newMemoryAttempts()
	store.fail = errors.New("database down")
	guard := NewLoginGuard(store, 1, time.Minute)
	guard.Failed(ctx, "alice")
	if err := guard.Check(ctx, "alice"); err != nil {
		t.Errorf("Check with a failing store = %v, want nil", err)
	}
}
