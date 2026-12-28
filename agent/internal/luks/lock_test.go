// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"errors"
	"testing"
	"time"
)

func TestLockIsExclusiveAndSurvivesCleanup(t *testing.T) {
	cfg := &Config{RunDir: t.TempDir()}
	unlock, err := Lock(t.Context(), cfg, 0)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	// The cleanup of a run must not take the lock file away.
	cleanRunDir(cfg)
	if _, busyErr := Lock(t.Context(), cfg, 300*time.Millisecond); !errors.Is(busyErr, ErrLocked) {
		t.Fatalf("second lock while the first is held: %v, want ErrLocked", busyErr)
	}
	unlock()
	again, err := Lock(t.Context(), cfg, 0)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	again()
}
