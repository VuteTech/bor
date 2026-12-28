// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const lockFileName = "luks.lock"

// ErrLocked is returned by Lock when another run held the lock for the
// whole wait.
var ErrLocked = errors.New("luks: another Bor LUKS operation is running")

// Lock takes the exclusive lock of everything that changes keyslots: the
// sync of the daemon and the `luks` commands an administrator runs. Two
// of them at once would read one header and write two results. It waits
// up to wait for the other run to end and returns what releases the lock.
func Lock(ctx context.Context, cfg *Config, wait time.Duration) (func(), error) {
	if err := os.MkdirAll(cfg.RunDirPath(), 0o700); err != nil {
		return nil, fmt.Errorf("luks: create run dir: %w", err)
	}
	lockPath := filepath.Join(cfg.RunDirPath(), lockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // fixed run-dir path
	if err != nil {
		return nil, fmt.Errorf("luks: open %s: %w", lockPath, err)
	}
	deadline := time.Now().Add(wait)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // a file descriptor fits an int
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor fits an int
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("luks: lock %s: %w", lockPath, err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, ErrLocked
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}
