// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package updates

import (
	"testing"
	"time"
)

func TestInstallRunTimeout(t *testing.T) {
	if got := InstallRunTimeout(0, 10*time.Minute); got != time.Hour {
		t.Errorf("without its own limit = %v, want 1h", got)
	}
	if got := InstallRunTimeout(3*time.Hour, 10*time.Minute); got != 3*time.Hour {
		t.Errorf("with its own limit = %v, want 3h", got)
	}
}
