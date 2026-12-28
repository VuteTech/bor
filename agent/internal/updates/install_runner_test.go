// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package updates

import (
	"context"
	"strings"
	"testing"
	"time"
)

// When its time is up an installing tool is asked to stop and can end its
// work in order; it is not killed.
func TestInstallRunnerAsksTheToolToStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	out, _ := InstallRunner(ctx, "sh", "-c", `trap 'kill $!; echo finished in order; exit 0' TERM; sleep 30 & wait`)
	if !strings.Contains(string(out), "finished in order") {
		t.Errorf("the tool did not get the chance to stop in order; output %q", out)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("the run took %s", elapsed)
	}
}
