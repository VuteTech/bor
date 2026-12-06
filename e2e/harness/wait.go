// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"fmt"
	"time"
)

// Eventually calls check every interval until it reports true, the timeout
// passes or ctx ends. check returns whether the condition holds and, when
// it does not, a description of the current state for the error.
func Eventually(ctx context.Context, timeout, interval time.Duration, check func() (bool, string)) error {
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		ok, state := check()
		if ok {
			return nil
		}
		last = state
		if time.Now().After(deadline) {
			return fmt.Errorf("condition not met after %s; last state: %s", timeout, last)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w; last state: %s", ctx.Err(), last)
		case <-time.After(interval):
		}
	}
}
