// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestLoginLockout guesses the password of an account until sign-in to it
// is closed. The right password is refused as well while it is closed, and
// accepted again when the time is over.
func TestLoginLockout(t *testing.T) {
	ctx := testCtx(t)
	api, err := stack.StartExtraServer(ctx, "lockout", map[string]string{
		"BOR_LOGIN_LOCKOUT_ATTEMPTS": "3",
		"BOR_LOGIN_LOCKOUT_WINDOW":   "1m",
	})
	if err != nil {
		t.Fatalf("start the server: %v", err)
	}
	status := func(err error) int {
		var apiErr *harness.APIError
		if errors.As(err, &apiErr) {
			return apiErr.Status
		}
		return 0
	}

	for i := range 3 {
		err := api.Login(ctx, "admin", "not-the-password")
		if status(err) != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %v, want HTTP 401", i+1, err)
		}
	}
	if err := api.Login(ctx, "admin", stack.AdminPassword()); status(err) != http.StatusTooManyRequests {
		t.Fatalf("right password after three wrong ones: %v, want HTTP 429", err)
	}

	// Few attempts: the limit per client address is ten a minute.
	if err := harness.Eventually(ctx, 2*time.Minute, 15*time.Second, func() (bool, string) {
		if err := api.Login(ctx, "admin", stack.AdminPassword()); err != nil {
			return false, err.Error()
		}
		return true, ""
	}); err != nil {
		t.Fatalf("sign-in stayed closed after the lock time: %v", err)
	}
}
