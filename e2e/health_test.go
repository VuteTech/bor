// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VuteTech/Bor/e2e/harness"
)

// TestHealthEndpoints takes the database away from a server in the ways it
// gets lost in practice. The server has to say so, stay alive, and be ready
// again without a restart.
func TestHealthEndpoints(t *testing.T) {
	ctx := testCtx(t)
	if _, err := stack.StartExtraServer(ctx, "health", map[string]string{"BOR_METRICS_TOKEN": "e2e"}); err != nil {
		t.Fatalf("start the server: %v", err)
	}
	base, err := stack.MonitoringURL(ctx, "health")
	if err != nil {
		t.Fatal(err)
	}
	sql := func(statement string) func(context.Context) error {
		return func(ctx context.Context) error { return stack.AdminSQL(ctx, statement) }
	}
	const dropConnections = `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'bor_health'`
	refuse := func(ctx context.Context) error {
		if err := stack.AdminSQL(ctx, `ALTER DATABASE bor_health WITH ALLOW_CONNECTIONS false`); err != nil {
			return err
		}
		return stack.AdminSQL(ctx, dropConnections)
	}
	readOnly := func(ctx context.Context) error {
		if err := stack.AdminSQL(ctx, `ALTER DATABASE bor_health SET default_transaction_read_only = on`); err != nil {
			return err
		}
		return stack.AdminSQL(ctx, dropConnections)
	}
	writable := func(ctx context.Context) error {
		if err := stack.AdminSQL(ctx, `ALTER DATABASE bor_health RESET default_transaction_read_only`); err != nil {
			return err
		}
		return stack.AdminSQL(ctx, dropConnections)
	}

	waitReady(t, ctx, base, "")
	for _, tt := range []struct {
		name          string
		lose, restore func(context.Context) error
		reason        string
	}{
		{"connections refused", refuse, sql(`ALTER DATABASE bor_health WITH ALLOW_CONNECTIONS true`), "database_unreachable"},
		{"read-only", readOnly, writable, "database_read_only"},
		{"frozen", stack.PausePostgres, stack.ResumePostgres, "database_unreachable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			restored := false
			defer func() {
				if !restored {
					_ = tt.restore(context.WithoutCancel(ctx))
				}
			}()
			if err := tt.lose(ctx); err != nil {
				t.Fatal(err)
			}
			waitReady(t, ctx, base, tt.reason)
			if status, body, err := get(ctx, base+"/healthz"); err != nil || status != http.StatusOK {
				t.Errorf("the server does not count as alive: %d %s %v", status, body, err)
			}
			if err := tt.restore(ctx); err != nil {
				t.Fatal(err)
			}
			restored = true
			waitReady(t, ctx, base, "")
		})
	}
}

// get returns the status and body of an answer.
func get(ctx context.Context, url string) (status int, body string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return 0, "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), err
}

// waitReady waits until a server is ready, or with a reason until it is not
// for that reason. Every answer has to come within the five seconds a probe
// usually waits.
func waitReady(t *testing.T, ctx context.Context, base, reason string) { //nolint:revive // see newAgent
	t.Helper()
	wantStatus, want := http.StatusOK, `"ready"`
	if reason != "" {
		wantStatus, want = http.StatusServiceUnavailable, `"`+reason+`"`
	}
	if err := harness.Eventually(ctx, 30*time.Second, 500*time.Millisecond, func() (bool, string) {
		started := time.Now()
		status, body, err := get(ctx, base+"/readyz")
		if took := time.Since(started); took > 5*time.Second {
			t.Errorf("/readyz took %s", took)
		}
		return err == nil && status == wantStatus && strings.Contains(body, want), fmt.Sprint(status, body, err)
	}); err != nil {
		t.Fatalf("readiness, want reason %q: %v", reason, err)
	}
}
