// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/VuteTech/Bor/server/internal/database"
)

func health(t *testing.T, handler http.HandlerFunc) (int, HealthResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	var body HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return rec.Code, body
}

func TestReady(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		stopping bool
		status   int
		body     HealthResponse
	}{
		{"usable", nil, false, http.StatusOK, HealthResponse{Status: "ready"}},
		{"unreachable", errors.New("dial tcp 10.0.0.1: refused"), false, http.StatusServiceUnavailable, HealthResponse{"not_ready", "database_unreachable"}},
		{"read-only", database.ErrReadOnly, false, http.StatusServiceUnavailable, HealthResponse{"not_ready", "database_read_only"}},
		{"stopping", nil, true, http.StatusServiceUnavailable, HealthResponse{"not_ready", "stopping"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHealthHandler(func(context.Context) error { return tc.err })
			if tc.stopping {
				h.Stopping()
			}
			if status, body := health(t, h.Ready); status != tc.status || body != tc.body {
				t.Errorf("ready: %d %+v, want %d %+v", status, body, tc.status, tc.body)
			}
			// A restart would not help in any of these cases.
			if status, _ := health(t, h.Live); status != http.StatusOK {
				t.Errorf("live: %d", status)
			}
		})
	}
}

func TestReadySharesAndRenewsResult(t *testing.T) {
	var checks atomic.Int32
	var failing atomic.Bool
	failing.Store(true)
	h := NewHealthHandler(func(context.Context) error {
		checks.Add(1)
		if failing.Load() {
			return errors.New("down")
		}
		return nil
	})
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { h.Ready(httptest.NewRecorder(), nil) })
	}
	wg.Wait()
	if n := checks.Load(); n != 1 {
		t.Errorf("%d checks for 50 requests at once, want 1", n)
	}
	failing.Store(false)
	h.mu.Lock()
	h.checked = h.checked.Add(-healthMaxAge)
	h.mu.Unlock()
	if status, _ := health(t, h.Ready); status != http.StatusOK {
		t.Errorf("still %d after the database came back", status)
	}
}
