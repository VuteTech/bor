// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
)

// healthMaxAge is how long the result of a check is reused. The endpoints
// need no sign-in, so requests must not turn into database load.
const healthMaxAge = 2 * time.Second

// Reasons why a server is not ready. Details are in its log only.
const (
	reasonStopping    = "stopping"
	reasonUnreachable = "database_unreachable"
	reasonReadOnly    = "database_read_only"
)

// HealthResponse is the payload of /healthz and /readyz.
type HealthResponse struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// HealthHandler tells load balancers and orchestrators about this server.
type HealthHandler struct {
	check    func(ctx context.Context) error
	stopping atomic.Bool

	mu      sync.Mutex
	checked time.Time
	reason  string
}

// NewHealthHandler returns a handler that asks check whether the database
// can be used. check has to return within a few seconds.
func NewHealthHandler(check func(ctx context.Context) error) *HealthHandler {
	return &HealthHandler{check: check}
}

// Stopping makes the server not ready for the rest of its life.
func (h *HealthHandler) Stopping() { h.stopping.Store(true) }

// Live answers GET /healthz: the process serves requests. It leaves the
// database out, because a restart of the server does not repair that.
func (h *HealthHandler) Live(w http.ResponseWriter, _ *http.Request) {
	writeHealth(w, http.StatusOK, HealthResponse{Status: "ok"})
}

// Ready answers GET /readyz: 200 when clients can be sent to this server,
// 503 otherwise.
func (h *HealthHandler) Ready(w http.ResponseWriter, _ *http.Request) {
	reason := reasonStopping
	if !h.stopping.Load() {
		reason = h.database()
	}
	if reason != "" {
		writeHealth(w, http.StatusServiceUnavailable, HealthResponse{Status: "not_ready", Reason: reason})
		return
	}
	writeHealth(w, http.StatusOK, HealthResponse{Status: "ready"})
}

// database returns why the database cannot be used, "" when it can.
// Requests that arrive during a check share its result.
func (h *HealthHandler) database() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.checked.IsZero() && time.Since(h.checked) < healthMaxAge {
		return h.reason
	}
	// Not the context of the request: others use the result too.
	err := h.check(context.Background())
	before := h.reason
	switch {
	case err == nil:
		h.reason = ""
	case errors.Is(err, database.ErrReadOnly):
		h.reason = reasonReadOnly
	default:
		h.reason = reasonUnreachable
	}
	h.checked = time.Now()
	switch h.reason {
	case before:
	case "":
		log.Print("health: the database can be used again; this server is ready")
	default:
		log.Printf("health: this server is not ready: %v", err)
	}
	return h.reason
}

func writeHealth(w http.ResponseWriter, status int, body HealthResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
