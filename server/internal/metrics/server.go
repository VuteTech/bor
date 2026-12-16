// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package metrics

import (
	"crypto/subtle"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// NewServer builds the plain-HTTP server for monitoring: /metrics, and the
// health endpoints /healthz and /readyz.
//
// addr is the listen address in host:port form (e.g. "127.0.0.1:9090").
// When bearerToken is non-empty every request for /metrics must carry
// "Authorization: Bearer <token>"; otherwise no authentication is applied.
// The health endpoints never need the token: they tell only a status, and
// many load balancers cannot send one.
// Every collector in cs is registered on the server's registry. The
// collectors of extension modules in ext are registered after them; one the
// registry rejects (an invalid or clashing metric) is logged and left out
// rather than stopping the server.
//
// The returned *http.Server is not started — call ListenAndServe in a goroutine.
func NewServer(addr, bearerToken string, health *HealthHandler, ext []prometheus.Collector, cs ...prometheus.Collector) *http.Server {
	reg := prometheus.NewRegistry()
	for _, c := range cs {
		reg.MustRegister(c)
	}
	for _, c := range ext {
		if err := reg.Register(c); err != nil {
			log.Printf("metrics: extension collector not registered: %v", err)
		}
	}
	reg.MustRegister(collectors.NewGoCollector())
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	metricsHandler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	})

	handler := metricsHandler
	if bearerToken != "" {
		handler = bearerTokenMiddleware(bearerToken, metricsHandler)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", handler)
	mux.HandleFunc("GET /healthz", health.Live)
	mux.HandleFunc("GET /readyz", health.Ready)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Redirect bare root to /metrics for convenience.
		http.Redirect(w, r, "/metrics", http.StatusFound)
	})

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
}

// bearerTokenMiddleware rejects requests that do not carry a valid Bearer token.
func bearerTokenMiddleware(token string, next http.Handler) http.Handler {
	expected := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "bearer "
		if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) ||
			subtle.ConstantTimeCompare([]byte(auth[len(prefix):]), expected) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
