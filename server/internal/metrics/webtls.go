// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package metrics

import "github.com/prometheus/client_golang/prometheus"

// NewWebTLSHandshakes returns the counter of TLS handshakes on the web
// interface and enrollment port by protocol version and key exchange
// group. It shows which clients still connect without post-quantum key
// exchange before strict cryptography is turned on. Aggregate labels
// only: no client addresses.
func NewWebTLSHandshakes() *prometheus.CounterVec {
	return prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "bor_web_tls_handshakes_total",
			Help: "TLS handshakes on the web interface and enrollment port by protocol version and key exchange group.",
		},
		[]string{"tls_version", "group"},
	)
}
