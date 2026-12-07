// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package metrics

import (
	"crypto/tls"
	"sort"
	"sync"

	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
	"github.com/prometheus/client_golang/prometheus"
)

// WebTLSHandshakes counts the TLS handshakes on the web interface and
// enrollment port by protocol version and key exchange group. It shows
// which clients still connect without post-quantum key exchange before
// strict cryptography is turned on. Aggregate labels only: no client
// addresses are kept.
type WebTLSHandshakes struct {
	*prometheus.CounterVec
	mu     sync.Mutex
	counts map[[2]string]uint64
}

// NewWebTLSHandshakes returns the counter. Register it on the metrics
// server and call Observe from the TLS configuration of the web port.
func NewWebTLSHandshakes() *WebTLSHandshakes {
	return &WebTLSHandshakes{
		CounterVec: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bor_web_tls_handshakes_total",
				Help: "TLS handshakes on the web interface and enrollment port by protocol version and key exchange group.",
			},
			[]string{"tls_version", "group"},
		),
		counts: map[[2]string]uint64{},
	}
}

// Observe records one completed handshake.
func (w *WebTLSHandshakes) Observe(state tls.ConnectionState) { //nolint:gocritic // hugeParam: the signature of tls.Config.VerifyConnection
	group := ""
	if state.CurveID != 0 { // 0 when no key exchange was negotiated
		group = state.CurveID.String()
	}
	version := tls.VersionName(state.Version)
	w.WithLabelValues(version, group).Inc()
	w.mu.Lock()
	w.counts[[2]string{version, group}]++
	w.mu.Unlock()
}

// Snapshot returns the counts since the server started, classified, the
// most frequent first.
func (w *WebTLSHandshakes) Snapshot() []cryptoinventory.WebTLSCount {
	w.mu.Lock()
	out := make([]cryptoinventory.WebTLSCount, 0, len(w.counts))
	for k, n := range w.counts {
		out = append(out, cryptoinventory.WebTLSCount{
			TLSVersion: k[0], Group: k[1], Status: cryptoinventory.ClassifyTLSGroup(k[1]), Connections: n,
		})
	}
	w.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Connections != out[j].Connections {
			return out[i].Connections > out[j].Connections
		}
		return out[i].TLSVersion+out[i].Group < out[j].TLSVersion+out[j].Group
	})
	return out
}
