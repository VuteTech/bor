// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package outboundtls

import (
	"crypto/tls"
	"sort"
	"sync"
)

// WebHandshakes counts the handshakes clients make with the server's web
// interface and enrollment port, by protocol version and key exchange
// group. It keeps no client addresses.
type WebHandshakes struct {
	mu     sync.Mutex
	counts map[[2]string]uint64
}

// WebCount is the number of handshakes that negotiated one protocol
// version and key exchange group.
type WebCount struct {
	TLSVersion string
	// Group is the key exchange group as crypto/tls names it, empty when
	// the handshake negotiated none.
	Group       string
	Connections uint64
}

// Web counts the handshakes on the web port of the running server.
var Web = &WebHandshakes{counts: map[[2]string]uint64{}}

// Observe records one completed handshake and returns its labels.
func (w *WebHandshakes) Observe(state *tls.ConnectionState) (version, group string) {
	if state.CurveID != 0 { // 0 when no key exchange was negotiated
		group = state.CurveID.String()
	}
	version = tls.VersionName(state.Version)
	w.mu.Lock()
	w.counts[[2]string{version, group}]++
	w.mu.Unlock()
	return version, group
}

// Snapshot returns the counts since the server started, the most
// frequent first.
func (w *WebHandshakes) Snapshot() []WebCount {
	w.mu.Lock()
	out := make([]WebCount, 0, len(w.counts))
	for k, n := range w.counts {
		out = append(out, WebCount{TLSVersion: k[0], Group: k[1], Connections: n})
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
