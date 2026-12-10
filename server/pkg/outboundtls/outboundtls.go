// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package outboundtls records what the server negotiates when it
// connects to other services (directory, log collector, Tang, identity
// provider, mail relay). The records show which of those services still
// lack post-quantum key exchange. They are kept in memory and start
// again when the server restarts.
package outboundtls

import (
	"crypto/tls"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VuteTech/Bor/server/internal/pki"
	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
)

// maxEndpoints bounds the memory of the recorder; the endpoints are the
// ones an administrator configured, so the bound is not reached in
// practice.
const maxEndpoints = 256

// Connection is the last handshake with one endpoint of an integration.
type Connection struct {
	// Integration names what the server connects for, for example
	// "LDAP" or "Tang".
	Integration string `json:"integration"`
	// Endpoint is the server name the handshake asked for; empty when
	// the service is addressed by IP address.
	Endpoint   string `json:"endpoint"`
	TLSVersion string `json:"tls_version"`
	// Group is the key exchange group as crypto/tls names it.
	Group string `json:"group"`
	// CertKeyAlgorithm is the key of the certificate the service
	// presented.
	CertKeyAlgorithm string    `json:"cert_key_algorithm,omitempty"`
	LastSeen         time.Time `json:"last_seen"`
	Connections      uint64    `json:"connections"`
}

// Recorder keeps the last handshake per integration and endpoint.
type Recorder struct {
	mu    sync.Mutex
	conns map[[2]string]*Connection
	now   func() time.Time
}

// NewRecorder returns an empty recorder.
func NewRecorder() *Recorder {
	return &Recorder{conns: map[[2]string]*Connection{}, now: time.Now}
}

// Default is the recorder of the running server.
var Default = NewRecorder()

// strict is set once at startup, before the integrations build their
// configurations.
var strict atomic.Bool

// SetStrict turns strict outbound cryptography on or off for every
// configuration passed to Observe afterwards. Call it before the
// integrations are set up.
func SetStrict(on bool) { strict.Store(on) }

// Strict reports whether strict outbound cryptography is on.
func Strict() bool { return strict.Load() }

// Observe makes cfg record the handshakes of the named integration in
// the default recorder and returns cfg. With strict outbound cryptography
// on, cfg is also limited to TLS 1.3 with post-quantum hybrid key
// exchange, so a service that offers neither fails the handshake.
func Observe(cfg *tls.Config, integration string) *tls.Config {
	if strict.Load() {
		applyStrict(cfg)
	}
	return Default.Observe(cfg, integration)
}

func applyStrict(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = tlsprofile.OutboundStrictCurves()
}

// Snapshot returns the connections of the default recorder.
func Snapshot() []Connection { return Default.Snapshot() }

// Observe makes cfg record the handshakes of the named integration and
// returns cfg. A VerifyConnection already set on cfg still runs.
func (r *Recorder) Observe(cfg *tls.Config, integration string) *tls.Config {
	next := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error { //nolint:gocritic // hugeParam: signature set by crypto/tls
		if next != nil {
			if err := next(state); err != nil {
				return err
			}
		}
		r.record(integration, &state)
		return nil
	}
	return cfg
}

func (r *Recorder) record(integration string, state *tls.ConnectionState) {
	group := ""
	if state.CurveID != 0 { // 0 when no key exchange was negotiated
		group = state.CurveID.String()
	}
	certKey := ""
	if len(state.PeerCertificates) > 0 {
		certKey = pki.KeyAlgorithm(state.PeerCertificates[0].PublicKey)
	}
	key := [2]string{integration, state.ServerName}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.conns[key]
	if c == nil {
		if len(r.conns) >= maxEndpoints {
			return
		}
		c = &Connection{Integration: integration, Endpoint: state.ServerName}
		r.conns[key] = c
	}
	c.TLSVersion = tls.VersionName(state.Version)
	c.Group = group
	c.CertKeyAlgorithm = certKey
	c.LastSeen = r.now().UTC()
	c.Connections++
}

// Snapshot returns the recorded connections ordered by integration and
// endpoint.
func (r *Recorder) Snapshot() []Connection {
	r.mu.Lock()
	out := make([]Connection, 0, len(r.conns))
	for _, c := range r.conns {
		out = append(out, *c)
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Integration != out[j].Integration {
			return out[i].Integration < out[j].Integration
		}
		return out[i].Endpoint < out[j].Endpoint
	})
	return out
}
