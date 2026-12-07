// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import "time"

// WebTLSCount counts the TLS handshakes on the web interface and
// enrollment port that negotiated one protocol version and key exchange
// group. It carries no client addresses.
type WebTLSCount struct {
	TLSVersion string `json:"tls_version"`
	// Group is the key exchange group as crypto/tls names it, empty when
	// the handshake negotiated none.
	Group       string `json:"group"`
	Status      string `json:"status"`
	Connections uint64 `json:"connections"`
}

// OutboundTLS is the last TLS handshake of the server with a service it
// connects to (directory, log collector, Tang, identity provider).
type OutboundTLS struct {
	Integration string `json:"integration"`
	// Endpoint is the server name of the service; empty when it is
	// addressed by IP address.
	Endpoint         string    `json:"endpoint"`
	TLSVersion       string    `json:"tls_version"`
	Group            string    `json:"group"`
	Status           string    `json:"status"`
	CertKeyAlgorithm string    `json:"cert_key_algorithm,omitempty"`
	LastSeen         time.Time `json:"last_seen"`
	Connections      uint64    `json:"connections"`
}

// ClassifyTLSGroup classifies a key exchange group as crypto/tls names
// it.
func ClassifyTLSGroup(group string) string {
	if group == "" {
		return StatusUnknown
	}
	alg, param := tlsGroup(group)
	return Classify("key_establishment", alg, param)
}
