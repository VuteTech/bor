// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package models

import "strings"

// ConnectionCrypto is the cryptography of an agent's policy port
// connection.
type ConnectionCrypto struct {
	TLSVersion       string // "TLS 1.3"
	Group            string // key exchange, e.g. "SecP384r1MLKEM1024"
	CertKeyAlgorithm string // client certificate key, e.g. "ML-DSA-87"
}

// Quantum readiness of a node's connection to the server.
const (
	// ReadinessPostQuantum: post-quantum key exchange and an ML-DSA client
	// certificate.
	ReadinessPostQuantum = "post_quantum"
	// ReadinessPQKeyExchange: post-quantum key exchange, classical client
	// certificate. Recorded traffic is protected; authentication is not yet
	// post-quantum.
	ReadinessPQKeyExchange = "pq_key_exchange"
	// ReadinessClassical: classical key exchange; recorded traffic could be
	// decrypted by a future quantum computer.
	ReadinessClassical = "classical"
	// ReadinessUnknown: the node has not reported since the server started
	// recording connection cryptography.
	ReadinessUnknown = "unknown"
)

// IsPostQuantumGroup reports whether a TLS key exchange group, named as
// crypto/tls names it, includes ML-KEM.
func IsPostQuantumGroup(group string) bool {
	return strings.Contains(strings.ToUpper(group), "MLKEM")
}

// IsPostQuantumKeyAlgorithm reports whether a key algorithm name (as
// pki.KeyAlgorithm returns it) is a post-quantum signature algorithm.
func IsPostQuantumKeyAlgorithm(alg string) bool {
	return strings.HasPrefix(alg, "ML-DSA-")
}

// CryptoReadiness classifies a connection's key exchange group and client
// certificate key algorithm.
func CryptoReadiness(group, certKeyAlgorithm string) string {
	switch {
	case group == "":
		return ReadinessUnknown
	case !IsPostQuantumGroup(group):
		return ReadinessClassical
	case IsPostQuantumKeyAlgorithm(certKeyAlgorithm):
		return ReadinessPostQuantum
	default:
		return ReadinessPQKeyExchange
	}
}

// CryptoReadinessSummary is the fleet view of connection cryptography.
type CryptoReadinessSummary struct {
	// Readiness counts nodes per Readiness* value.
	Readiness map[string]int `json:"readiness"`
	// Groups counts nodes per key exchange group ("" for not reported).
	Groups map[string]int `json:"groups"`
	// KeyAlgorithms counts nodes per client certificate key algorithm.
	KeyAlgorithms map[string]int `json:"key_algorithms"`
	// TLSVersions counts nodes per TLS version.
	TLSVersions map[string]int `json:"tls_versions"`
}
