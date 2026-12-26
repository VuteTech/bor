// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package tlsprofile defines the TLS key exchange between the Bor server and
// its agents, so both ends of every connection agree on one set of
// algorithms. The profiles of the web port and of outbound connections are in
// the tlsprofile package of the platform module, which also explains the
// choice of algorithms.
//
// Between Bor components the key exchange is SecP384r1MLKEM1024 (ECDH P-384
// + ML-KEM-1024, both halves FIPS-approved). The only classical fallback is
// ECDH P-384 (CNSA 1.0).
package tlsprofile

import "crypto/tls"

// AgentCurves returns the key exchanges an agent offers when connecting to
// the server, on both the enrollment and the policy port. The P-384 fallback
// keeps enrollment working through TLS-terminating proxies that do not yet
// implement ML-KEM; against a Bor server the hybrid is always negotiated.
func AgentCurves() []tls.CurveID {
	return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}
}

// AgentServerCurves returns the key exchanges the server accepts on the
// agent-only policy port. Agents released before the post-quantum profile
// offer X25519, P-256 and P-384, so they still connect over P-384 unless
// strict is set, in which case only the hybrid is accepted.
func AgentServerCurves(strict bool) []tls.CurveID {
	if strict {
		return []tls.CurveID{tls.SecP384r1MLKEM1024}
	}
	return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}
}

// ALPNMLDSATrust is an extra ALPN protocol an agent offers on the policy
// port when its CA certificates include an ML-DSA CA. Only then does the
// server present its ML-DSA server certificate: an agent that can verify
// ML-DSA but does not trust the post-quantum CA yet (before the trust
// update reaches it) still gets the classical certificate. The negotiated
// protocol stays "h2".
const ALPNMLDSATrust = "bor-mldsa"

// OffersMLDSATrust reports whether a client hello carries ALPNMLDSATrust.
func OffersMLDSATrust(hello *tls.ClientHelloInfo) bool {
	for _, p := range hello.SupportedProtos {
		if p == ALPNMLDSATrust {
			return true
		}
	}
	return false
}
