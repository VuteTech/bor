// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package tlsprofile defines the TLS key-exchange and cipher profiles shared
// by the Bor server and agent, so both ends of every connection agree on one
// set of algorithms.
//
// The profiles follow the CNSA 2.0 / CNSA 1.0 split used by current
// post-quantum guidance:
//
//   - Key establishment prefers a post-quantum hybrid. Between Bor
//     components that is SecP384r1MLKEM1024 (ECDH P-384 + ML-KEM-1024, both
//     halves FIPS-approved). Browsers mostly implement X25519MLKEM768 only,
//     so the web UI accepts that hybrid as well.
//   - The only classical fallback is ECDH P-384 (CNSA 1.0). X25519, P-256
//     and other weaker groups are never offered.
//   - TLS 1.2, where still allowed, is limited to ECDHE with AES-GCM.
//
// Go selects the key exchange by its own internal preference order, not by
// the order of tls.Config.CurvePreferences, so each list contains only
// mechanisms that are acceptable for that connection.
//
// All mechanisms listed here are permitted in Go's FIPS 140-3 mode
// (GODEBUG=fips140=on) with the validated module selected by GOFIPS140.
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

// WebCurves returns the key exchanges accepted on the web UI and enrollment
// port. It serves browsers, API clients and enrolling agents. With strict
// set, classical-only key exchange is refused.
func WebCurves(strict bool) []tls.CurveID {
	hybrids := []tls.CurveID{
		tls.X25519MLKEM768,     // what current browsers implement
		tls.SecP256r1MLKEM768,  // RFC 10024 hybrid
		tls.SecP384r1MLKEM1024, // CNSA 2.0 aligned; used by agents
	}
	if strict {
		return hybrids
	}
	return append(hybrids, tls.CurveP384)
}

// WebMinVersion returns the minimum TLS version for the web UI port. The
// hybrid key exchanges exist only in TLS 1.3, so strict mode requires it.
func WebMinVersion(strict bool) uint16 {
	if strict {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// OutboundStrictCurves returns the key exchanges the server offers to
// other services (directory, log collector, Tang, identity provider, mail
// relay and so on) when strict outbound cryptography is on: post-quantum
// hybrids only. Without strict mode the server keeps Go's defaults for
// those connections, which prefer a hybrid but still fall back to classical
// key exchange, because the other end is not under Bor's control.
func OutboundStrictCurves() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

// TLS12CipherSuites returns the cipher suites allowed when TLS 1.2 is
// negotiated: ECDHE with AES-GCM only. AES-256-GCM-SHA384 (CNSA 1.0) is
// listed first; the AES-128-GCM-SHA256 suites must stay because HTTP/2
// requires one of them (RFC 7540, section 9.2.2) and Go's HTTP/2 server
// refuses to start without it. TLS 1.3 suites are not configurable in Go,
// which prefers AES-128-GCM there as well.
func TLS12CipherSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}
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
