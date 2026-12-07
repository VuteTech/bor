// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package cryptoinventory is the cryptography inventory of the fleet:
// what nodes reported, classified against CNSA 2.0 and CNSA 1.0. The
// rules live on the server so they change without an agent upgrade.
package cryptoinventory

import (
	"strconv"
	"strings"
)

// Status of an asset.
const (
	// StatusPQ: post-quantum, or a hybrid with a post-quantum part.
	StatusPQ = "pq"
	// StatusInterim: CNSA 1.0 (P-384, RSA/DH 3072 and up); acceptable
	// until the transition deadlines.
	StatusInterim = "interim"
	// StatusVulnerable: quantum-vulnerable and below CNSA 1.0 (P-256,
	// X25519, Ed25519, RSA 2048).
	StatusVulnerable = "vulnerable"
	// StatusLegacy: broken or deprecated (DSA, SHA-1, RSA below 2048).
	StatusLegacy = "legacy"
	// StatusInfo: not an algorithm choice (protocol extensions).
	StatusInfo = "info"
	// StatusUnknown: not recognised; review by hand.
	StatusUnknown = "unknown"
)

// Statuses lists every status, worst first.
var Statuses = []string{StatusLegacy, StatusVulnerable, StatusUnknown, StatusInterim, StatusPQ, StatusInfo}

// Classify returns the status of an asset from its usage, algorithm and
// parameter, as the agent reports them.
func Classify(usage, algorithm, parameter string) string {
	switch usage {
	case "library":
		switch algorithm {
		case "firefox":
			return classifyBrowser(parameter, firefoxMLKEMVersion)
		case "chromium":
			return classifyBrowser(parameter, chromiumMLKEMVersion)
		}
		switch parameter {
		case "mlkem":
			return StatusPQ
		case "classical":
			return StatusVulnerable
		}
		return StatusUnknown
	case "policy":
		return classifyCryptoPolicy(parameter)
	case "protocol":
		if algorithm == "wifi-key-mgmt" {
			return classifyWifi(parameter)
		}
		return classifyMinVersion(parameter)
	case "symmetric":
		return classifySymmetric(algorithm, parameter)
	case "kdf":
		return StatusInfo
	case "trust_anchor":
		// The certificate authorities the node trusts choose their own
		// algorithms; the node cannot change them.
		return StatusInfo
	}
	switch algorithm {
	case "mlkem", "mldsa", "slhdsa", "lms", "xmss", "sntrup":
		return StatusPQ
	case "ecdh", "ecdsa":
		switch parameter {
		case "P-384", "P-521":
			return StatusInterim
		case "":
			return StatusUnknown
		}
		return StatusVulnerable
	case "x25519", "x448", "ed25519", "ed448":
		return StatusVulnerable
	case "rsa", "dh", "elgamal":
		return classifyBits(parameter)
	case "dsa":
		return StatusLegacy
	case "extension":
		return StatusInfo
	case "tls":
		// A VPN that runs over TLS: its key exchange is whatever the TLS
		// library is configured with, which is classified on its own.
		return StatusInfo
	}
	return StatusUnknown
}

// The first major versions that offer the X25519MLKEM768 hybrid key
// exchange by default.
const (
	firefoxMLKEMVersion  = 132
	chromiumMLKEMVersion = 131
)

// classifyBrowser classifies a browser by its major version.
func classifyBrowser(major string, mlkemSince int) string {
	v, err := strconv.Atoi(major)
	switch {
	case err != nil:
		return StatusUnknown
	case v >= mlkemSince:
		return StatusPQ
	}
	return StatusVulnerable
}

// classifyWifi classifies a Wi-Fi security mode. None of the modes has a
// post-quantum key exchange; the 192-bit enterprise mode is CNSA 1.0.
func classifyWifi(mode string) string {
	switch mode {
	case "open", "wep", "ieee8021x": // no encryption, WEP, dynamic WEP
		return StatusLegacy
	case "wpa-eap-suite-b-192":
		return StatusInterim
	case "wpa-psk", "sae", "owe", "wpa-eap", "wpa-eap-suite-b":
		return StatusVulnerable
	}
	return StatusUnknown
}

// classifySymmetric classifies a symmetric cipher and its key size in
// bits. CNSA 2.0 keeps AES-256; smaller keys fall short of it. "none" is
// data that is not encrypted at all.
func classifySymmetric(algorithm, parameter string) string {
	switch algorithm {
	case "none", "rc4", "des", "3des":
		return StatusLegacy
	case "aes", "serpent", "twofish", "chacha20":
		bits, err := strconv.Atoi(parameter)
		switch {
		case err != nil:
			return StatusUnknown
		case bits >= 256:
			return StatusPQ
		case bits >= 128:
			return StatusVulnerable
		}
		return StatusLegacy
	}
	return StatusUnknown
}

// classifyBits classifies a finite-field or RSA size such as "3072" or
// "2048-sha1".
func classifyBits(parameter string) string {
	size, hash, _ := strings.Cut(parameter, "-")
	if hash == "sha1" {
		return StatusLegacy
	}
	if size == "gex" {
		return StatusVulnerable // negotiated size, at least 2048 in OpenSSH
	}
	bits, err := strconv.Atoi(size)
	switch {
	case err != nil:
		return StatusUnknown
	case bits >= 3072:
		return StatusInterim
	case bits >= 2048:
		return StatusVulnerable
	default:
		return StatusLegacy
	}
}

// classifyCryptoPolicy classifies a crypto-policies profile such as
// "DEFAULT", "FUTURE" or "DEFAULT:PQ".
func classifyCryptoPolicy(name string) string {
	parts := strings.Split(strings.ToUpper(name), ":")
	for _, sub := range parts[1:] {
		// NO-PQ turns post-quantum algorithms off.
		if strings.Contains(sub, "PQ") && !strings.HasPrefix(sub, "NO-") {
			return StatusPQ
		}
	}
	switch parts[0] {
	case "FUTURE", "FIPS":
		return StatusInterim
	case "DEFAULT":
		return StatusVulnerable
	case "LEGACY":
		return StatusLegacy
	}
	if strings.Contains(parts[0], "PQ") {
		return StatusPQ
	}
	return StatusUnknown
}

// classifyMinVersion classifies an OpenSSL MinProtocol value. TLS 1.2 is
// the accepted minimum: whether connections are post-quantum is decided by
// the configured groups, which are classified on their own.
func classifyMinVersion(v string) string {
	switch strings.ToUpper(strings.ReplaceAll(v, ".", "")) {
	case "TLSV13", "DTLSV13", "TLSV12", "DTLSV12":
		return StatusInterim
	case "":
		return StatusUnknown
	}
	return StatusLegacy
}
