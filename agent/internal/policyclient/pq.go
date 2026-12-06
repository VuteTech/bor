// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"slices"
	"sync"

	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
)

// Key algorithms the server names in HeartbeatResponse.renew_key_algorithm.
const (
	KeyAlgorithmMLDSA87 = "ML-DSA-87"
	KeyAlgorithmP384    = "ECDSA-P384"
)

// SupportsMLDSA reports whether this build can verify ML-DSA certificate
// chains and hold an ML-DSA key. It is false when the Go FIPS module the
// agent was built with does not implement ML-DSA (v1.0.0).
var SupportsMLDSA = sync.OnceValue(func() bool {
	_, err := mldsa.GenerateKey(mldsa.MLDSA44())
	return err == nil
})

// trustsMLDSACA reports whether the PEM bundle holds an ML-DSA CA
// certificate.
func trustsMLDSACA(bundlePEM []byte) bool {
	for rest := bundlePEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil && cert.IsCA && cert.PublicKeyAlgorithm == x509.MLDSA {
			return true
		}
	}
}

// withMLDSATrust returns cfg with the ALPN marker that asks the server for
// its ML-DSA certificate, when this build supports ML-DSA and the CA
// certificates at caCertPath include an ML-DSA CA. Otherwise cfg is
// returned unchanged.
func withMLDSATrust(cfg *tls.Config, caCertPath string) *tls.Config {
	if !SupportsMLDSA() {
		return cfg
	}
	bundle, err := os.ReadFile(caCertPath) //nolint:gosec // G304: path comes from trusted config
	if err != nil || !trustsMLDSACA(bundle) {
		return cfg
	}
	if slices.Contains(cfg.NextProtos, tlsprofile.ALPNMLDSATrust) {
		return cfg
	}
	cfg = cfg.Clone()
	// "h2" first: it is the protocol gRPC negotiates; the marker is only
	// read by the server's certificate selection.
	cfg.NextProtos = append([]string{"h2"}, tlsprofile.ALPNMLDSATrust)
	return cfg
}

// newAgentKey generates the agent key for a certificate request: alg is
// one of the KeyAlgorithm constants, or "" for the type of the key in
// currentKeyPath (P-384 when it cannot be read).
func newAgentKey(alg, currentKeyPath string) (crypto.Signer, string, error) {
	if alg == "" {
		alg = KeyAlgorithmP384
		if isMLDSAKeyFile(currentKeyPath) {
			alg = KeyAlgorithmMLDSA87
		}
	}
	switch alg {
	case KeyAlgorithmMLDSA87:
		if !SupportsMLDSA() {
			return nil, "", fmt.Errorf("the server asked for an %s key, but this build has no ML-DSA", alg)
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, "", fmt.Errorf("failed to generate ML-DSA-87 key: %w", err)
		}
		return key, alg, nil
	case KeyAlgorithmP384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, "", fmt.Errorf("failed to generate ECDSA P-384 key: %w", err)
		}
		return key, alg, nil
	default:
		return nil, "", fmt.Errorf("unknown key algorithm %q requested", alg)
	}
}

// isMLDSAKeyFile reports whether the PEM file at path holds an ML-DSA
// private key.
func isMLDSAKeyFile(path string) bool {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path comes from trusted config
	if err != nil {
		return false
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return false
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return false
	}
	_, ok := key.(*mldsa.PrivateKey)
	return ok
}
