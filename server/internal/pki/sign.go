// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package pki signs the certificates of agents and holds what agents are told
// to trust. The certificate authority itself is in the pki package of the
// platform module.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
)

// SignCSR signs a PEM-encoded CSR with the given CA and returns the signed
// certificate PEM, the certificate serial number as a hex string, and the
// NotAfter time. The issued certificate is valid for 90 days with
// client-auth extended key usage.
//
// subjectCN, when non-empty, overrides the Common Name of the issued
// certificate. The CN is the authoritative node identity used for mTLS
// authorization, so callers MUST pass the server-assigned node name rather than
// trusting the CN embedded in the (attacker-controlled) CSR. When subjectCN is
// empty the CSR's own subject is used (used only by tests / non-agent callers).
func SignCSR(csrPEM []byte, caCert *x509.Certificate, caKey crypto.Signer, subjectCN string) (certPEM []byte, serial string, notAfter time.Time, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", time.Time{}, fmt.Errorf("failed to decode CSR PEM")
	}

	csr, parseErr := x509.ParseCertificateRequest(block.Bytes)
	if parseErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to parse CSR: %w", parseErr)
	}
	if sigErr := csr.CheckSignature(); sigErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("CSR signature verification failed: %w", sigErr)
	}
	// Reject keys weaker than the compliance baseline (FIPS 140-3, BSI
	// TR-02102, SOG-IS): RSA must be >= 3072 bits, ECDSA must use a NIST
	// curve P-256 or stronger; Ed25519 is also accepted.
	if keyErr := platformpki.CheckPublicKey(csr.PublicKey); keyErr != nil {
		return nil, "", time.Time{}, keyErr
	}

	serialNumber, randErr := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if randErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to generate serial number: %w", randErr)
	}

	// Use the server-assigned CN as the authoritative identity. Any other
	// subject fields from the CSR are intentionally discarded so an enrolling
	// agent cannot request an identity (CN) it was not assigned.
	subject := csr.Subject
	if subjectCN != "" {
		subject = pkix.Name{CommonName: subjectCN}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      subject,
		NotBefore:    time.Now().Add(-1 * time.Minute),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		// KeyUsageDigitalSignature only: KeyUsageKeyEncipherment is RSA-specific
		// and must not appear in ECDSA client certs (RFC 5480, ETSI EN 319 412).
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    platformpki.SignatureAlgorithmFor(caKey),
	}

	certDER, certErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if certErr != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to sign CSR: %w", certErr)
	}

	parsedCert, parseErr2 := x509.ParseCertificate(certDER)
	if parseErr2 != nil {
		return nil, "", time.Time{}, fmt.Errorf("failed to parse signed cert: %w", parseErr2)
	}
	serialHex := parsedCert.SerialNumber.Text(16)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), serialHex, tmpl.NotAfter, nil
}

// minRSABits is the smallest RSA key approved under CNSA 1.0.
const minRSABits = 3072

// CheckCNSAPublicKey reports whether pub is approved for signatures under
// CNSA 1.0 (ECDSA P-384 or P-521, RSA with at least 3072 bits) or CNSA 2.0
// (ML-DSA-87). P-256, Ed25519 and ML-DSA-65, which platformpki.CheckPublicKey
// still accepts, are rejected.
func CheckCNSAPublicKey(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return fmt.Errorf("RSA key too small: %d bits (minimum %d)", key.N.BitLen(), minRSABits)
		}
		return nil
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P384() || key.Curve == elliptic.P521() {
			return nil
		}
		return fmt.Errorf("ECDSA curve %s is not approved: use P-384 or P-521", key.Curve.Params().Name)
	case ed25519.PublicKey:
		return errors.New("ed25519 keys are not approved: use ECDSA P-384 or P-521")
	case *mldsa.PublicKey:
		if key.Parameters() == mldsa.MLDSA87() {
			return nil
		}
		return errors.New("only ML-DSA-87 is approved under CNSA 2.0")
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

// CSRPublicKey decodes a PEM certificate signing request and returns its
// public key. The CSR signature is not checked; SignCSR does that.
func CSRPublicKey(csrPEM []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %w", err)
	}
	return csr.PublicKey, nil
}

// SignNetworkCSR signs the request of a node for a device certificate
// used to sign in to a network (802.1X, VPN). The names come from the
// caller, never from the request: commonName and dnsNames are what the
// policy allows for this node. The certificate carries the client-auth
// extended key usage only.
func SignNetworkCSR(csrPEM []byte, caCert *x509.Certificate, caKey crypto.Signer, commonName string, dnsNames []string, validity time.Duration) (certPEM []byte, cert *x509.Certificate, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, nil, fmt.Errorf("failed to decode CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CSR: %w", err)
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR signature verification failed: %w", err)
	}
	if kerr := platformpki.CheckPublicKey(csr.PublicKey); kerr != nil {
		return nil, nil, kerr
	}
	if commonName == "" || validity <= 0 {
		return nil, nil, fmt.Errorf("a network certificate needs a name and a lifetime")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    platformpki.SignatureAlgorithmFor(caKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to sign CSR: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse signed cert: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, nil
}
