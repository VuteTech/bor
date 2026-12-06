// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckCNSAPublicKey(t *testing.T) {
	ecKey := func(c elliptic.Curve) crypto.PublicKey {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k.Public()
	}
	rsaKey := func(bits int) crypto.PublicKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k.Public()
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		pub  crypto.PublicKey
		ok   bool
	}{
		{"P-384", ecKey(elliptic.P384()), true},
		{"P-521", ecKey(elliptic.P521()), true},
		{"RSA-3072", rsaKey(3072), true},
		{"P-256", ecKey(elliptic.P256()), false},
		{"Ed25519", edPub, false},
		{"RSA-2048", rsaKey(2048), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckCNSAPublicKey(tc.pub)
			if (err == nil) != tc.ok {
				t.Fatalf("CheckCNSAPublicKey() error = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// TestSignCSR_RSACASignsWithSHA384 checks that an RSA CA (for example an
// external subordinate CA) signs agent certificates with SHA-384 instead of
// Go's SHA-256 default.
func TestSignCSR_RSACASignsWithSHA384(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "RSA CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node"}}, agentKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, _, err := SignCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), caCert, caKey, "node")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.SignatureAlgorithm != x509.SHA384WithRSA {
		t.Fatalf("signature algorithm %v, want SHA384-RSA", cert.SignatureAlgorithm)
	}
}

// TestEnsureServerCert_P384AndUpgradesP256 checks that the generated
// server certificate uses P-384 and that a P-256 certificate left by an
// earlier release is regenerated.
func TestEnsureServerCert_P384AndUpgradesP256(t *testing.T) {
	caDir := t.TempDir()
	caCertPath, caKeyPath, err := EnsureCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, err := LoadCA(caCertPath, caKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certPath, keyPath, err := EnsureServerCert(dir, caCert, caKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !certHasP384Key(certPath) {
		t.Fatal("generated server certificate does not use P-384")
	}

	// Replace it with a P-256 certificate from the same CA and the same
	// SANs, as an earlier release would have left it.
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dnsNames, ips := ServerCertSANs(nil)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "Bor UI"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, oldKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if certHasP384Key(certPath) {
		t.Fatal("test setup: expected a P-256 certificate")
	}

	certPath2, _, err := EnsureServerCert(dir, caCert, caKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if certPath2 != filepath.Join(dir, "ui.crt") || !certHasP384Key(certPath2) {
		t.Fatal("P-256 server certificate was not regenerated with P-384")
	}
}
