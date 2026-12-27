// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/product"
)

func TestSignCSR(t *testing.T) {
	dir := t.TempDir()

	caCertPath, caKeyPath, err := platformpki.EnsureCA(product.Brand, dir)
	if err != nil {
		t.Fatalf("platformpki.EnsureCA(product.Brand, ) error = %v", err)
	}

	caCert, caKey, err := platformpki.LoadCA(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("platformpki.LoadCA() error = %v", err)
	}

	// Generate a CSR (ECDSA P-256)
	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate agent key: %v", err)
	}
	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "test-agent",
			Organization: []string{"Bor Agent"},
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, agentKey)
	if err != nil {
		t.Fatalf("Failed to create CSR: %v", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	// Sign the CSR
	certPEM, _, _, err := SignCSR(csrPEM, caCert, caKey, "test-agent")
	if err != nil {
		t.Fatalf("SignCSR() error = %v", err)
	}

	// Parse and verify the signed certificate
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("Failed to decode signed cert PEM")
	}
	signedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse signed cert: %v", err)
	}

	if signedCert.Subject.CommonName != "test-agent" {
		t.Errorf("Subject CN = %q, want %q", signedCert.Subject.CommonName, "test-agent")
	}

	hasClientAuth := false
	for _, usage := range signedCert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		t.Error("Signed cert missing ClientAuth extended key usage")
	}

	// Verify against CA
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	_, err = signedCert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Errorf("Signed cert failed CA verification: %v", err)
	}
}

func TestSignCSR_InvalidPEM(t *testing.T) {
	dir := t.TempDir()
	caCertPath, caKeyPath, _ := platformpki.EnsureCA(product.Brand, dir)
	caCert, caKey, _ := platformpki.LoadCA(caCertPath, caKeyPath)

	_, _, _, err := SignCSR([]byte("not a PEM"), caCert, caKey, "test-agent")
	if err == nil {
		t.Error("SignCSR() should return error for invalid PEM")
	}
}

func TestSignNetworkCSR(t *testing.T) {
	ca := newTestCA(t, "Bor CA", nil)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The request asks for names of its own; they are not honoured.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "someone-else"}, DNSNames: []string{"dc1.example.org"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})

	certPEM, cert, err := SignNetworkCSR(csrPEM, ca.cert, ca.key, "pc1.example.org", []string{"pc1.vpn.example.org"}, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "pc1.example.org" || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "pc1.vpn.example.org" {
		t.Errorf("names = %q %v", cert.Subject.CommonName, cert.DNSNames)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.IsCA {
		t.Errorf("usage = %v, CA %v", cert.ExtKeyUsage, cert.IsCA)
	}
	if d := time.Until(cert.NotAfter); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Errorf("lifetime = %v", d)
	}
	if err := cert.CheckSignatureFrom(ca.cert); err != nil {
		t.Errorf("not signed by the CA: %v", err)
	}
	if block, _ := pem.Decode(certPEM); block == nil || block.Type != "CERTIFICATE" {
		t.Error("no PEM certificate")
	}
	if _, _, err := SignNetworkCSR(csrPEM, ca.cert, ca.key, "", nil, time.Hour); err == nil {
		t.Error("a certificate without a name was issued")
	}
	if _, _, err := SignNetworkCSR([]byte("junk"), ca.cert, ca.key, "pc1", nil, time.Hour); err == nil {
		t.Error("junk was signed")
	}
}
