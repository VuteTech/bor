// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"path/filepath"
	"testing"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/product"
)

func newPQCA(t *testing.T) (ca *platformpki.PostQuantumCA, classicalCert string) {
	t.Helper()
	if err := platformpki.MLDSAAvailable(); err != nil {
		t.Skip(err)
	}
	classicalDir := t.TempDir()
	var err error
	classicalCert, _, err = platformpki.EnsureCA(product.Brand, classicalDir)
	if err != nil {
		t.Fatal(err)
	}
	var created bool
	ca, created, err = platformpki.EnsurePostQuantumCA(platformpki.PostQuantumCAStore(product.Brand, classicalCert), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("platformpki.EnsurePostQuantumCA did not report creating the CA")
	}
	return ca, classicalCert
}

func TestSignCSR_MLDSAKeyByPostQuantumCA(t *testing.T) {
	ca, _ := newPQCA(t)
	for _, tc := range []struct {
		name   string
		params mldsa.Parameters
		ok     bool
	}{
		{"ML-DSA-87", mldsa.MLDSA87(), true},
		{"ML-DSA-65", mldsa.MLDSA65(), true},
		{"ML-DSA-44", mldsa.MLDSA44(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
			if err != nil {
				t.Fatal(err)
			}
			certPEM, _, _, err := SignCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), ca.Chain.Signing, ca.Key, "node")
			if (err == nil) != tc.ok {
				t.Fatalf("SignCSR error = %v, want ok=%v", err, tc.ok)
			}
			if !tc.ok {
				return
			}
			block, _ := pem.Decode(certPEM)
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			pool.AddCert(ca.Chain.Signing)
			if _, err = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
				t.Fatalf("agent certificate does not verify: %v", err)
			}
			if cert.SignatureAlgorithm != x509.MLDSA87 {
				t.Fatalf("signature algorithm %v", cert.SignatureAlgorithm)
			}
		})
	}
}

func TestTrustState_PostQuantum(t *testing.T) {
	ca, classicalCert := newPQCA(t)
	chain, err := platformpki.LoadCAChain(classicalCert)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrustState(chain, platformpki.CAStore{Product: product.Brand, CertPath: classicalCert, KeyPath: filepath.Join(filepath.Dir(classicalCert), "ca.key")}, false)
	if err != nil {
		t.Fatal(err)
	}
	before, beforeSHA := trust.AgentTrust()
	if trust.PostQuantumIssuer() != "" {
		t.Fatal("post-quantum issuer before SetPostQuantum")
	}

	if err = trust.SetPostQuantum(ca); err != nil {
		t.Fatal(err)
	}
	after, afterSHA := trust.AgentTrust()
	if afterSHA == beforeSHA || !bytes.Contains(after, platformpki.EncodeCertPEM(ca.Chain.Signing)) || !bytes.Contains(after, before) {
		t.Fatal("trust bundle does not add the post-quantum CA")
	}
	if trust.PostQuantumIssuer() != platformpki.CertFingerprint(ca.Chain.Signing) {
		t.Fatal("PostQuantumIssuer does not name the post-quantum CA")
	}

	// Client certificates of both CAs are accepted.
	for _, issuer := range []struct {
		cert *x509.Certificate
		name string
	}{{chain.Signing, "classical"}, {ca.Chain.Signing, "post-quantum"}} {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		signer := ca.Key
		if issuer.cert == chain.Signing {
			_, signer, err = platformpki.LoadCA(classicalCert, filepath.Join(filepath.Dir(classicalCert), "ca.key"))
			if err != nil {
				t.Fatal(err)
			}
		}
		certPEM, _, _, err := SignCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), issuer.cert, signer, "node")
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(certPEM)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cert.Verify(x509.VerifyOptions{Roots: trust.ClientCAs(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("%s client certificate rejected: %v", issuer.name, err)
		}
	}
}
