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
)

func newPQCA(t *testing.T) (ca *PostQuantumCA, classicalCert string) {
	t.Helper()
	if err := MLDSAAvailable(); err != nil {
		t.Skip(err)
	}
	classicalDir := t.TempDir()
	var err error
	classicalCert, _, err = EnsureCA(classicalDir)
	if err != nil {
		t.Fatal(err)
	}
	var created bool
	ca, created, err = EnsurePostQuantumCA(PostQuantumCAStore(classicalCert), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("EnsurePostQuantumCA did not report creating the CA")
	}
	return ca, classicalCert
}

func TestEnsurePostQuantumCA(t *testing.T) {
	ca, classicalCert := newPQCA(t)
	if got := ca.Store.CertPath; got != filepath.Join(filepath.Dir(classicalCert), "pq", "ca.crt") {
		t.Fatalf("store %s", got)
	}
	if ca.Chain.Signing.SignatureAlgorithm != x509.MLDSA87 || KeyAlgorithm(ca.Key.Public()) != "ML-DSA-87" {
		t.Fatalf("CA is %v / %s", ca.Chain.Signing.SignatureAlgorithm, KeyAlgorithm(ca.Key.Public()))
	}

	// A second call loads the same CA.
	again, created, err := EnsurePostQuantumCA(ca.Store, 0)
	if err != nil || created {
		t.Fatalf("second EnsurePostQuantumCA: created=%v err=%v", created, err)
	}
	if !again.Chain.Signing.Equal(ca.Chain.Signing) {
		t.Fatal("second EnsurePostQuantumCA returned another CA")
	}

	// No post-quantum CA next to another classical CA.
	none, err := LoadPostQuantumCA(PostQuantumCAStore(filepath.Join(t.TempDir(), "ca.crt")))
	if err != nil || none != nil {
		t.Fatalf("LoadPostQuantumCA without CA = %v, %v", none, err)
	}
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

func TestEnsurePostQuantumServerCert(t *testing.T) {
	ca, _ := newPQCA(t)
	dir := t.TempDir()
	certPath, _, err := EnsurePostQuantumServerCert(dir, ca, []string{"bor.example"})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(certPath) != "ui-mldsa.crt" || !certHasMLDSA87Key(certPath) || !isSignedByCA(certPath, ca.Chain.Signing) {
		t.Fatalf("server certificate %s is not an ML-DSA-87 certificate of the post-quantum CA", certPath)
	}
	// The classical server certificate in the same directory is separate.
	if _, _, err = EnsureServerCert(dir, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !certHasMLDSA87Key(certPath) {
		t.Fatal("the classical server certificate replaced the ML-DSA one")
	}
}

func TestTrustState_PostQuantum(t *testing.T) {
	ca, classicalCert := newPQCA(t)
	chain, err := LoadCAChain(classicalCert)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrustState(chain, CAStore{CertPath: classicalCert, KeyPath: filepath.Join(filepath.Dir(classicalCert), "ca.key")}, false)
	if err != nil {
		t.Fatal(err)
	}
	before, beforeSHA := trust.AgentTrust()
	if trust.PostQuantumIssuer() != "" {
		t.Fatal("post-quantum issuer before SetPostQuantum")
	}

	if err = trust.SetPostQuantum(ca.Chain); err != nil {
		t.Fatal(err)
	}
	after, afterSHA := trust.AgentTrust()
	if afterSHA == beforeSHA || !bytes.Contains(after, EncodeCertPEM(ca.Chain.Signing)) || !bytes.Contains(after, before) {
		t.Fatal("trust bundle does not add the post-quantum CA")
	}
	if trust.PostQuantumIssuer() != CertFingerprint(ca.Chain.Signing) {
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
			_, signer, err = LoadCA(classicalCert, filepath.Join(filepath.Dir(classicalCert), "ca.key"))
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
