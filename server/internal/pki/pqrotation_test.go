// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// newMLDSARoot is an ML-DSA-87 authority above the Bor CAs.
func newMLDSARoot(t *testing.T) *testCA {
	t.Helper()
	key, err := newMLDSA87Key()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PQ Root"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// signSubCA certifies the CA request csrPEM with root.
func signSubCA(t *testing.T, csrPEM []byte, root *testCA) []byte {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err = csr.CheckSignature(); err != nil {
		t.Fatalf("the signature of the request is wrong: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: csr.Subject,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, csr.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, EncodeCertPEM(root.cert)...)
}

func pqLeaf(t *testing.T, ca *PostQuantumCA) *x509.Certificate {
	t.Helper()
	key, err := newMLDSA87Key()
	if err != nil {
		t.Fatal(err)
	}
	return pqLeafFor(t, ca, key)
}

func pqLeafFor(t *testing.T, ca *PostQuantumCA, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "node-1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Chain.Signing, key.Public(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// The post-quantum CA is replaced by one under an ML-DSA root, while
// agents keep certificates of the old one and the classical CA does not
// change.
func TestCARotation_PostQuantumUnderRoot(t *testing.T) {
	pq, classicalCert := newPQCA(t)
	classical, err := LoadCAChain(classicalCert)
	if err != nil {
		t.Fatal(err)
	}
	classicalStore := CAStore{CertPath: classicalCert, KeyPath: strings.TrimSuffix(classicalCert, ".crt") + ".key"}
	start := func(ca *PostQuantumCA) *TrustState {
		t.Helper()
		trust, trustErr := NewTrustState(classical, classicalStore, false)
		if trustErr != nil {
			t.Fatal(trustErr)
		}
		if trustErr = trust.SetPostQuantum(ca); trustErr != nil {
			t.Fatal(trustErr)
		}
		return trust
	}
	trust := start(pq)
	rot, ok := trust.PostQuantumRotation()
	if !ok || !rot.Supported() {
		t.Fatal("the post-quantum CA cannot be rotated")
	}
	oldAgent := pqLeaf(t, pq)

	root := newMLDSARoot(t)
	csrPEM, err := rot.StageRequest("Site CA")
	if err != nil {
		t.Fatalf("StageRequest() error = %v", err)
	}
	if rotClassical := trust.Rotation(); rotClassical.StagedRequestPending() {
		t.Error("the request of the post-quantum CA shows up in the rotation of the classical one")
	}
	if _, err = rot.StageInstall(signSubCA(t, csrPEM, newTestCA(t, "Classical Root", nil, nil))); err == nil ||
		!strings.Contains(err.Error(), "ML-DSA") {
		t.Errorf("StageInstall() with a classical authority: error = %v", err)
	}
	staged, err := rot.StageInstall(signSubCA(t, csrPEM, root))
	if err != nil {
		t.Fatalf("StageInstall() error = %v", err)
	}
	if err = trust.Reload(); err != nil {
		t.Fatal(err)
	}
	bundle, shaStaged := trust.AgentTrust()
	if pemCount(bundle) != 3 {
		t.Errorf("agents are handed %d certificates, want the classical, the old and the new post-quantum CA", pemCount(bundle))
	}

	if _, err = rot.Activate(); err != nil {
		t.Fatalf("Activate() error = %v", err)
	}
	if err = trust.Reload(); err != nil {
		t.Fatal(err)
	}
	if trust.PostQuantumIssuer() != CertFingerprint(pq.Chain.Signing) {
		t.Error("the running server switched before its restart")
	}

	// Restart.
	next, err := LoadPostQuantumCA(pq.Store)
	if err != nil || !next.Chain.Signing.Equal(staged.Signing) {
		t.Fatalf("the CA after the restart is not the staged one (%v)", err)
	}
	trust = start(next)
	if _, sha := trust.AgentTrust(); sha != shaStaged {
		t.Error("the restart changed what agents must trust")
	}
	for name, cert := range map[string]*x509.Certificate{"old": pq.Chain.Signing, "new": next.Chain.Signing} {
		if !trust.IsPostQuantumIssuer(CertFingerprint(cert)) {
			t.Errorf("the %s CA is not known as a post-quantum CA", name)
		}
	}
	if trust.IsPostQuantumIssuer(trust.ActiveIssuer()) {
		t.Error("the classical CA passes as a post-quantum CA")
	}
	newAgent := pqLeaf(t, next)
	if !accepts(trust.ClientCAs(), oldAgent) || !accepts(trust.ClientCAs(), newAgent) {
		t.Error("certificates of the old and the new post-quantum CA must both be accepted")
	}
	// Another CA under the same root is not this server's.
	siblingKey, err := newMLDSA87Key()
	if err != nil {
		t.Fatal(err)
	}
	sibling := siblingCA(t, root, siblingKey)
	if accepts(trust.ClientCAs(), pqLeaf(t, sibling)) {
		t.Error("an agent of another CA under the same root is accepted")
	}

	rot, _ = trust.PostQuantumRotation()
	if n, retireErr := rot.RetirePrevious(); retireErr != nil || n != 1 {
		t.Fatalf("RetirePrevious() = %d, %v", n, retireErr)
	}
	if err = trust.Reload(); err != nil {
		t.Fatal(err)
	}
	if accepts(trust.ClientCAs(), oldAgent) || !accepts(trust.ClientCAs(), newAgent) {
		t.Error("after retiring only certificates of the new CA must be accepted")
	}
}

func siblingCA(t *testing.T, root *testCA, key crypto.Signer) *PostQuantumCA {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "Other site"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, key.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &PostQuantumCA{Chain: &CAChain{Signing: cert, Issuers: []*x509.Certificate{root.cert}}, Key: key}
}

func TestCARotation_PostQuantumSelfSigned(t *testing.T) {
	pq, _ := newPQCA(t)
	chain, err := pq.rotation().StageSelfSigned(0)
	if err != nil {
		t.Fatalf("StageSelfSigned() error = %v", err)
	}
	if chain.Signing.SignatureAlgorithm != x509.MLDSA87 || !strings.HasPrefix(chain.Signing.Subject.CommonName, PostQuantumCAName) {
		t.Errorf("staged CA %s is signed with %s", chain.Signing.Subject, chain.Signing.SignatureAlgorithm)
	}
}
