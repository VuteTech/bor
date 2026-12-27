// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/product"
)

// fakeTokenStore is an in-memory EnrollmentTokenStore for tests. It mirrors
// the atomic delete-on-consume semantics of the database implementation.
type fakeTokenStore struct {
	tokens map[string]fakeTokenRow
}

type fakeTokenRow struct {
	nodeGroupID string
	expiresAt   time.Time
}

func newFakeTokenStore() *fakeTokenStore {
	return &fakeTokenStore{tokens: make(map[string]fakeTokenRow)}
}

func (f *fakeTokenStore) Create(_ context.Context, tokenHash, nodeGroupID string, expiresAt time.Time) error {
	f.tokens[tokenHash] = fakeTokenRow{nodeGroupID: nodeGroupID, expiresAt: expiresAt}
	return nil
}

func (f *fakeTokenStore) Consume(_ context.Context, tokenHash string) (nodeGroupID string, expiresAt time.Time, found bool, err error) {
	row, ok := f.tokens[tokenHash]
	if !ok {
		return "", time.Time{}, false, nil
	}
	delete(f.tokens, tokenHash)
	return row.nodeGroupID, row.expiresAt, true, nil
}

func newTestCA(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath, err := platformpki.EnsureCA(product.Brand, dir)
	if err != nil {
		t.Fatalf("EnsureCA() error = %v", err)
	}
	cert, key, err := platformpki.LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCA() error = %v", err)
	}
	return cert, key
}

func TestEnrollmentService_CreateToken(t *testing.T) {
	caCert, caKey := newTestCA(t)
	store := newFakeTokenStore()
	svc := NewEnrollmentService(caCert, caKey, store, nil, nil, nil)

	token, err := svc.CreateToken(context.Background(), "test-group-id")
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	if token.Token == "" {
		t.Error("CreateToken() returned empty token")
	}
	if token.NodeGroupID != "test-group-id" {
		t.Errorf("NodeGroupID = %q, want %q", token.NodeGroupID, "test-group-id")
	}
	if token.ExpiresAt.Before(time.Now()) {
		t.Error("Token already expired")
	}

	// Only the hash reaches the store, never the plaintext token.
	if _, ok := store.tokens[token.Token]; ok {
		t.Error("plaintext token was persisted to the store")
	}
	if _, ok := store.tokens[hashToken(token.Token)]; !ok {
		t.Error("token hash not found in the store")
	}
}

func TestEnrollmentService_CreateToken_EmptyGroupID(t *testing.T) {
	caCert, caKey := newTestCA(t)
	svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)

	_, err := svc.CreateToken(context.Background(), "")
	if err == nil {
		t.Error("CreateToken() should return error for empty group ID")
	}
}

func TestEnrollmentService_ConsumeToken(t *testing.T) {
	caCert, caKey := newTestCA(t)
	svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)

	token, _ := svc.CreateToken(context.Background(), "group-1")

	groupID, err := svc.ConsumeToken(context.Background(), token.Token)
	if err != nil {
		t.Fatalf("ConsumeToken() error = %v", err)
	}
	if groupID != "group-1" {
		t.Errorf("groupID = %q, want %q", groupID, "group-1")
	}

	// Second consume should fail (single-use)
	_, err = svc.ConsumeToken(context.Background(), token.Token)
	if err == nil {
		t.Error("ConsumeToken() should fail on second use")
	}
}

func TestEnrollmentService_ConsumeToken_Invalid(t *testing.T) {
	caCert, caKey := newTestCA(t)
	svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)

	_, err := svc.ConsumeToken(context.Background(), "nonexistent-token")
	if err == nil {
		t.Error("ConsumeToken() should return error for invalid token")
	}
}

func TestEnrollmentService_ConsumeToken_Expired(t *testing.T) {
	caCert, caKey := newTestCA(t)
	store := newFakeTokenStore()
	svc := NewEnrollmentService(caCert, caKey, store, nil, nil, nil)

	token, err := svc.CreateToken(context.Background(), "group-1")
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}

	// Backdate the stored expiry past the TTL.
	hash := hashToken(token.Token)
	row := store.tokens[hash]
	row.expiresAt = time.Now().Add(-time.Minute)
	store.tokens[hash] = row

	_, err = svc.ConsumeToken(context.Background(), token.Token)
	if err == nil {
		t.Fatal("ConsumeToken() should fail for expired token")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("error = %v, want mention of expiry", err)
	}
}

func TestEnrollmentService_SignCSR(t *testing.T) {
	caCert, caKey := newTestCA(t)
	svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate agent key: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test-agent"},
	}, agentKey)
	if err != nil {
		t.Fatalf("Failed to create CSR: %v", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	certPEM, _, _, err := svc.SignCSR(csrPEM, "test-agent")
	if err != nil {
		t.Fatalf("SignCSR() error = %v", err)
	}
	if len(certPEM) == 0 {
		t.Error("SignCSR() returned empty cert")
	}

	// Verify the signed cert
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("Failed to decode signed cert PEM")
		return // unreachable, but satisfies staticcheck SA5011
	}
	signedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse signed cert: %v", err)
	}
	if signedCert.Subject.CommonName != "test-agent" {
		t.Errorf("Subject CN = %q, want %q", signedCert.Subject.CommonName, "test-agent")
	}
}

func TestEnrollmentService_GetCACertPEM(t *testing.T) {
	caCert, caKey := newTestCA(t)
	svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)

	caPEM := svc.GetCACertPEM()
	if len(caPEM) == 0 {
		t.Error("GetCACertPEM() returned empty")
	}

	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Error("GetCACertPEM() returned invalid PEM")
	}
}

func TestEnrollmentService_SignCSR_StrictKeys(t *testing.T) {
	caCert, caKey := newTestCA(t)
	csrFor := func(curve elliptic.Curve) []byte {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, csrErr := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node"}}, key)
		if csrErr != nil {
			t.Fatal(csrErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	p256, p384 := csrFor(elliptic.P256()), csrFor(elliptic.P384())

	cases := []struct {
		name    string
		strict  bool
		csr     []byte
		wantErr bool
	}{
		{"P-256 accepted with a warning", false, p256, false},
		{"P-384 accepted", false, p384, false},
		{"P-256 refused when strict", true, p256, true},
		{"P-384 accepted when strict", true, p384, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)
			svc.SetStrictKeys(tc.strict)
			_, _, _, err := svc.SignCSR(tc.csr, "node")
			if (err != nil) != tc.wantErr {
				t.Fatalf("SignCSR() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrKeyNotApproved) {
				t.Fatalf("SignCSR() error = %v, want ErrKeyNotApproved", err)
			}
		})
	}
}

func TestEnrollmentService_SignCSR_PostQuantumIssuer(t *testing.T) {
	if err := platformpki.MLDSAAvailable(); err != nil {
		t.Skip(err)
	}
	caCert, caKey := newTestCA(t)
	classicalPath, _, err := platformpki.EnsureCA(product.Brand, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pq, _, err := platformpki.EnsurePostQuantumCA(platformpki.PostQuantumCAStore(product.Brand, classicalPath), 0)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr := func(key crypto.Signer) []byte {
		der, csrErr := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node"}}, key)
		if csrErr != nil {
			t.Fatal(csrErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	issuerOf := func(certPEM []byte) *x509.Certificate {
		block, _ := pem.Decode(certPEM)
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		for _, ca := range []*x509.Certificate{caCert, pq.Chain.Signing} {
			if cert.CheckSignatureFrom(ca) == nil {
				return ca
			}
		}
		t.Fatal("certificate signed by neither CA")
		return nil
	}

	svc := NewEnrollmentService(caCert, caKey, newFakeTokenStore(), nil, nil, nil)
	if _, _, _, err = svc.SignCSR(csr(mldsaKey), "node"); !errors.Is(err, ErrNoPostQuantumCA) {
		t.Fatalf("ML-DSA request without post-quantum CA: %v, want ErrNoPostQuantumCA", err)
	}

	svc.SetPostQuantumCA(pq.Chain.Signing, pq.Key)
	svc.SetStrictKeys(true) // ML-DSA-87 is CNSA 2.0
	certPEM, _, _, err := svc.SignCSR(csr(mldsaKey), "node")
	if err != nil {
		t.Fatal(err)
	}
	if issuerOf(certPEM) != pq.Chain.Signing {
		t.Fatal("ML-DSA request not signed by the post-quantum CA")
	}
	certPEM, _, _, err = svc.SignCSR(csr(ecKey), "node")
	if err != nil {
		t.Fatal(err)
	}
	if issuerOf(certPEM) != caCert {
		t.Fatal("P-384 request not signed by the classical CA")
	}
}
