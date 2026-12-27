// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/enrollment"
)

// countingTokens knows no token and counts how often it is asked for one.
type countingTokens struct{ asked int }

func (c *countingTokens) Create(context.Context, string, string, time.Time) error { return nil }
func (c *countingTokens) Consume(context.Context, string) (group string, expires time.Time, found bool, err error) {
	c.asked++
	return "", time.Time{}, false, errors.New("unknown token")
}

// TestEnrollKeepsTheTokenForAnotherKey: an agent that asks a server without
// post-quantum issuing for an ML-DSA certificate can try again with the
// same token.
func TestEnrollKeepsTheTokenForAnotherKey(t *testing.T) {
	certPath, keyPath, err := platformpki.EnsureCA(product.Brand, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, err := platformpki.LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Skipf("no ML-DSA in this build: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	req := &pb.EnrollRequest{EnrollmentToken: "token", NodeName: "pc",
		CsrPem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})}

	tokens := &countingTokens{}
	svc := services.NewEnrollmentService(caCert, caKey, tokens, nil, nil, nil)
	if _, err := NewEnrollmentServer(svc, "").Enroll(t.Context(), req); status.Code(err) != codes.FailedPrecondition || tokens.asked != 0 {
		t.Errorf("without a post-quantum CA: %v, the token was used %d times", err, tokens.asked)
	}
	// With one the token is what counts.
	svc.SetPostQuantumCA(caCert, caKey)
	if _, err := NewEnrollmentServer(svc, "").Enroll(t.Context(), req); status.Code(err) != codes.Unauthenticated || tokens.asked != 1 {
		t.Errorf("with a post-quantum CA: %v, the token was used %d times", err, tokens.asked)
	}
}
