// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	enrollpb "github.com/VuteTech/Bor/server/pkg/grpc/enrollment"
)

// enrollServer records the key type of each request and answers with refusal
// when an ML-DSA key is not welcome.
type enrollServer struct {
	enrollpb.UnimplementedEnrollmentServiceServer
	refuse codes.Code
	asked  []string
}

func (s *enrollServer) Enroll(_ context.Context, req *enrollpb.EnrollRequest) (*enrollpb.EnrollResponse, error) {
	block, _ := pem.Decode(req.GetCsrPem())
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	s.asked = append(s.asked, csr.PublicKeyAlgorithm.String())
	if csr.PublicKeyAlgorithm == x509.MLDSA && s.refuse != codes.OK {
		return nil, status.Error(s.refuse, "no")
	}
	return &enrollpb.EnrollResponse{SignedCertPem: []byte("cert"), CaCertPem: []byte("ca")}, nil
}

func selfSigned(t *testing.T, key, public any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestEnrollWithRootsChoosesTheKey(t *testing.T) {
	if !SupportsMLDSA() {
		t.Skip("no ML-DSA in this build")
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classical := selfSigned(t, key, key.Public())
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	both := append(slices.Clone(classical), selfSigned(t, pq, pq.Public())...)
	block, _ := pem.Decode(classical)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(classical)

	for name, c := range map[string]struct {
		bundle []byte
		refuse codes.Code
		asked  []string
		mldsa  bool
		fails  bool
	}{
		"post-quantum CA":            {both, codes.OK, []string{"ML-DSA"}, true, false},
		"trusted but not issuing":    {both, codes.FailedPrecondition, []string{"ML-DSA", "ECDSA"}, false, false},
		"the token does not count":   {both, codes.Unauthenticated, []string{"ML-DSA"}, false, true},
		"only a classical authority": {classical, codes.OK, []string{"ECDSA"}, false, false},
	} {
		srv := &enrollServer{refuse: c.refuse}
		g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: key}}})))
		enrollpb.RegisterEnrollmentServiceServer(g, srv)
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = g.Serve(l) }()
		paths := DefaultPaths(t.TempDir())
		err = EnrollWithRoots(l.Addr().String(), "token", "pc", c.bundle, roots, paths)
		g.Stop()
		if (err != nil) != c.fails {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(srv.asked, c.asked) {
			t.Errorf("%s: asked for %v, want %v", name, srv.asked, c.asked)
		}
		if got := isMLDSAKeyFile(paths.KeyFile); got != c.mldsa {
			t.Errorf("%s: the saved key is ML-DSA: %v", name, got)
		}
	}
}
