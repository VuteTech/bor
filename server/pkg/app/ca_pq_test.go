// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package app

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
)

// TestAgentServerCertificate checks the agent port's certificate choice
// with real handshakes: the ML-DSA certificate only for clients that send
// the trust marker, the classical one for everyone else.
func TestAgentServerCertificate(t *testing.T) {
	if err := platformpki.MLDSAAvailable(); err != nil {
		t.Skip(err)
	}
	caDir, tlsDir := t.TempDir(), t.TempDir()
	caCertPath, caKeyPath, err := platformpki.EnsureCA(product.Brand, caDir)
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, err := platformpki.LoadCA(caCertPath, caKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	pq, _, err := platformpki.EnsurePostQuantumCA(platformpki.PostQuantumCAStore(product.Brand, caCertPath), 0)
	if err != nil {
		t.Fatal(err)
	}
	classicalPath, classicalKey, err := platformpki.EnsureServerCert(product.Brand, tlsDir, caCert, caKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	pqPath, pqKey, err := platformpki.EnsurePostQuantumServerCert(tlsDir, pq, nil)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := platformpki.LoadTLSCert(classicalPath, classicalKey)
	if err != nil {
		t.Fatal(err)
	}
	pqCert, err := platformpki.LoadTLSCert(pqPath, pqKey)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	roots.AddCert(pq.Chain.Signing)

	cases := []struct {
		name      string
		pq        *tls.Certificate
		protos    []string
		wantMLDSA bool
	}{
		{"marker gets the ML-DSA certificate", &pqCert, []string{"h2", tlsprofile.ALPNMLDSATrust}, true},
		{"no marker gets the classical certificate", &pqCert, []string{"h2"}, false},
		{"without a post-quantum CA always classical", nil, []string{"h2", tlsprofile.ALPNMLDSATrust}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &tls.Config{
				GetCertificate:   agentServerCertificate(&classical, tc.pq),
				MinVersion:       tls.VersionTLS13,
				NextProtos:       []string{"h2"},
				CurvePreferences: tlsprofile.AgentServerCurves(false),
			}
			client := &tls.Config{
				RootCAs:          roots,
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				NextProtos:       tc.protos,
				CurvePreferences: tlsprofile.AgentCurves(),
			}
			state := handshake(t, server, client)
			gotMLDSA := state.PeerCertificates[0].PublicKeyAlgorithm == x509.MLDSA
			if gotMLDSA != tc.wantMLDSA {
				t.Fatalf("server certificate ML-DSA = %v, want %v", gotMLDSA, tc.wantMLDSA)
			}
			if state.NegotiatedProtocol != "h2" {
				t.Fatalf("negotiated protocol %q, want h2", state.NegotiatedProtocol)
			}
		})
	}
}

func handshake(t *testing.T, server, client *tls.Config) tls.ConnectionState {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_ = conn.(*tls.Conn).Handshake()
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tc := tls.Client(conn, client)
	if err = tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return tc.ConnectionState()
}
