// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

func TestPeerConnectionCrypto(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	withState := func(state tls.ConnectionState) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: state}})
	}

	if got := peerConnectionCrypto(context.Background()); got != nil {
		t.Fatalf("no peer: %+v", got)
	}
	if got := peerConnectionCrypto(withState(tls.ConnectionState{Version: tls.VersionTLS13})); got != nil {
		t.Fatalf("no client certificate: %+v", got)
	}
	got := peerConnectionCrypto(withState(tls.ConnectionState{
		Version: tls.VersionTLS13, CurveID: tls.SecP384r1MLKEM1024,
		PeerCertificates: []*x509.Certificate{cert},
	}))
	if got == nil || got.TLSVersion != "TLS 1.3" || got.Group != "SecP384r1MLKEM1024" || got.CertKeyAlgorithm != "ECDSA P-384" {
		t.Fatalf("got %+v", got)
	}
	got = peerConnectionCrypto(withState(tls.ConnectionState{
		Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert},
	}))
	if got == nil || got.Group != "" {
		t.Fatalf("no negotiated group: %+v", got)
	}
}
