// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
)

func caPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func requireMLDSA(t *testing.T) {
	t.Helper()
	if !SupportsMLDSA() {
		t.Skip("this build has no ML-DSA")
	}
}

func TestWithMLDSATrust(t *testing.T) {
	requireMLDSA(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	classicalOnly := filepath.Join(dir, "classical.pem")
	both := filepath.Join(dir, "both.pem")
	if err = os.WriteFile(classicalOnly, caPEM(t, ecKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(both, append(caPEM(t, ecKey), caPEM(t, pqKey)...), 0o600); err != nil {
		t.Fatal(err)
	}

	base := &tls.Config{MinVersion: tls.VersionTLS13}
	if got := withMLDSATrust(base, classicalOnly); slices.Contains(got.NextProtos, tlsprofile.ALPNMLDSATrust) {
		t.Fatal("marker sent without an ML-DSA CA")
	}
	if got := withMLDSATrust(base, filepath.Join(dir, "missing.pem")); got != base {
		t.Fatal("config changed for a missing CA file")
	}
	got := withMLDSATrust(base, both)
	if !slices.Equal(got.NextProtos, []string{"h2", tlsprofile.ALPNMLDSATrust}) {
		t.Fatalf("NextProtos = %v", got.NextProtos)
	}
	if len(base.NextProtos) != 0 {
		t.Fatal("withMLDSATrust modified its argument")
	}
}

func TestNewAgentKey(t *testing.T) {
	requireMLDSA(t)
	dir := t.TempDir()
	writeKey := func(name string, key crypto.Signer) string {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pqKey, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	ecPath, pqPath := writeKey("ec.key", ecKey), writeKey("pq.key", pqKey)

	cases := []struct {
		alg, current, want string
	}{
		{KeyAlgorithmMLDSA87, ecPath, KeyAlgorithmMLDSA87},
		{KeyAlgorithmP384, pqPath, KeyAlgorithmP384},
		{"", ecPath, KeyAlgorithmP384},
		{"", pqPath, KeyAlgorithmMLDSA87},
		{"", filepath.Join(dir, "missing.key"), KeyAlgorithmP384},
	}
	for _, tc := range cases {
		key, alg, err := newAgentKey(tc.alg, tc.current)
		if err != nil {
			t.Fatalf("newAgentKey(%q, %s): %v", tc.alg, filepath.Base(tc.current), err)
		}
		_, isMLDSA := key.(*mldsa.PrivateKey)
		if alg != tc.want || isMLDSA != (tc.want == KeyAlgorithmMLDSA87) {
			t.Fatalf("newAgentKey(%q, %s) = %T %s, want %s", tc.alg, filepath.Base(tc.current), key, alg, tc.want)
		}
	}
	if _, _, err := newAgentKey("RSA-1024", ecPath); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
}
