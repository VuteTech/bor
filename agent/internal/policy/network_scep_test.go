// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/scep"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// scepAuthority answers SCEP messages like a certificate authority.
type scepAuthority struct {
	cert      *x509.Certificate
	key       *rsa.PrivateKey
	challenge string
	enrolled  int
}

func newScepAuthority(t *testing.T) *scepAuthority {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048) // a test key; size does not matter here
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Org SCEP CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &scepAuthority{cert: cert, key: key, challenge: "enrol-me"}
}

func (a *scepAuthority) relay(_ context.Context, _, _, operation string, message []byte) ([]byte, error) {
	switch operation {
	case "GetCACert":
		return a.cert.Raw, nil
	case "PKIOperation":
		msg, err := scep.ParsePKIMessage(message)
		if err != nil {
			return nil, err
		}
		if derr := msg.DecryptPKIEnvelope(a.cert, a.key); derr != nil {
			return nil, derr
		}
		if msg.ChallengePassword != a.challenge {
			rep, ferr := msg.Fail(a.cert, a.key, scep.BadRequest)
			if ferr != nil {
				return nil, ferr
			}
			return rep.Raw, nil
		}
		csr := msg.CSR
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(77), Subject: csr.Subject, DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(12 * time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, csr.PublicKey, a.key)
		if err != nil {
			return nil, err
		}
		crt, _ := x509.ParseCertificate(der)
		rep, err := msg.Success(a.cert, a.key, crt)
		if err != nil {
			return nil, err
		}
		a.enrolled++
		return rep.Raw, nil
	}
	return nil, errors.New("unknown operation")
}

func TestSyncNetworkScepCertificate(t *testing.T) {
	if testing.Short() {
		t.Skip("makes an RSA key of 3072 bits")
	}
	ca := newScepAuthority(t)
	sum := sha256.Sum256(ca.cert.Raw)
	def := &pb.NetworkDeviceCertificate{
		Name: "machine", Issuer: pb.NetworkCertificateIssuer_NETWORK_CERTIFICATE_ISSUER_SCEP,
		ScepUrl: "https://ca.example.org/scep", ScepChallenge: "enrol-me", ScepCaFingerprint: hex.EncodeToString(sum[:]),
	}
	entries := func() []NetworkEntry {
		return []NetworkEntry{{ID: "p1", Priority: 10, Policy: &pb.NetworkPolicy{DeviceCertificates: []*pb.NetworkDeviceCertificate{def}}}}
	}
	f := newFakeNM(t)
	deps := testNetworkDeps(t, f)
	deps.ScepRelay = ca.relay

	res := SyncNetwork(context.Background(), deps, entries())
	if got := res.Policies["p1"]; got.Status != okStatus {
		t.Fatalf("status = %v: %s %s", got.Status, got.Message, itemText(got.Items))
	}
	raw, err := os.ReadFile(filepath.Join(deps.Dir, "cert-machine.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "pc1.example.org" || cert.CheckSignatureFrom(ca.cert) != nil {
		t.Fatalf("certificate %q is not the one the authority issued", cert.Subject.CommonName)
	}
	if key, ok := cert.PublicKey.(*rsa.PublicKey); !ok || key.N.BitLen() < 3072 {
		t.Error("the key is not RSA of at least 3072 bits")
	}
	if !strings.Contains(string(rest), "BEGIN CERTIFICATE") {
		t.Error("the CA certificate is not in the file")
	}

	// A wrong enrolment password and a CA certificate the policy does
	// not name are both refused.
	for name, mutate := range map[string]func(){
		"wrong password":    func() { def.ScepChallenge = "guess" },
		"wrong fingerprint": func() { def.ScepChallenge, def.ScepCaFingerprint = "enrol-me", strings.Repeat("0", 64) },
	} {
		mutate()
		f2 := newFakeNM(t)
		deps2 := testNetworkDeps(t, f2)
		deps2.ScepRelay = ca.relay
		before := ca.enrolled
		res = SyncNetwork(context.Background(), deps2, entries())
		if got := res.Policies["p1"]; got.Status != errStatus || ca.enrolled != before {
			t.Errorf("%s: status = %v, enrolled %d -> %d", name, got.Status, before, ca.enrolled)
		}
	}
}
