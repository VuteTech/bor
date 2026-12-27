// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

// A module re-certifies the running CA: status, signing request, install,
// and the "restart required" state that follows.
func TestPKIHost_CAManager(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, err := platformpki.EnsureCA(product.Brand, dir)
	if err != nil {
		t.Fatalf("EnsureCA() error = %v", err)
	}
	caCert, caKey, err := platformpki.LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCA() error = %v", err)
	}
	deps := &Deps{
		CACert:       caCert,
		CAKey:        caKey,
		CAManager:    &platformpki.CAManager{Store: platformpki.CAStore{Product: product.Brand, CertPath: certPath, KeyPath: keyPath}, Key: caKey},
		CAAgentTrust: "signing",
		CAKeyStorage: "file",
	}
	var hostPKI ext.PKI = &pkiHost{deps: deps, module: "test"}
	ca, ok := hostPKI.(ext.CAManager)
	if !ok {
		t.Fatal("the host PKI does not implement ext.CAManager")
	}

	st, err := ca.CAStatus()
	if err != nil {
		t.Fatalf("CAStatus() error = %v", err)
	}
	if !st.SelfSigned || st.RestartRequired || st.RequestPending || st.KeyAlgorithm != "ECDSA P-384" ||
		st.KeyStorage != "file" || st.AgentTrust != "signing" {
		t.Errorf("CAStatus() = %+v", st)
	}

	csrPEM, err := ca.CreateCARequest(context.Background(), "")
	if err != nil {
		t.Fatalf("CreateCARequest() error = %v", err)
	}
	if st, _ = ca.CAStatus(); !st.RequestPending {
		t.Error("RequestPending = false after creating a request")
	}

	// An external root issues the certificate for the request.
	rootDir := t.TempDir()
	rootCertPath, rootKeyPath, err := platformpki.EnsureCA(product.Brand, rootDir)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, rootKey, err := platformpki.LoadCA(rootCertPath, rootKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		RawSubject:            csr.RawSubject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}, rootCert, csr.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	// The self-generated root in this test has path length 0, so it cannot
	// have a subordinate CA: the install must refuse the chain.
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), platformpki.EncodeCertPEM(rootCert)...)
	if _, err = ca.InstallCACertificate(context.Background(), bundle); err == nil {
		t.Fatal("InstallCACertificate() accepted a chain whose root forbids a subordinate CA")
	}
	if st, _ = ca.CAStatus(); st.RestartRequired {
		t.Error("a rejected certificate changed the CA on disk")
	}

	// Without the root in the bundle the path length cannot be checked and
	// the certificate is installed as a single subordinate certificate.
	res, err := ca.InstallCACertificate(context.Background(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		t.Fatalf("InstallCACertificate() error = %v", err)
	}
	if !res.Replaced || !res.SameIdentity || res.Issuer != rootCert.Subject.String() {
		t.Errorf("InstallCACertificate() = %+v", res)
	}
	st, err = ca.CAStatus()
	if err != nil {
		t.Fatalf("CAStatus() error = %v", err)
	}
	if !st.RestartRequired || st.RequestPending || st.InstalledIssuer != rootCert.Subject.String() || !st.SelfSigned {
		t.Errorf("CAStatus() after install = %+v", st)
	}

	// A server without CA management reports that instead of panicking.
	bare := &pkiHost{deps: &Deps{}, module: "test"}
	if _, err = bare.CAStatus(); err == nil {
		t.Error("CAStatus() without a CA manager succeeded")
	}
	if _, err = bare.CreateCARequest(context.Background(), ""); err == nil {
		t.Error("CreateCARequest() without a CA manager succeeded")
	}
	if _, err = bare.InstallCACertificate(context.Background(), nil); err == nil {
		t.Error("InstallCACertificate() without a CA manager succeeded")
	}
}

// caTestHost is a host PKI over a new CA in a temporary directory.
func caTestHost(t *testing.T, serverName string) (*pkiHost, *Deps) {
	t.Helper()
	certPath, keyPath, err := platformpki.EnsureCA(product.Brand, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey, err := platformpki.LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	deps := &Deps{
		CACert: caCert, CAKey: caKey,
		CAManager:   &platformpki.CAManager{Store: platformpki.CAStore{Product: product.Brand, CertPath: certPath, KeyPath: keyPath}, Key: caKey},
		ServerNames: func() ([]string, []net.IP) { return []string{serverName}, nil },
	}
	return &pkiHost{deps: deps, module: "test"}, deps
}

// A CA certificate whose name constraints leave the names of the server out
// would stop the server at its next start: it is refused at the install.
func TestPKIHost_InstallChecksTheNamesOfTheServer(t *testing.T) {
	host, deps := caTestHost(t, "bor.corp.example")
	rootCertPath, rootKeyPath, err := platformpki.EnsureCA(product.Brand, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootCert, rootKey, err := platformpki.LoadCA(rootCertPath, rootKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(permitted string) []byte {
		der, issueErr := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(7), Subject: deps.CACert.Subject,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
			PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{permitted},
		}, rootCert, deps.CAKey.Public(), rootKey)
		if issueErr != nil {
			t.Fatal(issueErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	if _, err = host.InstallCACertificate(context.Background(), issue("other.example")); err == nil {
		t.Fatal("a CA certificate that cannot issue the certificate of the server was installed")
	}
	if st, _ := host.CAStatus(); st.RestartRequired {
		t.Error("the refused certificate changed the CA on disk")
	}
	if _, err = host.InstallCACertificate(context.Background(), issue("corp.example")); err != nil {
		t.Errorf("a CA certificate that permits the names of the server: %v", err)
	}
}

// After a new CA is activated the files hold another key than the server
// runs with, until it restarts. A request or a certificate for the old key
// must not be written next to the new key.
func TestPKIHost_NoRequestOrInstallOverAReplacedKey(t *testing.T) {
	host, deps := caTestHost(t, "bor.corp.example")
	// Another CA takes the place of the one on disk, as an activation does.
	otherCertPath, _, err := platformpki.EnsureCA(product.Brand, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadFile(otherCertPath)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(deps.CAManager.Store.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(deps.CAManager.Store.CertPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = host.CreateCARequest(context.Background(), ""); !errors.Is(err, errCAKeyReplaced) {
		t.Errorf("CreateCARequest() error = %v, want errCAKeyReplaced", err)
	}
	if _, err = host.InstallCACertificate(context.Background(), old); !errors.Is(err, errCAKeyReplaced) {
		t.Errorf("InstallCACertificate() error = %v, want errCAKeyReplaced", err)
	}
	if now, _ := os.ReadFile(deps.CAManager.Store.CertPath); !bytes.Equal(now, other) {
		t.Error("the certificate of the new CA was replaced")
	}
}
