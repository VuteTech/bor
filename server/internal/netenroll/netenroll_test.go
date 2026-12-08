// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package netenroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

type testAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(t *testing.T) *testAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Org CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testAuthority{cert: cert, key: key}
}

func (a *testAuthority) sign(t *testing.T, csr *x509.CertificateRequest) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, csr.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func certsOnlyBody(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()
	var raw []byte
	for _, c := range certs {
		raw = append(raw, c.Raw...)
	}
	der, err := pkcs7.DegenerateCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func testCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc1.example.org"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestESTEnroll(t *testing.T) {
	ca := newAuthority(t)
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/est/simpleenroll":
			if u, p, ok := r.BasicAuth(); !ok || u != "bor" || p != "s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			body, _ := io.ReadAll(r.Body)
			der, err := base64.StdEncoding.DecodeString(string(body))
			if err != nil || r.Header.Get("Content-Type") != "application/pkcs10" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, certsOnlyBody(t, ca.sign(t, csr)))
		case "/.well-known/est/cacerts":
			_, _ = io.WriteString(w, certsOnlyBody(t, ca.cert))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	base := srv.URL + "/.well-known/est/"
	ctx := context.Background()

	cert, chain, err := ESTEnroll(ctx, base, roots, "bor", "s3cret", testCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "pc1.example.org" || len(chain) != 1 || chain[0].Subject.CommonName != "Org CA" {
		t.Fatalf("certificate %q chain %d", cert.Subject.CommonName, len(chain))
	}
	if pem := EncodeCerts(cert, nil); !strings.Contains(string(pem), "BEGIN CERTIFICATE") {
		t.Error("the certificate was not encoded")
	}

	if _, _, err = ESTEnroll(ctx, base, roots, "bor", "wrong", testCSR(t)); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("wrong password: %v", err)
	}
	status = http.StatusAccepted
	if _, _, err = ESTEnroll(ctx, base, roots, "bor", "s3cret", testCSR(t)); !errors.Is(err, ErrPending) {
		t.Errorf("pending request: %v", err)
	}
	// A service whose certificate the given roots do not cover is not
	// talked to.
	if _, _, err = ESTEnroll(ctx, base, x509.NewCertPool(), "bor", "s3cret", testCSR(t)); err == nil {
		t.Error("an untrusted service was accepted")
	}
}

func TestSCEPRelay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch op := r.URL.Query().Get("operation"); {
		case op == "GetCACert" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			_, _ = io.WriteString(w, "ca")
		case op == "PKIOperation" && r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/x-pki-message")
			_, _ = w.Write(append([]byte("echo:"), body...))
		case op == "redirect":
			http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusFound)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	url := srv.URL + "/scep?tenant=a"

	body, ct, err := SCEPRelay(ctx, url, nil, "GetCACert", nil)
	if err != nil || string(body) != "ca" || ct != "application/x-x509-ca-cert" {
		t.Fatalf("GetCACert: %q %q %v", body, ct, err)
	}
	body, _, err = SCEPRelay(ctx, url, nil, "PKIOperation", []byte("msg"))
	if err != nil || string(body) != "echo:msg" {
		t.Fatalf("PKIOperation: %q %v", body, err)
	}
	for _, tc := range []struct {
		op  string
		msg []byte
	}{{"GetCACaps", nil}, {"PKIOperation", nil}, {"PKIOperation", make([]byte, maxBody+1)}} {
		if _, _, err := SCEPRelay(ctx, url, nil, tc.op, tc.msg); err == nil {
			t.Errorf("%s with %d bytes was relayed", tc.op, len(tc.msg))
		}
	}
}

func TestMatchTemplate(t *testing.T) {
	known := map[string]string{"node_id": "pc1", "fqdn": "pc1.example.org", "machine_id": ""}
	for _, tc := range []struct {
		template, value string
		want            bool
	}{
		{"${fqdn}", "pc1.example.org", true},
		{"${fqdn}", "dc1.example.org", false},
		{"host/${fqdn}", "host/pc1.example.org", true},
		{"${node_id}.vpn.example.org", "pc1.vpn.example.org", true},
		{"${node_id}.vpn.example.org", "pc2.vpn.example.org", false},
		{"${hostname}.example.org", "anything.example.org", true},
		{"${hostname}.example.org", "a b.example.org", false},
		{"${hostname}.example.org", "x.example.org.evil.test", false},
		{"${machine_id}", "0123abcd", true},
		{"fixed-name", "fixed-name", true},
		{"fixed.name", "fixedxname", false},
		{"${hostname}", "", false},
	} {
		if got := MatchTemplate(tc.template, tc.value, known); got != tc.want {
			t.Errorf("MatchTemplate(%q, %q) = %v, want %v", tc.template, tc.value, got, tc.want)
		}
	}
}
