// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package tlsprofile_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
)

// legacyAgentCurves is what agents released before the post-quantum
// profile offer.
var legacyAgentCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bor.test"},
		DNSNames:              []string{"bor.test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// handshake runs a TLS handshake over a loopback TCP connection and
// returns the client's view of the result. (net.Pipe is unbuffered and
// deadlocks on a HelloRetryRequest.)
func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		done <- tls.Server(conn, server).Handshake()
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(conn, client)
	cliErr := cli.Handshake()
	if cliErr != nil {
		_ = conn.Close()
	}
	srvErr := <-done
	if cliErr != nil {
		return tls.ConnectionState{}, cliErr
	}
	if srvErr != nil {
		return tls.ConnectionState{}, srvErr
	}
	return cli.ConnectionState(), nil
}

func TestHandshakes(t *testing.T) {
	cert, pool := testCert(t)
	agentServer := func(strict bool) *tls.Config {
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: tlsprofile.AgentServerCurves(strict),
		}
	}
	web := func(strict bool) *tls.Config {
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tlsprofile.WebMinVersion(strict),
			CipherSuites:     tlsprofile.TLS12CipherSuites(),
			CurvePreferences: tlsprofile.WebCurves(strict),
		}
	}
	client := func(minV, maxV uint16, curves []tls.CurveID) *tls.Config {
		return &tls.Config{
			RootCAs:          pool,
			ServerName:       "bor.test",
			MinVersion:       minV,
			MaxVersion:       maxV,
			CurvePreferences: curves,
		}
	}
	agent := client(tls.VersionTLS13, 0, tlsprofile.AgentCurves())
	legacyAgent := client(tls.VersionTLS13, 0, legacyAgentCurves)
	browser := client(tls.VersionTLS12, 0, nil) // Go defaults stand in for a browser
	tls12Client := client(tls.VersionTLS12, tls.VersionTLS12, nil)
	classicalOnly := client(tls.VersionTLS12, 0, []tls.CurveID{tls.X25519, tls.CurveP256})

	cases := []struct {
		name      string
		server    *tls.Config
		client    *tls.Config
		wantCurve tls.CurveID
		wantFail  bool
	}{
		{"agent to policy port", agentServer(false), agent, tls.SecP384r1MLKEM1024, false},
		{"agent to strict policy port", agentServer(true), agent, tls.SecP384r1MLKEM1024, false},
		{"legacy agent to policy port", agentServer(false), legacyAgent, tls.CurveP384, false},
		{"legacy agent to strict policy port", agentServer(true), legacyAgent, 0, true},
		{"agent enrolling on web port", web(false), agent, tls.SecP384r1MLKEM1024, false},
		{"browser to web port", web(false), browser, tls.X25519MLKEM768, false},
		{"browser to strict web port", web(true), browser, tls.X25519MLKEM768, false},
		{"TLS 1.2 client to web port", web(false), tls12Client, tls.CurveP384, false},
		{"TLS 1.2 client to strict web port", web(true), tls12Client, 0, true},
		{"X25519/P-256-only client to web port", web(false), classicalOnly, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state, err := handshake(t, tc.server, tc.client)
			if tc.wantFail {
				if err == nil {
					t.Fatalf("handshake succeeded with %v, want failure", state.CurveID)
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if state.CurveID != tc.wantCurve {
				t.Fatalf("negotiated %v, want %v", state.CurveID, tc.wantCurve)
			}
			if state.Version == tls.VersionTLS12 {
				if !slices.Contains(tlsprofile.TLS12CipherSuites(), state.CipherSuite) {
					t.Fatalf("TLS 1.2 suite %s is not in the profile", tls.CipherSuiteName(state.CipherSuite))
				}
			}
		})
	}
}

// TestWebProfileServesHTTP2 starts a real HTTP/2 server with the web
// profile: net/http rejects TLS 1.2 cipher lists that lack the suite HTTP/2
// requires, and then the server does not start at all.
func TestWebProfileServesHTTP2(t *testing.T) {
	for _, strict := range []bool{false, true} {
		cert, _ := testCert(t)
		srv := &http.Server{
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }),
			ReadHeaderTimeout: 5 * time.Second,
			TLSConfig: &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tlsprofile.WebMinVersion(strict),
				NextProtos:       []string{"h2", "http/1.1"},
				CipherSuites:     tlsprofile.TLS12CipherSuites(),
				CurvePreferences: tlsprofile.WebCurves(strict),
			},
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		serveErr := make(chan error, 1)
		go func() { serveErr <- srv.ServeTLS(ln, "", "") }()

		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // test server with a throwaway certificate
		}}
		resp, err := client.Get("https://" + ln.Addr().String() + "/")
		if err != nil {
			select {
			case e := <-serveErr:
				t.Fatalf("strict=%v: server did not start: %v", strict, e)
			default:
				t.Fatalf("strict=%v: request: %v", strict, err)
			}
		}
		_ = resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Errorf("strict=%v: negotiated %s, want HTTP/2", strict, resp.Proto)
		}
		_ = srv.Close()
	}
}
