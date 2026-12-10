// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Command tlsendpoints is a helper of the end-to-end tests: two HTTPS
// listeners that differ only in the key exchange they accept, so a test
// can tell which key exchange the Bor server offers to other services.
// The certificate is self-signed and trusted by nobody; a client that
// gets as far as rejecting it has agreed on a key exchange.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"time"
)

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	host, err := os.Hostname()
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func serve(addr string, cert *tls.Certificate, groups []tls.CurveID) error {
	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: 10 * time.Second,
		Handler:           http.NotFoundHandler(),
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			Certificates:     []tls.Certificate{*cert},
			CurvePreferences: groups,
		},
	}
	return srv.ListenAndServeTLS("", "")
}

func main() {
	classical := flag.String("classical", ":9441", "address that accepts ECDH P-384 only")
	hybrid := flag.String("hybrid", ":9442", "address that accepts X25519MLKEM768 only")
	flag.Parse()

	cert, err := selfSigned()
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	errs := make(chan error, 2)
	go func() { errs <- serve(*classical, &cert, []tls.CurveID{tls.CurveP384}) }()
	go func() { errs <- serve(*hybrid, &cert, []tls.CurveID{tls.X25519MLKEM768}) }()
	log.Printf("classical key exchange on %s, post-quantum hybrid on %s", *classical, *hybrid)
	log.Fatal(<-errs)
}
