// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package outboundtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRecorderRecordsHandshakes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	r := NewRecorder()
	get := func(cfg *tls.Config) error {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
		resp, err := client.Get(srv.URL)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	cfg := func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "example.com"}
	}
	for range 2 {
		if err := get(r.Observe(cfg(), "Tang")); err != nil {
			t.Fatal(err)
		}
	}
	got := r.Snapshot()
	if len(got) != 1 {
		t.Fatalf("snapshot %+v", got)
	}
	c := got[0]
	if c.Integration != "Tang" || c.Endpoint != "example.com" || c.TLSVersion != "TLS 1.3" ||
		c.Group != "X25519MLKEM768" || c.CertKeyAlgorithm == "" || c.Connections != 2 || c.LastSeen.IsZero() {
		t.Errorf("connection %+v", c)
	}

	// A check already on the configuration still decides.
	refuse := cfg()
	refuse.VerifyConnection = func(tls.ConnectionState) error { return errors.New("refused") }
	if err := get(r.Observe(refuse, "LDAP")); err == nil {
		t.Fatal("the existing VerifyConnection was dropped")
	}
	if n := len(r.Snapshot()); n != 1 {
		t.Errorf("a refused handshake was recorded: %d entries", n)
	}
}

func TestRecorderIsBounded(t *testing.T) {
	r := NewRecorder()
	for i := range maxEndpoints + 10 {
		r.record("Webhook", &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: string(rune('a'+i%26)) + string(rune('0'+i/26))})
	}
	if n := len(r.Snapshot()); n != maxEndpoints {
		t.Errorf("%d entries, want %d", n, maxEndpoints)
	}
}

func TestStrictLimitsObservedConfigurations(t *testing.T) {
	t.Cleanup(func() { SetStrict(false) })

	cfg := Observe(&tls.Config{MinVersion: tls.VersionTLS12}, "LDAP")
	if cfg.MinVersion != tls.VersionTLS12 || cfg.CurvePreferences != nil {
		t.Fatalf("without strict mode the configuration changed: %+v", cfg)
	}

	SetStrict(true)
	if !Strict() {
		t.Fatal("Strict() = false after SetStrict(true)")
	}
	cfg = Observe(&tls.Config{MinVersion: tls.VersionTLS12}, "LDAP")
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("minimum version = %s, want TLS 1.3", tls.VersionName(cfg.MinVersion))
	}
	for _, c := range cfg.CurvePreferences {
		switch c {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		default:
			t.Errorf("strict mode offers classical key exchange %s", c)
		}
	}
	if len(cfg.CurvePreferences) == 0 {
		t.Error("strict mode set no key exchange groups")
	}

	// A service that only does classical key exchange is refused.
	classical := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	classical.TLS = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384}}
	classical.StartTLS()
	defer classical.Close()
	pool := x509.NewCertPool()
	pool.AddCert(classical.Certificate())
	get := func(c *tls.Config) error {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: c, DisableKeepAlives: true}}
		resp, err := client.Get(classical.URL)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	if err := get(Observe(&tls.Config{RootCAs: pool, ServerName: "example.com"}, "Syslog")); err == nil {
		t.Error("strict mode connected to a service without post-quantum key exchange")
	}
	SetStrict(false)
	if err := get(Observe(&tls.Config{RootCAs: pool, ServerName: "example.com"}, "Syslog")); err != nil {
		t.Errorf("without strict mode the classical service must stay reachable: %v", err)
	}
}
