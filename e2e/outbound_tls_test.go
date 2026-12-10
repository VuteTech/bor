// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/VuteTech/Bor/e2e/harness"
)

// probeTang asks a server to fetch a Tang advertisement from url and
// returns the error text of the answer. The endpoints of the test serve no
// advertisement, so every probe fails; how it fails tells how far the TLS
// handshake got.
func probeTang(t *testing.T, ctx context.Context, api *harness.API, url string) string { //nolint:revive // see newAgent
	t.Helper()
	err := api.Do(ctx, http.MethodPost, "/api/v1/tang-servers/probe", map[string]string{"url": url}, nil)
	if err == nil {
		t.Fatalf("probe of %s succeeded; the endpoint serves no advertisement", url)
	}
	if status := httpStatus(err); status != http.StatusBadGateway {
		t.Fatalf("probe of %s: %v, want HTTP 502", url, err)
	}
	return err.Error()
}

// TestStrictOutboundCryptography checks what the server offers when it
// connects to another service. The endpoints present a certificate nobody
// trusts: a connection that fails on the certificate has agreed on a key
// exchange, one that fails before it has not.
func TestStrictOutboundCryptography(t *testing.T) {
	ctx := testCtx(t)
	endpoints, err := stack.StartTLSEndpoints(ctx, "outbound")
	if err != nil {
		t.Fatalf("start TLS endpoints: %v", err)
	}
	strict, err := stack.StartExtraServer(ctx, "strict", map[string]string{"BOR_CRYPTO_STRICT_OUTBOUND": "true"})
	if err != nil {
		t.Fatalf("start the strict server: %v", err)
	}

	tests := []struct {
		name string
		api  *harness.API
		url  string
		// keyExchange is whether the two ends agree on a key exchange.
		keyExchange bool
	}{
		{"default server, classical service", stack.API, endpoints.ClassicalURL, true},
		{"default server, post-quantum service", stack.API, endpoints.HybridURL, true},
		{"strict server, post-quantum service", strict, endpoints.HybridURL, true},
		{"strict server, classical service", strict, endpoints.ClassicalURL, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := probeTang(t, ctx, tt.api, tt.url)
			reachedCertificate := strings.Contains(msg, "x509:") || strings.Contains(msg, "certificate")
			if reachedCertificate != tt.keyExchange {
				t.Errorf("key exchange agreed = %v, want %v: %s", reachedCertificate, tt.keyExchange, msg)
			}
			if !tt.keyExchange && !strings.Contains(msg, "handshake failure") {
				t.Errorf("want a refused handshake, got: %s", msg)
			}
		})
	}
}
