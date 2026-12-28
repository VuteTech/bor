// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"context"
	"net/http"
	"testing"

	"github.com/VuteTech/Bor/server/internal/escrow/escrowtest"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

// The values below were written by the named releases. If this test fails,
// existing installations lose data: fix the code, never the values.
func TestOpenStoredExtensionSecrets(t *testing.T) {
	h, err := newHost(&Deps{SecretRoot: "upgrade-test-root", Keyring: escrowtest.Keyring(t)}, nil, "sso")
	if err != nil {
		t.Fatal(err)
	}
	for release, stored := range map[string]string{
		"0.10.1": "zDWNqv_dUdbxtvZBVmbMPw9UiuX4saDZv0qvdgHt7GIdl5PW8wIMyTM",
		"0.11.0": "pWJZ9Y_q7TlSzunJSMEwglnN9FQCZMb0yw0qQuDNtDu6iAtYiGZPUpU",
	} {
		if v, err := h.Secrets().Open(stored); err != nil || string(v) != "client-secret" {
			t.Errorf("%s: %q, %v", release, v, err)
		}
	}
	const protected = "kek1:file-1:qdHZtswlw0wReAoKz8iQNB37zsmjkdIR8wFa9DZL6J0YDYP9w5Gi9o8DiS7FNAru4G/XGySkVKEPxQgc:" +
		"/QJ2GTpRSLbH3Sk/qz/ZLDJ2tQz7OqbwrLpjIvlxtL5zXOcfImHtTpU"
	if v, current, err := h.SecretStore().Unprotect(protected, "connection-1"); err != nil || !current || string(v) != "client-secret" {
		t.Errorf("0.11.0 with a key-encryption key: %q, current %t, %v", v, current, err)
	}
}

// A module of Bor gets everything Bor has for modules, and the host of the
// shared platform under it.
func TestHostOfBor(t *testing.T) {
	reg := NewRegistry()
	deps := &Deps{Mux: http.NewServeMux(), SecretRoot: "root"}
	var got ext.Host
	module := stubModule{name: "reports", init: func(h ext.Host) error {
		got = h
		return h.RegisterComplianceListener(listener{})
	}}
	if err := Init(context.Background(), deps, reg, []ext.Module{module}); err != nil {
		t.Fatal(err)
	}
	if !reg.HasComplianceListeners() {
		t.Error("the compliance listener is not registered")
	}
	if got.Agents().Resync("node-1") {
		t.Error("a server without a policy hub resynchronized a node")
	}
	if got.PKI().CACertificatePEM() != nil {
		t.Error("a server without a CA gave a certificate")
	}
	if err := Init(context.Background(), deps, reg, []ext.Module{stubModule{name: "Bad Name"}}); err == nil {
		t.Error("an invalid module name was accepted")
	}
}

type stubModule struct {
	name string
	init func(ext.Host) error
}

func (m stubModule) Name() string { return m.name }

func (m stubModule) Init(_ context.Context, h ext.Host) error {
	if m.init != nil {
		return m.init(h)
	}
	return nil
}

type listener struct{}

func (listener) ComplianceReported(context.Context, *ext.ComplianceChange) {}
