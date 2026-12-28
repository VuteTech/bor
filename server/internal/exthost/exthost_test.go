// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package exthost

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/secrets/secretstest"
	"github.com/VuteTech/Bor/server/pkg/ext"
)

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

func testDeps() *Deps {
	return &Deps{
		Mux:             http.NewServeMux(),
		AuthMiddleware:  func(h http.Handler) http.Handler { return h },
		AuditMiddleware: func(h http.Handler) http.Handler { return h },
		SecretRoot:      "test-root-secret",
	}
}

func TestInit_ValidatesModuleNames(t *testing.T) {
	ok := stubModule{name: "sso"}
	tests := []struct {
		name    string
		modules []ext.Module
		wantErr bool
	}{
		{"valid", []ext.Module{ok}, false},
		{"no modules", nil, false},
		{"uppercase", []ext.Module{stubModule{name: "SSO"}}, true},
		{"path characters", []ext.Module{stubModule{name: "../x"}}, true},
		{"empty", []ext.Module{stubModule{name: ""}}, true},
		{"duplicate", []ext.Module{ok, ok}, true},
		{"init error", []ext.Module{stubModule{name: "bad", init: func(ext.Host) error { return errors.New("boom") }}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Init(context.Background(), testDeps(), NewRegistry(), tt.modules)
			if (err != nil) != tt.wantErr {
				t.Errorf("Init error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestHost_RoutesAreConfinedToTheModulePrefix(t *testing.T) {
	deps := testDeps()
	h := &host{name: "sso", deps: deps, reg: NewRegistry()}
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

	if err := h.HandlePublic("/api/v1/ext/sso/oidc/x/start", noop); err != nil {
		t.Errorf("own prefix rejected: %v", err)
	}
	for _, bad := range []string{
		"/api/v1/auth/login",               // core route
		"/api/v1/ext/other/x",              // another module
		"/api/v1/ext/sso",                  // prefix without trailing slash
		"GET /api/v1/ext/sso/x",            // method pattern
		"/api/v1/ext/sso/{id}",             // wildcard
		"/api/v1/ext/sso/../../auth/login", // traversal
	} {
		if err := h.HandlePublic(bad, noop); err == nil {
			t.Errorf("pattern %q was accepted", bad)
		}
	}
	if err := h.HandlePublic("/api/v1/ext/sso/oidc/x/start", noop); err == nil {
		t.Error("a duplicate route must be reported, not panic")
	}
}

func TestRegistry_MethodsAndClaims(t *testing.T) {
	reg := NewRegistry()
	l := &logins{reg: reg, prefix: "/api/v1/ext/sso/"}
	on := true

	if err := l.Register(ext.LoginMethod{ID: "oidc/corp", DisplayName: "Corp", StartURL: "/api/v1/ext/sso/oidc/corp/start", Enabled: func() bool { return on }}); err != nil {
		t.Fatal(err)
	}
	if err := l.Register(ext.LoginMethod{ID: "evil", DisplayName: "Evil", StartURL: "https://attacker.example/"}); err == nil {
		t.Error("a start URL outside the module prefix must be rejected")
	}
	if err := l.Register(ext.LoginMethod{ID: "oidc/corp", DisplayName: "Dup", StartURL: "/api/v1/ext/sso/x"}); err == nil {
		t.Error("duplicate method IDs must be rejected")
	}
	if got := reg.Methods(); len(got) != 1 || got[0].ID != "oidc/corp" {
		t.Errorf("Methods() = %+v", got)
	}
	on = false
	if got := reg.Methods(); len(got) != 0 {
		t.Errorf("disabled methods must not be listed, got %+v", got)
	}

	if err := l.ClaimAccounts("oidc/corp", func(u string) string { return "/api/v1/ext/sso/oidc/corp/start?login_hint=" + u }); err != nil {
		t.Fatal(err)
	}
	if err := l.ClaimAccounts("oidc/corp", func(string) string { return "" }); err == nil {
		t.Error("a federation provider can only be claimed once")
	}
	if url, ok := reg.Resolve("oidc/corp", "alice"); !ok || url != "/api/v1/ext/sso/oidc/corp/start?login_hint=alice" {
		t.Errorf("Resolve = %q, %v", url, ok)
	}
	if _, ok := reg.Resolve("saml/other", "alice"); ok {
		t.Error("an unclaimed provider must not resolve")
	}

	_ = l.ClaimAccounts("oidc/rogue", func(string) string { return "https://attacker.example/" })
	if _, ok := reg.Resolve("oidc/rogue", "alice"); ok {
		t.Error("a claim must never redirect outside the module's routes")
	}
}

func TestPlanMembership(t *testing.T) {
	current := map[string]string{"g-admins": "m1", "g-manual": "m2", "g-staff": "m3"}
	add, remove, err := planMembership(
		[]string{"g-admins", "g-staff", "g-devs"}, // managed by the connection
		[]string{"g-staff", "g-devs"},             // from the IdP
		current,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(add, []string{"g-devs"}) {
		t.Errorf("add = %v, want [g-devs]", add)
	}
	if !reflect.DeepEqual(remove, []string{"m1"}) {
		t.Errorf("remove = %v, want [m1] (g-manual is unmanaged and must stay)", remove)
	}
	if _, _, err := planMembership([]string{"g-a"}, []string{"g-b"}, nil); err == nil {
		t.Error("a wanted group outside the managed set must be rejected")
	}
}

func TestSecrets_RoundTripAndModuleIsolation(t *testing.T) {
	deps := testDeps()
	a := (&host{name: "sso", deps: deps}).Secrets()
	b := (&host{name: "scim", deps: deps}).Secrets()

	sealed, err := a.Seal([]byte("client-secret"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Open(sealed)
	if err != nil || string(got) != "client-secret" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := b.Open(sealed); err == nil {
		t.Error("another module's key must not open the secret")
	}
	if _, err := a.Open(sealed[:len(sealed)-2] + "AA"); err == nil {
		t.Error("a tampered secret must not open")
	}
	other, _ := a.Seal([]byte("client-secret"))
	if other == sealed {
		t.Error("sealing must be randomized")
	}
}

func TestDecideMFA(t *testing.T) {
	tests := []struct {
		name     string
		mode     ext.LocalMFA
		idpMFA   bool
		required bool
		hasLocal bool
		want     mfaDecision
	}{
		{"idp: not required", ext.LocalMFANever, false, false, true, mfaStart},
		{"idp: required, asserted", ext.LocalMFANever, true, true, false, mfaStart},
		{"idp: required, not asserted", ext.LocalMFANever, false, true, true, mfaRefuseIDP},
		{"bor: has factor", ext.LocalMFAAlways, false, false, true, mfaAskLocal},
		{"bor: ignores the IdP assertion", ext.LocalMFAAlways, true, true, true, mfaAskLocal},
		{"bor: required, no factor", ext.LocalMFAAlways, true, true, false, mfaRefuseSetup},
		{"bor: not required, no factor", ext.LocalMFAAlways, false, false, false, mfaStart},
		{"fallback: IdP asserted", ext.LocalMFAFallback, true, true, true, mfaStart},
		{"fallback: not asserted, has factor", ext.LocalMFAFallback, false, true, true, mfaAskLocal},
		{"fallback: not asserted, factor set up, not required", ext.LocalMFAFallback, false, false, true, mfaAskLocal},
		{"fallback: required, no factor", ext.LocalMFAFallback, false, true, false, mfaRefuseSetup},
		{"fallback: not required, no factor", ext.LocalMFAFallback, false, false, false, mfaStart},
	}
	for _, tt := range tests {
		ac := ext.AuthContext{LocalMFA: tt.mode, MFA: tt.idpMFA}
		if got := decideMFA(&ac, tt.required, tt.hasLocal); got != tt.want {
			t.Errorf("%s: decideMFA = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestHost_RegisterMetrics(t *testing.T) {
	reg := NewRegistry()
	h := &host{name: "reports", deps: testDeps(), reg: reg}
	if err := h.RegisterMetrics(nil); err == nil {
		t.Error("a nil collector must be rejected")
	}
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "bor_test", Help: "Test."})
	if err := h.RegisterMetrics(g); err != nil {
		t.Fatal(err)
	}
	if got := reg.Collectors(); len(got) != 1 || got[0] != g {
		t.Errorf("Collectors() = %v", got)
	}
}

func testKEK(t *testing.T, id string, previous map[string]string) (svc *escrow.Service, path string) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := escrow.NewFileWrapper(escrow.FileKEKConfig{Path: path, ID: id, PreviousFiles: previous})
	if err != nil {
		t.Fatal(err)
	}
	return escrow.NewService(w), path
}

func TestSecrets_OpensValuesOfEarlierReleases(t *testing.T) {
	deps := testDeps()
	h := &host{name: "sso", deps: deps}
	// Earlier releases sealed under the HKDF-SHA256 key.
	old, err := (&secretBox{key: h.secretBoxKey(sha256.New)}).Seal([]byte("client-secret"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.Secrets().Open(old)
	if err != nil || string(got) != "client-secret" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// The store reports such a value as not current, so the module seals
	// it again.
	store := h.SecretStore()
	got, current, err := store.Unprotect(old, "row-1")
	if err != nil || string(got) != "client-secret" || current {
		t.Fatalf("Unprotect = %q, current %v, %v", got, current, err)
	}
	fresh, err := store.Protect(got, "row-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, current, err = store.Unprotect(fresh, "row-1"); err != nil || !current {
		t.Fatalf("Unprotect of a fresh value: current %v, %v", current, err)
	}
	if _, err = (&host{name: "scim", deps: deps}).Secrets().Open(old); err == nil {
		t.Error("another module's key must not open the secret")
	}
	if _, err = h.Secrets().Open("not base64 !"); err == nil {
		t.Error("a malformed value must be refused")
	}
}

func TestSecretStore_ProtectsModuleDataWithTheKeyEncryptionKey(t *testing.T) {
	deps := testDeps()
	legacy, err := (&host{name: "sso", deps: deps}).Secrets().Seal([]byte("old-key"))
	if err != nil {
		t.Fatal(err)
	}

	// Without a key-encryption key the data is sealed as before.
	plain := (&host{name: "sso", deps: deps}).SecretStore()
	sealed, err := plain.Protect([]byte("k"), "row-1")
	if err != nil || strings.HasPrefix(sealed, protectedPrefix) {
		t.Fatalf("Protect without a key = %q, %v", sealed, err)
	}
	if got, current, uerr := plain.Unprotect(sealed, "row-1"); uerr != nil || string(got) != "k" || !current {
		t.Fatalf("Unprotect = %q, %v, %v", got, current, uerr)
	}

	kek, path := testKEK(t, "k1", nil)
	deps.Keyring = kek
	sso := (&host{name: "sso", deps: deps}).SecretStore()
	protected, err := sso.Protect([]byte("private-key"), "row-1")
	if err != nil || !strings.HasPrefix(protected, protectedPrefix) || strings.Contains(protected, "private-key") {
		t.Fatalf("Protect = %q, %v", protected, err)
	}
	got, current, err := sso.Unprotect(protected, "row-1")
	if err != nil || string(got) != "private-key" || !current {
		t.Fatalf("Unprotect = %q, %v, %v", got, current, err)
	}
	if _, _, err = sso.Unprotect(protected, "row-2"); err == nil {
		t.Error("a value must not open with another binding")
	}
	if _, _, err = (&host{name: "reports", deps: deps}).SecretStore().Unprotect(protected, "row-1"); err == nil {
		t.Error("a value must not open for another module")
	}

	// What the secret box sealed earlier is still read, and reported as
	// due for protection.
	got, current, err = sso.Unprotect(legacy, "row-1")
	if err != nil || string(got) != "old-key" || current {
		t.Fatalf("legacy Unprotect = %q, %v, %v", got, current, err)
	}

	// After the key-encryption key was replaced the value still opens,
	// and is reported as due for protection.
	rotated, _ := testKEK(t, "k2", map[string]string{"k1": path})
	deps.Keyring = rotated
	got, current, err = (&host{name: "sso", deps: deps}).SecretStore().Unprotect(protected, "row-1")
	if err != nil || string(got) != "private-key" || current {
		t.Fatalf("Unprotect after rotation = %q, %v, %v", got, current, err)
	}
}

func TestSecretStore_NamedSecrets(t *testing.T) {
	ctx := context.Background()
	store, _ := secretstest.NewStore(t)
	var events []string
	store.OnAudit(func(_ context.Context, e *secrets.Event) { events = append(events, e.Action+" "+e.Actor) })
	deps := testDeps()
	deps.SecretStore = store
	h := &host{name: "reports", deps: deps}
	st := h.SecretStore()

	if !st.Available(ctx) {
		t.Fatal("a store with a key must be available")
	}
	if (&host{name: "x", deps: testDeps()}).SecretStore().Available(ctx) {
		t.Fatal("no store must not be available")
	}
	value := []byte("hook-secret")
	ref, err := st.Create(ctx, &ext.NewSecret{Name: "Hook", Value: value, Actor: "alice"})
	if err != nil || !st.IsReference(ref) {
		t.Fatalf("Create = %q, %v", ref, err)
	}
	// The caller may wipe its value: the store keeps its own.
	for i := range value {
		value[i] = 0
	}
	if got, rerr := st.Resolve(ctx, ref); rerr != nil || string(got) != "hook-secret" {
		t.Fatalf("Resolve = %q, %v", got, rerr)
	}
	// The same name again gets a number instead of an error.
	second, err := st.Create(ctx, &ext.NewSecret{Name: "Hook", Value: []byte("b")})
	if err != nil || second == ref {
		t.Fatalf("second Create = %q, %v", second, err)
	}
	if err = st.Replace(ctx, ref, []byte("rotated"), ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Resolve(ctx, ref); string(got) != "rotated" {
		t.Fatalf("Resolve after Replace = %q", got)
	}

	// A secret the module says it uses is listed and cannot be deleted
	// by an administrator.
	uses := []ext.SecretUse{{Ref: ref, Name: "Report schedule Weekly"}}
	if err = h.RegisterSecretUsers(func(context.Context) ([]ext.SecretUse, error) { return uses, nil }); err != nil {
		t.Fatal(err)
	}
	id, _ := secrets.RefID(ref)
	used, err := store.UsedBy(ctx)
	if err != nil || len(used[id]) != 1 || used[id][0].Name != "Report schedule Weekly" || used[id][0].Type != "ext:reports" || used[id][0].ID != "" {
		t.Fatalf("UsedBy = %+v, %v", used, err)
	}
	var inUse *secrets.InUseError
	if err = store.Delete(ctx, secrets.System("admin"), id); !errors.As(err, &inUse) {
		t.Fatalf("Delete of a secret in use = %v", err)
	}
	// Replacing the value of a secret used outside policies works.
	if _, err = store.Replace(ctx, secrets.System("admin"), id, secrets.NewValue("by-admin")); err != nil {
		t.Fatal(err)
	}
	uses = nil
	if err = st.Delete(ctx, ref, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err = st.Resolve(ctx, ref); err == nil {
		t.Fatal("a deleted secret resolved")
	}
	if _, err = st.Resolve(ctx, "not-a-reference"); err == nil {
		t.Fatal("a value that is no reference resolved")
	}
	joined := strings.Join(events, " | ")
	if !strings.Contains(joined, "secret.create alice") || !strings.Contains(joined, "secret.replace ext:reports") || !strings.Contains(joined, "secret.delete alice") {
		t.Fatalf("audit events: %s", joined)
	}
	if strings.Contains(joined, "hook-secret") || strings.Contains(joined, "rotated") {
		t.Fatalf("an audit event carries a value: %s", joined)
	}
}

func TestHost_SignInRoutesAreLimitedPerAddress(t *testing.T) {
	deps := testDeps()
	h := &host{name: "sso", deps: deps, reg: NewRegistry()}
	served := 0
	if err := h.HandleSignIn("/api/v1/ext/sso/limited/start", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ })); err != nil {
		t.Fatal(err)
	}
	call := func(addr string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ext/sso/limited/start", http.NoBody)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		deps.Mux.ServeHTTP(rec, req)
		return rec.Code
	}
	for range signInLimit {
		if code := call("192.0.2.1:1000"); code != http.StatusOK {
			t.Fatalf("status = %d within the limit", code)
		}
	}
	if code := call("192.0.2.1:1000"); code != http.StatusTooManyRequests {
		t.Errorf("status = %d past the limit, want 429", code)
	}
	if code := call("192.0.2.2:1000"); code != http.StatusOK {
		t.Errorf("another address got %d", code)
	}
	if served != signInLimit+1 {
		t.Errorf("the handler ran %d times, want %d", served, signInLimit+1)
	}
}

// stoppingModule records when it is told to stop.
type stoppingModule struct {
	stubModule
	stopped *[]string
}

func (m stoppingModule) Stop(context.Context) { *m.stopped = append(*m.stopped, m.name) }

// Modules are stopped in the reverse of the order they were started in;
// one without work of its own is passed over.
func TestStopCallsModulesInReverse(t *testing.T) {
	var stopped []string
	modules := []ext.Module{
		stoppingModule{stubModule{name: "first"}, &stopped},
		stubModule{name: "plain"},
		stoppingModule{stubModule{name: "last"}, &stopped},
	}
	Stop(context.Background(), modules)
	if len(stopped) != 2 || stopped[0] != "last" || stopped[1] != "first" {
		t.Errorf("stopped = %v, want [last first]", stopped)
	}
}
