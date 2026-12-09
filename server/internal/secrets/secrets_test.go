// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// memRepo is the repository in memory.
type memRepo struct {
	mu       sync.Mutex
	rows     map[string]*database.SecretRow
	policies []database.SecretUser
	groups   map[string][]string
	touched  map[string]int
}

func newMemRepo() *memRepo {
	return &memRepo{rows: map[string]*database.SecretRow{}, groups: map[string][]string{}, touched: map[string]int{}}
}

func clone(s *database.SecretRow) *database.SecretRow {
	cp := *s
	cp.GroupIDs = append([]string(nil), s.GroupIDs...)
	cp.WrappedDEK = append([]byte(nil), s.WrappedDEK...)
	cp.Ciphertext = append([]byte(nil), s.Ciphertext...)
	return &cp
}

func (r *memRepo) Get(_ context.Context, id string) (*database.SecretRow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.rows[id]
	if !ok {
		return nil, database.ErrSecretNotFound
	}
	return clone(s), nil
}

func (r *memRepo) List(context.Context) ([]*database.SecretRow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*database.SecretRow, 0, len(r.rows))
	for _, s := range r.rows {
		out = append(out, clone(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r *memRepo) nameTaken(name, except string) bool {
	for id, s := range r.rows {
		if id != except && strings.EqualFold(s.Name, name) {
			return true
		}
	}
	return false
}

func (r *memRepo) Create(_ context.Context, s *database.SecretRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nameTaken(s.Name, "") {
		return database.ErrSecretNameTaken
	}
	s.CreatedAt = time.Now()
	s.UpdatedAt = s.CreatedAt
	r.rows[s.ID] = clone(s)
	return nil
}

func (r *memRepo) UpdateMeta(_ context.Context, s *database.SecretRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.rows[s.ID]
	if !ok {
		return database.ErrSecretNotFound
	}
	if r.nameTaken(s.Name, s.ID) {
		return database.ErrSecretNameTaken
	}
	cp := clone(old)
	cp.Name, cp.Kind, cp.Description, cp.Scoped, cp.UpdatedBy = s.Name, s.Kind, s.Description, s.Scoped, s.UpdatedBy
	cp.GroupIDs = append([]string(nil), s.GroupIDs...)
	s.UpdatedAt = time.Now()
	cp.UpdatedAt = s.UpdatedAt
	r.rows[s.ID] = cp
	return nil
}

func (r *memRepo) ReplaceValue(_ context.Context, s *database.SecretRow, from int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.rows[s.ID]
	if !ok || old.Version != from {
		return database.ErrSecretNotFound
	}
	s.UpdatedAt = time.Now()
	r.rows[s.ID] = clone(s)
	return nil
}

func (r *memRepo) Rewrapped(_ context.Context, s *database.SecretRow) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[s.ID] = clone(s)
	return nil
}

func (r *memRepo) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[id]; !ok {
		return database.ErrSecretNotFound
	}
	delete(r.rows, id)
	return nil
}

func (r *memRepo) Touch(_ context.Context, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.touched[id]++
}

func (r *memRepo) PoliciesWithReferences(_ context.Context, prefix string) ([]database.SecretUser, error) {
	var out []database.SecretUser
	for _, p := range r.policies {
		if strings.Contains(p.Content, prefix) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *memRepo) PolicyGroups(_ context.Context, id string) ([]string, error) {
	return r.groups[id], nil
}

// dump is everything the repository holds, as a database dump would
// show it.
func (r *memRepo) dump() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, s := range r.rows {
		fmt.Fprintf(&b, "%+v|%s|%s|%s\n", *s, s.WrappedDEK, s.Ciphertext, base64.StdEncoding.EncodeToString(s.Ciphertext))
	}
	return b.String()
}

func kekFile(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func sealer(t *testing.T, cfg escrow.FileKEKConfig) *escrow.Service {
	t.Helper()
	w, err := escrow.NewFileWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return escrow.NewService(w)
}

func newTestStore(t *testing.T) (*Store, *memRepo) {
	t.Helper()
	repo := newMemRepo()
	st, err := NewStore(repo, BackendBuiltin, NewBuiltinBackend(sealer(t, escrow.FileKEKConfig{Path: kekFile(t)})))
	if err != nil {
		t.Fatal(err)
	}
	return st, repo
}

var (
	ctx     = context.Background()
	global  = Access{Global: true, User: "root"}
	adminA  = Access{Groups: []string{"ga"}, User: "alice"}
	adminAB = Access{Groups: []string{"ga", "gb"}, User: "carol"}
	adminB  = Access{Groups: []string{"gb"}, User: "bob"}
)

func TestValueIsNeverPrinted(t *testing.T) {
	const marker = "s3cr3t-MARKER-value"
	v := NewValue(marker)
	type wrap struct {
		V Value
		P *Value
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "v", v, "w", wrap{V: v, P: &v})
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "v", v, "p", &v)
	enc, err := json.Marshal(wrap{V: v, P: &v})
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{
		fmt.Sprint(v), fmt.Sprintf("%v %+v %#v %s %q %x %d", v, v, v, v, v, v, v), //nolint:gocritic // redundantSprint: printing is what is tested
		fmt.Sprintf("%v %+v %#v %s", &v, wrap{V: v, P: &v}, wrap{V: v}, []Value{v}),
		fmt.Sprintf("%v", map[string]Value{"k": v}), fmt.Sprint(errors.New(fmt.Sprint(v))), //nolint:gocritic // redundantSprint: printing is what is tested
		string(enc), logged.String(),
	}
	for i, out := range outputs {
		if strings.Contains(out, marker) || strings.Contains(out, fmt.Sprintf("%x", marker)) {
			t.Errorf("output %d shows the value: %s", i, out)
		}
	}
	if v.RevealString() != marker {
		t.Error("Reveal lost the value")
	}
	var in struct{ V Value }
	if err := json.Unmarshal([]byte(`{"V":"abc"}`), &in); err != nil || in.V.RevealString() != "abc" {
		t.Errorf("unmarshal: %v %q", err, in.V.RevealString())
	}
	if err := json.Unmarshal([]byte(`{"V":{"a":"`+marker+`"}}`), &in); err == nil || strings.Contains(err.Error(), marker) {
		t.Errorf("a malformed value must be refused without being quoted: %v", err)
	}
	w := NewValue("zzzz")
	w.Wipe()
	if string(w.Reveal()) == "zzzz" {
		t.Error("Wipe left the value")
	}
}

func TestRefs(t *testing.T) {
	id := "0b4ad2a6-5b1e-4c6e-9d3f-0123456789ab"
	if !IsRef(Ref(id)) || IsRef("bor-secret:nope") || IsRef(Ref(id)+"x") || !LooksLikeRef("bor-secret:nope") {
		t.Error("IsRef")
	}
	if got := FindRefs(`{"a":"` + Ref(id) + `","b":["` + Ref(id) + `"]}`); len(got) != 1 || got[0] != id {
		t.Errorf("FindRefs = %v", got)
	}
	lookup := func(got string) (Value, error) {
		if got != id {
			return Value{}, ErrNotFound
		}
		return NewValue(`pa"ss\word`), nil
	}
	out, err := ResolveJSON(`{"psk":"`+Ref(id)+`","n":[1,{"k":"`+Ref(id)+`"}],"plain":"x"}`, lookup)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err = json.Unmarshal([]byte(out), &back); err != nil {
		t.Fatalf("resolved content is not JSON: %v", err)
	}
	if back["psk"] != `pa"ss\word` || back["plain"] != "x" || strings.Contains(out, RefPrefix) {
		t.Errorf("resolved: %s", out)
	}
	if _, err = ResolveJSON(`{"psk":"`+Ref("11111111-1111-4111-8111-111111111111")+`"}`, lookup); err == nil {
		t.Error("an unknown secret must fail")
	}

	pol := &pb.NetworkPolicy{Connections: []*pb.NetworkConnection{{
		Name: "wifi", Wifi: &pb.NetworkWifi{Ssid: "x", Psk: Ref(id)},
	}}}
	if err = ResolveMessage(pol, lookup); err != nil {
		t.Fatal(err)
	}
	if got := pol.GetConnections()[0].GetWifi().GetPsk(); got != `pa"ss\word` {
		t.Errorf("typed psk = %q", got)
	}
}

func TestStoreIsWriteOnlyAndEncrypts(t *testing.T) {
	st, repo := newTestStore(t)
	const marker = "MARKER-wifi-passphrase-42"
	rec, err := st.Create(ctx, global, &CreateInput{Name: "Office Wi-Fi", Kind: "passphrase", Value: NewValue(marker)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(repo.dump(), marker) {
		t.Fatal("the repository holds the value in the clear")
	}
	enc, _ := json.Marshal(rec)
	if strings.Contains(string(enc), marker) || strings.Contains(string(enc), "ciphertext") || strings.Contains(string(enc), "wrapped") {
		t.Errorf("the record shows protected columns: %s", enc)
	}
	v, err := st.ResolveForNode(ctx, rec.ID, []string{"any"})
	if err != nil || v.RevealString() != marker {
		t.Fatalf("resolve: %v", err)
	}
	if repo.touched[rec.ID] != 1 {
		t.Error("use was not recorded")
	}

	// A row copied onto another secret, or an old value put back, is refused.
	other, err := st.Create(ctx, global, &CreateInput{Name: "Other", Value: NewValue("other-value")})
	if err != nil {
		t.Fatal(err)
	}
	stolen := clone(repo.rows[rec.ID])
	victim := repo.rows[other.ID]
	victim.WrappedDEK, victim.Ciphertext, victim.KEKID = stolen.WrappedDEK, stolen.Ciphertext, stolen.KEKID
	if _, err = st.ResolveForNode(ctx, other.ID, nil); err == nil {
		t.Error("a ciphertext copied from another secret was accepted")
	}
	old := clone(repo.rows[rec.ID])
	if _, err = st.Replace(ctx, global, rec.ID, NewValue("new-value")); err != nil {
		t.Fatal(err)
	}
	cur := repo.rows[rec.ID]
	if cur.Version != 2 {
		t.Errorf("version = %d", cur.Version)
	}
	cur.WrappedDEK, cur.Ciphertext = old.WrappedDEK, old.Ciphertext
	if _, err = st.ResolveForNode(ctx, rec.ID, nil); err == nil {
		t.Error("a rolled back ciphertext was accepted")
	}

	if _, err = st.Create(ctx, global, &CreateInput{Name: "office wi-fi", Value: NewValue("x")}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("duplicate name: %v", err)
	}
	for _, in := range []*CreateInput{
		{Name: "", Value: NewValue("x")}, {Name: "n"}, {Name: "n", Kind: "bogus", Value: NewValue("x")},
		{Name: "n", Value: NewValue("a\x00b")}, {Name: "n", Value: NewValue(strings.Repeat("x", maxValueLen+1))},
		{Name: "n", Value: NewValue("x"), GroupIDs: []string{"ga"}}, {Name: "n", Value: NewValue("x"), Scoped: true},
	} {
		var verr *ValidationError
		if _, err = st.Create(ctx, global, in); !errors.As(err, &verr) {
			t.Errorf("%+v: want a validation error, got %v", in, err)
		} else if strings.Contains(verr.Msg, "a\x00b") {
			t.Error("a validation error quotes the value")
		}
	}
}

func TestStoreWithoutKeyFailsClosed(t *testing.T) {
	st, err := NewStore(newMemRepo(), BackendBuiltin, NewBuiltinBackend(escrow.NewService(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Create(ctx, global, &CreateInput{Name: "n", Value: NewValue("x")}); !errors.Is(err, ErrNoKey) {
		t.Errorf("want ErrNoKey, got %v", err)
	}
	if st.Health(ctx)[BackendBuiltin] == "" {
		t.Error("health must report the missing key")
	}
	if _, err = NewStore(newMemRepo(), BackendVaultKV, NewBuiltinBackend(nil)); err == nil {
		t.Error("an unconfigured default backend must be refused")
	}
}

func TestNodeGroupScope(t *testing.T) {
	st, _ := newTestStore(t)
	mk := func(acc Access, name string, scoped bool, groups ...string) (*database.SecretRow, error) {
		return st.Create(ctx, acc, &CreateInput{Name: name, Value: NewValue("v-" + name), Scoped: scoped, GroupIDs: groups})
	}
	all, err := mk(global, "all", false)
	if err != nil {
		t.Fatal(err)
	}
	a, err := mk(adminA, "a", true, "ga")
	if err != nil {
		t.Fatal(err)
	}
	ab, err := mk(global, "ab", true, "ga", "gb")
	if err != nil {
		t.Fatal(err)
	}
	// A scoped administrator cannot create outside their groups.
	if _, err = mk(adminA, "x1", false); err == nil {
		t.Error("a scoped administrator created a secret for all node groups")
	}
	if _, err = mk(adminA, "x2", true, "gb"); !errors.Is(err, ErrForbidden) {
		t.Errorf("foreign group: %v", err)
	}
	if _, err = mk(adminA, "x3", true, "ga", "gb"); !errors.Is(err, ErrForbidden) {
		t.Errorf("partly foreign groups: %v", err)
	}
	if _, err = mk(Access{User: "nobody"}, "x4", true, "ga"); !errors.Is(err, ErrForbidden) {
		t.Errorf("no groups: %v", err)
	}

	names := func(acc Access) string {
		recs, lerr := st.List(ctx, acc)
		if lerr != nil {
			t.Fatal(lerr)
		}
		var out []string
		for _, r := range recs {
			out = append(out, r.Name)
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		acc  Access
		want string
	}{{global, "a,ab,all"}, {adminA, "a,ab"}, {adminB, "ab"}, {Access{User: "nobody"}, ""}} {
		if got := names(c.acc); got != c.want {
			t.Errorf("%s sees %q, want %q", c.acc.User, got, c.want)
		}
	}
	// The groups of others are not shown.
	got, err := st.Get(ctx, adminB, ab.ID)
	if err != nil || strings.Join(got.GroupIDs, ",") != "gb" {
		t.Errorf("bob sees groups %v (%v)", got, err)
	}
	if _, err = st.Get(ctx, adminB, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a secret of another group must look absent: %v", err)
	}
	if _, err = st.Get(ctx, adminA, all.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a secret for all groups must look absent to a scoped administrator: %v", err)
	}

	// Changing needs every group of the secret.
	if _, err = st.Replace(ctx, adminA, ab.ID, NewValue("x")); !errors.Is(err, ErrForbidden) {
		t.Errorf("replace of a shared secret: %v", err)
	}
	if err = st.Delete(ctx, adminB, ab.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("delete of a shared secret: %v", err)
	}
	if _, err = st.Replace(ctx, adminB, a.ID, NewValue("x")); !errors.Is(err, ErrNotFound) {
		t.Errorf("replace of a foreign secret: %v", err)
	}
	if _, err = st.Replace(ctx, adminAB, ab.ID, NewValue("x")); err != nil {
		t.Errorf("an administrator of all groups may replace: %v", err)
	}
	if _, err = st.Replace(ctx, adminA, a.ID, NewValue("x")); err != nil {
		t.Errorf("own secret: %v", err)
	}
	// Widening the scope needs the groups too.
	gb := []string{"ga", "gb"}
	if _, err = st.Update(ctx, adminA, a.ID, UpdateInput{GroupIDs: &gb}); !errors.Is(err, ErrForbidden) {
		t.Errorf("widening to a foreign group: %v", err)
	}
	no := false
	if _, err = st.Update(ctx, adminA, a.ID, UpdateInput{Scoped: &no}); err == nil {
		t.Error("a scoped administrator made a secret global")
	}
	if !st.CanManage(adminAB, ab) || st.CanManage(adminA, ab) || st.CanManage(adminA, all) {
		t.Error("CanManage")
	}

	// Delivery: only to nodes of the groups.
	if _, err = st.ResolveForNode(ctx, a.ID, []string{"gb"}); !errors.Is(err, ErrNotForNode) {
		t.Errorf("a node of another group got the secret: %v", err)
	}
	if _, err = st.ResolveForNode(ctx, a.ID, nil); !errors.Is(err, ErrNotForNode) {
		t.Errorf("a node without groups got the secret: %v", err)
	}
	if _, err = st.ResolveForNode(ctx, a.ID, []string{"gz", "ga"}); err != nil {
		t.Errorf("a node of the group: %v", err)
	}
	if _, err = st.ResolveForNode(ctx, all.ID, nil); err != nil {
		t.Errorf("a secret for all groups: %v", err)
	}
	// The server's own use never takes a scoped secret.
	if _, err = st.ResolveInternal(ctx, a.ID); err == nil {
		t.Error("the server used a scoped secret for itself")
	}
	if _, err = st.ResolveInternal(ctx, all.ID); err != nil {
		t.Error(err)
	}

	// References in a policy are checked against the author.
	if err = st.CheckRefs(ctx, adminB, `{"psk":"`+Ref(a.ID)+`"}`); err == nil {
		t.Error("a reference to a foreign secret was accepted")
	}
	if err = st.CheckRefs(ctx, adminA, `{"psk":"`+Ref(a.ID)+`","k":"`+Ref(ab.ID)+`"}`); err != nil {
		t.Error(err)
	}
	if err = st.CheckRefs(ctx, global, `{"psk":"`+Ref("11111111-1111-4111-8111-111111111111")+`"}`); err == nil {
		t.Error("a reference to nothing was accepted")
	}
}

func TestRotationAndUse(t *testing.T) {
	st, repo := newTestStore(t)
	var events []Event
	var resynced [][]string
	st.OnAudit(func(_ context.Context, e *Event) { events = append(events, *e) })
	st.OnChanged(func(g []string) { resynced = append(resynced, g) })

	rec, err := st.Create(ctx, global, &CreateInput{Name: "psk", Value: NewValue("one")})
	if err != nil {
		t.Fatal(err)
	}
	repo.policies = []database.SecretUser{
		{PolicyID: "p1", Name: "Wi-Fi", Type: "Network", Content: `{"psk":"` + Ref(rec.ID) + `"}`},
		{PolicyID: "p2", Name: "Other", Type: "Network", Content: `{"psk":"plain"}`},
	}
	repo.groups["p1"] = []string{"g1", "g2"}

	used, err := st.UsedBy(ctx)
	if err != nil || len(used[rec.ID]) != 1 || used[rec.ID][0].Name != "Wi-Fi" {
		t.Fatalf("used by: %v %v", used, err)
	}
	var inUse *InUseError
	if err = st.Delete(ctx, global, rec.ID); !errors.As(err, &inUse) || inUse.Policies[0] != "Wi-Fi" {
		t.Fatalf("delete while in use: %v", err)
	}
	if _, err = st.Replace(ctx, global, rec.ID, NewValue("two")); err != nil {
		t.Fatal(err)
	}
	if len(resynced) != 1 || strings.Join(resynced[0], ",") != "g1,g2" {
		t.Errorf("nodes told to fetch again: %v", resynced)
	}
	v, err := st.ResolveForNode(ctx, rec.ID, nil)
	if err != nil || v.RevealString() != "two" {
		t.Errorf("after replace: %v", err)
	}
	repo.policies = nil
	if err = st.Delete(ctx, global, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ResolveForNode(ctx, rec.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	var actions []string
	for _, e := range events {
		actions = append(actions, e.Action)
		if e.Actor != "root" || !e.Success {
			t.Errorf("event %+v", e)
		}
		if strings.Contains(fmt.Sprintf("%+v", e), "one") || strings.Contains(fmt.Sprintf("%+v", e), "two") {
			t.Errorf("an audit event shows a value: %+v", e)
		}
	}
	if got := strings.Join(actions, ","); got != "secret.create,secret.replace,secret.delete" {
		t.Errorf("audit trail: %s", got)
	}
}

func TestCreateForPolicyInheritsTheAuthorsScope(t *testing.T) {
	st, repo := newTestStore(t)
	id, err := st.CreateForPolicy(WithAccess(ctx, adminAB), "Office: wifi Wi-Fi passphrase", "passphrase", NewValue("v"))
	if err != nil {
		t.Fatal(err)
	}
	if rec := repo.rows[id]; !rec.Scoped || strings.Join(rec.GroupIDs, ",") != "ga,gb" || rec.CreatedBy != "carol" {
		t.Errorf("scoped author: %+v", rec)
	}
	// The same field entered again gets a numbered name.
	id2, err := st.CreateForPolicy(WithAccess(ctx, adminAB), "Office: wifi Wi-Fi passphrase", "passphrase", NewValue("v"))
	if err != nil || id2 == id || repo.rows[id2].Name == repo.rows[id].Name {
		t.Errorf("second secret: %v", err)
	}
	gid, err := st.CreateForPolicy(WithAccess(ctx, global), "Global: psk", "key", NewValue("v"))
	if err != nil || repo.rows[gid].Scoped {
		t.Errorf("global author: %v", err)
	}
	if sid, serr := st.CreateForPolicy(ctx, "Startup: psk", "key", NewValue("v")); serr != nil || repo.rows[sid].Scoped {
		t.Errorf("the server itself: %v", serr)
	}
	if _, err = st.CreateForPolicy(WithAccess(ctx, Access{User: "nobody"}), "X: psk", "key", NewValue("v")); err == nil {
		t.Error("an author without node groups created a secret")
	}
}

func TestRewrapAfterKeyRotation(t *testing.T) {
	oldKey := kekFile(t)
	repo := newMemRepo()
	st, err := NewStore(repo, BackendBuiltin, NewBuiltinBackend(sealer(t, escrow.FileKEKConfig{Path: oldKey, ID: "k1"})))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.Create(ctx, global, &CreateInput{Name: "n", Value: NewValue("rotate-me")})
	if err != nil {
		t.Fatal(err)
	}
	rotated := sealer(t, escrow.FileKEKConfig{Path: kekFile(t), ID: "k2", PreviousFiles: map[string]string{"k1": oldKey}})
	st2, err := NewStore(repo, BackendBuiltin, NewBuiltinBackend(rotated))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = st2.Rewrap(ctx, adminA); !errors.Is(err, ErrForbidden) {
		t.Errorf("rewrap by a scoped administrator: %v", err)
	}
	changed, failed, err := st2.Rewrap(ctx, global)
	if err != nil || changed != 1 || failed != 0 {
		t.Fatalf("rewrap: %d %d %v", changed, failed, err)
	}
	if repo.rows[rec.ID].KEKID != "k2" {
		t.Errorf("kek id = %s", repo.rows[rec.ID].KEKID)
	}
	if changed, _, _ = st2.Rewrap(ctx, global); changed != 0 {
		t.Error("a second rewrap changed records")
	}
	v, err := st2.ResolveForNode(ctx, rec.ID, nil)
	if err != nil || v.RevealString() != "rotate-me" {
		t.Errorf("after rewrap: %v", err)
	}
}

// fakeVault implements the parts of the Vault HTTP API the backends use.
type fakeVault struct {
	mu       sync.Mutex
	kv       map[string]map[string]any
	keyVer   int
	logins   int
	down     bool
	requests []string
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	body, _ := io.ReadAll(r.Body)
	var in map[string]any
	_ = json.Unmarshal(body, &in)
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	if f.down {
		// An error body that echoes what it was sent, as a careless proxy might.
		http.Error(w, "upstream failed for "+string(body), http.StatusBadGateway)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == "auth/approle/login" {
		if in["role_id"] != "role" || in["secret_id"] != "sid" {
			http.Error(w, "denied", http.StatusBadRequest)
			return
		}
		f.logins++
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "tok", "lease_duration": 3600}})
		return
	}
	if r.Header.Get("X-Vault-Token") != "tok" {
		http.Error(w, "permission denied", http.StatusForbidden)
		return
	}
	switch {
	case path == "auth/token/lookup-self" || path == "transit/keys/bor":
		reply(map[string]any{})
	case path == "transit/encrypt/bor":
		reply(map[string]any{"ciphertext": fmt.Sprintf("vault:v%d:%s", f.keyVer, rot13(in["plaintext"].(string)))})
	case path == "transit/decrypt/bor":
		parts := strings.SplitN(in["ciphertext"].(string), ":", 3)
		if len(parts) != 3 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		reply(map[string]any{"plaintext": rot13(parts[2])})
	case path == "transit/rewrap/bor":
		parts := strings.SplitN(in["ciphertext"].(string), ":", 3)
		reply(map[string]any{"ciphertext": fmt.Sprintf("vault:v%d:%s", f.keyVer, parts[2])})
	case strings.HasPrefix(path, "secret/data/"):
		key := strings.TrimPrefix(path, "secret/data/")
		if r.Method == http.MethodPost {
			f.kv[key], _ = in["data"].(map[string]any)
			reply(map[string]any{})
			return
		}
		data, ok := f.kv[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		reply(map[string]any{"data": data})
	case strings.HasPrefix(path, "secret/metadata/") && r.Method == http.MethodDelete:
		delete(f.kv, strings.TrimPrefix(path, "secret/metadata/"))
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// rot13 stands in for encryption: the ciphertext differs from the
// plaintext and decrypts with the same call.
func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func vaultStore(t *testing.T, def string) (*Store, *memRepo, *fakeVault) {
	t.Helper()
	fv := &fakeVault{kv: map[string]map[string]any{}, keyVer: 1}
	srv := httptest.NewServer(fv)
	t.Cleanup(srv.Close)
	sid := filepath.Join(t.TempDir(), "sid")
	if err := os.WriteFile(sid, []byte("sid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewVaultClient(&VaultConfig{Address: srv.URL, AuthMethod: "approle", RoleID: "role", SecretIDFile: sid, TransitKey: "bor"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewVaultTransitBackend(client)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := NewVaultKVBackend(client)
	if err != nil {
		t.Fatal(err)
	}
	repo := newMemRepo()
	st, err := NewStore(repo, def, NewBuiltinBackend(escrow.NewService(nil)), tr, kv)
	if err != nil {
		t.Fatal(err)
	}
	return st, repo, fv
}

func TestVaultTransit(t *testing.T) {
	st, repo, fv := vaultStore(t, BackendVaultTransit)
	const marker = "MARKER-transit-value"
	rec, err := st.Create(ctx, global, &CreateInput{Name: "t", Value: NewValue(marker)})
	if err != nil {
		t.Fatal(err)
	}
	row := repo.rows[rec.ID]
	if row.Backend != BackendVaultTransit || !strings.HasPrefix(string(row.Ciphertext), "vault:v1:") || strings.Contains(repo.dump(), marker) {
		t.Fatalf("stored: %+v", row)
	}
	v, err := st.ResolveForNode(ctx, rec.ID, nil)
	if err != nil || v.RevealString() != marker {
		t.Fatalf("resolve: %v", err)
	}
	// A ciphertext of another secret is refused.
	other, err := st.Create(ctx, global, &CreateInput{Name: "o", Value: NewValue("other")})
	if err != nil {
		t.Fatal(err)
	}
	repo.rows[other.ID].Ciphertext = append([]byte(nil), row.Ciphertext...)
	if _, err = st.ResolveForNode(ctx, other.ID, nil); err == nil {
		t.Error("a ciphertext copied from another secret was accepted")
	}
	repo.rows[other.ID].Ciphertext = nil
	delete(repo.rows, other.ID)

	fv.keyVer = 2
	changed, failed, err := st.Rewrap(ctx, global)
	if err != nil || changed != 1 || failed != 0 {
		t.Fatalf("rewrap: %d %d %v", changed, failed, err)
	}
	if !strings.HasPrefix(string(repo.rows[rec.ID].Ciphertext), "vault:v2:") {
		t.Error("the ciphertext was not rewrapped")
	}
	if v, err = st.ResolveForNode(ctx, rec.ID, nil); err != nil || v.RevealString() != marker {
		t.Errorf("after rewrap: %v", err)
	}
	if fv.logins != 1 {
		t.Errorf("signed in %d times", fv.logins)
	}

	// An outage: an error without the value or the answer of the server.
	fv.down = true
	_, err = st.Replace(ctx, global, rec.ID, NewValue("MARKER-during-outage"))
	if !errors.Is(err, ErrVaultUnavailable) || strings.Contains(err.Error(), "MARKER") || strings.Contains(err.Error(), "upstream") {
		t.Errorf("outage error: %v", err)
	}
	if _, err = st.ResolveForNode(ctx, rec.ID, nil); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("resolve during an outage: %v", err)
	}
	if repo.rows[rec.ID].Version != 1 {
		t.Error("a failed replace changed the record")
	}
	if st.Health(ctx)[BackendVaultTransit] == "" {
		t.Error("health must report the outage")
	}
}

func TestVaultKV(t *testing.T) {
	st, repo, fv := vaultStore(t, BackendVaultKV)
	const marker = "MARKER-kv-value"
	rec, err := st.Create(ctx, global, &CreateInput{Name: "k", Value: NewValue(marker)})
	if err != nil {
		t.Fatal(err)
	}
	row := repo.rows[rec.ID]
	if row.ExternalRef != "bor/"+rec.ID || len(row.Ciphertext) != 0 || strings.Contains(repo.dump(), marker) {
		t.Fatalf("stored: %+v", row)
	}
	if fv.kv["bor/"+rec.ID]["value"] != marker {
		t.Fatal("the value did not reach the external store")
	}
	if v, rerr := st.ResolveForNode(ctx, rec.ID, nil); rerr != nil || v.RevealString() != marker {
		t.Fatalf("resolve: %v", rerr)
	}
	if err = st.Delete(ctx, global, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := fv.kv["bor/"+rec.ID]; ok {
		t.Error("the value stayed in the external store")
	}

	// A value another team maintains: read, never written or deleted.
	fv.kv["network/wifi"] = map[string]any{"value": "ext-default", "psk": "ext-psk"}
	ext, err := st.Create(ctx, global, &CreateInput{Name: "ext", ExternalRef: "network/wifi#psk"})
	if err != nil {
		t.Fatal(err)
	}
	if v, rerr := st.ResolveForNode(ctx, ext.ID, nil); rerr != nil || v.RevealString() != "ext-psk" {
		t.Fatalf("external: %v", rerr)
	}
	if _, err = st.Replace(ctx, global, ext.ID, NewValue("x")); !errors.Is(err, ErrExternal) {
		t.Errorf("replace of an external value: %v", err)
	}
	fv.kv["network/wifi"]["psk"] = "ext-rotated"
	if v, rerr := st.ResolveForNode(ctx, ext.ID, nil); rerr != nil || v.RevealString() != "ext-rotated" {
		t.Errorf("a value rotated outside is not picked up: %v", rerr)
	}
	if err = st.Delete(ctx, global, ext.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := fv.kv["network/wifi"]; !ok {
		t.Error("deleting the secret deleted what others maintain")
	}
	var verr *ValidationError
	if _, err = st.Create(ctx, global, &CreateInput{Name: "missing", ExternalRef: "network/none"}); !errors.As(err, &verr) {
		t.Errorf("a wrong path: %v", err)
	}
	if _, err = st.Create(ctx, global, &CreateInput{Name: "bad", ExternalRef: "../sys/raw"}); !errors.As(err, &verr) {
		t.Errorf("a path outside the mount: %v", err)
	}
	// Any path the server can read is more than one node group.
	if _, err = st.Create(ctx, adminA, &CreateInput{Name: "scoped-ext", ExternalRef: "network/wifi", Scoped: true, GroupIDs: []string{"ga"}}); !errors.As(err, &verr) {
		t.Errorf("an external path by a scoped administrator: %v", err)
	}
}

func TestVaultConfig(t *testing.T) {
	for _, cfg := range []*VaultConfig{
		{Address: "vault.example.org"}, {Address: "ftp://x"}, {Address: "https://x"},
		{Address: "https://x", AuthMethod: "approle"}, {Address: "https://x", AuthMethod: "kubernetes"},
		{Address: "https://x", AuthMethod: "ldap", TokenFile: "/x"}, {Address: "https://x", TokenFile: "/x", CAFile: "/nonexistent"},
	} {
		if _, err := NewVaultClient(cfg); err == nil {
			t.Errorf("%+v was accepted", cfg)
		}
	}
	for _, ref := range []string{"", "/abs", "a/../b", "a b", "a//b", "a/b#" + strings.Repeat("f", 200)} {
		if _, _, err := ParseExternalRef(ref); err == nil {
			t.Errorf("path %q was accepted", ref)
		}
	}
	if p, f, err := ParseExternalRef("team/app#token"); err != nil || p != "team/app" || f != "token" {
		t.Errorf("%s %s %v", p, f, err)
	}
}

// TestCanary puts a marker through every operation and looks for it in
// everything the server writes down.
func TestCanary(t *testing.T) {
	const marker = "CANARY-7f3a91c2-value"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	var written strings.Builder
	record := func(v any) {
		enc, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&written, "%s\n%v\n%+v\n", enc, v, v)
	}
	run := func(st *Store, repo *memRepo, fv *fakeVault) {
		st.OnAudit(func(_ context.Context, e *Event) { record(e) })
		rec, err := st.Create(ctx, global, &CreateInput{Name: "canary", Kind: "token", Value: NewValue(marker)})
		if err != nil {
			t.Fatal(err)
		}
		record(rec)
		repo.policies = []database.SecretUser{{PolicyID: "p", Name: "P", Type: "Network", Content: `{"psk":"` + Ref(rec.ID) + `"}`}}
		if rec, err = st.Replace(ctx, global, rec.ID, NewValue(marker+"-2")); err != nil {
			t.Fatal(err)
		}
		record(rec)
		// Failures: every kind of refusal.
		_, err = st.Create(ctx, global, &CreateInput{Name: "canary", Value: NewValue(marker)})
		record(fmt.Sprint(err))
		_, err = st.Create(ctx, global, &CreateInput{Name: "big", Value: NewValue(marker + strings.Repeat("x", maxValueLen))})
		record(fmt.Sprint(err))
		_, err = st.Create(ctx, global, &CreateInput{Name: "nul", Value: NewValue(marker + "\x00")})
		record(fmt.Sprint(err))
		_, err = st.Replace(ctx, adminA, rec.ID, NewValue(marker))
		record(fmt.Sprint(err))
		record(fmt.Sprint(st.Delete(ctx, global, rec.ID)))
		record(fmt.Sprint(st.CheckRefs(ctx, adminA, `{"psk":"`+Ref(rec.ID)+`","other":"`+marker+`"}`)))
		_, err = st.ResolveForNode(ctx, rec.ID, []string{"gz"})
		record(fmt.Sprint(err))
		// A damaged record.
		row := repo.rows[rec.ID]
		saved := append([]byte(nil), row.Ciphertext...)
		row.Ciphertext = []byte("vault:v1:damaged")
		_, err = st.ResolveForNode(ctx, rec.ID, nil)
		record(fmt.Sprint(err))
		row.Ciphertext = saved
		if fv != nil {
			fv.down = true
			_, err = st.Replace(ctx, global, rec.ID, NewValue(marker+"-3"))
			record(fmt.Sprint(err))
			_, _, err = st.Rewrap(ctx, global)
			record(fmt.Sprint(err))
			fv.down = false
		}
		_, _, err = st.Rewrap(ctx, global)
		record(fmt.Sprint(err))
		recs, _ := st.List(ctx, global)
		record(recs)
		used, _ := st.UsedBy(ctx)
		record(used)
		record(st.Health(ctx))
		// Columns of the database, except the value in an external store.
		written.WriteString(repo.dump())
	}
	st, repo := newTestStore(t)
	run(st, repo, nil)
	vs, vrepo, fv := vaultStore(t, BackendVaultTransit)
	run(vs, vrepo, fv)

	for name, text := range map[string]string{"log": logs.String(), "records, events and errors": written.String()} {
		if strings.Contains(text, marker) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(marker))) {
			t.Errorf("the value appears in the %s", name)
		}
	}
	if written.Len() < 2000 {
		t.Fatalf("the canary looked at too little (%d bytes)", written.Len())
	}
}
