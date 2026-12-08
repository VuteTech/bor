// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package portals

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestKeyFileEdit(t *testing.T) {
	tests := []struct {
		name string
		in   string
		edit func(*KeyFile)
		want string
	}{
		{"set in empty file", "", func(k *KeyFile) { k.Set("preferred", "a", "none") }, "[preferred]\na=none\n"},
		{"replace keeps comments", "# c\n[g]\n# about a\na=1\nb=2\n", func(k *KeyFile) { k.Set("g", "a", "9") }, "# c\n[g]\n# about a\na=9\nb=2\n"},
		{"add to existing group before the next one", "[g]\na=1\n\n[h]\nx=1\n", func(k *KeyFile) { k.Set("g", "b", "2") }, "[g]\na=1\nb=2\n\n[h]\nx=1\n"},
		{"new group after content", "[g]\na=1\n", func(k *KeyFile) { k.Set("h", "x", "1") }, "[g]\na=1\n\n[h]\nx=1\n"},
		{"remove last key drops the group", "[g]\na=1\n\n[h]\nx=1\n", func(k *KeyFile) { k.Remove("h", "x") }, "[g]\na=1\n\n"},
		{"remove keeps other keys", "[g]\na=1\nb=2\n", func(k *KeyFile) { k.Remove("g", "a") }, "[g]\nb=2\n"},
		{"list round trip", "[Context]\nfilesystems=home;!host;\n", func(k *KeyFile) {
			k.SetList("Context", "filesystems", append(k.List("Context", "filesystems"), "!xdg-documents"))
		}, "[Context]\nfilesystems=home;!host;!xdg-documents;\n"},
		{"empty list removes the key", "[Context]\ndevices=!all;\n", func(k *KeyFile) { k.SetList("Context", "devices", nil) }, ""},
		{"same key in another group is not touched", "[a]\nk=1\n[b]\nk=2\n", func(k *KeyFile) { k.Set("b", "k", "3") }, "[a]\nk=1\n[b]\nk=3\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := ParseKeyFile([]byte(tt.in))
			tt.edit(k)
			if got := string(k.Bytes()); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestApplyFileCreatesAndRemoves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "org.example.App")
	st := &FileState{}
	want := FileDesired{
		Tokens: []TokenDeny{{"Context", "filesystems", "home"}, {"Context", "devices", "all"}},
		Keys:   []KeySet{{"Session Bus Policy", "org.freedesktop.secrets", "none"}},
	}
	changed, err := ApplyFile(path, want, st, writeFile)
	if err != nil || !changed {
		t.Fatalf("apply: changed=%v err=%v", changed, err)
	}
	wantText := "[Context]\ndevices=!all;\nfilesystems=!home;\n\n[Session Bus Policy]\norg.freedesktop.secrets=none\n"
	if got := read(t, path); got != wantText {
		t.Fatalf("content %q, want %q", got, wantText)
	}
	if missing, _ := MissingInFile(path, want); len(missing) != 0 {
		t.Errorf("missing after apply: %v", missing)
	}
	if changed, _ = ApplyFile(path, want, st, writeFile); changed {
		t.Error("second apply must not change the file")
	}
	if changed, err = ApplyFile(path, FileDesired{}, st, writeFile); err != nil || !changed {
		t.Fatalf("revert: changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file Bor created must be removed when nothing is left, stat err=%v", err)
	}
	if !st.Empty() {
		t.Errorf("state not empty after revert: %+v", st)
	}
}

func TestApplyFileKeepsForeignContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global")
	orig := "[Context]\nfilesystems=/etc/bor/xdg:ro;home:ro;\n\n[Environment]\nXDG_CONFIG_DIRS=/etc/bor/xdg\n\n[Session Bus Policy]\norg.a.B=talk\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &FileState{}
	want := FileDesired{
		Tokens: []TokenDeny{{"Context", "filesystems", "home"}},
		Keys:   []KeySet{{"Session Bus Policy", "org.a.B", "none"}},
	}
	if _, err := ApplyFile(path, want, st, writeFile); err != nil {
		t.Fatal(err)
	}
	got := read(t, path)
	wantText := "[Context]\nfilesystems=/etc/bor/xdg:ro;!home;\n\n[Environment]\nXDG_CONFIG_DIRS=/etc/bor/xdg\n\n[Session Bus Policy]\norg.a.B=none\n"
	if got != wantText {
		t.Fatalf("content %q, want %q", got, wantText)
	}
	if st.Created {
		t.Error("an existing file must not be recorded as created")
	}
	// A grant written back by hand is removed again and the first record stays.
	if err := os.WriteFile(path, []byte(strings.Replace(wantText, "!home", "home", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if missing, _ := MissingInFile(path, want); len(missing) != 1 {
		t.Errorf("expected the filesystem denial missing after tampering, got %v", missing)
	}
	if _, err := ApplyFile(path, want, st, writeFile); err != nil {
		t.Fatal(err)
	}
	if prior := st.Tokens["Context"+Sep+"filesystems"+Sep+"home"]; len(prior) != 1 || prior[0] != "home:ro" {
		t.Errorf("prior record changed: %v", prior)
	}
	// Reverting puts the original grant and bus policy back.
	if _, err := ApplyFile(path, FileDesired{}, st, writeFile); err != nil {
		t.Fatal(err)
	}
	got = read(t, path)
	for _, want := range []string{"home:ro;", "/etc/bor/xdg:ro;", "XDG_CONFIG_DIRS=/etc/bor/xdg"} {
		if !strings.Contains(got, want) {
			t.Errorf("after revert %q does not contain %q", got, want)
		}
	}
	if strings.Contains(got, "!home") {
		t.Errorf("denial left behind: %q", got)
	}
}

func TestApplyFileLeavesForeignDenial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global")
	orig := "[Context]\ndevices=!all;\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &FileState{}
	want := FileDesired{Tokens: []TokenDeny{{"Context", "devices", "all"}}}
	if changed, err := ApplyFile(path, want, st, writeFile); err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if _, err := ApplyFile(path, FileDesired{}, st, writeFile); err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); got != orig {
		t.Errorf("a denial that was there before Bor must stay, got %q", got)
	}
}

func TestRegrants(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "org.example.App")
	if err := os.WriteFile(path, []byte("[Context]\nfilesystems=home;!host;\ndevices=dri;\n\n[Session Bus Policy]\norg.a.B=talk\norg.c.D=none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := FileDesired{
		Tokens: []TokenDeny{{"Context", "filesystems", "home"}, {"Context", "filesystems", "host"}, {"Context", "devices", "all"}},
		Keys:   []KeySet{{"Session Bus Policy", "org.a.B", "none"}, {"Session Bus Policy", "org.c.D", "none"}},
	}
	back, err := Regrants(path, want)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Tokens) != 1 || back.Tokens[0].Token != "home" || len(back.Keys) != 1 || back.Keys[0].Key != "org.a.B" {
		t.Errorf("regrants = %+v", back)
	}
	if back, err := Regrants(filepath.Join(dir, "absent"), want); err != nil || !back.Empty() {
		t.Errorf("a missing file gives nothing back: %+v %v", back, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Regrants(link, want); err == nil {
		t.Error("a symbolic link must not be followed")
	}
}

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	st, err := LoadState(path)
	if err != nil || !st.Empty() {
		t.Fatalf("missing state: %+v %v", st, err)
	}
	st.Store = map[string]map[string]StorePrior{"1000": {"devices" + Sep + "camera" + Sep + "org.a.B": {Had: true, Prior: []string{"yes"}}}}
	if err = SaveState(path, st); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if p := got.Store["1000"]["devices"+Sep+"camera"+Sep+"org.a.B"]; !p.Had || len(p.Prior) != 1 || p.Prior[0] != "yes" {
		t.Errorf("round trip lost the record: %+v", got)
	}
	if err := SaveState(path, &State{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("an empty state must remove the file")
	}
}

func TestFileStateUnion(t *testing.T) {
	old := &FileState{
		Keys:   map[string]KeyPrior{"g" + Sep + "a": {Had: true, Prior: "1"}},
		Tokens: map[string][]string{"Context" + Sep + "filesystems" + Sep + "home": {"home"}},
	}
	later := &FileState{
		Created: true,
		Keys:    map[string]KeyPrior{"g" + Sep + "a": {Had: true, Prior: "changed"}, "g" + Sep + "b": {}},
		Tokens:  map[string][]string{"Context" + Sep + "devices" + Sep + "all": nil},
	}
	got := old.Union(later)
	if !got.Created || len(got.Keys) != 2 || len(got.Tokens) != 2 {
		t.Fatalf("union = %+v", got)
	}
	if got.Keys["g"+Sep+"a"].Prior != "1" {
		t.Errorf("the older record of a prior value must win, got %q", got.Keys["g"+Sep+"a"].Prior)
	}
	got.Tokens["Context"+Sep+"filesystems"+Sep+"home"][0] = "x"
	if old.Tokens["Context"+Sep+"filesystems"+Sep+"home"][0] != "home" {
		t.Error("the union must not share slices with its inputs")
	}
	var none *FileState
	if u := none.Union(nil); u == nil || !u.Empty() {
		t.Errorf("union of nothing = %+v", u)
	}
}
