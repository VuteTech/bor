// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package userdb

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testPasswd = `# local accounts
root:x:0:0:Super User:/root:/bin/bash
alice:x:1000:1000:Alice Example:/home/alice:/bin/zsh

+::::::
broken:x:notanumber:1:::
noshell:x:1001:100::/home/noshell
`

const testGroup = `root:x:0:
alice:x:1000:
users:x:100:noshell
wheel:x:10:alice, root
video:x:39:alice
`

// directory is what the fake getent and id know in addition to the files.
type directory struct {
	passwd  map[string]string // key (name or id) -> passwd line
	group   map[string]string // key (name or id) -> group line
	idG     map[string]string // user -> output of "id -G"
	missing map[string]bool   // commands that are not installed
	calls   []string
}

func (d *directory) run(_ context.Context, name string, args ...string) (out []byte, found bool, err error) {
	d.calls = append(d.calls, name+" "+strings.Join(args, " "))
	if d.missing[name] {
		return nil, false, nil
	}
	exit := errors.New("exit status 2")
	switch name {
	case "id":
		gids, ok := d.idG[args[len(args)-1]]
		if !ok {
			return nil, true, errors.New("exit status 1")
		}
		return []byte(gids + "\n"), true, nil
	case "getent":
		table := d.passwd
		if args[0] == "group" {
			table = d.group
		}
		var b strings.Builder
		for _, key := range args[1:] {
			line, ok := table[key]
			if !ok {
				err = exit
				continue
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
		return []byte(b.String()), true, err
	}
	return nil, false, nil
}

func newTestDB(t *testing.T, dir *directory) *DB {
	t.Helper()
	tmp := t.TempDir()
	passwd := filepath.Join(tmp, "passwd")
	group := filepath.Join(tmp, "group")
	if err := os.WriteFile(passwd, []byte(testPasswd), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(group, []byte(testGroup), 0o600); err != nil {
		t.Fatal(err)
	}
	return &DB{passwdFile: passwd, groupFile: group, run: dir.run}
}

func newDirectory() *directory {
	return &directory{
		passwd: map[string]string{
			"bob@example.com": "bob@example.com:*:70001:70000:Bob:/home/bob@example.com:/bin/bash",
			"70001":           "bob@example.com:*:70001:70000:Bob:/home/bob@example.com:/bin/bash",
			// getent reads an all-digit key as an id.
			"1000": "alice:x:1000:1000:Alice Example:/home/alice:/bin/zsh",
		},
		group: map[string]string{
			"domain users@example.com": "domain users@example.com:*:70000:",
			"70000":                    "domain users@example.com:*:70000:",
			"staff@example.com":        "staff@example.com:*:70010:bob@example.com",
			"70010":                    "staff@example.com:*:70010:bob@example.com",
		},
		idG: map[string]string{
			"bob@example.com": "70000 70010 39 70099",
			"alice":           "1000 10 39",
		},
		missing: map[string]bool{},
	}
}

func TestLookupUser(t *testing.T) {
	tests := []struct {
		name     string
		key      string
		want     *User
		wantCmds int
	}{
		{"local", "alice", &User{Name: "alice", UID: 1000, GID: 1000, Gecos: "Alice Example", HomeDir: "/home/alice", Shell: "/bin/zsh"}, 0},
		{"local without shell", "noshell", &User{Name: "noshell", UID: 1001, GID: 100, HomeDir: "/home/noshell"}, 0},
		{"directory", "bob@example.com", &User{Name: "bob@example.com", UID: 70001, GID: 70000, Gecos: "Bob", HomeDir: "/home/bob@example.com", Shell: "/bin/bash"}, 1},
		{"unknown", "carol", nil, 1},
		{"digits are not an id", "1000", nil, 1},
		{"malformed line", "broken", nil, 1},
		{"option-like", "-s", nil, 0},
		{"with colon", "a:b", nil, 0},
		{"empty", "", nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := newDirectory()
			got, err := newTestDB(t, dir).LookupUser(tc.key)
			if tc.want == nil {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("err = %v, want ErrNotFound", err)
				}
			} else if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
			if len(dir.calls) != tc.wantCmds {
				t.Errorf("commands run: %v, want %d", dir.calls, tc.wantCmds)
			}
		})
	}
}

func TestLookupUserID(t *testing.T) {
	tests := []struct {
		name     string
		uid      uint32
		wantName string
		wantCmds int
	}{
		{"local", 0, "root", 0},
		{"directory", 70001, "bob@example.com", 1},
		{"unknown", 4242, "", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := newDirectory()
			got, err := newTestDB(t, dir).LookupUserID(tc.uid)
			if tc.wantName == "" {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("err = %v, want ErrNotFound", err)
				}
			} else if err != nil || got.Name != tc.wantName || got.UID != tc.uid {
				t.Fatalf("got %+v, %v; want %s", got, err, tc.wantName)
			}
			if len(dir.calls) != tc.wantCmds {
				t.Errorf("commands run: %v, want %d", dir.calls, tc.wantCmds)
			}
		})
	}
}

func TestLookupGroup(t *testing.T) {
	dir := newDirectory()
	db := newTestDB(t, dir)

	g, err := db.LookupGroup("wheel")
	if err != nil || g.GID != 10 || !reflect.DeepEqual(g.Members, []string{"alice", "root"}) {
		t.Fatalf("wheel: %+v, %v", g, err)
	}
	if len(dir.calls) != 0 {
		t.Errorf("a local group ran %v", dir.calls)
	}

	g, err = db.LookupGroup("domain users@example.com")
	if err != nil || g.GID != 70000 {
		t.Fatalf("directory group: %+v, %v", g, err)
	}

	g, err = db.LookupGroupID(70010)
	if err != nil || g.Name != "staff@example.com" {
		t.Fatalf("directory group by id: %+v, %v", g, err)
	}

	g, err = db.LookupGroupID(39)
	if err != nil || g.Name != "video" {
		t.Fatalf("local group by id: %+v, %v", g, err)
	}

	for _, name := range []string{"nosuch", "-x", ""} {
		if _, err := db.LookupGroup(name); !errors.Is(err, ErrNotFound) {
			t.Errorf("LookupGroup(%q) err = %v, want ErrNotFound", name, err)
		}
	}
	if _, err := db.LookupGroupID(4242); !errors.Is(err, ErrNotFound) {
		t.Errorf("LookupGroupID(4242) err = %v, want ErrNotFound", err)
	}
}

func TestGroupNames(t *testing.T) {
	tests := []struct {
		name      string
		user      string
		missing   []string
		want      []string
		wantCalls []string
	}{
		{
			name:      "local user",
			user:      "alice",
			want:      []string{"alice", "wheel", "video"},
			wantCalls: []string{"id -G alice"},
		},
		{
			// 70099 has no entry and is left out; the three directory ids
			// go to getent in one call.
			name:      "directory user",
			user:      "bob@example.com",
			want:      []string{"domain users@example.com", "staff@example.com", "video"},
			wantCalls: []string{"id -G bob@example.com", "getent group 70000 70010 70099"},
		},
		{
			name:      "without id the local files answer",
			user:      "alice",
			missing:   []string{"id"},
			want:      []string{"alice", "wheel", "video"},
			wantCalls: []string{"id -G alice"},
		},
		{
			name:      "primary group from the local files",
			user:      "noshell",
			missing:   []string{"id", "getent"},
			want:      []string{"users"},
			wantCalls: []string{"id -G noshell"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := newDirectory()
			for _, m := range tc.missing {
				dir.missing[m] = true
			}
			got, err := newTestDB(t, dir).GroupNames(tc.user)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
			if !reflect.DeepEqual(dir.calls, tc.wantCalls) {
				t.Errorf("commands run: %v, want %v", dir.calls, tc.wantCalls)
			}
		})
	}

	dir := newDirectory()
	if _, err := newTestDB(t, dir).GroupNames("carol"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: err = %v, want ErrNotFound", err)
	}
}

func TestMissingFiles(t *testing.T) {
	dir := newDirectory()
	db := &DB{passwdFile: "/nonexistent/passwd", groupFile: "/nonexistent/group", run: dir.run}
	if u, err := db.LookupUser("bob@example.com"); err != nil || u.UID != 70001 {
		t.Fatalf("got %+v, %v", u, err)
	}
	if _, err := db.LookupUser("alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

// TestSystem checks the real database of the machine that runs the test:
// the current user resolves, and getent agrees where it is installed.
func TestSystem(t *testing.T) {
	u, err := Current()
	if err != nil {
		t.Skipf("the current user has no passwd entry: %v", err)
	}
	if int(u.UID) != os.Getuid() {
		t.Fatalf("Current() uid = %d, want %d", u.UID, os.Getuid())
	}
	byName, err := LookupUser(u.Name)
	if err != nil || byName.UID != u.UID {
		t.Fatalf("LookupUser(%q) = %+v, %v", u.Name, byName, err)
	}
	g, err := LookupGroupID(u.GID)
	if err != nil {
		t.Skipf("the primary group has no entry: %v", err)
	}
	names, err := GroupNames(u.Name)
	if err != nil {
		t.Fatalf("GroupNames(%q): %v", u.Name, err)
	}
	found := false
	for _, n := range names {
		found = found || n == g.Name
	}
	if !found {
		t.Errorf("GroupNames(%q) = %v, primary group %q is missing", u.Name, names, g.Name)
	}

	if _, lerr := exec.LookPath("id"); lerr != nil {
		return
	}
	out, err := exec.Command("id", "-G", u.Name).Output()
	if err != nil {
		t.Skipf("id -G: %v", err)
	}
	if want := len(strings.Fields(string(out))); len(names) > want {
		t.Errorf("GroupNames returned %d groups, id -G lists %d", len(names), want)
	}
}
