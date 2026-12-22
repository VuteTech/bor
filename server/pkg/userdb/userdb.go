// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package userdb looks up operating system users and groups without cgo.
//
// The standard os/user package asks the C library only when the binary is
// built with cgo. Without cgo it reads /etc/passwd and /etc/group and never
// sees the accounts of a directory service (SSSD, LDAP, winbind,
// systemd-homed). Bor binaries are built without cgo, so that they do not
// depend on the C library of the build host, and use this package instead.
//
// A lookup reads the local files first. What they do not hold is asked from
// the name service switch through the getent and id commands, which every
// supported distribution installs with its C library and core utilities.
// On a system without those commands the local files are the only source.
package userdb

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ErrNotFound is returned when no source knows the user or group.
var ErrNotFound = errors.New("not found in the user database")

// commandTimeout bounds one getent or id call. A directory service that is
// offline answers slowly, so the limit is generous.
const commandTimeout = 10 * time.Second

// User is one entry of the passwd database.
type User struct {
	Name    string
	UID     uint32
	GID     uint32 // primary group
	Gecos   string
	HomeDir string
	Shell   string
}

// Group is one entry of the group database.
type Group struct {
	Name    string
	GID     uint32
	Members []string // users that have the group as a supplementary group
}

// runFunc runs a command and returns its standard output. found is false
// when the command is not installed.
type runFunc func(ctx context.Context, name string, args ...string) (out []byte, found bool, err error)

// DB is a user database. The zero value is not usable; use the package
// functions, which work on the system database.
type DB struct {
	passwdFile string
	groupFile  string
	run        runFunc
}

var system = &DB{
	passwdFile: "/etc/passwd",
	groupFile:  "/etc/group",
	run:        runCommand,
}

// LookupUser finds a user by name.
func LookupUser(name string) (*User, error) { return system.LookupUser(name) }

// LookupUserID finds a user by numeric id.
func LookupUserID(uid uint32) (*User, error) { return system.LookupUserID(uid) }

// LookupGroup finds a group by name.
func LookupGroup(name string) (*Group, error) { return system.LookupGroup(name) }

// LookupGroupID finds a group by numeric id.
func LookupGroupID(gid uint32) (*Group, error) { return system.LookupGroupID(gid) }

// GroupNames returns the names of all groups a user belongs to, the primary
// group included.
func GroupNames(username string) ([]string, error) { return system.GroupNames(username) }

// Current returns the user the process runs as.
func Current() (*User, error) {
	return system.LookupUserID(uint32(os.Getuid())) //nolint:gosec // G115: a uid fits in 32 bits on Linux
}

// LookupUser finds a user by name.
func (d *DB) LookupUser(name string) (*User, error) {
	if !validKey(name) {
		return nil, fmt.Errorf("user %q: %w", name, ErrNotFound)
	}
	match := func(u *User) bool { return u.Name == name }
	if u := d.userFromFile(match); u != nil {
		return u, nil
	}
	// getent reads an all-digit key as a numeric id, so the answer for such
	// a key is some other account unless the names agree.
	u := d.userFromGetent(name)
	if u == nil || (allDigits(name) && u.Name != name) {
		return nil, fmt.Errorf("user %q: %w", name, ErrNotFound)
	}
	return u, nil
}

// LookupUserID finds a user by numeric id.
func (d *DB) LookupUserID(uid uint32) (*User, error) {
	match := func(u *User) bool { return u.UID == uid }
	if u := d.userFromFile(match); u != nil {
		return u, nil
	}
	if u := d.userFromGetent(strconv.FormatUint(uint64(uid), 10)); u != nil && u.UID == uid {
		return u, nil
	}
	return nil, fmt.Errorf("user id %d: %w", uid, ErrNotFound)
}

// LookupGroup finds a group by name.
func (d *DB) LookupGroup(name string) (*Group, error) {
	if !validKey(name) {
		return nil, fmt.Errorf("group %q: %w", name, ErrNotFound)
	}
	var found *Group
	d.groupsFromFile(func(g *Group) bool {
		if g.Name == name {
			found = g
		}
		return found == nil
	})
	if found != nil {
		return found, nil
	}
	for _, g := range d.groupsFromGetent(name) {
		if !allDigits(name) || g.Name == name {
			return g, nil
		}
	}
	return nil, fmt.Errorf("group %q: %w", name, ErrNotFound)
}

// LookupGroupID finds a group by numeric id.
func (d *DB) LookupGroupID(gid uint32) (*Group, error) {
	groups := d.groupsByID([]uint32{gid})
	if g, ok := groups[gid]; ok {
		return g, nil
	}
	return nil, fmt.Errorf("group id %d: %w", gid, ErrNotFound)
}

// GroupNames returns the names of all groups a user belongs to, the primary
// group included. Group ids that have no entry in the group database are
// left out.
func (d *DB) GroupNames(username string) ([]string, error) {
	if !validKey(username) {
		return nil, fmt.Errorf("user %q: %w", username, ErrNotFound)
	}
	gids, err := d.groupIDs(username)
	if err != nil {
		return nil, err
	}
	groups := d.groupsByID(gids)
	names := make([]string, 0, len(gids))
	for _, gid := range gids {
		if g, ok := groups[gid]; ok {
			names = append(names, g.Name)
		}
	}
	return names, nil
}

// groupIDs returns the ids of a user's groups, the primary group first.
// "id -G" asks the name service switch for the whole list, which covers
// directory groups; without it the list is built from the local files.
func (d *DB) groupIDs(username string) ([]uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	if out, found, err := d.run(ctx, "id", "-G", username); found && err == nil {
		var gids []uint32
		for f := range strings.FieldsSeq(string(out)) {
			gid, perr := strconv.ParseUint(f, 10, 32)
			if perr != nil {
				gids = nil
				break
			}
			gids = append(gids, uint32(gid))
		}
		if len(gids) > 0 {
			return gids, nil
		}
	}

	u, err := d.LookupUser(username)
	if err != nil {
		return nil, err
	}
	gids := []uint32{u.GID}
	d.groupsFromFile(func(g *Group) bool {
		if g.GID == u.GID {
			return true
		}
		if slices.Contains(g.Members, username) {
			gids = append(gids, g.GID)
		}
		return true
	})
	return gids, nil
}

// groupsByID resolves several group ids at once: from the local file where
// it knows them, and the rest with a single getent call.
func (d *DB) groupsByID(gids []uint32) map[uint32]*Group {
	want := make(map[uint32]bool, len(gids))
	for _, gid := range gids {
		want[gid] = true
	}
	out := make(map[uint32]*Group, len(gids))
	d.groupsFromFile(func(g *Group) bool {
		if _, done := out[g.GID]; want[g.GID] && !done {
			out[g.GID] = g
		}
		return len(out) < len(want)
	})

	var missing []string
	for _, gid := range gids {
		if _, ok := out[gid]; !ok {
			missing = append(missing, strconv.FormatUint(uint64(gid), 10))
		}
	}
	if len(missing) == 0 {
		return out
	}
	for _, g := range d.groupsFromGetent(missing...) {
		if _, done := out[g.GID]; want[g.GID] && !done {
			out[g.GID] = g
		}
	}
	return out
}

// userFromFile returns the first entry of the local passwd file that
// matches, or nil.
func (d *DB) userFromFile(match func(*User) bool) *User {
	data, err := os.ReadFile(d.passwdFile)
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if u := parseUser(sc.Text()); u != nil && match(u) {
			return u
		}
	}
	return nil
}

// groupsFromFile calls visit for every entry of the local group file until
// visit returns false.
func (d *DB) groupsFromFile(visit func(*Group) bool) {
	data, err := os.ReadFile(d.groupFile)
	if err != nil {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	// A group with many members makes a line longer than the default limit.
	sc.Buffer(make([]byte, 0, 64*1024), len(data)+1)
	for sc.Scan() {
		if g := parseGroup(sc.Text()); g != nil && !visit(g) {
			return
		}
	}
}

// userFromGetent asks the name service switch for one passwd entry.
func (d *DB) userFromGetent(key string) *User {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	// getent exits with 2 when the key is unknown; the output is then empty.
	out, _, _ := d.run(ctx, "getent", "passwd", key) //nolint:errcheck // an unknown key and a missing getent both mean "not found"
	for line := range strings.SplitSeq(string(out), "\n") {
		if u := parseUser(line); u != nil {
			return u
		}
	}
	return nil
}

// groupsFromGetent asks the name service switch for group entries. getent
// prints the entries it finds and exits with 2 when any key is unknown, so
// the output is used whatever the exit status.
func (d *DB) groupsFromGetent(keys ...string) []*Group {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	args := append([]string{"group"}, keys...)
	out, _, _ := d.run(ctx, "getent", args...) //nolint:errcheck // see above: partial output is valid
	var groups []*Group
	for line := range strings.SplitSeq(string(out), "\n") {
		if g := parseGroup(line); g != nil {
			groups = append(groups, g)
		}
	}
	return groups
}

// parseUser parses one passwd line: name:password:uid:gid:gecos:home:shell.
func parseUser(line string) *User {
	if skipLine(line) {
		return nil
	}
	f := strings.Split(line, ":")
	if len(f) < 6 || f[0] == "" {
		return nil
	}
	uid, err := strconv.ParseUint(f[2], 10, 32)
	if err != nil {
		return nil
	}
	gid, err := strconv.ParseUint(f[3], 10, 32)
	if err != nil {
		return nil
	}
	u := &User{Name: f[0], UID: uint32(uid), GID: uint32(gid), Gecos: f[4], HomeDir: f[5]}
	if len(f) > 6 {
		u.Shell = f[6]
	}
	return u
}

// parseGroup parses one group line: name:password:gid:member,member.
func parseGroup(line string) *Group {
	if skipLine(line) {
		return nil
	}
	f := strings.Split(line, ":")
	if len(f) < 3 || f[0] == "" {
		return nil
	}
	gid, err := strconv.ParseUint(f[2], 10, 32)
	if err != nil {
		return nil
	}
	g := &Group{Name: f[0], GID: uint32(gid)}
	if len(f) > 3 {
		for m := range strings.SplitSeq(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.Members = append(g.Members, m)
			}
		}
	}
	return g
}

// skipLine reports whether a line of a passwd or group file is not an
// entry: empty, a comment, or a NIS compatibility line ("+", "-").
func skipLine(line string) bool {
	line = strings.TrimSpace(line)
	return line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-'
}

// validKey reports whether a name can be a lookup key. A leading dash would
// be read as an option by getent and id, and a colon or a control character
// cannot be part of an entry.
func validKey(name string) bool {
	if name == "" || name[0] == '-' {
		return false
	}
	for _, r := range name {
		if r == ':' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// commandDirs are searched when a command is not on PATH, which a service
// environment may leave short.
var commandDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

func commandPath(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range commandDirs {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

func runCommand(ctx context.Context, name string, args ...string) (out []byte, found bool, err error) {
	path, ok := commandPath(name)
	if !ok {
		return nil, false, nil
	}
	out, err = exec.CommandContext(ctx, path, args...).Output() //nolint:gosec // G204: fixed commands; keys are checked by validKey or are numbers
	return out, true, err
}
