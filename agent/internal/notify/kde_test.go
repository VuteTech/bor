// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package notify

import (
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestParseSessionFile(t *testing.T) {
	content := `UID=1000
USER=testuser
ACTIVE=1
TYPE=x11
CLASS=user
SCOPE=session-2.scope
`
	props := parseSessionFile(content)

	tests := []struct {
		key, want string
	}{
		{"UID", "1000"},
		{"USER", "testuser"},
		{"ACTIVE", "1"},
		{"TYPE", "x11"},
		{"CLASS", "user"},
	}

	for _, tt := range tests {
		if got := props[tt.key]; got != tt.want {
			t.Errorf("props[%q] = %q, want %q", tt.key, got, tt.want)
		}
	}
}

func TestParseSessionFileEmpty(t *testing.T) {
	props := parseSessionFile("")
	if len(props) != 0 {
		t.Errorf("expected empty map, got %v", props)
	}
}

func TestParseSessionFileComments(t *testing.T) {
	content := `# comment
UID=1000
# another comment
USER=testuser
`
	props := parseSessionFile(content)
	if len(props) != 2 {
		t.Errorf("expected 2 entries, got %d", len(props))
	}
}

func TestNotifierCooldown(t *testing.T) {
	n := New()
	now := time.Now()
	cooldown := 5 * time.Minute

	// First notification should be allowed.
	if !n.shouldNotify(1000, now, cooldown) {
		t.Error("first notification should be allowed")
	}

	// Record it.
	n.recordNotification(1000, now)

	// Immediate retry should be blocked by cooldown.
	if n.shouldNotify(1000, now.Add(1*time.Second), cooldown) {
		t.Error("notification within cooldown should be blocked")
	}

	// After cooldown expires, should be allowed again.
	if !n.shouldNotify(1000, now.Add(6*time.Minute), cooldown) {
		t.Error("notification after cooldown should be allowed")
	}
}

func TestNotifierCooldownDifferentUIDs(t *testing.T) {
	n := New()
	now := time.Now()
	cooldown := 5 * time.Minute

	n.recordNotification(1000, now)

	// Different UID should not be affected by the first UID's cooldown.
	if !n.shouldNotify(1001, now, cooldown) {
		t.Error("different UID should not be affected by cooldown")
	}
}

func TestActiveGraphicalSessionsParsing(t *testing.T) {
	// Test the session file parsing logic with various session types.
	tests := []struct {
		name     string
		content  string
		wantType string
		isActive bool
	}{
		{
			name:     "x11 active",
			content:  "TYPE=x11\nACTIVE=1\nUID=1000\nUSER=test",
			wantType: "x11",
			isActive: true,
		},
		{
			name:     "wayland active",
			content:  "TYPE=wayland\nACTIVE=1\nUID=1000\nUSER=test",
			wantType: "wayland",
			isActive: true,
		},
		{
			name:     "tty session",
			content:  "TYPE=tty\nACTIVE=1\nUID=1000\nUSER=test",
			wantType: "tty",
			isActive: false,
		},
		{
			name:     "inactive x11",
			content:  "TYPE=x11\nACTIVE=0\nUID=1000\nUSER=test",
			wantType: "x11",
			isActive: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			props := parseSessionFile(tt.content)
			isGraphical := (props["TYPE"] == "x11" || props["TYPE"] == "wayland") && props["ACTIVE"] == "1"
			if isGraphical != tt.isActive {
				t.Errorf("isGraphical = %v, want %v", isGraphical, tt.isActive)
			}
		})
	}
}

func TestGraphicalSessionsIn(t *testing.T) {
	sessDir, runDir := t.TempDir(), t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(sessDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bus := func(uid string) {
		t.Helper()
		dir := filepath.Join(runDir, uid)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bus"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("10", "UID=4200\nUSER=alice\nACTIVE=1\nTYPE=x11\nCLASS=user\n")
	write("11", "UID=4201\nUSER=bob\nACTIVE=1\nTYPE=wayland\nCLASS=user\n")
	write("12", "UID=4202\nUSER=carol\nACTIVE=1\nTYPE=tty\nCLASS=user\n")
	write("13", "UID=4203\nUSER=dave\nACTIVE=0\nTYPE=wayland\nCLASS=user\n")
	write("14", "UID=4204\nUSER=erin\nACTIVE=1\nTYPE=wayland\nCLASS=user\n") // no bus socket
	write("15", "UID=x\nUSER=frank\nACTIVE=1\nTYPE=wayland\n")
	write(".hidden", "UID=4205\nUSER=grace\nACTIVE=1\nTYPE=x11\n")
	for _, uid := range []string{"4200", "4201", "4202", "4203", "4205"} {
		bus(uid)
	}
	// logind keeps a named pipe per session next to the session file.
	// Opening one for reading blocks until somebody writes to it.
	for _, name := range []string{"10.ref", "11.ref"} {
		if err := syscall.Mkfifo(filepath.Join(sessDir, name), 0o600); err != nil {
			t.Skipf("cannot create a named pipe here: %v", err)
		}
	}
	if err := os.Mkdir(filepath.Join(sessDir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}

	type result struct {
		sessions []session
		err      error
	}
	done := make(chan result, 1)
	go func() {
		s, err := graphicalSessionsIn(sessDir, runDir)
		done <- result{s, err}
	}()
	var got result
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading the session directory blocked on a named pipe")
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	users := map[string]uint32{}
	for _, s := range got.sessions {
		users[s.User] = s.UID
	}
	if want := map[string]uint32{"alice": 4200, "bob": 4201}; !reflect.DeepEqual(users, want) {
		t.Errorf("sessions = %v, want %v", users, want)
	}

	if _, err := graphicalSessionsIn(filepath.Join(sessDir, "missing"), runDir); err == nil {
		t.Error("a missing session directory must be an error")
	}
}
