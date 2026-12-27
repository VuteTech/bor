// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package filewatcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSuppress_ExtendsButNeverShortens(t *testing.T) {
	fw := &FileWatcher{suppress: map[string]time.Time{}, managed: map[string]bool{}}
	p := "/etc/bor/managed.conf"

	fw.Suppress([]string{p, ""}, 2*time.Minute)
	long := fw.suppress[p]
	if long.Before(time.Now().Add(100 * time.Second)) {
		t.Fatalf("long window not recorded: %v", long)
	}

	// Another policy type's sync asks for the usual short window: the
	// long one must survive.
	fw.Suppress([]string{p}, 2*time.Second)
	if !fw.suppress[p].Equal(long) {
		t.Errorf("short Suppress shortened the window: %v -> %v", long, fw.suppress[p])
	}

	// A longer request extends it.
	fw.Suppress([]string{p}, 5*time.Minute)
	if !fw.suppress[p].After(long) {
		t.Errorf("longer Suppress did not extend the window")
	}

	// The explicit reset shortens it to the requested window.
	fw.SuppressReset([]string{p}, 2*time.Second)
	if fw.suppress[p].After(time.Now().Add(3 * time.Second)) {
		t.Errorf("SuppressReset did not shorten the window: %v", fw.suppress[p])
	}
	if _, ok := fw.suppress[""]; ok {
		t.Error("empty path must be ignored")
	}
}

// TestSetManaged_WatchesDirectoryCreatedLater covers the first policy of a
// type: its directory does not exist when the file is first managed, and
// must be watched once a later SetManaged finds it.
func TestSetManaged_WatchesDirectoryCreatedLater(t *testing.T) {
	tampered := make(chan string, 4)
	fw, err := New(func(p string) { tampered <- p })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go fw.Run(ctx)

	dir := filepath.Join(t.TempDir(), "policies")
	file := filepath.Join(dir, "policies.json")

	fw.SetManaged([]string{file})
	if fw.watching(dir) {
		t.Fatal("watching a directory that does not exist")
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	fw.SetManaged([]string{file})
	if !fw.watching(dir) {
		t.Fatal("directory not watched after it was created")
	}

	if err := os.WriteFile(file, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-tampered:
		if got != file {
			t.Errorf("tampered path = %s, want %s", got, file)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no tamper event for a file in a directory created after it was first managed")
	}

	fw.SetManaged(nil)
	if fw.watching(dir) {
		t.Error("directory still watched after its last file was released")
	}
}

// startWatcher returns a running watcher and the paths it reports.
func startWatcher(t *testing.T) (fw *FileWatcher, tampered chan string) {
	t.Helper()
	tampered = make(chan string, 16)
	fw, err := New(func(p string) { tampered <- p })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Close() })
	go fw.Run(t.Context())
	return fw, tampered
}

func expectTampered(t *testing.T, tampered <-chan string, want, what string) {
	t.Helper()
	for {
		select {
		case got := <-tampered:
			if got == want {
				return
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no tamper event after %s", what)
		}
	}
}

// Moving a managed file out of its directory removes it like rm does.
func TestRenameAwayIsTampering(t *testing.T) {
	fw, tampered := startWatcher(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "50-bor.rules")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fw.SetManaged([]string{file})

	if err := os.Rename(file, filepath.Join(t.TempDir(), "taken-away")); err != nil {
		t.Fatal(err)
	}
	expectTampered(t, tampered, file, "the file was moved away")
}

// A directory that is moved away or removed takes the watch along. The
// files in it are reported, and the directory that the restore creates in
// its place is watched again.
func TestReplacedDirectoryIsWatchedAgain(t *testing.T) {
	for _, tt := range []struct {
		name string
		lose func(dir string) error
	}{
		{"moved away", func(dir string) error { return os.Rename(dir, dir+".bak") }},
		{"removed", os.RemoveAll},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fw, tampered := startWatcher(t)
			dir := filepath.Join(t.TempDir(), "rules.d")
			file := filepath.Join(dir, "50-bor.rules")
			restore := func() {
				t.Helper()
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				fw.SetManaged([]string{file})
			}
			restore()

			if err := tt.lose(dir); err != nil {
				t.Fatal(err)
			}
			expectTampered(t, tampered, file, "its directory was lost")

			// What the sync does after the report.
			restore()
			if !fw.watching(dir) {
				t.Fatal("the directory created in place of the lost one is not watched")
			}
			for len(tampered) > 0 {
				<-tampered
			}
			if err := os.WriteFile(file, []byte("tampered"), 0o600); err != nil {
				t.Fatal(err)
			}
			expectTampered(t, tampered, file, "a write in the new directory")
		})
	}
}
