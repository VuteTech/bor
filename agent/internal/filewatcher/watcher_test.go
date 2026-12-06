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
