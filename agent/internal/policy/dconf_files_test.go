// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The files of a database that no policy names any more are removed; a
// file of the same name that this agent did not write is left alone.
func TestRemoveBorDConfFiles(t *testing.T) {
	root := t.TempDir()
	old := dconfDBDir
	dconfDBDir = root
	t.Cleanup(func() { dconfDBDir = old })

	write := func(db, content string) {
		t.Helper()
		keyfile, locks := DConfFilePaths(db)
		if err := os.MkdirAll(filepath.Dir(locks), 0o750); err != nil {
			t.Fatal(err)
		}
		for p, data := range map[string]string{keyfile: content, locks: "/org/gnome/desktop/lockdown\n"} {
			if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("local", dconfManagedHeader+"[org/gnome]\n")
	write("kiosk", dconfManagedHeader+"[org/gnome]\n")
	write("vendor", "[org/gnome]\n") // somebody else's 00-bor

	got := ListBorDConfDatabases()
	slices.Sort(got)
	if !slices.Equal(got, []string{"kiosk", "local"}) {
		t.Fatalf("databases of the agent: %v", got)
	}

	removed, err := RemoveBorDConfFiles("local")
	if err != nil || !removed {
		t.Fatalf("RemoveBorDConfFiles: removed=%v err=%v", removed, err)
	}
	exists := func(db string) bool {
		keyfile, _ := DConfFilePaths(db)
		_, statErr := os.Stat(keyfile)
		return statErr == nil
	}
	if exists("kiosk") || !exists("local") || !exists("vendor") {
		t.Errorf("after the removal: kiosk=%v local=%v vendor=%v", exists("kiosk"), exists("local"), exists("vendor"))
	}
	_, kioskLocks := DConfFilePaths("kiosk")
	if _, statErr := os.Stat(kioskLocks); statErr == nil {
		t.Error("the locks of the removed database are still there")
	}

	if removed, err = RemoveBorDConfFiles(""); err != nil || !removed || exists("local") {
		t.Errorf("without policies: removed=%v err=%v local=%v", removed, err, exists("local"))
	}
	if removed, _ = RemoveBorDConfFiles(""); removed {
		t.Error("nothing was left to remove")
	}
}
