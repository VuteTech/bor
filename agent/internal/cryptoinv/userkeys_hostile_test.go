// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinv

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The agent reads the authorized_keys files of all users as root. What a
// user puts in their place must neither block the collector nor be read
// without end.
func TestUserSSHKeys_HostileFiles(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/passwd", "a:x:1000:1000::/home/a:/bin/sh\nb:x:1001:1001::/home/b:/bin/sh\nc:x:1002:1002::/home/c:/bin/sh\nd:x:1003:1003::/home/d:/bin/sh\n")
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtJ0l0dQw0Ax2bOAL7nGGk0JQWcVZ3q5m3TQy9l5Y1K user\n"
	write("home/a/.ssh/authorized_keys", key)
	// A pipe that nobody writes to.
	write("home/b/.ssh/keep", "")
	if err := syscall.Mkfifo(root+"/"+"home/b/.ssh/authorized_keys", 0o600); err != nil {
		t.Fatal(err)
	}
	// A link to a device that never ends.
	write("home/c/.ssh/keep", "")
	if err := os.Symlink("/dev/zero", root+"/"+"home/c/.ssh/authorized_keys"); err != nil {
		t.Fatal(err)
	}
	// A link to the keys of another user.
	write("home/d/.ssh/keep", "")
	if err := os.Symlink(root+"/"+"home/a/.ssh/authorized_keys", root+"/"+"home/d/.ssh/authorized_keys"); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() {
		total := 0
		for _, asset := range (&Collector{Root: root}).UserSSHKeys(context.Background()) {
			n, _ := strconv.Atoi(asset.GetAttrs()["count"])
			total += n
		}
		done <- total
	}()
	select {
	case total := <-done:
		if total != 1 {
			t.Errorf("%d keys counted, want the 1 key of the regular file", total)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the collector is blocked by a file of a user")
	}
}
