// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"os"
	"path/filepath"
	"testing"
)

func testPaths(t *testing.T) EnrollmentPaths {
	t.Helper()
	paths := DefaultPaths(t.TempDir())
	for p, content := range map[string]string{paths.CertFile: "cert-1", paths.KeyFile: "key-1", paths.CACert: "ca-1"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		return ""
	}
	return string(b)
}

// A renewal that stops between its two renames is finished at the next
// start: the key and the certificate always belong together.
func TestRecoverCredentials_FinishesARenewal(t *testing.T) {
	tests := []struct {
		name     string
		prepare  func(t *testing.T, p EnrollmentPaths)
		wantKey  string
		wantCert string
	}{
		{"both are waiting", func(t *testing.T, p EnrollmentPaths) {
			mustWrite(t, p.CertFile+nextSuffix, "cert-2")
			mustWrite(t, p.KeyFile+nextSuffix, "key-2")
		}, "key-2", "cert-2"},
		{"the key is in place, the certificate is not", func(t *testing.T, p EnrollmentPaths) {
			mustWrite(t, p.CertFile+nextSuffix, "cert-2")
			mustWrite(t, p.KeyFile, "key-2")
		}, "key-2", "cert-2"},
		{"a key that no certificate announced", func(t *testing.T, p EnrollmentPaths) {
			mustWrite(t, p.KeyFile+nextSuffix, "key-2")
		}, "key-1", "cert-1"},
		{"nothing is waiting", func(*testing.T, EnrollmentPaths) {}, "key-1", "cert-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths := testPaths(t)
			tt.prepare(t, paths)
			RecoverCredentials(paths)
			if got := content(t, paths.KeyFile); got != tt.wantKey {
				t.Errorf("key = %q, want %q", got, tt.wantKey)
			}
			if got := content(t, paths.CertFile); got != tt.wantCert {
				t.Errorf("certificate = %q, want %q", got, tt.wantCert)
			}
			left, _ := filepath.Glob(filepath.Join(filepath.Dir(paths.CertFile), "*"+nextSuffix))
			if len(left) != 0 {
				t.Errorf("left over: %v", left)
			}
		})
	}
}

func mustWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceKeyAndCert(t *testing.T) {
	paths := testPaths(t)
	if err := replaceKeyAndCert(paths.KeyFile, paths.CertFile, []byte("key-2"), []byte("cert-2")); err != nil {
		t.Fatal(err)
	}
	if content(t, paths.KeyFile) != "key-2" || content(t, paths.CertFile) != "cert-2" {
		t.Errorf("key %q, certificate %q", content(t, paths.KeyFile), content(t, paths.CertFile))
	}
	info, err := os.Stat(paths.KeyFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode of the key: %v %v", info.Mode().Perm(), err)
	}
}

// A re-enrollment that fails gives the old credentials back; one that
// succeeds removes them.
func TestSetAsideEnrollmentCerts(t *testing.T) {
	paths := testPaths(t)
	restore, _, err := SetAsideEnrollmentCerts(paths)
	if err != nil {
		t.Fatal(err)
	}
	if IsEnrolled(paths) {
		t.Fatal("still enrolled with the credentials set aside")
	}
	restore()
	if content(t, paths.CertFile) != "cert-1" || content(t, paths.KeyFile) != "key-1" || content(t, paths.CACert) != "ca-1" {
		t.Error("the credentials did not come back")
	}

	_, discard, err := SetAsideEnrollmentCerts(paths)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, paths.CertFile, "cert-2")
	mustWrite(t, paths.KeyFile, "key-2")
	mustWrite(t, paths.CACert, "ca-2")
	discard()
	if _, statErr := os.Stat(paths.CertFile + oldSuffix); statErr == nil {
		t.Error("the old certificate is still there")
	}
	if content(t, paths.CertFile) != "cert-2" {
		t.Error("the new certificate is gone")
	}

	// A crash after setting aside: the next start puts them back.
	if _, _, err = SetAsideEnrollmentCerts(paths); err != nil {
		t.Fatal(err)
	}
	RecoverCredentials(paths)
	if content(t, paths.CertFile) != "cert-2" || !IsEnrolled(paths) {
		t.Error("the credentials did not come back at the next start")
	}
}
