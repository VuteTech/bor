// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// The certificate and its key are two files, and both change at a renewal.
// A crash between the two writes left a new key beside the old certificate,
// and an agent that could not connect any more. They are therefore written
// beside the current ones first (".next") and renamed after that; whatever
// is left of that after a crash is finished at the next start.
const (
	nextSuffix = ".next"
	oldSuffix  = ".old"
)

// writeFile writes data to path so that a crash leaves the old content or
// the new one, never a part of it.
func writeFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err = tmp.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err = tmp.Write(data); err != nil {
		return fail(err)
	}
	if err = tmp.Sync(); err != nil {
		return fail(err)
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir makes the renames in dir last through a power loss.
func syncDir(dir string) {
	d, err := os.Open(dir) //nolint:gosec // the credentials directory of the agent
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// replaceKeyAndCert puts a new key and its certificate in place.
func replaceKeyAndCert(keyPath, certPath string, keyPEM, certPEM []byte) error {
	// The certificate first: a ".next" certificate without a ".next" key
	// means the key is in place already.
	if err := writeFile(certPath+nextSuffix, certPEM, 0o644); err != nil {
		return fmt.Errorf("failed to save renewed cert: %w", err)
	}
	if err := writeFile(keyPath+nextSuffix, keyPEM, 0o600); err != nil {
		_ = os.Remove(certPath + nextSuffix)
		return fmt.Errorf("failed to save new agent key: %w", err)
	}
	return finishKeyAndCert(keyPath, certPath)
}

// finishKeyAndCert renames what replaceKeyAndCert prepared.
func finishKeyAndCert(keyPath, certPath string) error {
	if _, err := os.Stat(certPath + nextSuffix); err != nil {
		// Nothing is pending. A key alone was never announced by a
		// certificate and is of no use.
		_ = os.Remove(keyPath + nextSuffix)
		return nil
	}
	if _, err := os.Stat(keyPath + nextSuffix); err == nil {
		if err := os.Rename(keyPath+nextSuffix, keyPath); err != nil {
			return fmt.Errorf("failed to put the new agent key in place: %w", err)
		}
	}
	if err := os.Rename(certPath+nextSuffix, certPath); err != nil {
		return fmt.Errorf("failed to put the renewed cert in place: %w", err)
	}
	syncDir(filepath.Dir(certPath))
	return nil
}

// RecoverCredentials finishes a renewal that a crash interrupted, and puts
// back the credentials an interrupted re-enrollment set aside. Call it at
// start, before the credentials are read.
func RecoverCredentials(paths EnrollmentPaths) {
	if err := finishKeyAndCert(paths.KeyFile, paths.CertFile); err != nil {
		log.Printf("Failed to finish an interrupted certificate renewal: %v", err)
	}
	if IsEnrolled(paths) {
		for _, p := range []string{paths.CertFile, paths.KeyFile, paths.CACert} {
			_ = os.Remove(p + oldSuffix)
		}
		return
	}
	if _, err := os.Stat(paths.CertFile + oldSuffix); err == nil {
		log.Println("Putting back the credentials an interrupted re-enrollment set aside")
		restoreAside(paths)
	}
}

// SetAsideEnrollmentCerts moves the credentials out of the way for a new
// enrollment, without deleting them: a token that is refused, or a server
// that cannot be reached, must not leave a working agent without any.
// restore puts them back; discard removes them once the new enrollment
// succeeded.
func SetAsideEnrollmentCerts(paths EnrollmentPaths) (restore, discard func(), err error) {
	files := []string{paths.CertFile, paths.KeyFile, paths.CACert}
	for i, p := range files {
		if renameErr := os.Rename(p, p+oldSuffix); renameErr != nil && !errors.Is(renameErr, os.ErrNotExist) {
			for _, done := range files[:i] {
				_ = os.Rename(done+oldSuffix, done)
			}
			return nil, nil, fmt.Errorf("failed to set %s aside: %w", p, renameErr)
		}
	}
	syncDir(filepath.Dir(paths.CertFile))
	restore = func() { restoreAside(paths) }
	discard = func() {
		for _, p := range files {
			_ = os.Remove(p + oldSuffix)
		}
	}
	return restore, discard, nil
}

func restoreAside(paths EnrollmentPaths) {
	for _, p := range []string{paths.CACert, paths.KeyFile, paths.CertFile} {
		if err := os.Rename(p+oldSuffix, p); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("Failed to put %s back: %v", p, err)
		}
	}
	syncDir(filepath.Dir(paths.CertFile))
}
