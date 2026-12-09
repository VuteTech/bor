// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

func TestMissingPackages(t *testing.T) {
	oldLook, oldRoot := lookPath, fsRoot
	t.Cleanup(func() { lookPath, fsRoot = oldLook, oldRoot })
	installed := map[string]bool{}
	lookPath = func(name string) error {
		if installed[name] {
			return nil
		}
		return errors.New("not found")
	}
	fsRoot = t.TempDir()
	cfg := &Config{}
	names := func(needs []PackageNeed) []string {
		var out []string
		for _, n := range needs {
			out = append(out, n.Candidates[0])
		}
		return out
	}

	tang := &pb.DiskEncryptionPolicy{Tang: &pb.TangProtector{Enabled: true}}
	dracut := &Platform{InitramfsGenerator: "dracut", TPM2Present: true}
	got := names(MissingPackages(tang, dracut, cfg))
	want := []string{"cryptsetup", "clevis", "clevis-luks", "clevis-dracut", "clevis-systemd"}
	if !slices.Equal(got, want) {
		t.Errorf("tang on dracut, nothing installed: %v, want %v", got, want)
	}

	// Installed pieces drop out.
	installed["cryptsetup"], installed["clevis"], installed["clevis-luks-bind"] = true, true, true
	if err := os.MkdirAll(filepath.Join(fsRoot, "usr", "lib", "dracut", "modules.d", "60clevis"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got = names(MissingPackages(tang, dracut, cfg)); !slices.Equal(got, []string{"clevis-systemd"}) {
		t.Errorf("after installing: %v", got)
	}

	// The combined binding needs the Clevis TPM2 pin on any generator.
	combined := &pb.DiskEncryptionPolicy{
		Tpm2: &pb.Tpm2Protector{Enabled: true},
		Tang: &pb.TangProtector{Enabled: true, RequireTpm2Too: true},
	}
	debian := &Platform{InitramfsGenerator: "initramfs-tools", TPM2Present: true}
	got = names(MissingPackages(combined, debian, cfg))
	want = []string{"clevis-initramfs", "clevis-systemd", "clevis-tpm2", "tpm2-tools"}
	if !slices.Equal(got, want) {
		t.Errorf("combined on initramfs-tools: %v, want %v", got, want)
	}

	// TPM2 alone on dracut uses systemd-cryptenroll, no Clevis.
	tpm := &pb.DiskEncryptionPolicy{Tpm2: &pb.Tpm2Protector{Enabled: true}}
	if got = names(MissingPackages(tpm, dracut, cfg)); !slices.Equal(got, []string{"systemd-cryptsetup"}) {
		t.Errorf("tpm2 on dracut: %v", got)
	}

	// Compliance-only policy: cryptsetup is all it needs.
	if got := MissingPackages(&pb.DiskEncryptionPolicy{RequireEncryption: true}, dracut, cfg); len(got) != 0 {
		t.Errorf("report-only policy: %v", got)
	}
}
