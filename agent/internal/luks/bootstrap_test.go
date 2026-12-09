// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// The provisioning slot is retired with the bootstrap key itself, also on a
// run whose unlock credential came from somewhere else.
func TestBootstrapRetiredOnLaterRun(t *testing.T) {
	const bootstrapKey = "provisioning-passphrase"
	thp := testTangThumbprint(t)
	tang := tangProtectedHeader("http://tang1.corp", "sX", "sY")
	slots := map[int]bool{0: true, 1: true} // 0: bootstrap passphrase, 1: Tang
	var calls []string

	header := func() string {
		var ks []string
		if slots[0] {
			ks = append(ks, slot(0, "argon2id", "sha256", "c2FsdDA="))
		}
		ks = append(ks, slot(1, "pbkdf2", "sha512", "c2FsdDE="))
		return string(headerFixture(strings.Join(ks, ","), clevisToken(0, 1, tang)))
	}
	origRun, origLook := runCommand, lookPath
	t.Cleanup(func() { runCommand, lookPath = origRun, origLook })
	lookPath = func(string) error { return nil }
	runCommand = func(_ context.Context, req *runRequest) (*runResult, error) {
		calls = append(calls, strings.Join(append([]string{req.Name}, req.Args...), " "))
		switch {
		case req.Name == "cryptsetup" && slices.Contains(req.Args, "luksDump"):
			return &runResult{Stdout: header()}, nil
		case req.Name == "clevis" && req.Args[1] == "pass":
			return &runResult{Stdout: "tang-slot-passphrase\n"}, nil
		case req.Name == "cryptsetup" && slices.Contains(req.Args, "--test-passphrase"):
			// Only the bootstrap key opens slot 0.
			if slices.Contains(req.Args, "0") && string(req.Stdin) == bootstrapKey && slots[0] {
				return &runResult{}, nil
			}
			return &runResult{}, errors.New("exit status 2")
		case req.Name == "cryptsetup" && slices.Contains(req.Args, "luksKillSlot"):
			var n int
			if _, err := fmt.Sscanf(req.Args[len(req.Args)-1], "%d", &n); err != nil {
				t.Fatalf("luksKillSlot %v", req.Args)
			}
			delete(slots, n)
			return &runResult{}, nil
		}
		t.Fatalf("unexpected command %s %v", req.Name, req.Args)
		return nil, nil
	}

	dir := t.TempDir()
	cfg := &Config{Clevis: "clevis", Cryptsetup: "cryptsetup", RunDir: filepath.Join(dir, "run"),
		BootstrapDir: filepath.Join(dir, "bootstrap"), StateFile: filepath.Join(dir, "state.json")}
	if err := os.MkdirAll(cfg.BootstrapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := BootstrapKeyPath(cfg, testUUID)
	if err := os.WriteFile(keyPath, []byte(bootstrapKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	parsed, err := ParseHeader([]byte(header()), testUUID)
	if err != nil {
		t.Fatal(err)
	}
	vi := &VolumeInfo{Volume: &Volume{LuksUUID: testUUID, DevicePath: "/dev/vda3"}, Header: parsed}
	pol := &pb.DiskEncryptionPolicy{Tang: &pb.TangProtector{Enabled: true,
		Servers: []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}}}}
	inv := &Inventory{Platform: &Platform{InitramfsGenerator: "dracut"}}
	state := &State{Volumes: map[string]*VolumeState{}}

	items := enforceVolume(context.Background(), cfg, nil, pol, vi, map[string]pb.RecoveryKeyReason{}, inv, state, "server")

	var bootstrap *Item
	for i := range items {
		if items[i].SchemaID == "luks:adoption" && !strings.Contains(items[i].Message, "clevis slot") {
			t.Errorf("credential came from %q, want the Clevis slot", items[i].Message)
		}
		if items[i].SchemaID == "luks:bootstrap" {
			bootstrap = &items[i]
		}
	}
	if bootstrap == nil || bootstrap.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT {
		t.Fatalf("luks:bootstrap = %+v (items %+v)", bootstrap, items)
	}
	if slots[0] {
		t.Errorf("the bootstrap slot was not wiped: %v", calls)
	}
	if !slots[1] {
		t.Error("the Tang slot was wiped")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Errorf("the bootstrap key file is still there (%v)", err)
	}
	for _, c := range calls {
		if strings.Contains(c, bootstrapKey) {
			t.Errorf("the bootstrap key leaked into a command line: %s", c)
		}
	}
}

// A machine away from its Tang servers has no unlock credential, and needs
// none while its bindings are in place.
func TestNoCredentialNeededOffNetwork(t *testing.T) {
	thp := testTangThumbprint(t)
	tang := tangProtectedHeader("http://tang1.corp", "sX", "sY")
	tpm7 := tpm2ProtectedHeader("sha256", "7")
	servers := []*pb.TangServer{{Url: "http://tang1.corp", Thumbprint: thp}}
	tests := []struct {
		name      string
		clevis    map[int]string
		tpmBroken map[int]bool
		adopted   bool
	}{
		{"combined binding in place", map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang)}, nil, true},
		{"TPM half broken", map[int]string{1: sssProtectedHeader(2, 1, tpm7, tang)}, map[int]bool{1: true}, false},
		{"binding missing", map[int]string{}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeCombined{t: t, clevis: tt.clevis, systemd: map[int]bool{}, tpmBroken: tt.tpmBroken, tangDown: true}
			origRun, origLook, origRoot := runCommand, lookPath, fsRoot
			t.Cleanup(func() { runCommand, lookPath, fsRoot = origRun, origLook, origRoot })
			runCommand, lookPath, fsRoot = fake.run, func(string) error { return nil }, t.TempDir()
			dir := t.TempDir()
			cfg := &Config{Clevis: "clevis", Cryptsetup: "cryptsetup", RunDir: filepath.Join(dir, "run"),
				BootstrapDir: filepath.Join(dir, "bootstrap"), StateFile: filepath.Join(dir, "state.json")}
			header, err := ParseHeader([]byte(fake.header()), testUUID)
			if err != nil {
				t.Fatal(err)
			}
			vi := &VolumeInfo{Volume: &Volume{LuksUUID: testUUID, DevicePath: "/dev/vda3"}, Header: header}
			pol := &pb.DiskEncryptionPolicy{
				Tpm2: &pb.Tpm2Protector{Enabled: true},
				Tang: &pb.TangProtector{Enabled: true, RequireTpm2Too: true, Servers: servers},
			}
			inv := &Inventory{Platform: &Platform{TPM2Present: true, InitramfsGenerator: "dracut"}}
			items := enforceVolume(context.Background(), cfg, nil, pol, vi, map[string]pb.RecoveryKeyReason{}, inv,
				&State{Volumes: map[string]*VolumeState{}}, "server")
			status, msg := Rollup(items)
			if adopted := status == pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT; adopted != tt.adopted {
				t.Errorf("status = %v (%s), want compliant=%v", status, msg, tt.adopted)
			}
			if slices.ContainsFunc(fake.calls, func(c string) bool { return strings.Contains(c, "bind") }) {
				t.Errorf("a keyslot was changed without a credential: %v", fake.calls)
			}
		})
	}
}
