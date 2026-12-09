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

// tpm2ProtectedHeader builds a Clevis tpm2 JWE protected header.
func tpm2ProtectedHeader(bank string, pcrIDs interface{}) string {
	return b64url(map[string]interface{}{
		"alg": "dir",
		"enc": "A256GCM",
		"clevis": map[string]interface{}{
			"pin": "tpm2",
			"tpm2": map[string]interface{}{
				"hash": "sha256", "key": "ecc", "pcr_bank": bank, "pcr_ids": pcrIDs,
				"jwk_pub": "AA", "jwk_priv": "AA",
			},
		},
	})
}

func clevisToken(id, slot int, protected string) string {
	return fmt.Sprintf(`"%d": {"type": "clevis", "keyslots": ["%d"], "jwe": {"protected": %q, "ciphertext": ""}}`, id, slot, protected)
}

func TestDecodeClevisTPM2(t *testing.T) {
	tests := []struct {
		name   string
		pcrIDs interface{}
		want   []uint32
	}{
		{"comma string", "7,14", []uint32{7, 14}},
		{"single string", "7", []uint32{7}},
		{"number", 7, []uint32{7}},
		{"number list", []int{14, 7}, []uint32{7, 14}},
		{"string list", []string{"7", "14"}, []uint32{7, 14}},
		{"out of range dropped", "7,99,x", []uint32{7}},
		{"none", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := DecodeClevisProtected(tpm2ProtectedHeader("sha256", tt.pcrIDs))
			if err != nil {
				t.Fatalf("DecodeClevisProtected: %v", err)
			}
			if info.Pin != "tpm2" || !info.HasTPM2 || info.TPM2PCRBank != "sha256" {
				t.Errorf("info = %+v", info)
			}
			if !slices.Equal(info.TPM2PCRs, tt.want) {
				t.Errorf("PCRs = %v, want %v", info.TPM2PCRs, tt.want)
			}
		})
	}
}

func TestClevisTPM2BindingCurrent(t *testing.T) {
	parse := func(protected string) *Keyslot {
		t.Helper()
		h, err := ParseHeader(headerFixture(slot(1, "pbkdf2", "sha512", "c2FsdDE="), clevisToken(0, 1, protected)), testUUID)
		if err != nil {
			t.Fatalf("ParseHeader: %v", err)
		}
		return h.FindSlot(1)
	}
	tpm := parse(tpm2ProtectedHeader("sha256", "7"))
	if tpm.Kind != pb.LuksKeyslotKind_LUKS_KEYSLOT_KIND_CLEVIS || !IsClevisTPM2Slot(tpm) {
		t.Fatalf("slot = %+v", tpm)
	}
	if !ClevisTPM2BindingCurrent(tpm, []uint32{7}) {
		t.Error("PCR 7 binding not current for PCR 7")
	}
	if ClevisTPM2BindingCurrent(tpm, []uint32{7, 14}) {
		t.Error("PCR 7 binding current for PCR 7+14")
	}
	if ClevisTPM2BindingCurrent(parse(tpm2ProtectedHeader("sha1", "7")), []uint32{7}) {
		t.Error("a SHA-1 bank binding counts as current")
	}
	tang := parse(tangProtectedHeader("http://tang1.corp", "sX", "sY"))
	if IsClevisTPM2Slot(tang) || ClevisTPM2BindingCurrent(tang, []uint32{7}) {
		t.Error("a Tang binding counts as a TPM2 binding")
	}
	// The Tang protector never claims a tpm2 binding.
	if TangBindingCurrent(tpm, []*pb.TangServer{{Url: "http://tang1.corp"}}, 0) {
		t.Error("a tpm2 binding counts as a Tang binding")
	}
}

func TestEffectiveTPMBackend(t *testing.T) {
	const (
		none    = pb.TpmBackend_TPM_BACKEND_UNSPECIFIED
		auto    = pb.TpmBackend_TPM_BACKEND_AUTO
		systemd = pb.TpmBackend_TPM_BACKEND_SYSTEMD
		clevis  = pb.TpmBackend_TPM_BACKEND_CLEVIS
	)
	tests := []struct {
		backend   pb.TpmBackend
		generator string
		want      pb.TpmBackend
	}{
		{none, "dracut", systemd},
		{auto, "dracut", systemd},
		{auto, "initramfs-tools", clevis},
		{none, "initramfs-tools", clevis},
		{auto, "mkinitcpio", none},
		{auto, "rpm-ostree", none},
		{systemd, "dracut", systemd},
		{systemd, "initramfs-tools", none},
		{clevis, "dracut", clevis},
		{clevis, "initramfs-tools", clevis},
		{clevis, "mkinitcpio", none},
	}
	for _, tt := range tests {
		got, reason := EffectiveTPMBackend(&pb.Tpm2Protector{Backend: tt.backend}, &Platform{InitramfsGenerator: tt.generator})
		if got != tt.want {
			t.Errorf("backend %v on %s = %v, want %v", tt.backend, tt.generator, got, tt.want)
		}
		if (got == none) != (reason != "") {
			t.Errorf("backend %v on %s: reason %q does not match result %v", tt.backend, tt.generator, reason, got)
		}
	}
}

// fakeClevis emulates cryptsetup luksDump and the clevis luks subcommands
// over an in-memory set of bindings.
type fakeClevis struct {
	t *testing.T
	// slots maps a keyslot index to its Clevis protected header.
	slots map[int]string
	// unseals lists the slots `clevis luks pass` succeeds for.
	unseals map[int]bool
	// bindFails makes `clevis luks bind` fail; newUnseals decides whether a
	// freshly bound slot verifies.
	bindFails  bool
	newUnseals bool
	calls      []string
	bindStdin  string
}

func (f *fakeClevis) header() string {
	var ks, tokens []string
	ks = append(ks, slot(0, "argon2id", "sha256", "c2FsdDA="))
	for idx, protected := range f.slots {
		ks = append(ks, slot(idx, "pbkdf2", "sha512", "c2FsdDE="))
		tokens = append(tokens, clevisToken(idx, idx, protected))
	}
	return string(headerFixture(strings.Join(ks, ","), strings.Join(tokens, ",")))
}

func (f *fakeClevis) run(_ context.Context, req *runRequest) (*runResult, error) {
	f.calls = append(f.calls, strings.Join(append([]string{req.Name}, req.Args...), " "))
	argAfter := func(flag string) int {
		i := slices.Index(req.Args, flag)
		if i < 0 || i+1 >= len(req.Args) {
			f.t.Fatalf("no %s in %v", flag, req.Args)
		}
		var n int
		if _, err := fmt.Sscanf(req.Args[i+1], "%d", &n); err != nil {
			f.t.Fatalf("slot argument: %v", err)
		}
		return n
	}
	switch {
	case req.Name == "cryptsetup" && req.Args[0] == "luksDump":
		return &runResult{Stdout: f.header()}, nil
	case req.Name == "clevis" && req.Args[1] == "bind":
		f.bindStdin = string(req.Stdin)
		if f.bindFails {
			return &runResult{Stderr: "bind failed"}, errors.New("exit status 1")
		}
		pin, cfg := req.Args[len(req.Args)-2], req.Args[len(req.Args)-1]
		if pin != "tpm2" {
			f.t.Fatalf("unexpected pin %q", pin)
		}
		next := 1
		for f.slots[next] != "" {
			next++
		}
		ids := "7"
		if strings.Contains(cfg, `"pcr_ids":"7,14"`) {
			ids = "7,14"
		}
		if !strings.Contains(cfg, `"pcr_bank":"sha256"`) || !strings.Contains(cfg, `"pcr_ids":"`+ids+`"`) {
			f.t.Fatalf("unexpected pin config %s", cfg)
		}
		f.slots[next] = tpm2ProtectedHeader("sha256", ids)
		f.unseals[next] = f.newUnseals
		return &runResult{}, nil
	case req.Name == "clevis" && req.Args[1] == "pass":
		if f.unseals[argAfter("-s")] {
			return &runResult{Stdout: "slot-passphrase\n"}, nil
		}
		return &runResult{Stderr: "unseal failed"}, errors.New("exit status 1")
	case req.Name == "clevis" && req.Args[1] == "unbind":
		n := argAfter("-s")
		delete(f.slots, n)
		delete(f.unseals, n)
		return &runResult{}, nil
	}
	f.t.Fatalf("unexpected command %s %v", req.Name, req.Args)
	return nil, nil
}

func TestEnforceClevisTPM2(t *testing.T) {
	pcr7 := tpm2ProtectedHeader("sha256", "7")
	tang := tangProtectedHeader("http://tang1.corp", "sX", "sY")
	const (
		compliant    = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
		nonCompliant = pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT
		failed       = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	)
	off := false
	tests := []struct {
		name       string
		slots      map[int]string
		unseals    map[int]bool
		profile    pb.TpmPcrProfile
		autoReseal *bool
		noKey      bool
		noClevis   bool
		bindFails  bool
		badVerify  bool
		resealed   bool // a reseal already happened this boot
		want       pb.ComplianceStatus
		wantSlots  []int // tpm2 bindings afterwards
		wantBind   bool
	}{
		{name: "first bind", slots: map[int]string{}, want: compliant, wantSlots: []int{1}, wantBind: true},
		{name: "current and healthy", slots: map[int]string{1: pcr7}, unseals: map[int]bool{1: true}, want: compliant, wantSlots: []int{1}},
		{name: "a Tang binding is left alone", slots: map[int]string{1: tang}, want: compliant, wantSlots: []int{1, 2}, wantBind: true},
		{name: "PCR profile changed", slots: map[int]string{1: pcr7}, unseals: map[int]bool{1: true},
			profile: pb.TpmPcrProfile_TPM_PCR_PROFILE_SECURE_BOOT_SHIM, want: compliant, wantSlots: []int{2}, wantBind: true},
		{name: "reseal after a PCR change", slots: map[int]string{1: pcr7}, want: compliant, wantSlots: []int{2}, wantBind: true},
		{name: "reseal switched off", slots: map[int]string{1: pcr7}, autoReseal: &off, want: nonCompliant, wantSlots: []int{1}},
		{name: "reseal once per boot", slots: map[int]string{1: pcr7}, resealed: true, want: nonCompliant, wantSlots: []int{1}},
		{name: "no key credential", slots: map[int]string{}, noKey: true, want: failed, wantSlots: nil},
		{name: "clevis missing", slots: map[int]string{}, noClevis: true, want: nonCompliant, wantSlots: nil},
		{name: "bind fails, old binding kept", slots: map[int]string{1: pcr7}, bindFails: true, want: failed, wantSlots: []int{1}, wantBind: true},
		{name: "new binding does not verify, old binding kept", slots: map[int]string{1: pcr7}, badVerify: true, want: failed, wantSlots: []int{1, 2}, wantBind: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeClevis{t: t, slots: tt.slots, unseals: tt.unseals, bindFails: tt.bindFails, newUnseals: !tt.badVerify}
			if fake.unseals == nil {
				fake.unseals = map[int]bool{}
			}
			origRun, origLook, origRoot := runCommand, lookPath, fsRoot
			t.Cleanup(func() { runCommand, lookPath, fsRoot = origRun, origLook, origRoot })
			runCommand = fake.run
			lookPath = func(file string) error {
				if tt.noClevis && file == "clevis" {
					return errors.New("not found")
				}
				return nil
			}
			fsRoot = t.TempDir()
			bootIDPath := filepath.Join(fsRoot, "proc", "sys", "kernel", "random", "boot_id")
			if err := os.MkdirAll(filepath.Dir(bootIDPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bootIDPath, []byte("boot-1\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			cfg := &Config{Clevis: "clevis", Cryptsetup: "cryptsetup", RunDir: filepath.Join(t.TempDir(), "run")}
			state := &State{Volumes: map[string]*VolumeState{}}
			if tt.resealed {
				markResealed(testUUID, state)
			}
			header, err := ParseHeader([]byte(fake.header()), testUUID)
			if err != nil {
				t.Fatalf("ParseHeader: %v", err)
			}
			vi := &VolumeInfo{Volume: &Volume{LuksUUID: testUUID, DevicePath: "/dev/vda3"}, Header: header}
			pol := &pb.DiskEncryptionPolicy{Tpm2: &pb.Tpm2Protector{Enabled: true, PcrProfile: tt.profile, AutoReseal: tt.autoReseal}}
			cred := &Credential{Key: []byte("recovery-key"), Source: "test"}
			if tt.noKey {
				cred = &Credential{TokenType: "systemd-tpm2"}
			}

			items := enforceClevisTPM2(context.Background(), cfg, pol, vi, header, cred, state)
			if len(items) != 1 || items[0].SchemaID != "luks:tpm2" || items[0].Status != tt.want {
				t.Fatalf("items = %+v, want status %v", items, tt.want)
			}
			var got []int
			for idx := range fake.slots {
				got = append(got, idx)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.wantSlots) {
				t.Errorf("bindings afterwards = %v, want %v", got, tt.wantSlots)
			}
			bound := slices.ContainsFunc(fake.calls, func(c string) bool { return strings.HasPrefix(c, "clevis luks bind") })
			if bound != tt.wantBind {
				t.Errorf("bind attempted = %v, want %v (%v)", bound, tt.wantBind, fake.calls)
			}
			if bound && fake.bindStdin != "recovery-key" {
				t.Errorf("bind credential on stdin = %q", fake.bindStdin)
			}
			for _, c := range fake.calls {
				if strings.Contains(c, "recovery-key") {
					t.Errorf("the credential leaked into a command line: %s", c)
				}
			}
			if string(cred.Key) != "recovery-key" && !tt.noKey {
				t.Error("the caller's credential was zeroed")
			}
		})
	}
}

func TestVerifyInitramfsTools(t *testing.T) {
	const full = "scripts/local-top/clevis\nusr/bin/clevis-decrypt-tpm2\nusr/bin/clevis-decrypt-tang\nusr/bin/tpm2_unseal\n"
	tests := []struct {
		name     string
		listing  string
		noImage  bool
		noTool   bool
		wantTPM  bool
		wantTang bool
		status   string
	}{
		{name: "nothing wanted", listing: "", status: "ok"},
		{name: "all present", listing: full, wantTPM: true, wantTang: true, status: "ok"},
		{name: "tpm2 pin missing", listing: "usr/bin/clevis-decrypt-tang\n", wantTPM: true, wantTang: true, status: "missing:clevis"},
		{name: "tang pin missing", listing: "usr/bin/clevis-decrypt-tpm2\n", wantTang: true, status: "missing:clevis"},
		{name: "tang not wanted", listing: "usr/bin/clevis-decrypt-tpm2\n", wantTPM: true, status: "ok"},
		{name: "no image", listing: full, noImage: true, wantTPM: true, status: "unknown"},
		{name: "no lsinitramfs", listing: full, noTool: true, wantTPM: true, status: "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origRun, origLook, origRoot := runCommand, lookPath, fsRoot
			t.Cleanup(func() { runCommand, lookPath, fsRoot = origRun, origLook, origRoot })
			fsRoot = t.TempDir()
			write := func(rel, content string) {
				p := filepath.Join(fsRoot, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("proc/sys/kernel/osrelease", "6.12.0-1-amd64\n")
			if !tt.noImage {
				write("boot/initrd.img-6.12.0-1-amd64", "")
			}
			lookPath = func(string) error {
				if tt.noTool {
					return errors.New("not found")
				}
				return nil
			}
			runCommand = func(_ context.Context, req *runRequest) (*runResult, error) {
				want := filepath.Join(fsRoot, "boot", "initrd.img-6.12.0-1-amd64")
				if req.Name != "lsinitramfs" || len(req.Args) != 1 || req.Args[0] != want {
					t.Fatalf("unexpected command %s %v", req.Name, req.Args)
				}
				return &runResult{Stdout: tt.listing}, nil
			}
			check := VerifyInitramfsTools(context.Background(), tt.wantTPM, tt.wantTang)
			if check.Status != tt.status {
				t.Errorf("status = %q (%v), want %q", check.Status, check.Missing, tt.status)
			}
			if (check.Status == "ok") != (len(check.Missing) == 0) {
				t.Errorf("remedies %v do not match status %q", check.Missing, check.Status)
			}
		})
	}
}
