// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package luks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

func TestDetectUnlocks(t *testing.T) {
	const uuid = "6c130197-4106-4f82-a49f-731148131c91"
	const other = "11111111-2222-3333-4444-555555555555"
	cmdline := `"_CMDLINE":"/usr/bin/systemd-cryptsetup attach luks-` + uuid + ` /dev/disk/by-uuid/` + uuid + ` none discard,tpm2-device=auto"`
	setCipher := `{"SYSLOG_IDENTIFIER":"systemd-cryptsetup","MESSAGE":"Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/` + uuid + `.",` + cmdline + `}`
	tangError := `{"SYSLOG_IDENTIFIER":"clevis-luks-askpass","MESSAGE":"Error communicating with server http://tang1.corp","_CMDLINE":"/usr/bin/bash -e /usr/bin/clevis-decrypt-tang"}`
	clevisOK := `{"SYSLOG_IDENTIFIER":"clevis-luks-askpass","MESSAGE":"Unlocked /dev/disk/by-uuid/` + uuid + ` (UUID=` + uuid + `) successfully","_CMDLINE":[47,117]}`
	agentStarted := `{"MESSAGE":"Started systemd-ask-password-plymouth.service - Forward Password Requests to Plymouth.","JOB_TYPE":"start","UNIT":"systemd-ask-password-plymouth.service"}`

	unit := `"UNIT":"systemd-cryptsetup@luks\\x2d` + strings.ReplaceAll(uuid, "-", `\\x2d`) + `.service"`
	unitBegan := `{"MESSAGE":"Starting Cryptography Setup for luks-` + uuid + `...","JOB_TYPE":"start",` + unit + `}`
	unitDone := `{"MESSAGE":"Finished Cryptography Setup for luks-` + uuid + `.","JOB_TYPE":"start","JOB_RESULT":"done",` + unit + `}`
	unitFailed := `{"MESSAGE":"Failed to start Cryptography Setup for luks-` + uuid + `.","JOB_TYPE":"start","JOB_RESULT":"failed",` + unit + `}`

	tests := []struct {
		name   string
		crypt  []string
		agents []string
		want   pb.LuksUnlockMethod
	}{
		{"typed at the prompt", []string{setCipher, tangError, tangError}, []string{agentStarted},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_MANUAL},
		{"typed at the prompt, unit recorded", []string{setCipher}, []string{unitBegan, agentStarted, unitDone},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_MANUAL},
		{"TPM2 named in crypttab, nobody asked", []string{setCipher}, []string{unitBegan, unitDone},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC},
		{"token plugin, nobody asked", nil, []string{unitBegan, unitDone},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC},
		{"token plugin, but somebody was asked in this boot", nil, []string{unitBegan, agentStarted, unitDone},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED},
		{"beginning of the unit start no longer in the journal", []string{setCipher}, []string{unitDone},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED},
		{"unit failed", []string{setCipher}, []string{unitBegan, unitFailed},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED},
		{"Clevis answered the prompt", []string{setCipher, tangError, clevisOK, setCipher}, []string{agentStarted},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_AUTOMATIC},
		{"nothing in the journal", nil, nil, pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED},
		{"fallback without a prompt, unit not recorded", []string{setCipher}, nil, pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED},
		{"prompt for another volume only", []string{strings.ReplaceAll(setCipher, uuid, other)}, []string{agentStarted},
			pb.LuksUnlockMethod_LUKS_UNLOCK_METHOD_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origRun, origLook, origRoot := runCommand, lookPath, fsRoot
			t.Cleanup(func() { runCommand, lookPath, fsRoot = origRun, origLook, origRoot })
			fsRoot = t.TempDir()
			dir := filepath.Join(fsRoot, "proc", "sys", "kernel", "random")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "boot_id"), []byte("fa761533-ae6b-4c47-b31b-e06db26f55b7\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			lookPath = func(string) error { return nil }
			runCommand = func(_ context.Context, req *runRequest) (*runResult, error) {
				if req.Name != "journalctl" {
					t.Fatalf("unexpected command %s %v", req.Name, req.Args)
				}
				if strings.Contains(strings.Join(req.Args, " "), "UNIT=") {
					return &runResult{Stdout: strings.Join(tt.agents, "\n")}, nil
				}
				return &runResult{Stdout: strings.Join(tt.crypt, "\n")}, nil
			}
			u := detectUnlocks(context.Background(), []*Volume{{LuksUUID: uuid, MappingName: "luks-" + uuid, DevicePath: "/dev/vda3"}})
			if u.BootID != "fa761533-ae6b-4c47-b31b-e06db26f55b7" {
				t.Errorf("boot id = %q", u.BootID)
			}
			if got := u.Method(strings.ToUpper(uuid)); got != tt.want {
				t.Errorf("method = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCryptsetupUnit(t *testing.T) {
	tests := map[string]string{
		"luks-6c130197-4106": `systemd-cryptsetup@luks\x2d6c130197\x2d4106.service`,
		"cryptroot":          "systemd-cryptsetup@cryptroot.service",
		"vg/home_crypt":      "systemd-cryptsetup@vg-home_crypt.service",
		".hidden":            `systemd-cryptsetup@\x2ehidden.service`,
		"data 1":             `systemd-cryptsetup@data\x201.service`,
	}
	for mapping, want := range tests {
		if got := cryptsetupUnit(mapping); got != want {
			t.Errorf("cryptsetupUnit(%q) = %q, want %q", mapping, got, want)
		}
	}
}
