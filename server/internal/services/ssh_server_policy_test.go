// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"strings"
	"testing"
)

func TestValidateSSHServerPolicyContent(t *testing.T) {
	cases := []struct {
		name, content, wantErr string
	}{
		{"kex list", `{"kexAlgorithms":["mlkem768x25519-sha256","sntrup761x25519-sha512@openssh.com"]}`, ""},
		{"rsa size only", `{"requiredRsaSize":3072}`, ""},
		{"all fields", `{"kexAlgorithms":["curve25519-sha256"],"ciphers":["aes256-gcm@openssh.com"],"macs":["hmac-sha2-512-etm@openssh.com"],"hostKeyAlgorithms":["ssh-ed25519"],"pubkeyAcceptedAlgorithms":["rsa-sha2-512"],"requiredRsaSize":3072}`, ""},
		{"empty", ``, "empty"},
		{"nothing set", `{}`, "sets nothing"},
		{"not json", `{`, "invalid SSH server policy"},
		{"unknown field", `{"permitRootLogin":"yes"}`, "invalid SSH server policy"},
		{"newline in name", `{"ciphers":["aes256-ctr\nPermitRootLogin yes"]}`, "not an algorithm name"},
		{"comma in name", `{"ciphers":["aes256-ctr,3des-cbc"]}`, "not an algorithm name"},
		{"modifier prefix", `{"kexAlgorithms":["+diffie-hellman-group1-sha1"]}`, "not an algorithm name"},
		{"duplicate", `{"macs":["hmac-sha2-256","hmac-sha2-256"]}`, "more than once"},
		{"small rsa", `{"requiredRsaSize":1024}`, "between 2048"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSSHServerPolicyContent(tc.content)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}
