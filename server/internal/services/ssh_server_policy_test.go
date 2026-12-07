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
		{"authentication", `{"permitRootLogin":"no","passwordAuthentication":false,"pubkeyAuthentication":true,"authenticationMethods":["publickey,keyboard-interactive","gssapi-with-mic"],"maxAuthTries":3,"loginGraceTimeSeconds":60,"allowGroups":["wheel","it-support"]}`, ""},
		{"one switch", `{"passwordAuthentication":false}`, ""},
		{"bad root login", `{"permitRootLogin":"maybe"}`, "root login"},
		{"bad method", `{"authenticationMethods":["publickey,telepathy"]}`, "is not a method"},
		{"method with space", `{"authenticationMethods":["publickey password"]}`, "is not a method"},
		{"group pattern", `{"allowGroups":["*"]}`, "is not a group name"},
		{"group with space", `{"allowGroups":["domain users"]}`, "is not a group name"},
		{"duplicate group", `{"allowGroups":["wheel","wheel"]}`, "more than once"},
		{"empty passwords", `{"permitEmptyPasswords":true}`, "empty passwords"},
		{"grace time", `{"loginGraceTimeSeconds":5}`, "between 10 and 3600"},
		{"sessions and keys", `{"clientAliveIntervalSeconds":300,"clientAliveCountMax":3,"maxSessions":4,"allowTcpForwarding":"local","x11Forwarding":false,"banner":"Authorised use only.\nActivity is logged.","logLevel":"VERBOSE","trustedUserCaKeys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa user-ca"],"authorizedKeysLocation":"none","replaceWeakHostKeys":true}`, ""},
		{"host keys only", `{"replaceWeakHostKeys":true}`, ""},
		{"bad forwarding", `{"allowTcpForwarding":"all"}`, "TCP forwarding"},
		{"bad key", `{"trustedUserCaKeys":["ssh-ed25519 AAAA\nPermitRootLogin yes"]}`, "is not a public key"},
		{"key with options", `{"revokedKeys":["command=\"x\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}`, "is not a public key"},
		{"banner control", "{\"banner\":\"a\\u001b[31m\"}", "control characters"},
		{"idle interval", `{"clientAliveIntervalSeconds":5}`, "between 15 and 3600"},
		{"empty", ``, "empty"},
		{"nothing set", `{}`, "sets nothing"},
		{"not json", `{`, "invalid SSH server policy"},
		{"unknown field", `{"port":2222}`, "invalid SSH server policy"},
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
