// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"fmt"
	"regexp"
	"strings"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/encoding/protojson"
)

// sshAlgorithmNameRE is the charset of OpenSSH algorithm names. The names
// are written into an sshd configuration file, so nothing else is
// accepted. The agent checks them again.
var sshAlgorithmNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9@._+-]{0,79}$`)

// sshServerMaxAlgorithms bounds each algorithm list.
const sshServerMaxAlgorithms = 64

// ValidateSSHServerPolicyContent validates SSH server policy JSON content.
func ValidateSSHServerPolicyContent(content string) error {
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("SSH server policy content is empty")
	}
	var pol pb.SshServerPolicy
	if err := protojson.Unmarshal([]byte(content), &pol); err != nil {
		return fmt.Errorf("invalid SSH server policy: %w", err)
	}
	set := false
	for _, list := range []struct {
		field string
		names []string
	}{
		{"key exchange algorithms", pol.GetKexAlgorithms()},
		{"ciphers", pol.GetCiphers()},
		{"MACs", pol.GetMacs()},
		{"host key algorithms", pol.GetHostKeyAlgorithms()},
		{"accepted public key algorithms", pol.GetPubkeyAcceptedAlgorithms()},
	} {
		if len(list.names) > sshServerMaxAlgorithms {
			return fmt.Errorf("too many %s (at most %d)", list.field, sshServerMaxAlgorithms)
		}
		seen := map[string]bool{}
		for _, name := range list.names {
			if !sshAlgorithmNameRE.MatchString(name) {
				return fmt.Errorf("%s: %q is not an algorithm name", list.field, name)
			}
			if seen[name] {
				return fmt.Errorf("%s: %q is listed more than once", list.field, name)
			}
			seen[name] = true
		}
		set = set || len(list.names) > 0
	}
	if size := pol.GetRequiredRsaSize(); size != 0 {
		if size < 2048 || size > 16384 {
			return fmt.Errorf("the smallest RSA key size must be between 2048 and 16384 bits")
		}
		set = true
	}
	if !set {
		return fmt.Errorf("SSH server policy sets nothing: fill in at least one list")
	}
	return nil
}
