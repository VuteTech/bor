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

// sshGroupNameRE is the charset of group names in AllowGroups. sshd
// separates the names with spaces and reads "*", "?" and "!" as pattern
// characters, so those are not accepted.
var sshGroupNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@$-]{0,63}$`)

// sshAuthMethods are the methods AuthenticationMethods may name.
var sshAuthMethods = map[string]bool{
	"publickey": true, "password": true, "keyboard-interactive": true,
	"gssapi-with-mic": true, "hostbased": true,
}

// sshKeyTypes are the public key types accepted in key lists.
var sshKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

var (
	sshKeyBlobRE    = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	sshKeyCommentRE = regexp.MustCompile(`^[A-Za-z0-9@._:+-]+$`)
)

// validSSHPublicKey checks one public key in authorized_keys format:
// type, base64 key and an optional comment, separated by single spaces.
// The keys are written into files sshd reads line by line, so options
// and anything else are refused.
func validSSHPublicKey(line string) bool {
	f := strings.Split(line, " ")
	if len(f) < 2 || len(f) > 3 || !sshKeyTypes[f[0]] {
		return false
	}
	if len(f[1]) < 32 || len(f[1]) > 8192 || !sshKeyBlobRE.MatchString(f[1]) {
		return false
	}
	return len(f) == 2 || (len(f[2]) <= 128 && sshKeyCommentRE.MatchString(f[2]))
}

// sshBannerMaxLen bounds the banner text.
const sshBannerMaxLen = 4096

// sshPermitRootLogin are the values of PermitRootLogin.
var sshPermitRootLogin = map[string]bool{
	"yes": true, "prohibit-password": true, "forced-commands-only": true, "no": true,
}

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
	if v := pol.GetPermitRootLogin(); v != "" {
		if !sshPermitRootLogin[v] {
			return fmt.Errorf("root login: %q is not one of yes, prohibit-password, forced-commands-only, no", v)
		}
		set = true
	}
	if len(pol.GetAuthenticationMethods()) > 16 {
		return fmt.Errorf("too many authentication method combinations (at most 16)")
	}
	for _, combo := range pol.GetAuthenticationMethods() {
		for _, m := range strings.Split(combo, ",") {
			if !sshAuthMethods[m] {
				return fmt.Errorf("authentication methods: %q is not a method (publickey, password, keyboard-interactive, gssapi-with-mic, hostbased)", m)
			}
		}
		set = true
	}
	if n := pol.GetMaxAuthTries(); n != 0 {
		if n > 100 {
			return fmt.Errorf("authentication attempts must be between 1 and 100")
		}
		set = true
	}
	if n := pol.GetLoginGraceTimeSeconds(); n != 0 {
		if n < 10 || n > 3600 {
			return fmt.Errorf("the login time limit must be between 10 and 3600 seconds")
		}
		set = true
	}
	if len(pol.GetAllowGroups()) > 64 {
		return fmt.Errorf("too many allowed groups (at most 64)")
	}
	seenGroup := map[string]bool{}
	for _, g := range pol.GetAllowGroups() {
		if !sshGroupNameRE.MatchString(g) {
			return fmt.Errorf("allowed groups: %q is not a group name", g)
		}
		if seenGroup[g] {
			return fmt.Errorf("allowed groups: %q is listed more than once", g)
		}
		seenGroup[g] = true
		set = true
	}
	for _, n := range []struct {
		name     string
		value    uint32
		min, max uint32
	}{
		{"the idle probe interval", pol.GetClientAliveIntervalSeconds(), 15, 3600},
		{"the number of unanswered idle probes", pol.GetClientAliveCountMax(), 1, 10},
		{"sessions per connection", pol.GetMaxSessions(), 1, 100},
	} {
		if n.value == 0 {
			continue
		}
		if n.value < n.min || n.value > n.max {
			return fmt.Errorf("%s must be between %d and %d", n.name, n.min, n.max)
		}
		set = true
	}
	for _, e := range []struct {
		name, value string
		allowed     []string
	}{
		{"TCP forwarding", pol.GetAllowTcpForwarding(), []string{"yes", "local", "remote", "no"}},
		{"log level", pol.GetLogLevel(), []string{"QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG"}},
		{"authorized keys location", pol.GetAuthorizedKeysLocation(), []string{"home", "system", "none"}},
	} {
		if e.value == "" {
			continue
		}
		ok := false
		for _, a := range e.allowed {
			ok = ok || a == e.value
		}
		if !ok {
			return fmt.Errorf("%s: %q is not one of %s", e.name, e.value, strings.Join(e.allowed, ", "))
		}
		set = true
	}
	if b := pol.GetBanner(); b != "" {
		if len(b) > sshBannerMaxLen {
			return fmt.Errorf("the banner is longer than %d bytes", sshBannerMaxLen)
		}
		for _, r := range b {
			if r != '\n' && r != '\t' && (r < 0x20 || r == 0x7f) {
				return fmt.Errorf("the banner contains control characters")
			}
		}
		set = true
	}
	for _, keys := range []struct {
		name  string
		lines []string
	}{{"trusted user CA keys", pol.GetTrustedUserCaKeys()}, {"revoked keys", pol.GetRevokedKeys()}} {
		if len(keys.lines) > 64 {
			return fmt.Errorf("too many %s (at most 64)", keys.name)
		}
		for i, k := range keys.lines {
			if !validSSHPublicKey(k) {
				return fmt.Errorf("%s: entry %d is not a public key (type, key and an optional comment without spaces)", keys.name, i+1)
			}
			set = true
		}
	}
	set = set || pol.GetReplaceWeakHostKeys() || pol.AllowAgentForwarding != nil || pol.X11Forwarding != nil || pol.PermitTunnel != nil
	set = set || pol.PasswordAuthentication != nil || pol.KbdInteractiveAuthentication != nil ||
		pol.PubkeyAuthentication != nil || pol.PermitEmptyPasswords != nil || pol.GssapiAuthentication != nil
	if !set {
		return fmt.Errorf("SSH server policy sets nothing: fill in at least one setting")
	}
	if pol.PermitEmptyPasswords != nil && pol.GetPermitEmptyPasswords() {
		return fmt.Errorf("empty passwords cannot be allowed by policy")
	}
	return nil
}
