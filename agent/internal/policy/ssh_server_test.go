// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// sshNode is a fixture tree with a fake sshd, ssh and systemctl. The
// fake sshd reads Bor's drop-in the way the real one would.
type sshNode struct {
	t       *testing.T
	deps    *SSHServerDeps
	version string
	reloads int
	// broken makes sshd -t fail whatever the drop-in holds.
	broken bool
	// override is a value another file sets first, by lowercase keyword.
	override map[string]string
}

func newSSHNode(t *testing.T) *sshNode {
	t.Helper()
	n := &sshNode{t: t, version: "OpenSSH_9.9p1, OpenSSL 3.2.4", override: map[string]string{}}
	n.deps = &SSHServerDeps{Root: t.TempDir(), HasServer: func() bool { return true }, Run: n.run,
		GroupExists: func(g string) bool { return g == "wheel" }}
	n.write(sshdMainConfigPath, "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n")
	return n
}

func (n *sshNode) write(p, content string) {
	n.t.Helper()
	full := filepath.Join(n.deps.Root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		n.t.Fatal(err)
	}
}

func (n *sshNode) dropIn() string {
	data, _ := os.ReadFile(filepath.Join(n.deps.Root, SSHServerDropInPath))
	return string(data)
}

func (n *sshNode) run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch name + " " + strings.Join(args, " ") {
	case "ssh -V":
		return []byte(n.version + "\n"), nil
	case "ssh -Q kex":
		return []byte("mlkem768x25519-sha256\nsntrup761x25519-sha512@openssh.com\ncurve25519-sha256\ndiffie-hellman-group14-sha1\n"), nil
	case "ssh -Q cipher":
		return []byte("aes256-gcm@openssh.com\naes256-ctr\n"), nil
	case "ssh -Q mac":
		return []byte("hmac-sha2-512-etm@openssh.com\n"), nil
	case "ssh -Q key-sig":
		return []byte("ssh-ed25519\nrsa-sha2-512\n"), nil
	case "sshd -t":
		if n.broken || strings.Contains(n.dropIn(), "aes256-ctr") {
			return []byte("/etc/ssh/sshd_config: line 3: Bad configuration option\n"), errors.New("exit status 255")
		}
		return nil, nil
	case "sshd -T":
		out := "port 22\n"
		seen := map[string]bool{}
		for k, v := range n.override {
			out += k + " " + v + "\n"
			seen[k] = true
		}
		for _, line := range strings.Split(n.dropIn(), "\n") {
			if k, v, ok := strings.Cut(line, " "); ok && !strings.HasPrefix(line, "#") && !seen[strings.ToLower(k)] {
				out += strings.ToLower(k) + " " + v + "\n"
			}
		}
		return []byte(out), nil
	case "systemctl is-active --quiet sshd.service":
		return nil, nil
	case "systemctl reload sshd.service":
		n.reloads++
		return nil, nil
	}
	return nil, errors.New("not found")
}

func sshEntry(id string, priority int32, pol *pb.SshServerPolicy) SSHServerEntry {
	return SSHServerEntry{ID: id, Name: "policy " + id, Priority: priority, Policy: pol}
}

func TestSyncSSHServerApplyAndRemove(t *testing.T) {
	n := newSSHNode(t)
	entries := []SSHServerEntry{sshEntry("a", 1, &pb.SshServerPolicy{
		KexAlgorithms:   []string{"mlkem768x25519-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512@openssh.com"},
		Macs:            []string{"hmac-sha2-512-etm@openssh.com"},
		RequiredRsaSize: 3072,
	})}
	res := SyncSSHServer(context.Background(), n.deps, entries)
	r := res.Policies["a"]
	want := sshServerHeader + "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n" +
		"MACs hmac-sha2-512-etm@openssh.com\nRequiredRSASize 3072\n"
	if !res.Changed || r.Status != cpCompliant || n.dropIn() != want || n.reloads != 1 {
		t.Fatalf("changed %v, reloads %d, result %+v, file:\n%s", res.Changed, n.reloads, r, n.dropIn())
	}
	if !strings.Contains(r.Message, "in force: KexAlgorithms, MACs, RequiredRSASize") ||
		!strings.Contains(r.Message, "KexAlgorithms not supported here: mlkem1024nistp384-sha384") {
		t.Errorf("message does not name the skipped algorithm: %q", r.Message)
	}

	// A second sync changes nothing.
	if res = SyncSSHServer(context.Background(), n.deps, entries); res.Changed || n.reloads != 1 || res.Policies["a"].Status != cpCompliant {
		t.Fatalf("second sync: changed %v, reloads %d, %+v", res.Changed, n.reloads, res.Policies["a"])
	}

	// A file edited by hand is written again.
	n.write(SSHServerDropInPath, "KexAlgorithms diffie-hellman-group14-sha1\n")
	if res = SyncSSHServer(context.Background(), n.deps, entries); !res.Changed || n.dropIn() != want || n.reloads != 2 {
		t.Fatalf("tampered file not restored (reloads %d):\n%s", n.reloads, n.dropIn())
	}

	// A value set by a file that sorts earlier is reported.
	n.override["macs"] = "hmac-sha1"
	if r = SyncSSHServer(context.Background(), n.deps, entries).Policies["a"]; r.Status != pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT ||
		!strings.Contains(r.Message, "overrides: MACs") {
		t.Fatalf("override: %+v", r)
	}

	// Unbinding removes the file and reloads.
	if res = SyncSSHServer(context.Background(), n.deps, nil); !res.Changed || n.dropIn() != "" || n.reloads != 3 {
		t.Fatalf("removal: changed %v, reloads %d, file %q", res.Changed, n.reloads, n.dropIn())
	}
	if res = SyncSSHServer(context.Background(), n.deps, nil); res.Changed || n.reloads != 3 {
		t.Errorf("sync without policies or file did something")
	}
}

func TestSyncSSHServerOldOpenSSH(t *testing.T) {
	n := newSSHNode(t)
	n.version = "OpenSSH_8.0p1, OpenSSL 1.1.1k"
	res := SyncSSHServer(context.Background(), n.deps, []SSHServerEntry{sshEntry("a", 1, &pb.SshServerPolicy{
		PubkeyAcceptedAlgorithms: []string{"ssh-ed25519"}, RequiredRsaSize: 3072,
	})})
	if r := res.Policies["a"]; r.Status != cpCompliant || !strings.Contains(r.Message, "RequiredRSASize needs OpenSSH 9.1") {
		t.Fatalf("result %+v", r)
	}
	if want := sshServerHeader + "PubkeyAcceptedKeyTypes ssh-ed25519\n"; n.dropIn() != want {
		t.Fatalf("file:\n%s", n.dropIn())
	}
}

func TestSyncSSHServerMerge(t *testing.T) {
	no, yes := false, true
	n := newSSHNode(t)
	res := SyncSSHServer(context.Background(), n.deps, []SSHServerEntry{
		sshEntry("base", 1, &pb.SshServerPolicy{
			KexAlgorithms: []string{"curve25519-sha256"}, PermitRootLogin: "no", PasswordAuthentication: &no,
			AuthenticationMethods: []string{"publickey,keyboard-interactive", "gssapi-with-mic"},
			MaxAuthTries:          3, LoginGraceTimeSeconds: 60, AllowGroups: []string{"wheel", "it-support"},
		}),
		sshEntry("group", 5, &pb.SshServerPolicy{KexAlgorithms: []string{"mlkem768x25519-sha256"}, PasswordAuthentication: &yes}),
		sshEntry("shadowed", 0, &pb.SshServerPolicy{PermitRootLogin: "yes"}),
	})
	want := sshServerHeader + "KexAlgorithms mlkem768x25519-sha256\nPermitRootLogin no\nPasswordAuthentication yes\n" +
		"AuthenticationMethods publickey,keyboard-interactive gssapi-with-mic\nMaxAuthTries 3\nLoginGraceTime 60\nAllowGroups wheel it-support\n"
	if n.dropIn() != want {
		t.Fatalf("file:\n%s", n.dropIn())
	}
	if r := res.Policies["group"]; r.Status != cpCompliant || !strings.Contains(r.Message, "in force: KexAlgorithms, PasswordAuthentication") {
		t.Errorf("group: %+v", r)
	}
	if r := res.Policies["base"]; r.Status != cpCompliant ||
		!strings.Contains(r.Message, "in force: PermitRootLogin, AuthenticationMethods, MaxAuthTries, LoginGraceTime, AllowGroups") ||
		!strings.Contains(r.Message, `set by the policy "policy group" with a higher priority: KexAlgorithms, PasswordAuthentication`) {
		t.Errorf("base: %+v", r)
	}
	if r := res.Policies["shadowed"]; r.Status != cpInapplicable || !strings.Contains(r.Message, `"policy base"`) {
		t.Errorf("shadowed: %+v", r)
	}

	// Equal priority, different values: that setting is left alone, the
	// others apply.
	n = newSSHNode(t)
	res = SyncSSHServer(context.Background(), n.deps, []SSHServerEntry{
		sshEntry("x", 5, &pb.SshServerPolicy{PermitRootLogin: "no", MaxAuthTries: 3}),
		sshEntry("y", 5, &pb.SshServerPolicy{PermitRootLogin: "yes", MaxAuthTries: 3}),
		sshEntry("z", 1, &pb.SshServerPolicy{PermitRootLogin: "no", PubkeyAuthentication: &yes}),
	})
	if want := sshServerHeader + "PubkeyAuthentication yes\nMaxAuthTries 3\n"; n.dropIn() != want {
		t.Fatalf("conflict file:\n%s", n.dropIn())
	}
	for _, id := range []string{"x", "y"} {
		if r := res.Policies[id]; r.Status != cpError || !strings.Contains(r.Message, "nothing was applied for: PermitRootLogin") ||
			!strings.Contains(r.Message, "in force: MaxAuthTries") {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if r := res.Policies["z"]; r.Status != cpCompliant || !strings.Contains(r.Message, "in force: PubkeyAuthentication") ||
		!strings.Contains(r.Message, "left to policies with a higher priority: PermitRootLogin") {
		t.Errorf("z: %+v", r)
	}
}

func TestSyncSSHServerPartialProblems(t *testing.T) {
	n := newSSHNode(t)
	res := SyncSSHServer(context.Background(), n.deps, []SSHServerEntry{sshEntry("a", 1, &pb.SshServerPolicy{
		Ciphers: []string{"chacha20-poly1305@openssh.com"}, AllowGroups: []string{"it-support"}, MaxAuthTries: 4,
	})})
	r := res.Policies["a"]
	if r.Status != cpError || !strings.Contains(r.Message, "supports none of the Ciphers") ||
		!strings.Contains(r.Message, "none of the allowed groups exists on this node: it-support") ||
		!strings.Contains(r.Message, "in force: MaxAuthTries") {
		t.Fatalf("result %+v", r)
	}
	if want := sshServerHeader + "MaxAuthTries 4\n"; n.dropIn() != want {
		t.Fatalf("file:\n%s", n.dropIn())
	}
}

func TestSyncSSHServerRefusals(t *testing.T) {
	cases := []struct {
		name    string
		policy  *pb.SshServerPolicy
		prepare func(*sshNode)
		status  pb.ComplianceStatus
		message string
	}{
		{"bad name", &pb.SshServerPolicy{Ciphers: []string{"aes256-gcm@openssh.com\nPermitRootLogin yes"}}, nil, cpError, "not an algorithm name"},
		{"nothing supported", &pb.SshServerPolicy{Ciphers: []string{"chacha20-poly1305@openssh.com"}}, nil, cpError, "supports none of the Ciphers"},
		{"unknown groups", &pb.SshServerPolicy{AllowGroups: []string{"it-support"}}, nil, cpError, "none of the allowed groups exists"},
		{"group pattern", &pb.SshServerPolicy{AllowGroups: []string{"*"}}, nil, cpError, "not a group name"},
		{"empty passwords", &pb.SshServerPolicy{PermitEmptyPasswords: func() *bool { v := true; return &v }()}, nil, cpError, "empty passwords"},
		{"bad methods", &pb.SshServerPolicy{AuthenticationMethods: []string{"publickey password"}}, nil, cpError, "not a combination"},
		{"sshd refuses", &pb.SshServerPolicy{Ciphers: []string{"aes256-ctr"}}, nil, cpError, "sshd refused the settings, nothing was changed"},
		{"already broken", &pb.SshServerPolicy{Macs: []string{"hmac-sha2-512-etm@openssh.com"}},
			func(n *sshNode) { n.broken = true }, cpError, "is not valid, nothing was changed"},
		{"no include", &pb.SshServerPolicy{Macs: []string{"hmac-sha2-512-etm@openssh.com"}},
			func(n *sshNode) { n.write(sshdMainConfigPath, "PermitRootLogin no\n") }, cpError, "does not include"},
		{"no server", &pb.SshServerPolicy{Macs: []string{"hmac-sha2-512-etm@openssh.com"}},
			func(n *sshNode) { n.deps.HasServer = func() bool { return false } }, cpInapplicable, "no SSH server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSSHNode(t)
			if tc.prepare != nil {
				tc.prepare(n)
			}
			res := SyncSSHServer(context.Background(), n.deps, []SSHServerEntry{sshEntry("a", 1, tc.policy)})
			if r := res.Policies["a"]; r.Status != tc.status || !strings.Contains(r.Message, tc.message) {
				t.Fatalf("result %+v, want %s containing %q", r, tc.status, tc.message)
			}
			if res.Changed || n.dropIn() != "" || n.reloads != 0 {
				t.Errorf("the node changed: file %q, reloads %d", n.dropIn(), n.reloads)
			}
		})
	}
}
