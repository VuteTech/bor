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
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// cryptoPolicyNode is a fixture tree with a fake update-crypto-policies
// that records its calls and rewrites the config and state files.
type cryptoPolicyNode struct {
	t     *testing.T
	deps  *CryptoPolicyDeps
	calls []string
	fail  bool
}

// newCryptoPolicyNode returns a node whose crypto policy is DEFAULT.
func newCryptoPolicyNode(t *testing.T) *cryptoPolicyNode {
	t.Helper()
	root := t.TempDir()
	n := &cryptoPolicyNode{t: t}
	n.deps = &CryptoPolicyDeps{
		Root:      root,
		StatePath: filepath.Join(root, "bor-state.json"),
		HasTool:   func() bool { return true },
		BootTime:  func() time.Time { return time.Now().Add(time.Hour) }, // files predate "boot"
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			n.calls = append(n.calls, name+" "+strings.Join(args, " "))
			if n.fail {
				return []byte("Unknown policy `X`\n"), errors.New("exit status 1")
			}
			n.write(CryptoPolicyConfigPath, args[1]+"\n")
			n.write(cryptoPolicyCurrentPath, args[1]+"\n")
			return []byte("Setting system policy to " + args[1] + "\n"), nil
		},
	}
	for _, p := range []string{"DEFAULT", "FUTURE", "LEGACY", "FIPS"} {
		n.write("/usr/share/crypto-policies/policies/"+p+".pol", "")
	}
	n.write("/usr/share/crypto-policies/policies/modules/NO-SHA1.pmod", "")
	n.write("/etc/crypto-policies/policies/modules/PQ.pmod", "")
	n.write(CryptoPolicyConfigPath, "DEFAULT\n")
	n.write(cryptoPolicyCurrentPath, "DEFAULT\n")
	return n
}

func (n *cryptoPolicyNode) write(p, content string) {
	n.t.Helper()
	full := filepath.Join(n.deps.Root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		n.t.Fatal(err)
	}
}

func (n *cryptoPolicyNode) current() string { return n.deps.readTrimmed(cryptoPolicyCurrentPath) }

func cpEntry(id string, priority int32, profile string, subs, optional []string) CryptoPolicyEntry {
	return CryptoPolicyEntry{ID: id, Name: "policy " + id, Priority: priority,
		Policy: &pb.CryptoPolicy{Profile: profile, Subpolicies: subs, OptionalSubpolicies: optional}}
}

const (
	cpCompliant    = pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT
	cpError        = pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR
	cpInapplicable = pb.ComplianceStatus_COMPLIANCE_STATUS_INAPPLICABLE
)

func TestSyncCryptoPolicyApplyAndRestore(t *testing.T) {
	n := newCryptoPolicyNode(t)
	entries := []CryptoPolicyEntry{cpEntry("a", 10, "FUTURE", []string{"NO-SHA1"}, []string{"PQ", "TEST-PQ"})}
	res := SyncCryptoPolicy(context.Background(), n.deps, entries)
	r := res.Policies["a"]
	if !res.Changed || r.Status != cpCompliant || n.current() != "FUTURE:NO-SHA1:PQ" {
		t.Fatalf("changed %v, result %+v, current %s", res.Changed, r, n.current())
	}
	if !strings.Contains(r.Message, "not available on this node: TEST-PQ") {
		t.Errorf("message does not name the skipped subpolicy: %q", r.Message)
	}
	if strings.Contains(r.Message, "restart") {
		t.Errorf("no restart is pending for a policy set before boot: %q", r.Message)
	}

	// A second sync changes nothing.
	res = SyncCryptoPolicy(context.Background(), n.deps, entries)
	if res.Changed || len(n.calls) != 1 || res.Policies["a"].Status != cpCompliant {
		t.Fatalf("second sync: changed %v, calls %v, %+v", res.Changed, n.calls, res.Policies["a"])
	}

	// A config edited by hand is set again, and the original is kept.
	n.write(CryptoPolicyConfigPath, "LEGACY\n")
	res = SyncCryptoPolicy(context.Background(), n.deps, entries)
	if !res.Changed || len(n.calls) != 2 {
		t.Fatalf("tampered config not restored: %v", n.calls)
	}

	// Unbinding puts the original policy back and forgets it.
	res = SyncCryptoPolicy(context.Background(), n.deps, nil)
	if !res.Changed || n.current() != "DEFAULT" {
		t.Fatalf("restore: changed %v, current %s", res.Changed, n.current())
	}
	if _, err := os.Stat(n.deps.StatePath); !os.IsNotExist(err) {
		t.Errorf("state file left behind: %v", err)
	}
	if res = SyncCryptoPolicy(context.Background(), n.deps, nil); res.Changed || len(n.calls) != 3 {
		t.Errorf("sync without policies or state ran the tool: %v", n.calls)
	}
}

func TestSyncCryptoPolicyRestartPending(t *testing.T) {
	n := newCryptoPolicyNode(t)
	n.deps.BootTime = func() time.Time { return time.Now().Add(-time.Hour) }
	res := SyncCryptoPolicy(context.Background(), n.deps, []CryptoPolicyEntry{cpEntry("a", 1, "FUTURE", nil, nil)})
	if r := res.Policies["a"]; r.Status != cpCompliant || !strings.Contains(r.Message, "after they restart") {
		t.Fatalf("result %+v", r)
	}
}

func TestSyncCryptoPolicyPriority(t *testing.T) {
	n := newCryptoPolicyNode(t)
	res := SyncCryptoPolicy(context.Background(), n.deps, []CryptoPolicyEntry{
		cpEntry("low", 1, "LEGACY", nil, nil),
		cpEntry("high", 5, "FUTURE", nil, nil),
		cpEntry("same", 5, "FUTURE", nil, []string{"TEST-PQ"}), // resolves to the same policy here
	})
	if n.current() != "FUTURE" {
		t.Fatalf("current %s", n.current())
	}
	if res.Policies["high"].Status != cpCompliant || res.Policies["same"].Status != cpCompliant || res.Policies["low"].Status != cpInapplicable {
		t.Fatalf("results %+v", res.Policies)
	}
	if !strings.Contains(res.Policies["low"].Message, `"policy high"`) {
		t.Errorf("message does not name the winner: %q", res.Policies["low"].Message)
	}

	// Equal priority, different settings: nothing is applied.
	n = newCryptoPolicyNode(t)
	res = SyncCryptoPolicy(context.Background(), n.deps, []CryptoPolicyEntry{
		cpEntry("x", 5, "FUTURE", nil, nil), cpEntry("y", 5, "LEGACY", nil, nil), cpEntry("z", 1, "DEFAULT", nil, nil),
	})
	if len(n.calls) != 0 || res.Changed || res.Policies["x"].Status != cpError || res.Policies["y"].Status != cpError ||
		res.Policies["z"].Status != cpInapplicable {
		t.Fatalf("conflict: calls %v, results %+v", n.calls, res.Policies)
	}
}

func TestSyncCryptoPolicyRefusals(t *testing.T) {
	cases := []struct {
		name    string
		entry   CryptoPolicyEntry
		prepare func(*cryptoPolicyNode)
		status  pb.ComplianceStatus
		message string
	}{
		{"unknown profile", cpEntry("a", 1, "CUSTOM", nil, nil), nil, cpError, "profile CUSTOM is not installed"},
		{"missing subpolicy", cpEntry("a", 1, "DEFAULT", []string{"GOST"}, nil), nil, cpError, "subpolicy GOST"},
		{"FIPS profile", cpEntry("a", 1, "FIPS", nil, nil), nil, cpError, "FIPS profile"},
		{"bad name", cpEntry("a", 1, "DEFAULT", []string{"--set"}, nil), nil, cpError, "not a valid"},
		{"separator in name", cpEntry("a", 1, "DEFAULT:PQ", nil, nil), nil, cpError, "not a valid"},
		{"FIPS mode", cpEntry("a", 1, "FUTURE", nil, nil),
			func(n *cryptoPolicyNode) { n.write(fipsEnabledPath, "1\n") }, cpError, "FIPS mode"},
		{"no tool", cpEntry("a", 1, "FUTURE", nil, nil),
			func(n *cryptoPolicyNode) { n.deps.HasTool = func() bool { return false } }, cpInapplicable, "not installed"},
		{"tool fails", cpEntry("a", 1, "FUTURE", nil, nil),
			func(n *cryptoPolicyNode) { n.fail = true }, cpError, "Unknown policy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newCryptoPolicyNode(t)
			if tc.prepare != nil {
				tc.prepare(n)
			}
			res := SyncCryptoPolicy(context.Background(), n.deps, []CryptoPolicyEntry{tc.entry})
			r := res.Policies["a"]
			if r.Status != tc.status || !strings.Contains(r.Message, tc.message) {
				t.Fatalf("result %+v, want %s containing %q", r, tc.status, tc.message)
			}
			if res.Changed || n.current() != "DEFAULT" {
				t.Errorf("the node's policy changed: %s", n.current())
			}
			if !n.fail && len(n.calls) != 0 {
				t.Errorf("the tool ran: %v", n.calls)
			}
		})
	}
}
