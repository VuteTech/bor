// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// The agent runs as root and has its own switches for what a server may do
// on the node. Names that become file names or arguments of tools are
// therefore checked on the agent as well: what does not pass is left out,
// and the rest of the policy is applied.

func TestMergeApparmorPolicies_LeavesOutWhatFailsTheChecks(t *testing.T) {
	d := MergeApparmorPolicies([]ApparmorEntry{{ID: "p", Name: "p", Priority: 1, Policy: &pb.ApparmorPolicy{
		CustomProfiles: []*pb.ApparmorCustomProfile{
			{Name: "corpapp", Text: aaStub},
			{Name: "a/../../cron.d/x", Text: "* * * * * root id\n"},
			{Name: "../x", Text: aaStub},
			{Name: "", Text: aaStub},
		},
		LocalOverrides: []*pb.ApparmorLocalOverride{
			{ProfileFile: "usr.sbin.cupsd", Text: "  /nfs/home/** rwk,"},
			{ProfileFile: "../../sudoers.d/x", Text: "/x r,"},
			{ProfileFile: "bor-corpapp", Text: "/x r,"},
		},
		ExtraHomeDirs: []string{"/nfs/home/", "/x/\n@{HOME}=/"},
	}}})
	if len(d.Custom) != 1 || d.Custom["corpapp"] == nil {
		t.Errorf("custom profiles = %v, want only corpapp", macKeys(d.Custom))
	}
	if len(d.Overrides) != 1 || d.Overrides["usr.sbin.cupsd"] == nil {
		t.Errorf("local overrides = %v, want only usr.sbin.cupsd", macKeys(d.Overrides))
	}
	if len(d.HomeDirs) != 1 || d.HomeDirs[0] != "/nfs/home/" {
		t.Errorf("home directories = %q, want only /nfs/home/", d.HomeDirs)
	}
}

func TestMergeSelinuxPolicies_LeavesOutWhatFailsTheChecks(t *testing.T) {
	const cil = "(allow a_t b_t (file (read)))"
	d := MergeSelinuxPolicies([]SelinuxEntry{{ID: "p", Name: "p", Priority: 1, Policy: &pb.SelinuxPolicy{
		Booleans:          []*pb.SelinuxBoolean{{Name: "deny_ptrace", Value: true}, {Name: "-N", Value: true}},
		PermissiveDomains: []string{"x_t", "--noreload"},
		Modules:           []*pb.SelinuxModule{{Name: "zos"}, {Name: "-X999"}},
		CustomModules: []*pb.SelinuxCustomModule{
			{Name: "corp", Cil: cil},
			{Name: "../../../etc/cron.d/x", Cil: cil},
			{Name: "broken", Cil: "(allow a_t b_t (file (read))"},
		},
		FileContexts: []*pb.SelinuxFileContext{
			{PathRegex: "/opt/corpapp(/.*)?", Type: "bin_t"},
			{PathRegex: "-R", Type: "bin_t"},
			{PathRegex: "/opt/x", Type: "--help"},
		},
		Logins: []*pb.SelinuxLogin{
			{Login: "kiosk", Seuser: "user_u", Range: "s0"},
			{Login: "-d", Seuser: "user_u", Range: "s0"},
			{Login: "kiosk2", Seuser: "-s", Range: "s0"},
		},
	}}})
	for what, got := range map[string][]string{
		"booleans":           macKeys(d.Booleans),
		"permissive domains": macKeys(d.Permissive),
		"modules":            macKeys(d.Modules),
		"custom modules":     macKeys(d.Custom),
		"logins":             macKeys(d.Logins),
	} {
		if len(got) != 1 {
			t.Errorf("%s = %q, want only the valid one", what, got)
		}
	}
	if len(d.FileContexts) != 1 {
		t.Errorf("%d file contexts, want only the valid one", len(d.FileContexts))
	}
	if d.Booleans["deny_ptrace"] == nil || d.Custom["corp"] == nil || d.Logins["kiosk"] == nil {
		t.Error("a valid item was left out")
	}
}

func macKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
