// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policy

import (
	"reflect"
	"testing"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/prioritymerge"
)

func TestPolkitConflicts(t *testing.T) {
	src := func(name string, priority int32, rules ...*pb.PolkitRule) PolkitPolicySource {
		return PolkitPolicySource{
			Source: prioritymerge.Source{ID: name, Name: name, Priority: priority},
			Policy: &pb.PolkitPolicy{Rules: rules},
		}
	}
	yes, no := pb.PolkitResult_POLKIT_RESULT_YES, pb.PolkitResult_POLKIT_RESULT_NO
	mount := "org.freedesktop.udisks2.filesystem-mount"
	tests := []struct {
		name    string
		sources []PolkitPolicySource
		want    map[string][]string
	}{
		{
			name: "different priorities never conflict",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes}),
				src("b", 20, &pb.PolkitRule{ActionIds: []string{mount}, Result: no}),
			},
		},
		{
			name: "the same decision twice",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{Description: "one", ActionIds: []string{mount}, Result: yes}),
				src("b", 10, &pb.PolkitRule{Description: "two", ActionIds: []string{mount}, Result: yes}),
			},
		},
		{
			name: "different actions",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes}),
				src("b", 10, &pb.PolkitRule{ActionIds: []string{"org.freedesktop.login1.reboot"}, Result: no}),
			},
		},
		{
			name: "the same action with different results",
			sources: []PolkitPolicySource{
				src("b", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: no}),
				src("a", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes}),
			},
			want: map[string][]string{mount: {"a", "b"}},
		},
		{
			name: "the same action for different subjects",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes, Subject: &pb.PolkitSubjectFilter{InGroup: "wheel"}}),
				src("b", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes}),
			},
			want: map[string][]string{mount: {"a", "b"}},
		},
		{
			name: "an action under a prefix of the other policy",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{ActionPrefixes: []string{"org.freedesktop.udisks2."}, Result: no}),
				src("b", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes}),
			},
			want: map[string][]string{mount: {"a", "b"}},
		},
		{
			name: "nested prefixes",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{ActionPrefixes: []string{"org.freedesktop."}, Result: no}),
				src("b", 10, &pb.PolkitRule{ActionPrefixes: []string{"org.freedesktop.udisks2."}, Result: yes}),
			},
			want: map[string][]string{"org.freedesktop.udisks2.*": {"a", "b"}},
		},
		{
			name: "three policies",
			sources: []PolkitPolicySource{
				src("a", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: yes}),
				src("b", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: no}),
				src("c", 10, &pb.PolkitRule{ActionIds: []string{mount}, Result: pb.PolkitResult_POLKIT_RESULT_AUTH_ADMIN}),
			},
			want: map[string][]string{mount: {"a", "b", "c"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := map[string][]string{}
			for _, c := range PolkitConflicts(tt.sources) {
				if c.Schema != polkitItemAction || c.Priority != 10 {
					t.Errorf("conflict = %+v", c)
				}
				for _, p := range c.Policies {
					got[c.Key] = append(got[c.Key], p.ID)
				}
			}
			if tt.want == nil {
				tt.want = map[string][]string{}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("conflicts = %v, want %v", got, tt.want)
			}
		})
	}
}
